
#!/usr/bin/env python3

import argparse
import re
import sys
from pathlib import Path

import yaml

from core.evidence import (
    EVIDENCE_ORIGINS,
    EVIDENCE_REVIEW_STATUSES,
    EVIDENCE_VERIFICATION_STATUSES,
    parse_aware_datetime,
)
from tools.writeup_parser import UniqueKeyLoader
from tools.cli_utils import safe_terminal_text
from tools.writeup_input import (
    WriteupInputChangedError,
    WriteupInputTooLargeError,
    check_writeup_size,
    read_writeup_bytes,
)


REQUIRED_FIELDS = {
    "schema_version": str,
    "id": str,
    "title": str,
    "source": dict,
    "target": dict,
    "classification": dict,
    "severity": dict,
    "verification": dict,
    "confidence": str,
    "intelligence": dict,
    "research": dict,
}
SUPPORTED_SCHEMA_VERSIONS = frozenset({"1.0"})

NESTED_FIELDS = {
    "source": {
        "platform": str,
        "url": str,
    },
    "target": {
        "name": str,
        "affected_versions": list,
        "affected_endpoints": list,
    },
    "classification": {
        "category": str,
        "vulnerability": list,
        "owasp": list,
        "cwe": list,
        "cve": list,
    },
    "severity": {
        "value": str,
    },
    "verification": {
        "status": str,
        "independently_reproduced": bool,
    },
    "intelligence": {
        "attack_surface": list,
        "techniques": list,
        "detection_patterns": list,
        "related_vulnerabilities": list,
        "potential_chains": list,
    },
    "research": {
        "status": str,
        "created_at": str,
        "updated_at": str,
    },
}



def validate_writeup(
    path: Path,
    *,
    source_bytes: bytes | None = None,
) -> list[str]:
    errors = []

    # 1. Read one stable source snapshot unless the caller already has it.
    if source_bytes is None and not path.is_file():
        return [f"File not found: {path}"]

    if source_bytes is None:
        try:
            source_bytes = read_writeup_bytes(path)
        except (WriteupInputTooLargeError, WriteupInputChangedError) as exc:
            return [str(exc)]
        except OSError as exc:
            return [f"Unable to read writeup: {exc}"]
    else:
        try:
            source_bytes = check_writeup_size(source_bytes)
        except (WriteupInputTooLargeError, TypeError) as exc:
            return [str(exc)]

    try:
        content = source_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        return [f"Unable to read writeup: {exc}"]

    # 3. Extract YAML Front Matter
    match = re.match(
        r"\A---\r?\n(.*?)\r?\n---(?:\r?\n|\Z)",
        content,
        re.DOTALL,
    )

    if not match:
        return ["YAML Front Matter not found"]

    # 4. Parse YAML
    try:
        metadata = yaml.load(
            match.group(1),
            Loader=UniqueKeyLoader,
        )
    except (yaml.YAMLError, TypeError) as exc:
        return [f"Invalid YAML: {exc}"]

    if not isinstance(metadata, dict):
        return ["YAML Front Matter must contain a mapping"]

    # 5. Validate HTTP endpoints
    target = metadata.get("target")

    if isinstance(target, dict):
        endpoints = target.get("affected_endpoints")

        if isinstance(endpoints, list):
            allowed_methods = {
                "GET",
                "POST",
                "PUT",
                "PATCH",
                "DELETE",
                "OPTIONS",
                "HEAD",
            }

            for index, endpoint in enumerate(endpoints):
                if not isinstance(endpoint, dict):
                    errors.append(
                        f"Invalid endpoint at index {index}: expected mapping"
                    )
                    continue

                method = endpoint.get("method")
                endpoint_path = endpoint.get("path")

                if (
                    not isinstance(method, str)
                    or method.upper() not in allowed_methods
                ):
                    errors.append(
                        f"Invalid HTTP method at endpoint index {index}"
                    )

                if (
                    not isinstance(endpoint_path, str)
                    or not endpoint_path.startswith("/")
                ):
                    errors.append(
                        f"Invalid endpoint path at index {index}"
                    )

    classification = metadata.get("classification")
    if isinstance(classification, dict):
        vulnerabilities = classification.get("vulnerability")
        if isinstance(vulnerabilities, list):
            for index, vulnerability in enumerate(vulnerabilities):
                if not isinstance(vulnerability, str) or not vulnerability.strip():
                    errors.append(
                        "Invalid vulnerability label at classification.vulnerability "
                        f"index {index}: expected non-empty string"
                    )

    # 6. Validate required top-level fields
    for field, expected_type in REQUIRED_FIELDS.items():
        if field not in metadata:
            errors.append(f"Missing required field: {field}")

        elif not isinstance(metadata[field], expected_type):
            errors.append(
                f"Invalid type for '{field}': "
                f"expected {expected_type.__name__}"
            )

    schema_version = metadata.get("schema_version")
    if (
        isinstance(schema_version, str)
        and schema_version not in SUPPORTED_SCHEMA_VERSIONS
    ):
        errors.append(
            f"Unsupported schema_version: {schema_version!r}; "
            "supported version is '1.0'"
        )

    # Validate non-empty ID
    writeup_id = metadata.get("id")

    if isinstance(writeup_id, str) and not writeup_id.strip():
        errors.append("Field 'id' cannot be empty")

    # Optional provenance applies to the Markdown Technical Evidence section.
    if "evidence_provenance" in metadata:
        provenance = metadata["evidence_provenance"]
        if not isinstance(provenance, dict):
            errors.append("Field 'evidence_provenance' must be a mapping")
        else:
            unknown_fields = set(provenance) - {
                "origin",
                "observed_at",
                "review_status",
                "verification_status",
            }
            if unknown_fields:
                errors.append(
                    "Unknown evidence_provenance fields: "
                    + ", ".join(sorted(str(field) for field in unknown_fields))
                )
            origin = provenance.get("origin")
            if not isinstance(origin, str) or origin not in EVIDENCE_ORIGINS:
                errors.append(f"Invalid evidence provenance origin: {origin!r}")
            review_status = provenance.get("review_status", "unreviewed")
            if (
                not isinstance(review_status, str)
                or review_status not in EVIDENCE_REVIEW_STATUSES
            ):
                errors.append(
                    f"Invalid evidence review status: {review_status!r}"
                )
            evidence_status = provenance.get("verification_status", "unverified")
            if (
                not isinstance(evidence_status, str)
                or evidence_status not in EVIDENCE_VERIFICATION_STATUSES
            ):
                errors.append(
                    f"Invalid evidence verification status: {evidence_status!r}"
                )
            elif origin == "inference" and evidence_status == "independently_verified":
                errors.append(
                    "Inferred evidence cannot be marked independently verified"
                )
            if "observed_at" in provenance:
                try:
                    parse_aware_datetime(provenance["observed_at"])
                except ValueError as exc:
                    errors.append(f"Invalid evidence observed_at: {exc}")

            body = content[match.end():]
            evidence_match = re.search(
                r"^#{1,6}\s+Technical Evidence\s*$"
                r"(.*?)(?=^#{1,6}\s+|\Z)",
                body,
                re.MULTILINE | re.DOTALL | re.IGNORECASE,
            )
            if evidence_match is None or not evidence_match.group(1).strip():
                errors.append(
                    "Field 'evidence_provenance' requires non-empty "
                    "Technical Evidence content"
                )

    # 7. Validate nested fields
    for section, fields in NESTED_FIELDS.items():
        section_data = metadata.get(section)

        if not isinstance(section_data, dict):
            continue

        for field, expected_type in fields.items():
            if field not in section_data:
                errors.append(f"Missing field: {section}.{field}")

            elif not isinstance(section_data[field], expected_type):
                errors.append(
                    f"Invalid type for '{section}.{field}': "
                    f"expected {expected_type.__name__}"
                )

    # 8. Validate severity
    severity = metadata.get("severity")

    if isinstance(severity, dict):
        allowed_severities = {
            "critical",
            "high",
            "medium",
            "low",
            "unknown",
        }

        severity_value = severity.get("value")

        if (
            not isinstance(severity_value, str)
            or severity_value not in allowed_severities
        ):
            errors.append(
                f"Invalid severity value: {severity_value}"
            )

        # 9. Validate verification status
    verification = metadata.get("verification")

    if isinstance(verification, dict):
        allowed_verification_statuses = {
            "author_reported",
            "analyzed",
            "independently_reproduced",
        }

        verification_status = verification.get("status")

        if (
            not isinstance(verification_status, str)
            or verification_status not in allowed_verification_statuses
        ):
            errors.append(
                f"Invalid verification status: {verification_status}"
            )

        independently_reproduced = verification.get(
            "independently_reproduced"
        )

        if (
            verification_status in {"author_reported", "analyzed"}
            and independently_reproduced is True
        ):
            errors.append(
                "Inconsistent verification: "
                f"'{verification_status}' cannot have "
                "independently_reproduced=True"
            )

        elif (
            verification_status == "independently_reproduced"
            and independently_reproduced is not True
        ):
            errors.append(
                "Inconsistent verification: "
                "'independently_reproduced' requires "
                "independently_reproduced=True"
            )

    # 10. Validate non-empty identifiers
    for field in ("id", "title"):
        value = metadata.get(field)

        if isinstance(value, str) and not value.strip():
            errors.append(f"Field '{field}' cannot be empty")

    return errors



def main():
    parser = argparse.ArgumentParser(
        description="Validate AI-OSF Markdown writeups."
    )
    parser.add_argument("file", type=Path, help="Writeup Markdown file")
    args = parser.parse_args()

    errors = validate_writeup(args.file)

    if errors:
        print(f"[FAIL] {safe_terminal_text(args.file)}")
        for error in errors:
            print(f"  - {safe_terminal_text(error)}")
        sys.exit(1)

    print(f"[OK] Valid writeup: {safe_terminal_text(args.file)}")


if __name__ == "__main__":
    main()
