#!/usr/bin/env python3

import argparse
import sys
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path

from core.classification_engine import CASE_EVIDENCE_FACTS
from core.pipeline import WriteupValidationError, process_writeup
from tools.cli_utils import safe_terminal_text
from tools.writeup_validator import validate_writeup


try:
    __version__ = version("ai-osf")
except PackageNotFoundError:
    # Keep source-checkout invocation useful before the project is installed.
    __version__ = "0.1.0"


def format_value(value):
    """Format classification mappings and ordinary values."""
    return safe_terminal_text(getattr(value, "value", value))


def format_list(values):
    """Format a list of classification values."""
    return ", ".join(str(format_value(value)) for value in values) or "None"


def display_mapping(label, mapping):
    """Print one Knowledge Base mapping with its review evidence."""
    if mapping is None:
        print(f"{label}: None")
        return

    print(
        f"{label}: {mapping.value} "
        f"[confidence={mapping.confidence}, status={mapping.status}, "
        f"review={mapping.review_status}]"
    )
    print(f"  Rationale: {mapping.rationale}")
    print(f"  References: {format_list(mapping.references)}")


def display_mappings(label, mappings):
    """Print a collection of Knowledge Base mappings with evidence."""
    if not mappings:
        print(f"{label}: None")
        return

    for mapping in mappings:
        display_mapping(label, mapping)


def display_result(result):
    finding = result.finding
    classification = result.classification

    print("\n========== AI-OSF ==========")
    print("Writeup processed successfully.")

    print("\n[Finding]")
    print(f"ID: {safe_terminal_text(finding.writeup_id)}")
    print(f"Title: {safe_terminal_text(finding.title)}")
    print(f"Vulnerabilities: {format_list(finding.vulnerabilities)}")
    print(f"Severity: {safe_terminal_text(finding.severity)}")
    print(f"Verification: {safe_terminal_text(finding.verification_status)}")
    print(
        f"Independently reproduced: "
        f"{finding.independently_reproduced}"
    )

    print("\n[Evidence]")
    if not finding.evidence_items:
        print("None")
    for item in finding.evidence_items:
        print(f"Evidence ID: {item.evidence_id}")
        print(f"Type: {item.evidence_type}")
        print(f"Declared origin: {item.origin or 'unspecified'}")
        print(f"Evidence verification state: {item.verification_status}")
        print(f"Evidence review state: {item.review_status}")
        print(f"Content SHA-256: {item.content_sha256}")
        print(
            "Source: "
            f"{item.source_reference.document_id}"
            f"#{item.source_reference.locator}"
        )
        print(f"Source document SHA-256: {item.source_reference.document_sha256}")
        # Source URLs can contain credentials or tracking tokens. The complete
        # value remains available through the Python result for deliberate use.
        if item.source_reference.external_url:
            print("External source: omitted from CLI output (may contain secrets)")
        if item.observed_at is not None:
            print(f"Observed at: {item.observed_at.isoformat()}")

    print("\n[Source Report]")
    source = classification.source_report
    print(f"Category: {safe_terminal_text(source.category)}")
    print(f"OWASP: {format_list(source.owasp)}")
    print(f"CWE: {format_list(source.cwe)}")

    print("\n[AI-OSF Knowledge Base]")
    knowledge = classification.knowledge_base
    print(f"Normalized vulnerabilities: "
          f"{format_list(classification.normalized_vulnerabilities)}")
    display_mappings("Category", knowledge.categories)
    display_mappings("OWASP", knowledge.owasp)
    display_mappings("CWE Suggestions", knowledge.cwe)
    display_mappings("CWE Conditional Candidates", knowledge.conditional_cwe)
    display_mappings("CWE References (not suggestions)", knowledge.reference_only_cwe)

    print("\n[Related Concepts]")
    print(format_list(classification.related_concepts))

    print("\n============================")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ai-osf",
        description="Process and classify local security writeups.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
        help="show the installed version and exit",
    )

    subparsers = parser.add_subparsers(
        dest="command",
        required=True,
    )

    process_parser = subparsers.add_parser(
        "process",
        help="Process a security writeup",
    )

    process_parser.add_argument(
        "writeup",
        type=Path,
        help="Path to the Markdown writeup",
    )
    process_parser.add_argument(
        "--case-evidence",
        action="append",
        default=[],
        metavar="FACT",
        help=(
            "Explicit structured evidence fact used by classification "
            "(repeatable; supported: "
            f"{', '.join(sorted(CASE_EVIDENCE_FACTS))})"
        ),
    )

    validate_parser = subparsers.add_parser(
        "validate",
        help="Validate a Schema 1.0 writeup",
    )
    validate_parser.add_argument(
        "writeup",
        type=Path,
        help="Path to the Markdown writeup",
    )

    return parser


def validate_writeup_cli(path: Path) -> int:
    """Validate a writeup without printing its content or filesystem path."""
    try:
        errors = validate_writeup(path)
    except OSError:
        errors = ["Unable to read writeup"]

    if errors:
        print("ai-osf: error: writeup validation failed", file=sys.stderr)
        for error in errors:
            if error.startswith(("File not found:", "Unable to read writeup:")):
                error = "Unable to read writeup"
            print(f"  - {safe_terminal_text(error)}", file=sys.stderr)
        return 1

    print("Valid writeup.")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "validate":
        return validate_writeup_cli(args.writeup)

    if args.command == "process":
        unsupported_evidence = (
            set(args.case_evidence) - CASE_EVIDENCE_FACTS
        )
        if unsupported_evidence:
            parser.error(
                "--case-evidence accepts only supported evidence facts"
            )
        try:
            result = process_writeup(
                args.writeup,
                case_evidence=frozenset(args.case_evidence),
            )
            display_result(result)
            return 0

        except WriteupValidationError as error:
            print(
                f"ai-osf: error: {safe_terminal_text(error)}",
                file=sys.stderr,
            )
            return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
