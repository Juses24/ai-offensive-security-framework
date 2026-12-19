from pathlib import Path

import pytest

from tools.writeup_validator import validate_writeup
from tools.writeup_input import MAX_WRITEUP_SIZE_BYTES


VALID_WRITEUP = """\
---
schema_version: "1.0"
id: "test-writeup-001"
title: "Test Writeup"

source:
  platform: "hackerone"
  url: "https://example.com/report"

target:
  name: "Example"
  affected_versions: []
  affected_endpoints: []

classification:
  category: "api_security"
  vulnerability: []
  owasp: []
  cwe: []
  cve: []

severity:
  value: "medium"

verification:
  status: "author_reported"
  independently_reproduced: false

confidence: "medium"

intelligence:
  attack_surface: []
  techniques: []
  detection_patterns: []
  related_vulnerabilities: []
  potential_chains: []

research:
  status: "analyzed"
  created_at: "2026-11-11"
  updated_at: "2026-11-11"
---
# Test Writeup
"""


def pad_to_size(content: bytes, size: int) -> bytes:
    assert len(content) <= size
    return content + b"x" * (size - len(content))


def test_valid_writeup(tmp_path: Path):
    file_path = tmp_path / "valid.md"
    file_path.write_text(VALID_WRITEUP, encoding="utf-8")

    assert validate_writeup(file_path) == []


@pytest.mark.parametrize("size", [MAX_WRITEUP_SIZE_BYTES - 1, MAX_WRITEUP_SIZE_BYTES])
def test_validator_accepts_path_inputs_at_or_below_size_limit(tmp_path, size):
    path = tmp_path / "boundary.md"
    path.write_bytes(pad_to_size(VALID_WRITEUP.encode("utf-8"), size))

    assert validate_writeup(path) == []


def test_validator_rejects_path_input_one_byte_over_limit(tmp_path):
    path = tmp_path / "oversized.md"
    path.write_bytes(
        pad_to_size(VALID_WRITEUP.encode("utf-8"), MAX_WRITEUP_SIZE_BYTES + 1)
    )

    assert validate_writeup(path) == [
        f"Writeup exceeds maximum input size of {MAX_WRITEUP_SIZE_BYTES} bytes"
    ]


def test_validator_rejects_oversized_invalid_utf8_before_decoding(tmp_path):
    path = tmp_path / "oversized-invalid-utf8.md"
    path.write_bytes(b"\xff" * (MAX_WRITEUP_SIZE_BYTES + 1))

    assert validate_writeup(path) == [
        f"Writeup exceeds maximum input size of {MAX_WRITEUP_SIZE_BYTES} bytes"
    ]


@pytest.mark.parametrize("size", [MAX_WRITEUP_SIZE_BYTES, MAX_WRITEUP_SIZE_BYTES + 1])
def test_validator_caller_supplied_bytes_enforce_size_limit(tmp_path, size):
    source_bytes = pad_to_size(VALID_WRITEUP.encode("utf-8"), size)

    errors = validate_writeup(tmp_path / "not-read.md", source_bytes=source_bytes)

    if size > MAX_WRITEUP_SIZE_BYTES:
        assert errors == [
            f"Writeup exceeds maximum input size of {MAX_WRITEUP_SIZE_BYTES} bytes"
        ]
    else:
        assert errors == []


@pytest.mark.parametrize(
    "malformed",
    [
        b"\xff" * (MAX_WRITEUP_SIZE_BYTES + 1),
        b"---\n[" + b"x" * MAX_WRITEUP_SIZE_BYTES,
        b"x" * (MAX_WRITEUP_SIZE_BYTES + 1),
    ],
    ids=["invalid-utf8", "invalid-yaml", "invalid-markdown"],
)
def test_validator_rejects_oversized_malformed_bytes_before_parsing(tmp_path, malformed):
    errors = validate_writeup(tmp_path / "not-read.md", source_bytes=malformed)

    assert errors == [
        f"Writeup exceeds maximum input size of {MAX_WRITEUP_SIZE_BYTES} bytes"
    ]


def test_rejects_unsupported_schema_version(tmp_path: Path):
    file_path = tmp_path / "future-schema.md"
    file_path.write_text(
        VALID_WRITEUP.replace('schema_version: "1.0"', 'schema_version: "2.0"'),
        encoding="utf-8",
    )

    errors = validate_writeup(file_path)

    assert "Unsupported schema_version; supported version is '1.0'" in errors


def test_rejects_non_string_vulnerability_labels(tmp_path: Path):
    file_path = tmp_path / "invalid-vulnerability-label.md"
    file_path.write_text(
        VALID_WRITEUP.replace(
            "vulnerability: []",
            "vulnerability:\n  - {unexpected: mapping}",
        ),
        encoding="utf-8",
    )

    errors = validate_writeup(file_path)

    assert any("classification.vulnerability index 0" in error for error in errors)


def test_missing_fields_and_empty_id(tmp_path: Path):
    file_path = tmp_path / "invalid.md"
    file_path.write_text(
        '---\nschema_version: "1.0"\nid: ""\ntitle: "Invalid"\n---\n',
        encoding="utf-8",
    )

    errors = validate_writeup(file_path)

    assert "Missing required field: source" in errors
    assert "Field 'id' cannot be empty" in errors


def test_missing_front_matter(tmp_path: Path):
    file_path = tmp_path / "no_front_matter.md"
    file_path.write_text("# No YAML here\n", encoding="utf-8")

    errors = validate_writeup(file_path)

    assert "YAML Front Matter not found" in errors


def test_invalid_http_endpoint(tmp_path: Path):
    invalid_writeup = VALID_WRITEUP.replace(
        "affected_endpoints: []",
        'affected_endpoints:\n'
        '  - method: "INVALID"\n'
        '    path: "users"'
    )

    file_path = tmp_path / "invalid_endpoint.md"
    file_path.write_text(invalid_writeup, encoding="utf-8")

    errors = validate_writeup(file_path)

    assert "Invalid HTTP method at endpoint index 0" in errors
    assert "Invalid endpoint path at index 0" in errors

def test_invalid_severity(tmp_path: Path):
    invalid_writeup = VALID_WRITEUP.replace(
        'value: "medium"',
        'value: "extreme"'
    )

    file_path = tmp_path / "invalid_severity.md"
    file_path.write_text(invalid_writeup, encoding="utf-8")

    errors = validate_writeup(file_path)

    assert "Invalid severity value" in errors


def test_invalid_verification_status(tmp_path: Path):
    invalid_writeup = VALID_WRITEUP.replace(
        'status: "author_reported"',
        'status: "unverified"'
    )

    file_path = tmp_path / "invalid_verification.md"
    file_path.write_text(invalid_writeup, encoding="utf-8")

    errors = validate_writeup(file_path)

    assert "Invalid verification status" in errors


def test_inconsistent_analyzed_verification(tmp_path: Path):
    invalid_writeup = VALID_WRITEUP.replace(
        "independently_reproduced: false",
        "independently_reproduced: true"
    )

    file_path = tmp_path / "inconsistent_analyzed.md"
    file_path.write_text(invalid_writeup, encoding="utf-8")

    errors = validate_writeup(file_path)

    assert any(
        "cannot have independently_reproduced=True" in error
        for error in errors
    )


def test_independent_reproduction_requires_true(tmp_path: Path):
    invalid_writeup = VALID_WRITEUP.replace(
        'status: "author_reported"',
        'status: "independently_reproduced"'
    )

    file_path = tmp_path / "inconsistent_reproduction.md"
    file_path.write_text(invalid_writeup, encoding="utf-8")

    errors = validate_writeup(file_path)

    assert any(
        "'independently_reproduced' requires" in error
        for error in errors
    )


def test_rejects_duplicate_yaml_keys(tmp_path: Path):
    duplicate_key_writeup = VALID_WRITEUP.replace(
        'title: "Test Writeup"',
        'title: "Test Writeup"\ntitle: "Overwritten Title"',
    )
    file_path = tmp_path / "duplicate-keys.md"
    file_path.write_text(duplicate_key_writeup, encoding="utf-8")

    errors = validate_writeup(file_path)

    assert errors == ["Invalid YAML front matter"]


def test_rejects_unhashable_yaml_mapping_key_without_crashing(tmp_path: Path):
    file_path = tmp_path / "unhashable-key.md"
    file_path.write_text("---\n? [unhashable, key]\n: value\n---\n", encoding="utf-8")

    errors = validate_writeup(file_path)

    assert len(errors) == 1
    assert errors == ["Invalid YAML front matter"]


def test_validator_rejects_deeply_nested_yaml_without_raising(tmp_path):
    source_bytes = (
        b"---\nvalue: "
        + b"[" * 1200
        + b"0"
        + b"]" * 1200
        + b"\n---\n"
    )

    assert validate_writeup(
        tmp_path / "deeply-nested.md", source_bytes=source_bytes
    ) == ["Invalid YAML front matter"]


@pytest.mark.parametrize("status", ["[]", "{}", "null", "17"])
def test_non_string_verification_status_returns_validation_error(
    tmp_path: Path, status: str
):
    writeup = VALID_WRITEUP.replace(
        'status: "author_reported"',
        f"status: {status}",
    )
    path = tmp_path / "invalid-verification-type.md"
    path.write_text(writeup, encoding="utf-8")

    assert "Invalid verification status" in validate_writeup(path)


@pytest.mark.parametrize(
    "writeup",
    [
        VALID_WRITEUP.replace(
            'schema_version: "1.0"',
            'schema_version: "AUDIT_REDACTION_MARKER"',
        ),
        VALID_WRITEUP.replace(
            'value: "medium"',
            'value: "AUDIT_REDACTION_MARKER"',
        ),
        VALID_WRITEUP.replace(
            'status: "author_reported"',
            'status: "AUDIT_REDACTION_MARKER"',
        ),
        VALID_WRITEUP.replace(
            "---\n# Test Writeup",
            'evidence_provenance:\n'
            '  origin: "AUDIT_REDACTION_MARKER"\n'
            "---\n# Test Writeup\n\n# Technical Evidence\n\nEvidence.\n",
        ),
        VALID_WRITEUP.replace(
            "---\n# Test Writeup",
            'evidence_provenance:\n'
            '  origin: "third_party"\n'
            '  AUDIT_REDACTION_MARKER: "sensitive"\n'
            "---\n# Test Writeup\n\n# Technical Evidence\n\nEvidence.\n",
        ),
        VALID_WRITEUP.replace(
            "---\n# Test Writeup",
            'evidence_provenance:\n'
            '  origin: "third_party"\n'
            '  review_status: "AUDIT_REDACTION_MARKER"\n'
            "---\n# Test Writeup\n\n# Technical Evidence\n\nEvidence.\n",
        ),
        VALID_WRITEUP.replace(
            "---\n# Test Writeup",
            'evidence_provenance:\n'
            '  origin: "third_party"\n'
            '  verification_status: "AUDIT_REDACTION_MARKER"\n'
            "---\n# Test Writeup\n\n# Technical Evidence\n\nEvidence.\n",
        ),
        VALID_WRITEUP.replace(
            "---\n# Test Writeup",
            'evidence_provenance:\n'
            '  origin: "third_party"\n'
            '  observed_at: "AUDIT_REDACTION_MARKER"\n'
            "---\n# Test Writeup\n\n# Technical Evidence\n\nEvidence.\n",
        ),
    ],
    ids=[
        "schema-version",
        "severity",
        "verification",
        "provenance-origin",
        "provenance-unknown-key",
        "provenance-review-status",
        "provenance-verification-status",
        "provenance-observed-at",
    ],
)
def test_validation_diagnostics_do_not_echo_untrusted_metadata(
    tmp_path: Path, writeup: str
):
    path = tmp_path / "sensitive-invalid-metadata.md"
    path.write_text(writeup, encoding="utf-8")

    errors = validate_writeup(path)

    assert errors
    assert "AUDIT_REDACTION_MARKER" not in " ".join(errors)


def test_invalid_yaml_diagnostic_does_not_echo_input_content(tmp_path: Path):
    marker = b"AUDIT_REDACTION_MARKER"
    source_bytes = b"---\nvalue: [\"" + marker + b"\n---\n"

    errors = validate_writeup(
        tmp_path / "malformed-secret.md", source_bytes=source_bytes
    )

    assert errors == ["Invalid YAML front matter"]
    assert marker.decode() not in " ".join(errors)


def test_reports_invalid_utf8_as_validation_error(tmp_path: Path):
    file_path = tmp_path / "invalid-encoding.md"
    file_path.write_bytes(b"---\nid: test-001\n---\n\xff")

    errors = validate_writeup(file_path)

    assert len(errors) == 1
    assert errors == ["Writeup is not valid UTF-8"]


def test_accepts_explicit_evidence_provenance(tmp_path: Path):
    writeup = VALID_WRITEUP.replace(
        "---\n# Test Writeup",
        'evidence_provenance:\n'
        '  origin: "author_reported"\n'
        '  observed_at: "2026-11-30T12:15:00Z"\n'
        '  review_status: "reviewed"\n'
        '  verification_status: "unverified"\n'
        "---\n# Test Writeup\n\n# Technical Evidence\n\nReport evidence.\n",
    )
    file_path = tmp_path / "provenance.md"
    file_path.write_text(writeup, encoding="utf-8")

    assert validate_writeup(file_path) == []


@pytest.mark.parametrize(
    "provenance, expected",
    [
        ('origin: "ai_guess"', "Invalid evidence provenance origin"),
        ('origin: "tool_output"\n  observed_at: "2026-11-30"', "timezone"),
        ('origin: "tool_output"\n  observed_at: "not-a-date"', "ISO-8601"),
        ('origin: "tool_output"\n  verification_status: "confirmed"', "Invalid evidence verification status"),
        ('origin: "inference"\n  verification_status: "independently_verified"', "Inferred evidence cannot be marked independently verified"),
        ('review_status: "reviewed"', "Invalid evidence provenance origin"),
    ],
)
def test_rejects_invalid_evidence_provenance(tmp_path: Path, provenance, expected):
    writeup = VALID_WRITEUP.replace(
        "---\n# Test Writeup",
        f"evidence_provenance:\n  {provenance}\n---\n# Test Writeup\n\n# Technical Evidence\n\nEvidence.\n",
    )
    file_path = tmp_path / "invalid-provenance.md"
    file_path.write_text(writeup, encoding="utf-8")

    errors = validate_writeup(file_path)

    assert any(expected in error for error in errors)


def test_provenance_requires_evidence_section_content(tmp_path: Path):
    writeup = VALID_WRITEUP.replace(
        "---\n# Test Writeup",
        'evidence_provenance:\n  origin: "third_party"\n---\n# Test Writeup',
    )
    file_path = tmp_path / "missing-evidence.md"
    file_path.write_text(writeup, encoding="utf-8")

    errors = validate_writeup(file_path)

    assert any("requires non-empty Technical Evidence" in error for error in errors)
