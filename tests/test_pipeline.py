import hashlib
import pytest

import core.pipeline as pipeline_module
from tools.writeup_input import MAX_WRITEUP_SIZE_BYTES
from core.pipeline import (
    WriteupValidationError,
    process_writeup,
)


def create_test_writeup(tmp_path):
    content = """---
schema_version: "1.0"
id: "pipeline-test-001"
title: "Example BOLA Finding"

source:
  platform: "hackerone"
  url: "https://example.com/report"

target:
  name: "Example Application"
  affected_versions: []
  affected_endpoints:
    - method: "GET"
      path: "/api/users/{id}"

classification:
  category: "api_security"
  vulnerability:
    - "BOLA"
    - "IDOR"
  owasp:
    - "API1:2023"
  cwe:
    - "CWE-639"
    - "CWE-862"
    - "CWE-863"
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
  created_at: "2026-11-24"
  updated_at: "2026-11-24"
---

# Impact Analysis

Unauthorized access to another user's information.

# Technical Evidence

A modified object identifier returns another user's data.
"""

    path = tmp_path / "test-writeup.md"
    path.write_text(content, encoding="utf-8")

    return path


def test_pipeline_processes_writeup(tmp_path):
    path = create_test_writeup(tmp_path)

    result = process_writeup(path)

    assert result.finding.writeup_id == "pipeline-test-001"
    assert result.finding.vulnerabilities == ["BOLA", "IDOR"]

    assert result.classification.normalized_vulnerabilities == [
        "Broken Object Level Authorization",
        "Insecure Direct Object Reference",
    ]
    assert len(result.finding.evidence_items) == 1
    evidence = result.finding.evidence_items[0]
    assert evidence.finding_id == result.finding.writeup_id
    assert evidence.source_reference.document_id == result.document.metadata["id"]
    assert evidence.source_reference.locator == "body#Technical Evidence"
    assert evidence.source_reference.external_url == result.finding.source_url
    assert evidence.source_reference.document_sha256 == hashlib.sha256(
        path.read_bytes()
    ).hexdigest()
    assert evidence.content == result.finding.evidence
    assert evidence.verify_integrity()
    assert evidence.origin is None
    assert evidence.verification_status == "unverified"


@pytest.mark.parametrize("kind", ["missing", "directory"])
def test_pipeline_read_failures_do_not_echo_sensitive_paths(tmp_path, kind):
    if kind == "missing":
        path = tmp_path / "SENSITIVE_MISSING_PATH_MARKER.md"
    else:
        path = tmp_path / "SENSITIVE_DIRECTORY_PATH_MARKER"
        path.mkdir()

    with pytest.raises(WriteupValidationError) as raised:
        process_writeup(path)

    diagnostic = str(raised.value)
    assert "SENSITIVE_" not in diagnostic
    assert "File not found" in diagnostic


def test_pipeline_unreadable_file_error_is_stable(tmp_path, monkeypatch):
    path = tmp_path / "SENSITIVE_UNREADABLE_PATH_MARKER.md"
    path.write_text("synthetic", encoding="utf-8")

    def fail_read(_path):
        raise PermissionError("SENSITIVE_OS_ERROR_MARKER")

    monkeypatch.setattr(pipeline_module, "read_writeup_bytes", fail_read)

    with pytest.raises(WriteupValidationError) as raised:
        process_writeup(path)

    diagnostic = str(raised.value)
    assert "Unable to read writeup" in diagnostic
    assert "SENSITIVE_" not in diagnostic


def test_pipeline_uses_only_explicit_evidence_provenance(tmp_path):
    path = create_test_writeup(tmp_path)
    content = path.read_text(encoding="utf-8")
    content = content.replace(
        'confidence: "medium"',
        'confidence: "medium"\n'
        'evidence_provenance:\n'
        '  origin: "author_reported"\n'
        '  observed_at: "2026-11-24T10:30:00Z"\n'
        '  review_status: "reviewed"\n'
        '  verification_status: "unverified"',
    )
    path.write_text(content, encoding="utf-8")

    result = process_writeup(path)
    item = result.finding.evidence_items[0]

    assert item.origin == "author_reported"
    assert item.observed_at.isoformat() == "2026-11-24T10:30:00+00:00"
    assert item.review_status == "reviewed"
    assert item.verification_status == "unverified"


def test_finding_verification_does_not_implicitly_verify_evidence(tmp_path):
    path = create_test_writeup(tmp_path)
    content = path.read_text(encoding="utf-8").replace(
        'status: "author_reported"',
        'status: "independently_reproduced"',
    ).replace(
        "independently_reproduced: false",
        "independently_reproduced: true",
    )
    path.write_text(content, encoding="utf-8")

    result = process_writeup(path)

    assert result.finding.verification_status == "independently_reproduced"
    assert result.finding.evidence_items[0].verification_status == "unverified"


def test_pipeline_preserves_source_classifications(tmp_path):
    path = create_test_writeup(tmp_path)

    result = process_writeup(path)

    assert result.classification.source_report.category == "api_security"

    assert result.classification.source_report.owasp == [
        "API1:2023"
    ]

    assert result.classification.source_report.cwe == [
        "CWE-639",
        "CWE-862",
        "CWE-863",
    ]


def test_pipeline_preserves_verification_status(tmp_path):
    path = create_test_writeup(tmp_path)

    result = process_writeup(path)

    assert result.finding.verification_status == "author_reported"
    assert result.finding.independently_reproduced is False

    assert result.classification.knowledge_base.cwe == []
    assert result.classification.knowledge_base.conditional_cwe[0].status == "potential"


def test_pipeline_accepts_explicit_case_evidence_for_conditional_cwe(tmp_path):
    result = process_writeup(
        create_test_writeup(tmp_path),
        case_evidence={"user_controlled_object_key"},
    )
    assert [item.value for item in result.classification.knowledge_base.cwe] == ["CWE-639"]
    assert result.classification.knowledge_base.conditional_cwe == []


def test_pipeline_rejects_invalid_writeup(tmp_path):
    path = create_test_writeup(tmp_path)

    content = path.read_text(encoding="utf-8")
    content = content.replace(
        'title: "Example BOLA Finding"',
        'title: ""',
    )
    path.write_text(content, encoding="utf-8")

    with pytest.raises(WriteupValidationError) as exc_info:
        process_writeup(path)

    assert "Field 'title' cannot be empty" in exc_info.value.errors


def test_pipeline_returns_validation_error_for_deeply_nested_yaml(tmp_path):
    path = tmp_path / "deeply-nested.md"
    path.write_bytes(
        b"---\nvalue: "
        + b"[" * 1200
        + b"0"
        + b"]" * 1200
        + b"\n---\n"
    )

    with pytest.raises(WriteupValidationError) as exc_info:
        process_writeup(path)

    assert exc_info.value.errors == ["Invalid YAML front matter"]


def test_pipeline_parses_the_same_bytes_that_passed_validation(tmp_path, monkeypatch):
    path = create_test_writeup(tmp_path)
    original_validator = pipeline_module.validate_writeup
    original_content = path.read_text(encoding="utf-8")

    def validate_then_replace(writeup_path, *, source_bytes=None):
        errors = original_validator(writeup_path, source_bytes=source_bytes)
        writeup_path.write_text(
            original_content.replace("Example BOLA Finding", "Changed after validation"),
            encoding="utf-8",
        )
        return errors

    monkeypatch.setattr(pipeline_module, "validate_writeup", validate_then_replace)

    result = process_writeup(path)

    assert result.finding.title == "Example BOLA Finding"
    assert result.document.source_sha256 == hashlib.sha256(
        original_content.encode("utf-8")
    ).hexdigest()


@pytest.mark.parametrize("size", [MAX_WRITEUP_SIZE_BYTES - 1, MAX_WRITEUP_SIZE_BYTES])
def test_pipeline_accepts_schema_1_writeups_at_or_below_limit(tmp_path, size):
    path = create_test_writeup(tmp_path)
    original = path.read_bytes()
    path.write_bytes(original + b"x" * (size - len(original)))

    result = process_writeup(path)

    assert result.document.metadata["schema_version"] == "1.0"
    assert result.finding.writeup_id == "pipeline-test-001"


def test_pipeline_rejects_file_one_byte_over_limit(tmp_path):
    path = create_test_writeup(tmp_path)
    original = path.read_bytes()
    path.write_bytes(original + b"x" * (MAX_WRITEUP_SIZE_BYTES + 1 - len(original)))

    with pytest.raises(WriteupValidationError) as exc_info:
        process_writeup(path)

    assert exc_info.value.errors == [
        f"Writeup exceeds maximum input size of {MAX_WRITEUP_SIZE_BYTES} bytes"
    ]


def test_pipeline_rejects_oversized_invalid_utf8_before_decoding(tmp_path):
    path = tmp_path / "oversized-invalid-utf8.md"
    path.write_bytes(b"\xff" * (MAX_WRITEUP_SIZE_BYTES + 1))

    with pytest.raises(WriteupValidationError) as exc_info:
        process_writeup(path)

    assert exc_info.value.errors == [
        f"Writeup exceeds maximum input size of {MAX_WRITEUP_SIZE_BYTES} bytes"
    ]


def test_pipeline_processes_writeup_bytes(tmp_path):
    from core.pipeline import process_writeup_bytes

    path = create_test_writeup(tmp_path)
    source_bytes = path.read_bytes()

    result = process_writeup_bytes(source_bytes, path=path)

    assert result.finding.writeup_id == "pipeline-test-001"
    assert result.finding.vulnerabilities == ["BOLA", "IDOR"]
    assert result.document.source_sha256 == hashlib.sha256(
        source_bytes
    ).hexdigest()


def test_pipeline_bytes_matches_file_processing(tmp_path):
    from core.pipeline import process_writeup_bytes

    path = create_test_writeup(tmp_path)
    source_bytes = path.read_bytes()

    file_result = process_writeup(path)
    bytes_result = process_writeup_bytes(source_bytes, path=path)

    assert bytes_result.finding == file_result.finding
    assert bytes_result.classification == file_result.classification
    assert bytes_result.document.metadata == file_result.document.metadata
    assert bytes_result.document.body == file_result.document.body


def test_pipeline_bytes_rejects_oversized_input(tmp_path):
    from core.pipeline import process_writeup_bytes

    path = tmp_path / "in-memory-writeup.md"
    source_bytes = b"x" * (MAX_WRITEUP_SIZE_BYTES + 1)

    with pytest.raises(WriteupValidationError) as exc_info:
        process_writeup_bytes(source_bytes, path=path)

    assert exc_info.value.errors == [
        f"Writeup exceeds maximum input size of {MAX_WRITEUP_SIZE_BYTES} bytes"
    ]
