import hashlib
import json
import subprocess
import sys
from contextlib import contextmanager
from pathlib import Path

import pytest

from tools.ai_osf import import_markdown_cli
from tools.markdown_compatibility import adapt_markdown
from tools.markdown_ingestion import (
    INVALID_NATIVE_FORMAT,
    MARKDOWN_FORMAT,
    SCHEMA_1_0_FORMAT,
    MarkdownIngestionError,
    UnsupportedDocumentLayoutError,
    detect_format,
    load_document,
)
from tools.markdown_normalization import import_conventional_markdown
from tools.writeup_input import MAX_WRITEUP_SIZE_BYTES, WriteupInputTooLargeError
from tools.writeup_parser import WriteupDocument
from tools.writeup_validator import validate_writeup


PROJECT_ROOT = Path(__file__).resolve().parents[1]


def write(tmp_path, name, content):
    path = tmp_path / name
    if isinstance(content, str):
        path.write_text(content, encoding="utf-8")
    else:
        path.write_bytes(content)
    return path


def test_detect_format_recognizes_schema_1_0_front_matter():
    source = "---\nid: test\n---\n\n# Body\n"
    assert detect_format(source) == SCHEMA_1_0_FORMAT


def test_detect_format_recognizes_invalid_native_front_matter_attempt():
    source = "---\nid: [unclosed\n---\n\n# Body\n"
    assert detect_format(source) == SCHEMA_1_0_FORMAT

    source = "---\nid: test\n"
    assert detect_format(source) == INVALID_NATIVE_FORMAT


def test_detect_format_recognizes_conventional_markdown():
    source = "# Title\n\nSome text.\n"
    assert detect_format(source) == MARKDOWN_FORMAT


def test_load_document_reads_text_sha256_and_format(tmp_path):
    source = "# Title\n\nSome text.\n"
    path = write(tmp_path, "doc.md", source)

    snapshot = load_document(path)

    assert snapshot.path == path
    assert snapshot.text == source
    assert snapshot.source_sha256 == hashlib.sha256(source.encode("utf-8")).hexdigest()
    assert snapshot.format == MARKDOWN_FORMAT


def test_load_document_detects_native_format(tmp_path):
    source = "---\nid: test\n---\n\n# Body\n"
    path = write(tmp_path, "native.md", source)

    snapshot = load_document(path)

    assert snapshot.format == SCHEMA_1_0_FORMAT


def test_load_document_rejects_invalid_utf8(tmp_path):
    path = write(tmp_path, "bad.md", b"\xff\xfe\x00")

    with pytest.raises(MarkdownIngestionError, match="UTF-8"):
        load_document(path)


def test_load_document_missing_file_raises(tmp_path):
    with pytest.raises(FileNotFoundError):
        load_document(tmp_path / "missing.md")


def test_load_document_rejects_input_over_size_limit(tmp_path):
    path = tmp_path / "big.md"
    path.write_bytes(b"x" * (MAX_WRITEUP_SIZE_BYTES + 1))

    with pytest.raises(WriteupInputTooLargeError):
        load_document(path)


def test_import_conventional_rejects_unsupported_layout(tmp_path):
    path = write(tmp_path, "plain.md", "Just a plain paragraph.\n")

    with pytest.raises(UnsupportedDocumentLayoutError):
        import_conventional_markdown(path)


def test_import_conventional_returns_normalized_document(tmp_path):
    source = "# Status\n\n| Field | Value |\n|---|---|\n| Document ID | D-1 |\n\n## Detail\n\nDetail text.\n"
    path = write(tmp_path, "status.md", source)

    normalized = import_conventional_markdown(path)

    assert normalized.metadata == {"id": "D-1"}
    assert normalized.missing_metadata == ["author", "date", "source", "version"]
    assert [section.title for section in normalized.sections] == ["Status", "Detail"]
    assert normalized.warnings == []
    assert normalized.supported is True


def test_import_conventional_preserves_source_file(tmp_path):
    source = "# Status\n\nBody text.\n"
    path = write(tmp_path, "status.md", source)

    import_conventional_markdown(path)

    assert path.read_text(encoding="utf-8") == source


def run_cli(*args):
    return subprocess.run(
        [sys.executable, "-m", "tools.ai_osf", *args],
        capture_output=True,
        text=True,
        cwd=PROJECT_ROOT,
    )


def test_cli_import_markdown_prints_summary(tmp_path):
    source = "# Project Status Report\n\n| Field | Value |\n|---|---|\n| Document ID | DOC-001 |\n"
    path = write(tmp_path, "status.md", source)

    result = run_cli("import-markdown", str(path))

    assert result.returncode == 0
    assert "Document format: Markdown" in result.stdout
    assert "Document title: Project Status Report" in result.stdout
    assert "Metadata fields recognized: 1" in result.stdout
    assert "Sections preserved: 1" in result.stdout
    assert "Import mode: Read-only" in result.stdout


def test_cli_import_markdown_on_native_document():
    path = PROJECT_ROOT / "knowledge/writeups/hackerone/nextcloud-out-of-office-bola.md"

    result = run_cli("import-markdown", str(path))

    assert result.returncode == 0
    assert "Document format: Schema 1.0" in result.stdout


def test_cli_import_markdown_on_invalid_native_reports_validation_error(tmp_path):
    source = "---\nid: [unclosed\n---\n\n# Body\n"
    path = write(tmp_path, "bad-native.md", source)

    result = run_cli("import-markdown", str(path))

    assert result.returncode == 1
    assert "native Schema 1.0 document failed validation" in result.stderr


def test_cli_import_markdown_missing_file_returns_error(tmp_path):
    result = run_cli("import-markdown", str(tmp_path / "missing.md"))

    assert result.returncode == 1
    assert "unable to read Markdown document" in result.stderr


def test_cli_import_markdown_prints_missing_metadata(tmp_path):
    source = "# Status\n\n| Field | Value |\n|---|---|\n| Document ID | D-1 |\n"
    path = write(tmp_path, "status.md", source)

    result = run_cli("import-markdown", str(path))

    assert result.returncode == 0
    assert "Missing metadata: author, date, source, version" in result.stdout


def test_cli_import_markdown_unsupported_layout_returns_error(tmp_path):
    path = write(tmp_path, "plain.md", "Just a paragraph.\n")

    result = run_cli("import-markdown", str(path))

    assert result.returncode == 1
    assert "Unsupported document layout" in result.stderr


def test_load_document_read_error_for_directory(tmp_path):
    with pytest.raises(FileNotFoundError):
        load_document(tmp_path)


def test_cli_import_markdown_verbose(fixture_a):
    result = run_cli("import-markdown", str(fixture_a), "--verbose")

    assert result.returncode == 0
    assert "Document format: Markdown" in result.stdout
    assert "Document title: Documentation Review" in result.stdout
    assert "Original document title: REPORT.md — DOC-002: Documentation Review" in result.stdout
    assert "Document ID: DOC-002" in result.stdout
    assert "  author: Example Author" in result.stdout
    assert "  version: 4.13.6" in result.stdout
    assert "2. Summary (level 2)" in result.stdout
    assert "Total sections: 5" in result.stdout
    assert "Document size:" in result.stdout
    assert "Source SHA-256:" in result.stdout
    assert "Import mode: Read-only" in result.stdout


def test_cli_import_markdown_json(fixture_a):
    result = run_cli("import-markdown", str(fixture_a), "--json")

    assert result.returncode == 0
    payload = json.loads(result.stdout)
    assert payload["format"] == "ai-osf-markdown-import"
    assert payload["format_version"] == "1.0"
    assert payload["document"]["id"] == "DOC-002"
    assert payload["document"]["title"] == "Documentation Review"
    assert "author" in payload["metadata"]
    assert payload["supported"] is True
    assert len(payload["sections"]) > 0
    assert set(payload) == {
        "format",
        "format_version",
        "document",
        "metadata",
        "sections",
        "missing_metadata",
        "empty_metadata",
        "duplicate_fields",
        "conflicting_fields",
        "warnings",
        "supported",
    }


def test_cli_import_markdown_json_output(fixture_a, tmp_path):
    output = tmp_path / "result.json"

    result = run_cli(
        "import-markdown",
        str(fixture_a),
        "--json",
        "--output",
        str(output),
    )

    assert result.returncode == 0
    assert result.stdout == ""
    payload = json.loads(output.read_text(encoding="utf-8"))
    assert payload["format"] == "ai-osf-markdown-import"

    overwrite = run_cli(
        "import-markdown",
        str(fixture_a),
        "--json",
        "--output",
        str(output),
    )
    assert overwrite.returncode == 1

    same_path = run_cli(
        "import-markdown",
        str(fixture_a),
        "--json",
        "--output",
        str(fixture_a),
    )
    assert same_path.returncode == 1


def test_cli_import_markdown_verbose_and_json_are_mutually_exclusive(fixture_a):
    result = run_cli("import-markdown", str(fixture_a), "--verbose", "--json")

    assert result.returncode == 2


def test_cli_import_markdown_shows_zero_metadata_warning(tmp_path):
    source = "# Checklist\n\n## Items\n\n1. First checklist item.\n"
    path = write(tmp_path, "checklist.md", source)

    result = run_cli("import-markdown", str(path))

    assert result.returncode == 0
    assert "No supported metadata fields were recognized." in result.stdout
    assert "Missing metadata: id, author, date, source, version" in result.stdout


def test_cli_import_markdown_shows_empty_metadata(tmp_path):
    source = "Title:\n\n## Summary\n\nText.\n"
    path = write(tmp_path, "empty.md", source)

    result = run_cli("import-markdown", str(path))

    assert result.returncode == 0
    assert "Empty metadata: title" in result.stdout


def test_cli_import_markdown_verbose_shows_duplicates(tmp_path):
    source = "Title: A\nTitle: B\nAuthor: X\n"
    path = write(tmp_path, "conflict.md", source)

    result = run_cli("import-markdown", str(path), "--verbose")

    assert result.returncode == 0
    assert "Duplicate fields" in result.stdout
    assert "  title" in result.stdout
    assert "Conflicting fields" in result.stdout
    assert "  title" in result.stdout


FIXTURE_A = """# REPORT.md — DOC-002: Documentation Review

## Summary

- **Author:** Example Author
- **Document Version:** 4.13.6
- **Component:** Documentation Generator
- **Product:** Example Software

## Background

This is a synthetic document.

1. First checklist item.
2. Second checklist item.

## Observations

The document uses conventional Markdown formatting.

## Recommendations

Improve documentation consistency.
"""


@pytest.fixture
def fixture_a(tmp_path):
    path = tmp_path / "fixture-a.md"
    path.write_text(FIXTURE_A, encoding="utf-8")
    return path


NATIVE_WRITEUP_PATH = PROJECT_ROOT / "knowledge/writeups/hackerone/nextcloud-out-of-office-bola.md"


def test_cli_import_markdown_json_on_native_document():
    result = run_cli(
        "import-markdown",
        str(NATIVE_WRITEUP_PATH),
        "--json",
    )

    assert result.returncode == 0
    payload = json.loads(result.stdout)
    assert payload["format"] == "ai-osf-markdown-import"
    assert payload["format_version"] == "1.0"
    assert payload["document_format"] == "schema_1_0"
    assert payload["validation"] == {"valid": True}
    assert payload["supported"] is True
    assert payload["warnings"] == []


def test_cli_import_markdown_json_output_on_native_document(tmp_path):
    output = tmp_path / "result.json"

    result = run_cli(
        "import-markdown",
        str(NATIVE_WRITEUP_PATH),
        "--json",
        "--output",
        str(output),
    )

    assert result.returncode == 0
    assert result.stdout == ""
    payload = json.loads(output.read_text(encoding="utf-8"))
    assert payload["document_format"] == "schema_1_0"
    assert payload["validation"] == {"valid": True}


def test_cli_import_markdown_json_on_invalid_native_returns_error(tmp_path):
    path = write(tmp_path, "bad-native.md", "---\nid: [unclosed\n---\n\n# Body\n")

    result = run_cli("import-markdown", str(path), "--json")

    assert result.returncode == 1
    assert result.stdout == ""
    assert "native Schema 1.0 document failed validation" in result.stderr


def test_cli_import_markdown_json_on_unsupported_document(tmp_path):
    path = write(tmp_path, "plain.md", "Just a paragraph.\n")

    result = run_cli("import-markdown", str(path), "--json")

    assert result.returncode == 1
    assert result.stdout == ""


def test_cli_import_markdown_json_is_deterministic(fixture_a):
    first = run_cli("import-markdown", str(fixture_a), "--json")
    second = run_cli("import-markdown", str(fixture_a), "--json")

    assert first.returncode == 0
    assert second.returncode == 0
    assert first.stdout == second.stdout


def test_cli_import_markdown_verbose_redacts_source_url(tmp_path):
    source = "# Source Doc\n\nSource: https://example.invalid/document?ref=DEMO\n\n## Summary\n\nText.\n"
    path = write(tmp_path, "source.md", source)

    result = run_cli("import-markdown", str(path), "--verbose")

    assert result.returncode == 0
    assert "https://example.invalid" not in result.stdout
    assert "ref=DEMO" not in result.stdout
    assert "  source: [REDACTED]" in result.stdout


def test_cli_import_markdown_json_output_missing_directory(fixture_a, tmp_path):
    output = tmp_path / "missing" / "result.json"

    result = run_cli(
        "import-markdown",
        str(fixture_a),
        "--json",
        "--output",
        str(output),
    )

    assert result.returncode == 1
    assert not output.exists()


def test_cli_import_markdown_json_output_destination_is_directory(fixture_a, tmp_path):
    output = tmp_path / "result-dir"
    output.mkdir()

    result = run_cli(
        "import-markdown",
        str(fixture_a),
        "--json",
        "--output",
        str(output),
    )

    assert result.returncode == 1


def test_cli_import_markdown_json_output_not_created_for_invalid_document(tmp_path):
    path = write(tmp_path, "plain.md", "Just a paragraph.\n")
    output = tmp_path / "result.json"

    result = run_cli(
        "import-markdown",
        str(path),
        "--json",
        "--output",
        str(output),
    )

    assert result.returncode == 1
    assert not output.exists()


def test_output_creation_rejects_stale_absence_check(tmp_path, monkeypatch, capsys):
    source = write(tmp_path, "notes.md", "# Notes\n")
    output = write(tmp_path, "notes.json", b"another writer\xff")
    exists = Path.exists
    monkeypatch.setattr(Path, "exists", lambda path: False if path == output else exists(path))

    status = import_markdown_cli(source, as_json=True, output=output)

    assert output.read_bytes() == b"another writer\xff"
    assert status == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "already exists" in captured.err
    assert str(output) not in captured.err


def test_failed_json_write_leaves_no_partial_output(tmp_path, monkeypatch, capsys):
    source = write(tmp_path, "notes.md", "# Notes\n")
    output = tmp_path / "notes.json"
    original_open = Path.open

    @contextmanager
    def failing_writer(stream):
        with stream:
            def fail_write(text):
                stream.buffer.write(text[:3].encode("utf-8"))
                raise OSError("private failure detail")

            stream.write = fail_write
            yield stream

    def open_file(path, mode="r", *args, **kwargs):
        stream = original_open(path, mode, *args, **kwargs)
        return failing_writer(stream) if mode in {"w", "x"} else stream

    monkeypatch.setattr(Path, "open", open_file)
    assert import_markdown_cli(source, as_json=True, output=output) == 1
    assert list(tmp_path.iterdir()) == [source]
    assert source.read_bytes() == b"# Notes\n"
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "unable to write" in captured.err
    assert "private failure detail" not in captured.err


def test_json_file_matches_stdout_and_preserves_inputs(tmp_path):
    original = "# Café\r\n".encode("utf-8")
    source = write(tmp_path, "notes.md", original)
    output = tmp_path / "notes.json"
    args = ("import-markdown", str(source), "--json")
    stdout = run_cli(*args)
    created = run_cli(*args, "--output", str(output))
    assert stdout.returncode == created.returncode == 0
    assert created.stdout == created.stderr == stdout.stderr == ""
    encoded = output.read_bytes()
    assert json.loads(encoded.decode("utf-8")) == json.loads(stdout.stdout)
    assert encoded == stdout.stdout.encode("utf-8")
    for destination in (output, source):
        refused = run_cli(*args, "--output", str(destination))
        assert refused.returncode == 1
        assert refused.stdout == ""
        assert refused.stderr and str(destination) not in refused.stderr
    assert source.read_bytes() == original
    assert output.read_bytes() == encoded


def test_document_view_preserves_source_and_normalized_structure(tmp_path):
    text = (
        "# DOC-42: Café\r\nPrepared By: Alice\r\nDate: 2026-01-02\r\n"
        "Document Version: 1.0\r\nOrigin: internal attribution\r\n"
        "Other field: original value\r\nProduct: Notebook\r\n"
        "## Notes\r\n### Example\r\n```text\r\nAuthor: Sample\r\n```"
    )
    raw = text.encode()
    path = write(tmp_path, "notes.md", raw)
    snapshot = load_document(path)
    view = adapt_markdown(snapshot)
    assert view == adapt_markdown(load_document(path))
    assert isinstance(view.document, WriteupDocument)
    assert view.document.path == path
    assert view.document.metadata == {
        "id": "DOC-42", "title": "Café", "author": "Alice", "date": "2026-01-02",
        "version": "1.0", "source": "internal attribution", "product": "Notebook",
    }
    assert view.document.body == text
    assert view.document.source_sha256 is None
    assert view.source.source_bytes == path.read_bytes() == raw
    assert view.source.source_sha256 == hashlib.sha256(raw).hexdigest()
    assert view.normalized.original_title == "DOC-42: Café"
    assert view.normalized.derived_fields == ("id", "title")
    assert [(s.title, s.level) for s in view.normalized.sections] == [
        ("DOC-42: Café", 1), ("Notes", 2), ("Example", 3),
    ]
    assert view.normalized.sections[-1].content == ["```text", "Author: Sample", "```"]
    feedback = view.compatibility_summary()
    assert "Different native field type: source" in feedback
    assert "internal attribution" not in feedback
    assert validate_writeup(path) == ["YAML Front Matter not found"]


def test_document_view_reports_declared_and_unresolved_fields(tmp_path):
    path = write(tmp_path, "review.md", (
        "# DOC-42: Heading\nReport ID: DOC-42\nTitle: Declared\nVersion:\n"
        "Author: FIRST_PRIVATE\nPrepared by: SECOND_PRIVATE\n"
    ))
    view = adapt_markdown(load_document(path))
    assert view.normalized.derived_fields == ()
    assert view.document.metadata == {
        "id": "DOC-42", "title": "Declared", "author": "FIRST_PRIVATE", "version": "",
    }
    feedback = view.compatibility_summary()
    assert "Supply missing administrative fields: date, source" in feedback
    assert "Fill empty administrative fields: version" in feedback
    assert "Review repeated declarations: author" in feedback
    assert "Resolve conflicting declarations: author, title" in feedback
    assert "PRIVATE" not in feedback
    result = run_cli("import-markdown", str(path), "--verbose")
    assert result.returncode == 0 and result.stderr == ""
    assert feedback in result.stdout
    assert "SECOND_PRIVATE" not in result.stdout
    payload = json.loads(run_cli("import-markdown", str(path), "--json").stdout)
    assert payload["supported"] and "validation" not in payload


@pytest.mark.parametrize("text", ["---\nid: [invalid\n---\n", "---\nunfinished"])
def test_document_adapter_cannot_bypass_native_validation(tmp_path, text):
    path = write(tmp_path, "native.md", text)
    with pytest.raises(MarkdownIngestionError, match="use native validation"):
        adapt_markdown(load_document(path))
    result = run_cli("import-markdown", str(path), "--json")
    assert result.returncode == 1 and result.stdout == ""
    assert "failed validation" in result.stderr


def test_unsupported_declarations_report_count_without_disclosure(tmp_path):
    text = (
        "# Notes\n| Field | Value |\n|---|---|\n| Custom label | PRIVATE |\n"
        "Archive note: PRIVATE\n## Appendix\nOther label: PRIVATE\n"
    )
    path = write(tmp_path, "notes.md", text)
    view = adapt_markdown(load_document(path))
    assert view.document.body == text and view.document.metadata == {"title": "Notes"}
    for args in [(), ("--verbose",), ("--json",)]:
        result = run_cli("import-markdown", str(path), *args)
        assert result.returncode == 0
        assert "Unsupported declarations preserved in body: 2" in result.stdout
        assert "PRIVATE" not in result.stdout and "Custom label" not in result.stdout


@pytest.mark.parametrize("command", ["process", "validate"])
def test_native_commands_explain_inspection_alternative(tmp_path, command):
    path = write(tmp_path, "notes.md", "# Notes\n")
    result = run_cli(command, str(path))
    assert result.returncode == 1 and result.stdout == ""
    assert "Schema 1.0" in result.stderr and "ai-osf import-markdown" in result.stderr
    assert str(path) not in result.stderr
