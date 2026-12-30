from pathlib import Path

import pytest

from tools.markdown_ingestion import (
    MarkdownIngestionError,
    UnsupportedDocumentLayoutError,
    load_document,
)
from tools.markdown_normalization import (
    export_import_json,
    import_conventional_document,
    import_conventional_markdown,
    normalize_markdown,
)
from tools.writeup_parser import parse_writeup

PROJECT_ROOT = Path(__file__).resolve().parents[1]


def write(tmp_path, name, content):
    path = tmp_path / name
    if isinstance(content, str):
        path.write_text(content, encoding="utf-8")
    else:
        path.write_bytes(content)
    return path


def test_normalize_standard_markdown():
    source = "# Release Notes\n\nIntro paragraph.\n\n- bullet one\n- bullet two\n\n## Details\n\nDetail paragraph.\n"

    normalized = normalize_markdown(source)

    assert normalized.metadata == {}
    assert normalized.missing_metadata == ["id", "author", "date", "source", "version"]
    assert normalized.title == "Release Notes"
    assert any(
        warning.startswith("No supported metadata fields were recognized.")
        for warning in normalized.warnings
    )
    assert normalized.supported is True
    assert [section.title for section in normalized.sections] == ["Release Notes", "Details"]
    assert [section.level for section in normalized.sections] == [1, 2]
    assert "Intro paragraph." in normalized.sections[0].content
    assert "- bullet one" in normalized.sections[0].content
    assert "Detail paragraph." in normalized.sections[1].content


def test_normalize_metadata_table():
    source = "# Status\n\n| Field | Value |\n|---|---|\n| Document ID | D-1 |\n| Author | A |\n| Version | 1 |\n"

    normalized = normalize_markdown(source)

    assert normalized.metadata == {"id": "D-1", "author": "A", "version": "1"}
    assert normalized.missing_metadata == ["date", "source"]
    assert normalized.title == "Status"


def test_normalize_bold_metadata_without_heading():
    source = "Intro line.\n\n**Title:** Example\n**Author:** Alice\n**Version:** 2.0\n"

    normalized = normalize_markdown(source)

    assert normalized.metadata == {"title": "Example", "author": "Alice", "version": "2.0"}
    assert normalized.missing_metadata == ["id", "date", "source"]
    assert normalized.title == "Example"
    assert normalized.warnings == []


def test_normalize_plain_key_value_metadata():
    source = "Intro line.\n\nid: D-9\ntitle: Example\nauthor: Alice\ndate: 2026-01-01\nsource: Example Source\nversion: 1.0\n"

    normalized = normalize_markdown(source)

    assert normalized.metadata == {
        "id": "D-9",
        "title": "Example",
        "author": "Alice",
        "date": "2026-01-01",
        "source": "Example Source",
        "version": "1.0",
    }
    assert normalized.missing_metadata == []
    assert normalized.warnings == []


def test_normalize_numbered_list_items_remain_list_items():
    source = "Intro line.\n1. Step one\n2. Step two\n"

    normalized = normalize_markdown(source)

    # Numbered list items are list content, not numbered headings,
    # unless the document starts with a numbered heading.
    assert [section.title for section in normalized.sections] == [None]
    assert [line for line in normalized.sections[0].content if "Step one" in line] == ["1. Step one"]
    assert [line for line in normalized.sections[0].content if "Step two" in line] == ["2. Step two"]


def test_normalize_document_initial_numbered_headings():
    source = "1. Step one\n2. Step two\n"

    normalized = normalize_markdown(source)

    assert [section.title for section in normalized.sections] == ["Step one", "Step two"]
    assert [section.level for section in normalized.sections] == [1, 2]
    assert normalized.title == "Step one"


def test_normalize_nested_headings():
    source = "# Outer\n\n## Inner\n\n### Deepest\n"

    normalized = normalize_markdown(source)

    assert [section.level for section in normalized.sections] == [1, 2, 3]


def test_normalize_crlf_line_endings():
    source = "# Title\r\n\r\nBody line.\r\n"

    normalized = normalize_markdown(source)

    assert normalized.title == "Title"
    assert normalized.sections[0].content == ["", "Body line."]


def test_normalize_document_without_trailing_newline():
    source = "# Title\n\nBody line."

    normalized = normalize_markdown(source)

    assert normalized.title == "Title"
    assert "Body line." in normalized.sections[0].content


def test_normalize_unicode_text():
    source = "# Café Report\n\nText with naïve — 日本語 and emoji 🚀.\n"

    normalized = normalize_markdown(source)

    assert normalized.title == "Café Report"
    assert "Text with naïve — 日本語 and emoji 🚀." in normalized.sections[0].content


def test_normalize_duplicate_heading_reports_warning():
    source = "# Same\n\n## Same\n\ntext\n# Same\n"

    normalized = normalize_markdown(source)

    assert "Duplicate heading: Same" in normalized.warnings


def test_normalize_conflicting_metadata_values():
    source = "Title: A\nTitle: B\nAuthor: X\n"

    normalized = normalize_markdown(source)

    assert "Duplicate metadata: title" in normalized.warnings
    assert "Conflicting metadata values for 'title'" in normalized.warnings
    assert "Conflicting metadata values for 'title': 'A' vs 'B'" not in normalized.warnings
    assert normalized.metadata["title"] == "A"
    assert normalized.duplicate_fields == ["title"]
    assert normalized.conflicting_fields == ["title"]


def test_normalize_empty_document_is_unsupported():
    normalized = normalize_markdown("")

    assert normalized.supported is False
    assert normalized.sections == []


def test_normalize_missing_document_title():
    source = "Intro line.\n\n- item\n"

    normalized = normalize_markdown(source)

    assert normalized.title is None
    assert "title" in normalized.missing_metadata


def test_normalize_incomplete_metadata():
    source = "# Status\n\nSome text.\n"

    normalized = normalize_markdown(source)

    assert normalized.metadata == {}
    assert normalized.missing_metadata == ["id", "author", "date", "source", "version"]


def test_normalize_preserves_unknown_section():
    source = "# Status\n\n## Unknown Section\n\nContent.\n"

    normalized = normalize_markdown(source)

    assert [section.title for section in normalized.sections] == ["Status", "Unknown Section"]


def test_normalize_ignores_metadata_inside_code_block():
    source = "# Status\n\n```\nDocument ID: FAKE\nAuthor: Fake\n| Field | Value |\n```\n"

    normalized = normalize_markdown(source)

    assert normalized.metadata == {}
    assert normalized.sections[0].content == ["", "```", "Document ID: FAKE", "Author: Fake", "| Field | Value |", "```"]


def test_normalize_preserves_fenced_code_block():
    source = "# Status\n\n```python\nprint('hello')\n```\n"

    normalized = normalize_markdown(source)

    assert "```python" in normalized.sections[0].content
    assert "print('hello')" in normalized.sections[0].content
    assert "```" in normalized.sections[0].content


def test_normalize_preserves_body_content():
    source = "# Status\n\nFirst paragraph.\n\nSecond paragraph.\n"

    normalized = normalize_markdown(source)

    content = "\n".join(normalized.sections[0].content)
    assert "First paragraph." in content
    assert "Second paragraph." in content


def test_repeated_imports_produce_identical_results(tmp_path):
    source = "# Status\n\n| Field | Value |\n|---|---|\n| Document ID | D-1 |\n\n## Detail\n\nText.\n"
    path = write(tmp_path, "status.md", source)

    first = import_conventional_markdown(path)
    second = import_conventional_markdown(path)

    assert first == second


def test_import_conventional_preserves_source_bytes(tmp_path):
    source = "# Status\n\nBody text.\n"
    path = write(tmp_path, "status.md", source)

    import_conventional_markdown(path)

    assert path.read_text(encoding="utf-8") == source


def test_import_conventional_rejects_unsupported_layout(tmp_path):
    path = write(tmp_path, "plain.md", "Just a paragraph.\n")

    with pytest.raises(UnsupportedDocumentLayoutError):
        import_conventional_markdown(path)


def test_import_conventional_rejects_invalid_utf8(tmp_path):
    path = write(tmp_path, "bad.md", b"\xff\xfe\x00")

    with pytest.raises(MarkdownIngestionError):
        import_conventional_markdown(path)


def test_existing_schema_1_0_writeup_still_parses():
    path = PROJECT_ROOT / "knowledge/writeups/hackerone/nextcloud-out-of-office-bola.md"

    document = parse_writeup(path)

    assert document.metadata["id"]
    assert document.metadata["title"]
    assert document.body


def test_embedded_document_id_in_heading_is_recognized():
    source = "# REPORT.md — DOC-002: Documentation Review\n\n## Summary\n\nText.\n"

    normalized = normalize_markdown(source)

    assert normalized.original_title == "REPORT.md — DOC-002: Documentation Review"
    assert normalized.document_id == "DOC-002"
    assert normalized.title == "Documentation Review"
    assert normalized.metadata["id"] == "DOC-002"
    assert "id" not in normalized.missing_metadata


def test_standalone_document_id_in_heading_is_recognized():
    source = "# DOC-002 - Documentation Review\n\n## Summary\n\nText.\n"

    normalized = normalize_markdown(source)

    assert normalized.document_id == "DOC-002"
    assert normalized.title == "Documentation Review"


def test_metadata_aliases_are_recognized():
    source = (
        "ID: D-1\n"
        "Report ID: R-1\n"
        "Record ID: R-2\n"
        "Document Title: Example\n"
        "Report Title: Example Two\n"
        "Prepared By: Alice\n"
        "Written By: Bob\n"
        "Report Date: 2026-01-01\n"
        "Created At: 2026-02-02\n"
        "Reference: Example Source\n"
        "Report Version: 2.0\n"
    )

    normalized = normalize_markdown(source)

    assert normalized.metadata == {
        "id": "D-1",
        "title": "Example",
        "author": "Alice",
        "date": "2026-01-01",
        "source": "Example Source",
        "version": "2.0",
    }


def test_bold_metadata_with_punctuation_variations():
    source = (
        "- **Document ID:** DOC-002\n"
        "- **Author**: Example Author\n"
        "**Document Version:** 2.4.1\n"
        "- **Component:** Documentation Generator\n"
        "- **Product:** Example Software\n"
    )

    normalized = normalize_markdown(source)

    assert normalized.metadata == {
        "id": "DOC-002",
        "author": "Example Author",
        "version": "2.4.1",
        "component": "Documentation Generator",
        "product": "Example Software",
    }


def test_inline_code_formatted_metadata_keys():
    source = (
        "`Document ID`: DOC-009\n"
        "- `Author`: Example Author\n"
        "**`Version`**: 3.1.0\n"
    )

    normalized = normalize_markdown(source)

    assert normalized.metadata == {
        "id": "DOC-009",
        "author": "Example Author",
        "version": "3.1.0",
    }


def test_empty_metadata_is_distinguished_from_missing():
    source = "Title:\nAuthor: \n\n## Summary\n\nText.\n"

    normalized = normalize_markdown(source)

    assert normalized.metadata == {"title": "", "author": ""}
    assert normalized.empty_metadata == ["title", "author"]
    assert "title" not in normalized.missing_metadata
    assert "author" not in normalized.missing_metadata


def test_duplicate_and_conflicting_fields_are_tracked():
    source = "Title: A\nTitle: B\nAuthor: X\nAuthor: X\n"

    normalized = normalize_markdown(source)

    assert normalized.duplicate_fields == ["author", "title"]
    assert normalized.conflicting_fields == ["title"]


def test_numbered_list_items_remain_list_items_in_section_content():
    source = "# Checklist\n\n## Items\n\n1. First checklist item.\n2. Second checklist item.\n"

    normalized = normalize_markdown(source)

    items_section = normalized.sections[1]
    assert items_section.content == [
        "",
        "1. First checklist item.",
        "2. Second checklist item.",
    ]


def test_export_import_json_structure():
    source = "# REPORT.md — DOC-002: Documentation Review\n\n- **Author:** Example Author\n- **Document Version:** 4.13.6\n\n## Summary\n\nText.\n"
    normalized = normalize_markdown(source)

    payload = export_import_json(normalized)

    assert payload["format"] == "ai-osf-markdown-import"
    assert payload["format_version"] == "1.0"
    assert payload["document"]["id"] == "DOC-002"
    assert payload["document"]["title"] == "Documentation Review"
    assert payload["document"]["original_title"] == (
        "REPORT.md — DOC-002: Documentation Review"
    )
    assert payload["metadata"] == {
        "id": "DOC-002",
        "author": "Example Author",
        "version": "4.13.6",
    }
    assert [section["title"] for section in payload["sections"]] == [
        "REPORT.md — DOC-002: Documentation Review",
        "Summary",
    ]
    assert payload["supported"] is True


def test_import_conventional_document_accepts_snapshot(tmp_path):
    source = "# Status\n\nBody text.\n"
    path = write(tmp_path, "status.md", source)

    snapshot = load_document(path)
    normalized = import_conventional_document(snapshot)

    assert normalized.title == "Status"


def test_heading_id_conflicts_with_explicit_metadata_id():
    source = "# DOC-001: Documentation Review\n\nReport ID: DOC-002\n"

    normalized = normalize_markdown(source)

    assert normalized.document_id == "DOC-002"
    assert "Conflicting document identifiers: id" in normalized.warnings
    assert "id" in normalized.conflicting_fields
    assert "DOC-001" not in " ".join(normalized.warnings)
    assert "DOC-002" not in " ".join(normalized.warnings)


def test_identical_heading_and_metadata_ids_do_not_conflict():
    source = "# DOC-002: Documentation Review\n\nReport ID: DOC-002\n"

    normalized = normalize_markdown(source)

    assert normalized.document_id == "DOC-002"
    assert not any(
        "Conflicting document identifiers" in warning
        for warning in normalized.warnings
    )


def test_repeated_identical_metadata_ids_do_not_conflict():
    source = "Report ID: DOC-002\nReport ID: DOC-002\n"

    normalized = normalize_markdown(source)

    assert "Duplicate metadata: id" in normalized.warnings
    assert not any(
        "Conflicting document identifiers" in warning
        for warning in normalized.warnings
    )


def test_multiple_conflicting_ids_report_one_conflict():
    source = "# DOC-001: Documentation Review\n\nReport ID: DOC-002\nRecord ID: DOC-003\n"

    normalized = normalize_markdown(source)

    assert normalized.document_id == "DOC-002"
    assert "Conflicting document identifiers: id" in normalized.warnings
    assert "id" in normalized.conflicting_fields


def test_metadata_in_preamble_is_recognized():
    source = "# Project Review\n\nAuthor: Example Author\nVersion: 1.0\n\n## Introduction\n\nOrdinary document text.\n"

    normalized = normalize_markdown(source)

    assert normalized.metadata["author"] == "Example Author"
    assert normalized.metadata["version"] == "1.0"


def test_metadata_in_metadata_section_is_recognized():
    source = "# Project Review\n\n## Metadata\n\nAuthor: Example Author\nVersion: 1.0\n\n## Summary\n\nText.\n"

    normalized = normalize_markdown(source)

    assert normalized.metadata["author"] == "Example Author"
    assert normalized.metadata["version"] == "1.0"


def test_metadata_in_summary_section_is_recognized():
    source = "# Project Review\n\n## Summary\n\n- **Author:** Example Author\n- **Document Version:** 1.0\n"

    normalized = normalize_markdown(source)

    assert normalized.metadata["author"] == "Example Author"
    assert normalized.metadata["version"] == "1.0"


def test_metadata_in_example_section_is_not_recognized():
    source = "# Project Review\n\n## Example\n\nAuthor: Example Person\n\n## Summary\n\nText.\n"

    normalized = normalize_markdown(source)

    assert "author" not in normalized.metadata


def test_preamble_metadata_is_not_conflicted_by_example_metadata():
    source = "# Project Review\n\nAuthor: Actual Author\n\n## Example\n\nAuthor: Example Person\n"

    normalized = normalize_markdown(source)

    assert normalized.metadata["author"] == "Actual Author"
    assert not any(
        "Conflicting metadata values for 'author'" in warning
        for warning in normalized.warnings
    )


def test_export_import_json_redacts_source_url():
    source = "# Source Doc\n\nSource: https://example.invalid/document?ref=DEMO\n\n## Summary\n\nText.\n"
    normalized = normalize_markdown(source)

    assert normalized.metadata["source"] == (
        "https://example.invalid/document?ref=DEMO"
    )

    payload = export_import_json(normalized)

    assert payload["metadata"]["source"] == "[REDACTED]"
    assert "example.invalid" not in payload["metadata"]["source"]


def test_redact_source_value_redacts_all_source_values():
    from tools.markdown_normalization import redact_source_value

    assert redact_source_value("Example Source") == "[REDACTED]"
    assert redact_source_value("https://example.invalid/a?b") == "[REDACTED]"
    assert redact_source_value("https://example.invalid/a#frag") == "[REDACTED]"


@pytest.mark.parametrize("headings", [
    "## Example\n### Summary",
    "## Example\n### Notes",
    "## Appendix\n### Metadata",
    "## Detail\n### Topic\n#### Subtopic\n##### Summary",
    "## Detail\n# Notes",
    "## Appendix\n##### Metadata",
    "# Other root\n## Summary",
])
def test_ineligible_heading_keeps_metadata_as_content(headings):
    result = normalize_markdown(f"# Notes\n{headings}\nAuthor: Sample\n")
    assert "author" not in result.metadata
    assert result.sections[-1].content == ["Author: Sample"]


def test_nested_table_does_not_conflict_with_document_author():
    table = "| Field | Value |\n|---|---|\n| Author | Sample |"
    result = normalize_markdown(f"# Notes\nAuthor: Actual Author\n## Appendix\n### Metadata\n{table}")
    assert result.metadata == {"author": "Actual Author"}
    assert result.duplicate_fields == result.conflicting_fields == []
    assert result.sections[-1].content == table.splitlines()


def test_document_metadata_context_resumes_after_nested_summary():
    result = normalize_markdown(
        "Date: Today\n# Notes\n## Example\n### Summary\nAuthor: Sample\n"
        "## Metadata\n| Field | Value |\n|---|---|\n| Author | Actual Author |\n| Version | 1.0 |\n"
    )
    assert result.metadata == {"date": "Today", "author": "Actual Author", "version": "1.0"}
    assert result.warnings == []


def test_formatted_administrative_fields_and_unicode_title():
    result = normalize_markdown(
        "# DOC-42 – Notes\n- **Creation date：** Today\n"
        "| `Prepared by` | Example |\n`Document\tversion`： 1.0\nComponent:\n"
    )
    assert result.document_id == "DOC-42" and result.title == "Notes"
    assert result.metadata == {
        "id": "DOC-42", "date": "Today", "author": "Example",
        "version": "1.0", "component": "",
    }
    assert result.empty_metadata == ["component"]


def test_long_fence_does_not_expose_example_metadata():
    result = normalize_markdown("# Notes\n````md\n```\nAuthor: Example\n````\nAuthor: Actual")
    assert result.metadata == {"author": "Actual"}
    assert result.warnings == []


def test_empty_declared_id_is_not_replaced_by_heading_id():
    result = normalize_markdown("# DOC-42: Notes\nReport ID:\n")
    assert result.document_id == result.metadata["id"] == ""
    assert result.empty_metadata == ["id"]


def test_explicit_title_conflicts_compare_the_display_title():
    same = normalize_markdown("# DOC-42: Notes\nTitle: Notes")
    assert same.warnings == []
    different = normalize_markdown("# DOC-42: Notes\nTitle: Summary")
    assert different.conflicting_fields == ["title"]


def test_bold_prose_and_urls_are_not_declarations():
    result = normalize_markdown(
        "# Notes\n**Ordinary emphasis** in a paragraph.\nhttps://example.invalid\n"
        "Source: //example.invalid/reference\n"
    )
    assert result.metadata == {"source": "//example.invalid/reference"}
    assert result.warnings == []
