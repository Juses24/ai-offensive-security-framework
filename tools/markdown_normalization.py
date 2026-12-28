"""Parsing and normalization of conventional Markdown documents.

This module interprets a small, well-defined set of Markdown
structures: headings (ATX and document-initial numbered headings),
metadata tables, bold key-value metadata, plain key-value metadata,
bullet lists, paragraphs and fenced code blocks. Fenced code blocks
are opaque content and are never executed or evaluated.

Numbered list items (for example ``1. First checklist item.``) are
treated as list items unless the document starts with a numbered
heading.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from tools.markdown_ingestion import (
    DocumentSnapshot,
    UnsupportedDocumentLayoutError,
    load_document,
)


# Recognized administrative metadata keys and their accepted aliases.
# META_KEYS are the required administrative keys used for the
# missing/empty metadata reports; Component and Product are optional
# additional administrative fields.
META_KEYS: tuple[str, ...] = ("id", "title", "author", "date", "source", "version")

META_ALIASES: dict[str, tuple[str, ...]] = {
    "id": ("id", "document id", "report id", "record id", "doc id"),
    "title": ("title", "document title", "report title", "doc title"),
    "author": ("author", "author name", "prepared by", "written by"),
    "date": ("date", "document date", "report date", "creation date", "created at"),
    "source": ("source", "source attribution", "reference", "origin"),
    "version": ("version", "document version", "report version", "doc version", "revision"),
    "component": ("component",),
    "product": ("product",),
}
# Whitespace-insensitive, case-insensitive alias lookup.
ALIAS_TO_KEY: dict[str, str] = {
    re.sub(r"\s+", "", alias).lower(): key
    for key, aliases in META_ALIASES.items()
    for alias in aliases
}

_ATX_HEADING_PATTERN = re.compile(r"^(#{1,6})\s+(.*?)\s*$")
_NUMBERED_HEADING_PATTERN = re.compile(r"^(\d+)[.)]\s+(.+)$")
_PLAIN_KEY_PATTERN = re.compile(r"[A-Za-z][A-Za-z\s_-]*")
_BOLD_METADATA_PATTERN = re.compile(r"^\*\*(.+?)\*\*\s*[:：]?\s*(.*)$")
_FENCE_PATTERN = re.compile(r"^ {0,3}(`{3,}|~{3,})")
_LIST_ITEM_PATTERN = re.compile(r"^\s*[-*+]\s+")
_NUMBERED_LIST_ITEM_PATTERN = re.compile(r"^\s*\d+[.)]\s+")
# "Something — DOC-002: Rest" or "Something : DOC-002 : Rest"
_EMBEDDED_ID_PATTERN = re.compile(
    r"^(?P<prefix>.+?)\s+[-–—:：]\s+(?P<id>[A-Za-z][A-Za-z0-9._-]*[A-Za-z0-9])(?:\s*[:：]\s*|\s+)(?P<rest>.+)$"
)
# "DOC-002 - Rest" or "DOC-002 : Rest"
_STANDALONE_ID_PATTERN = re.compile(
    r"^(?P<id>[A-Za-z][A-Za-z0-9._-]*[A-Za-z0-9])\s*[-–—:：]\s*(?P<rest>.+)$"
)


@dataclass
class Section:
    """A heading and the document lines that follow it."""

    title: str | None
    level: int
    content: list[str] = field(default_factory=list)


@dataclass
class NormalizedMarkdown:
    """The normalized structure of a conventional Markdown document."""

    metadata: dict[str, str]
    missing_metadata: list[str]
    sections: list[Section]
    warnings: list[str]
    supported: bool
    title: str | None
    empty_metadata: list[str]
    original_title: str | None
    document_id: str | None
    duplicate_fields: list[str]
    conflicting_fields: list[str]
    derived_fields: tuple[str, ...] = ()


def normalize_markdown(text: str) -> NormalizedMarkdown:
    """Normalize a conventional Markdown document without altering it."""
    lines = text.splitlines()
    items = _parse_items(lines)
    metadata, metadata_warnings, duplicate_fields, conflicting_fields = (
        _extract_metadata(items)
    )
    sections, structure_warnings = _build_sections(items)
    warnings = metadata_warnings + structure_warnings

    heading_titles = [
        section.title for section in sections if section.title is not None
    ]
    original_title = heading_titles[0] if heading_titles else None
    split_title = _split_document_id(original_title) if original_title else None
    heading_id, heading_title = split_title or (None, original_title)
    document_id = metadata.get("id", heading_id)
    title = metadata.get("title", heading_title)

    if (
        "title" in metadata
        and original_title is not None
        and metadata["title"] not in (original_title, heading_title)
    ):
        warnings.append("Conflicting document titles")
        conflicting_fields.add("title")

    derived_fields = []
    if title is not None and "title" not in metadata:
        derived_fields.append("title")
    if document_id is not None and "id" not in metadata:
        derived_fields.append("id")
        metadata["id"] = document_id

    if (
        heading_id is not None
        and metadata.get("id")
        and heading_id != metadata["id"]
    ):
        warnings.append("Conflicting document identifiers: id")
        conflicting_fields.add("id")

    # Report metadata keys in a stable order.
    ordered_metadata: dict[str, str] = {}
    for key in list(META_KEYS) + [key for key in metadata if key not in META_KEYS]:
        if key in metadata:
            ordered_metadata[key] = metadata[key]
    metadata = ordered_metadata

    supported = _detect_supported(items, metadata)
    if not metadata and supported:
        warnings.append(
            "No supported metadata fields were recognized. "
            "Document sections were preserved."
        )

    missing_metadata = [
        key
        for key in META_KEYS
        if key not in metadata
        and not (key == "title" and title is not None)
        and not (key == "id" and document_id is not None)
    ]
    empty_metadata = [
        key for key, value in metadata.items() if not value
    ]

    return NormalizedMarkdown(
        metadata=metadata,
        missing_metadata=missing_metadata,
        sections=sections,
        warnings=warnings,
        supported=supported,
        title=title,
        empty_metadata=empty_metadata,
        original_title=original_title,
        document_id=document_id,
        duplicate_fields=sorted(duplicate_fields),
        conflicting_fields=sorted(conflicting_fields),
        derived_fields=tuple(sorted(derived_fields)),
    )


def import_conventional_document(snapshot: DocumentSnapshot) -> NormalizedMarkdown:
    """Normalize a loaded document snapshot."""
    normalized = normalize_markdown(snapshot.text)
    if not normalized.supported:
        raise UnsupportedDocumentLayoutError(
            "Unsupported document layout: no recognizable structure"
        )
    return normalized


def import_conventional_markdown(path: Path) -> NormalizedMarkdown:
    """Load a local conventional Markdown document and normalize it."""
    snapshot = load_document(path)
    return import_conventional_document(snapshot)


def _split_document_id(title: str) -> tuple[str, str] | None:
    """Split a heading title into ``(identifier, remainder)`` when the
    title starts with an embedded document identifier."""
    embedded = _EMBEDDED_ID_PATTERN.match(title.strip())
    if embedded is not None and _looks_like_identifier(embedded.group("id")):
        return embedded.group("id"), embedded.group("rest").strip()
    standalone = _STANDALONE_ID_PATTERN.match(title.strip())
    if standalone is not None and _looks_like_identifier(standalone.group("id")):
        return standalone.group("id"), standalone.group("rest").strip()
    return None


def _looks_like_identifier(candidate: str) -> bool:
    return bool(candidate) and bool(re.search(r"[-_.]", candidate))


def _parse_items(lines: list[str]) -> list[tuple]:
    """Split lines into heading, text, and fenced code items."""
    items: list[tuple] = []
    index = 0
    total = len(lines)
    numbered_counter = [0]
    numbered_headings_allowed = _numbered_headings_allowed(lines)

    while index < total:
        line = lines[index]
        heading = _parse_heading(line, numbered_counter, numbered_headings_allowed)
        if heading is not None:
            title, level = heading
            items.append(("heading", title, level))
            index += 1
            continue

        fence_match = _FENCE_PATTERN.match(line.strip())
        if fence_match is not None:
            block, index = _collect_code_block(lines, index)
            items.append(("code", block))
            continue

        text_lines: list[str] = []
        while index < total:
            current = lines[index]
            if _match_heading(current, numbered_headings_allowed) is not None:
                break
            if _FENCE_PATTERN.match(current.strip()) is not None:
                break
            text_lines.append(current)
            index += 1
        if text_lines:
            items.append(("text", text_lines))

    return items


def _numbered_headings_allowed(lines: list[str]) -> bool:
    """Numbered headings are only recognized at the start of a document."""
    for line in lines:
        if not line.strip():
            continue
        return bool(_NUMBERED_HEADING_PATTERN.match(line.strip()))
    return False


def _match_heading(line: str, numbered_headings_allowed: bool) -> tuple | None:
    """Pure heading match that does not consume the numbered-heading counter."""
    stripped = line.strip()
    atx_match = _ATX_HEADING_PATTERN.match(stripped)
    if atx_match is not None:
        hashes = len(atx_match.group(1))
        title = atx_match.group(2).strip()
        while title.endswith("#"):
            title = title[:-1].rstrip()
        if not title:
            return None
        return ("atx", title, hashes)

    if numbered_headings_allowed:
        numbered_match = _NUMBERED_HEADING_PATTERN.match(stripped)
        if numbered_match is not None:
            title = numbered_match.group(2).strip()
            if not title:
                return None
            return ("numbered", title)

    return None


def _parse_heading(
    line: str,
    numbered_counter: list[int],
    numbered_headings_allowed: bool,
) -> tuple[str, int] | None:
    """Parse an ATX or numbered heading; numbered headings increment a counter."""
    match = _match_heading(line, numbered_headings_allowed)
    if match is None:
        return None

    if match[0] == "atx":
        return match[1], match[2]

    numbered_counter[0] += 1
    return match[1], numbered_counter[0]


def _collect_code_block(lines: list[str], start: int) -> tuple[list[str], int]:
    """Collect a fenced code block starting at ``start``; return block and next index."""
    stripped = lines[start].strip()
    fence = _FENCE_PATTERN.match(stripped).group(1)
    block = [lines[start]]
    index = start + 1
    while index < len(lines):
        block.append(lines[index])
        candidate = lines[index].strip()
        index += 1
        if candidate.startswith(fence) and not candidate.strip(fence[0]):
            break
    return block, index


def _extract_metadata(
    items: list[tuple],
) -> tuple[dict[str, str], list[str], set[str], set[str]]:
    """Extract recognized metadata from text lines, ignoring code blocks."""
    metadata: dict[str, str] = {}
    warnings: list[str] = []
    duplicate_fields: set[str] = set()
    conflicting_fields: set[str] = set()

    ancestors: list[tuple] = []
    first_heading = None
    permits_metadata = True  # Preamble
    unsupported = 0
    for item in items:
        if item[0] == "heading":
            _, title, level = item
            while ancestors and ancestors[-1][2] >= level:
                ancestors.pop()
            if first_heading is None:
                first_heading = item
            else:
                document_level = not ancestors or ancestors[-1] is first_heading
                permits_metadata = document_level and _section_permits_metadata(title)
            ancestors.append(item)
            continue
        if item[0] != "text" or not permits_metadata:
            continue
        for line in item[1]:
            declaration = _metadata_pair(line)
            if declaration is None:
                continue
            name, value = declaration
            key = ALIAS_TO_KEY.get(_alias_lookup_key(name))
            if key is None:
                unsupported += 1
            else:
                _record_metadata(key, value, metadata, warnings, duplicate_fields, conflicting_fields)

    if unsupported:
        warnings.append(f"Unsupported declarations preserved in body: {unsupported}")
    return metadata, warnings, duplicate_fields, conflicting_fields


def _section_permits_metadata(section_title: str) -> bool:
    """Return whether metadata-like lines in a section are document metadata.

    Only the document preamble and sections titled ``Metadata`` or
    ``Summary`` (case-insensitive, ignoring words such as
    ``section``, ``document``, or ``report``) contribute
    document-level metadata.
    """
    normalized = " ".join(section_title.lower().split())
    for word in ("section", "document", "report"):
        normalized = normalized.replace(word, " ").strip()
    return normalized in {"metadata", "summary"}


def _alias_lookup_key(name: str) -> str:
    return re.sub(r"\s+", "", name).lower()


def _strip_list_marker(stripped: str) -> str:
    """Drop one leading list marker so list-prefixed metadata lines count."""
    return re.sub(r"^([-*+]|\d+[.)])\s+", "", stripped, count=1)


def _metadata_pair(line: str) -> tuple[str, str] | None:
    """Read a candidate declaration without assigning meaning to its value."""
    stripped = _strip_list_marker(line.strip())
    if stripped.startswith("|"):
        cells = _split_table_row(stripped)
        if not cells or len(cells) < 2 or not cells[0].strip("-: "):
            return None
        name, value = cells[:2]
        if name.lower() == "field" and value.lower() == "value":
            return None
    else:
        if re.match(r"^[A-Za-z][A-Za-z0-9.+-]*://", stripped):
            return None
        bold = _BOLD_METADATA_PATTERN.match(stripped)
        if bold:
            name, value = bold.groups()
            label = stripped[:bold.start(2)]
            if ":" not in label and "：" not in label:
                if _alias_lookup_key(name.strip("` ")) not in ALIAS_TO_KEY:
                    return None
        else:
            parts = re.split("[:：]", stripped, maxsplit=1)
            if len(parts) != 2:
                return None
            name, value = parts
            if not _PLAIN_KEY_PATTERN.fullmatch(name.strip("`* \t")):
                return None
    return name.strip("`* :：").strip(), value


def _split_table_row(stripped: str) -> list[str] | None:
    if not (stripped.startswith("|") and stripped.endswith("|")):
        return None
    cells = [cell.strip() for cell in stripped[1:-1].split("|")]
    return cells


def _record_metadata(
    key: str,
    value: str,
    metadata: dict[str, str],
    warnings: list[str],
    duplicate_fields: set[str],
    conflicting_fields: set[str],
) -> None:
    value = value.strip()
    if key in metadata:
        warnings.append(f"Duplicate metadata: {key}")
        duplicate_fields.add(key)
        if metadata[key] != value:
            warnings.append(f"Conflicting metadata values for '{key}'")
            conflicting_fields.add(key)
    else:
        metadata[key] = value


def _build_sections(items: list[tuple]) -> tuple[list[Section], list[str]]:
    """Group document content under heading sections, preserving order."""
    sections: list[Section] = []
    warnings: list[str] = []
    seen_titles: set[str] = set()
    current: Section | None = None

    for item in items:
        if item[0] == "heading":
            title, level = item[1], item[2]
            if title in seen_titles:
                warnings.append(f"Duplicate heading: {title}")
            seen_titles.add(title)
            if current is not None:
                sections.append(current)
            current = Section(title=title, level=level)
            continue

        if current is None:
            # Content before the first heading is preserved in a
            # preamble section that is not tied to any heading.
            if item[0] not in {"text", "code"}:
                continue
            current = Section(title=None, level=0)
            current.content.extend(item[1])
            continue

        current.content.extend(item[1])

    if current is not None:
        sections.append(current)

    return sections, warnings


def _detect_supported(items: list[tuple], metadata: dict[str, str]) -> bool:
    """Return whether the document contains a supported structure."""
    if metadata:
        return True

    for item in items:
        if item[0] in {"heading", "code"}:
            return True
        if item[0] == "text":
            for line in item[1]:
                stripped = line.strip()
                if stripped.startswith("|"):
                    return True
                if _LIST_ITEM_PATTERN.match(line) or _NUMBERED_LIST_ITEM_PATTERN.match(line):
                    return True

    return False


def redact_source_value(value: str) -> str:
    """Redact source metadata values for routine output.

    Source metadata is an attribution/reference field; routine
    terminal, verbose, and JSON output redacts its value as
    ``[REDACTED]``. The normalized data itself is not modified.
    """
    return "[REDACTED]"


def presentation_metadata(normalized: NormalizedMarkdown) -> dict[str, str]:
    """Return metadata values safe for routine terminal/JSON output."""
    return {
        key: (redact_source_value(value) if key == "source" and value else value)
        for key, value in normalized.metadata.items()
    }


def export_import_json(normalized: NormalizedMarkdown) -> dict:
    """Build the deterministic JSON representation of an import result."""
    return {
        "format": "ai-osf-markdown-import",
        "format_version": "1.0",
        "document": {
            "title": normalized.title,
            "original_title": normalized.original_title,
            "id": normalized.document_id,
        },
        "metadata": {
            key: value
            for key, value in presentation_metadata(normalized).items()
            if value
        },
        "sections": [
            {"title": section.title, "level": section.level}
            for section in normalized.sections
            if section.title is not None
        ],
        "missing_metadata": normalized.missing_metadata,
        "empty_metadata": normalized.empty_metadata,
        "duplicate_fields": normalized.duplicate_fields,
        "conflicting_fields": normalized.conflicting_fields,
        "warnings": normalized.warnings,
        "supported": normalized.supported,
    }
