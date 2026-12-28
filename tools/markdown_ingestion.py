"""Bounded input handling and format detection for Markdown ingestion.

This module only reads local files with the existing bounded input
helpers and detects whether a document uses native Schema 1.0
front matter or is a conventional Markdown document.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from pathlib import Path

from tools.writeup_input import read_writeup_bytes
from tools.writeup_parser import FRONT_MATTER_PATTERN


SCHEMA_1_0_FORMAT = "schema_1_0"
MARKDOWN_FORMAT = "markdown"
INVALID_NATIVE_FORMAT = "invalid_native"

# Matches a line that only looks like the start of a front matter block,
# for example "---" or "--- \n".
_FRONT_MATTER_ATTEMPT_PATTERN = re.compile(r"\A---\s*(?:\r?\n|\Z)")


class MarkdownIngestionError(Exception):
    """Raised when a Markdown document cannot be read or decoded."""


class UnsupportedDocumentLayoutError(MarkdownIngestionError):
    """Raised when a conventional Markdown document has no supported structure."""


@dataclass
class DocumentSnapshot:
    """A bounded, decoded local document plus its detected format."""

    path: Path
    text: str
    source_sha256: str
    format: str
    source_bytes: bytes


def detect_format(source_text: str) -> str:
    """Detect whether the source uses native Schema 1.0 front matter."""
    if FRONT_MATTER_PATTERN.match(source_text):
        return SCHEMA_1_0_FORMAT
    if _FRONT_MATTER_ATTEMPT_PATTERN.match(source_text) or source_text.startswith("---"):
        # The document explicitly attempts native front matter but the
        # block is malformed; existing validation must report the error.
        return INVALID_NATIVE_FORMAT
    return MARKDOWN_FORMAT


def load_document(path: Path) -> DocumentSnapshot:
    """Read a local Markdown document with the existing input limits."""
    source_bytes = read_writeup_bytes(path)

    try:
        text = source_bytes.decode("utf-8")
    except UnicodeDecodeError:
        raise MarkdownIngestionError("Document is not valid UTF-8") from None

    return DocumentSnapshot(
        path=path,
        text=text,
        source_sha256=hashlib.sha256(source_bytes).hexdigest(),
        format=detect_format(text),
        source_bytes=source_bytes,
    )
