#!/usr/bin/env python3

from dataclasses import dataclass
from pathlib import Path

from tools.writeup_parser import WriteupDocument, parse_writeup
from tools.writeup_validator import validate_writeup
from tools.writeup_input import (
    WriteupInputChangedError,
    WriteupInputTooLargeError,
    read_writeup_bytes,
)
from tools.finding_extractor import Finding, extract_finding
from core.classification_engine import (
    ClassificationResult,
    classify_finding,
)


class WriteupValidationError(Exception):
    """Raised when a writeup fails schema validation."""

    def __init__(self, errors: list[str]):
        self.errors = errors
        message = "Writeup validation failed:\n" + "\n".join(
            f"  - {error}" for error in errors
        )
        super().__init__(message)


@dataclass
class PipelineResult:
    document: WriteupDocument
    finding: Finding
    classification: ClassificationResult


def process_writeup_bytes(
    source_bytes: bytes,
    *,
    path: Path,
    case_evidence: set[str] | frozenset[str] | tuple[str, ...] = (),
) -> PipelineResult:
    """Process a Markdown writeup supplied as bytes."""

    errors = validate_writeup(path, source_bytes=source_bytes)

    if errors:
        raise WriteupValidationError(errors)

    document = parse_writeup(path, source_bytes=source_bytes)
    finding = extract_finding(document)

    classification = classify_finding(
        finding,
        document.metadata.get("classification"),
        case_evidence=case_evidence,
    )

    return PipelineResult(
        document=document,
        finding=finding,
        classification=classification,
    )


def process_writeup(
    path: Path,
    *,
    case_evidence: set[str] | frozenset[str] | tuple[str, ...] = (),
) -> PipelineResult:
    """Process a Markdown writeup from disk using a stable byte snapshot."""

    try:
        source_bytes = read_writeup_bytes(path)
    except (WriteupInputTooLargeError, WriteupInputChangedError) as exc:
        raise WriteupValidationError([str(exc)]) from exc
    except OSError:
        if not path.is_file():
            raise WriteupValidationError(["File not found"])
        raise WriteupValidationError(["Unable to read writeup"])

    return process_writeup_bytes(
        source_bytes,
        path=path,
        case_evidence=case_evidence,
    )
