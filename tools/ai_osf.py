#!/usr/bin/env python3

import argparse
import json
import sys
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path
from tempfile import TemporaryDirectory

from core.classification_engine import CASE_EVIDENCE_FACTS
from core.pipeline import WriteupValidationError, process_writeup
from tools.cli_utils import safe_terminal_text
from tools.markdown_compatibility import adapt_markdown
from tools.markdown_ingestion import (
    INVALID_NATIVE_FORMAT,
    SCHEMA_1_0_FORMAT,
    DocumentSnapshot,
    MarkdownIngestionError,
    UnsupportedDocumentLayoutError,
    load_document,
)
from tools.markdown_normalization import (
    export_import_json,
    NormalizedMarkdown,
    presentation_metadata,
)
from tools.writeup_input import (
    WriteupInputChangedError,
    WriteupInputTooLargeError,
)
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

    import_parser = subparsers.add_parser(
        "import-markdown",
        help="Import a conventional Markdown document",
    )

    import_parser.add_argument(
        "writeup",
        type=Path,
        help="Path to the Markdown document",
    )

    output_group = import_parser.add_mutually_exclusive_group()
    output_group.add_argument(
        "--verbose",
        action="store_true",
        help="Print a detailed human-readable document inspection summary",
    )
    output_group.add_argument(
        "--json",
        action="store_true",
        help="Print the import result as deterministic JSON",
    )
    import_parser.add_argument(
        "--output",
        type=Path,
        help="Write JSON output to this file (requires --json; the file must not exist)",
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
        _print_format_hint(errors)
        return 1

    print("Valid writeup.")
    return 0


def _print_format_hint(errors: list[str]) -> None:
    if "YAML Front Matter not found" in errors:
        print(
            "Native Schema 1.0 front matter is required. "
            "For conventional Markdown, use 'ai-osf import-markdown <document>'.",
            file=sys.stderr,
        )


def import_markdown_cli(
    path: Path,
    *,
    verbose: bool = False,
    as_json: bool = False,
    output: Path | None = None,
) -> int:
    """Import a conventional Markdown document and print a summary."""
    try:
        snapshot = load_document(path)
    except (
        OSError,
        WriteupInputTooLargeError,
        WriteupInputChangedError,
        MarkdownIngestionError,
    ) as exc:
        if isinstance(exc, FileNotFoundError):
            detail = "File not found"
        elif isinstance(exc, OSError):
            detail = "Unable to read writeup"
        else:
            detail = str(exc)
        print(
            "ai-osf: error: unable to read Markdown document: "
            + safe_terminal_text(detail),
            file=sys.stderr,
        )
        return 1

    if snapshot.format in {SCHEMA_1_0_FORMAT, INVALID_NATIVE_FORMAT}:
        # Native Schema 1.0 documents, including malformed native
        # front matter attempts, keep the existing validation flow.
        errors = validate_writeup(path, source_bytes=snapshot.source_bytes)
        if errors:
            print(
                "ai-osf: error: native Schema 1.0 document failed validation",
                file=sys.stderr,
            )
            for error in errors:
                print(f"  - {safe_terminal_text(error)}", file=sys.stderr)
            return 1
        if as_json:
            payload = {
                "format": "ai-osf-markdown-import",
                "format_version": "1.0",
                "document_format": snapshot.format,
                "validation": {"valid": True},
                "supported": True,
                "warnings": [],
            }
            text = render_import_json(payload)
            if output is not None:
                return write_json_output(path, output, text)
            print(text)
            return 0
        print("Document format: Schema 1.0")
        print(
            "Native Schema 1.0 document is valid; "
            "use 'ai-osf process' or 'ai-osf validate'."
        )
        return 0

    try:
        view = adapt_markdown(snapshot)
        normalized = view.normalized
    except UnsupportedDocumentLayoutError as exc:
        print(f"ai-osf: error: {safe_terminal_text(str(exc))}", file=sys.stderr)
        return 1

    if as_json:
        payload = export_import_json(normalized)
        text = render_import_json(payload)
        if output is not None:
            return write_json_output(path, output, text)
        print(text)
        return 0

    if verbose:
        print(format_verbose_import(snapshot, normalized))
        print(view.compatibility_summary())
        return 0

    print("Document format: Markdown")
    if normalized.title is not None:
        print(f"Document title: {safe_terminal_text(normalized.title)}")
    else:
        print("Document title: None")
    recognized_count = sum(1 for value in normalized.metadata.values() if value)
    print(f"Metadata fields recognized: {recognized_count}")
    print(f"Sections preserved: {len(normalized.sections)}")
    print(f"Warnings: {len(normalized.warnings)}")
    for warning in normalized.warnings:
        print(f"  - {safe_terminal_text(warning)}")
    if normalized.missing_metadata:
        print(f"Missing metadata: {', '.join(normalized.missing_metadata)}")
    if normalized.empty_metadata:
        print(f"Empty metadata: {', '.join(normalized.empty_metadata)}")
    print("Import mode: Read-only")
    return 0


def render_import_json(payload: dict) -> str:
    """Serialize an import payload deterministically."""
    return json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True)


def write_json_output(source: Path, output: Path, text: str) -> int:
    """Write JSON output to a new file without overwriting anything."""
    try:
        if output.resolve() == source.resolve():
            print(
                "ai-osf: error: output path must differ from the source document",
                file=sys.stderr,
            )
            return 1
        # Publish only a closed, complete file. Linking creates the destination
        # exclusively; failure cleanup never needs to unlink the public path.
        with TemporaryDirectory(dir=output.parent) as staging:
            completed = Path(staging) / "result"
            with completed.open("x", encoding="utf-8") as stream:
                stream.write(text + "\n")
            output.hardlink_to(completed)
    except FileExistsError:
        print("ai-osf: error: output file already exists", file=sys.stderr)
        return 1
    except (OSError, RuntimeError):  # resolve() can raise RuntimeError on symlink loops.
        print("ai-osf: error: unable to write output file", file=sys.stderr)
        return 1
    return 0


def format_verbose_import(snapshot: DocumentSnapshot, normalized: NormalizedMarkdown) -> str:
    """Render a detailed, terminal-safe human inspection summary."""
    lines: list[str] = []
    lines.append("Document format: Markdown")
    if normalized.title is not None:
        lines.append(f"Document title: {safe_terminal_text(normalized.title)}")
    else:
        lines.append("Document title: None")
    if normalized.original_title is not None:
        lines.append(
            f"Original document title: {safe_terminal_text(normalized.original_title)}"
        )
    if normalized.document_id is not None:
        lines.append(f"Document ID: {safe_terminal_text(normalized.document_id)}")

    lines.append("")
    lines.append("Recognized metadata")
    if any(value for value in normalized.metadata.values()):
        for key, value in presentation_metadata(normalized).items():
            if value:
                lines.append(f"  {key}: {safe_terminal_text(value)}")
    else:
        lines.append("  (none)")

    lines.append("")
    lines.append("Empty metadata")
    if normalized.empty_metadata:
        for key in normalized.empty_metadata:
            lines.append(f"  {key}: (empty)")
    else:
        lines.append("  (none)")

    lines.append("")
    lines.append("Missing metadata")
    if normalized.missing_metadata:
        lines.append(f"  {', '.join(normalized.missing_metadata)}")
    else:
        lines.append("  (none)")

    lines.append("")
    lines.append("Duplicate fields")
    if normalized.duplicate_fields:
        for key in normalized.duplicate_fields:
            lines.append(f"  {key}")
    else:
        lines.append("  (none)")

    lines.append("")
    lines.append("Conflicting fields")
    if normalized.conflicting_fields:
        for key in normalized.conflicting_fields:
            lines.append(f"  {key}")
    else:
        lines.append("  (none)")

    lines.append("")
    lines.append("Sections")
    for index, section in enumerate(normalized.sections, start=1):
        if section.title is None:
            lines.append(f"  {index}. (preamble)")
        else:
            lines.append(f"  {index}. {safe_terminal_text(section.title)} (level {section.level})")

    lines.append("")
    lines.append(f"Total sections: {len(normalized.sections)}")

    lines.append("")
    lines.append(f"Warnings: {len(normalized.warnings)}")
    for warning in normalized.warnings:
        lines.append(f"  - {safe_terminal_text(warning)}")

    lines.append("")
    lines.append(f"Document size: {len(snapshot.text.encode('utf-8'))} bytes")
    lines.append(f"Source SHA-256: {safe_terminal_text(snapshot.source_sha256)}")
    lines.append("Import mode: Read-only")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "validate":
        return validate_writeup_cli(args.writeup)

    if args.command == "import-markdown":
        if args.output is not None and not args.json:
            parser.error("--output requires --json")
        return import_markdown_cli(
            args.writeup,
            verbose=args.verbose,
            as_json=args.json,
            output=args.output,
        )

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
            _print_format_hint(error.errors)
            return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
