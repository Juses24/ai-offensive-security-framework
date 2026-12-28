"""Read-only conventional Markdown views for document inspection."""

from dataclasses import dataclass

from tools.markdown_ingestion import MARKDOWN_FORMAT, DocumentSnapshot, MarkdownIngestionError
from tools.markdown_normalization import NormalizedMarkdown, import_conventional_document
from tools.writeup_parser import WriteupDocument
from tools.writeup_validator import REQUIRED_FIELDS


@dataclass
class MarkdownDocumentView:
    source: DocumentSnapshot
    normalized: NormalizedMarkdown
    document: WriteupDocument

    def compatibility_summary(self) -> str:
        """Describe field gaps by name, without rendering document content."""
        normalized = self.normalized
        metadata = self.document.metadata
        missing = sorted(REQUIRED_FIELDS.keys() - metadata.keys())
        wrong_type = sorted(
            key for key, expected in REQUIRED_FIELDS.items()
            if key in metadata and not isinstance(metadata[key], expected)
        )
        rows = [
            "Document model: WriteupDocument (structurally compatible)",
            "Native Schema 1.0 validation: not applicable to conventional Markdown",
        ]
        for label, fields in (
            ("Supply missing administrative fields", normalized.missing_metadata),
            ("Fill empty administrative fields", normalized.empty_metadata),
            ("Review repeated declarations", normalized.duplicate_fields),
            ("Resolve conflicting declarations", normalized.conflicting_fields),
            ("Heading-derived fields", normalized.derived_fields),
            ("Absent native top-level fields", missing),
            ("Different native field type", wrong_type),
        ):
            if fields:
                rows.append(f"{label}: {', '.join(fields)}")
        return "\n".join(rows)


def adapt_markdown(snapshot: DocumentSnapshot) -> MarkdownDocumentView:
    """Adapt one conventional snapshot without converting it to native YAML."""
    if snapshot.format != MARKDOWN_FORMAT:
        raise MarkdownIngestionError("Expected conventional Markdown; use native validation")
    normalized = import_conventional_document(snapshot)
    metadata = dict(normalized.metadata)
    if normalized.title is not None:
        metadata["title"] = normalized.title
    # Metadata is a projection; only the source snapshot carries an integrity claim.
    document = WriteupDocument(snapshot.path, metadata, snapshot.text)
    return MarkdownDocumentView(snapshot, normalized, document)
