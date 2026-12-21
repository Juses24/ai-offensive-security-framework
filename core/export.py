"""Deterministic, offline exports for AI-OSF findings and pipeline results."""

from __future__ import annotations

import html
import json
import unicodedata
from collections.abc import Iterable
from datetime import datetime
from typing import Literal
from urllib.parse import urlsplit, urlunsplit

from core.classification_engine import (
    ClassificationMapping,
    ClassificationResult,
    KnowledgeBaseClassification,
    SourceClassification,
)
from core.evidence import (
    EVIDENCE_ORIGINS,
    EVIDENCE_REVIEW_STATUSES,
    EVIDENCE_VERIFICATION_STATUSES,
    EvidenceItem,
    SourceReference,
)
from core.pipeline import PipelineResult
from tools.cli_utils import safe_terminal_text
from tools.finding_extractor import Endpoint, Finding


EXPORT_FORMAT = "ai-osf-intelligence"
EXPORT_VERSION = "1.0"
MAX_EXPORT_FINDINGS = 2_000
MAX_EXPORT_CHARS = 8 * 1024 * 1024
MAX_FINDING_ID_CHARS = 512
MAX_TEXT_CHARS = 65_536
MAX_LABELS = 128
MAX_LABEL_CHARS = 2_048
MAX_MAPPING_REFERENCES = 32
MAX_MAPPING_COUNT = 128
MAX_ENDPOINTS = 128
MAX_EVIDENCE_ITEMS = 128
MAX_EVIDENCE_REFERENCE_CHARS = 2_048

ExportFormat = Literal["json", "markdown"]
_HASH_HEX = frozenset("0123456789abcdef")
_MAPPING_CONFIDENCE = frozenset({"low", "medium", "high"})
_MAPPING_STATUS = frozenset({"suggested", "potential", "reference_only"})
_MAPPING_REVIEW = frozenset({"reviewed", "conditional", "needs_review"})
_MARKDOWN_SPECIAL = frozenset("\\`*_{}[]()#+-.!|>~")


def _text(value: object, name: str, maximum: int = MAX_TEXT_CHARS) -> str:
    if type(value) is not str:
        raise ValueError(f"Export {name} must be a string")
    if len(value) > maximum:
        raise ValueError(f"Export {name} exceeds the supported size")
    return unicodedata.normalize("NFC", value)


def _optional_text(value: object, name: str, maximum: int = MAX_TEXT_CHARS) -> str | None:
    if value is None:
        return None
    return _text(value, name, maximum)


def _hash(value: object, name: str, *, optional: bool = False) -> str | None:
    if value is None and optional:
        return None
    if (
        type(value) is not str
        or len(value) != 64
        or any(character not in _HASH_HEX for character in value)
    ):
        raise ValueError(f"Export {name} is malformed")
    return value


def _safe_reference(value: object, name: str) -> str:
    reference = _text(value, name, MAX_EVIDENCE_REFERENCE_CHARS)
    try:
        parsed = urlsplit(reference)
        hostname = parsed.hostname
        port = parsed.port
    except ValueError as exc:
        raise ValueError(f"Export {name} is malformed") from exc
    if parsed.scheme.casefold() != "https" or not hostname:
        raise ValueError(f"Export {name} is malformed")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError(f"Export {name} contains credentials")
    host = f"[{hostname}]" if ":" in hostname else hostname
    netloc = f"{host}:{port}" if port is not None else host
    # Query strings and fragments are omitted because they commonly carry
    # tracking identifiers or credentials and are not needed for attribution.
    return urlunsplit(("https", netloc, parsed.path, "", ""))


def _text_list(values: object, name: str) -> list[str]:
    if type(values) is not list or len(values) > MAX_LABELS:
        raise ValueError(f"Export {name} list is malformed")
    return [_text(value, name, MAX_LABEL_CHARS) for value in values]


def _mapping_payload(mapping: object, name: str) -> dict[str, object]:
    if type(mapping) is not ClassificationMapping:
        raise ValueError(f"Export {name} mapping is malformed")
    value = _text(mapping.value, f"{name} value", MAX_LABEL_CHARS)
    confidence = _text(mapping.confidence, f"{name} confidence", 32)
    status = _text(mapping.status, f"{name} status", 32)
    review_status = _text(mapping.review_status, f"{name} review status", 32)
    rationale = _text(mapping.rationale, f"{name} rationale")
    if confidence not in _MAPPING_CONFIDENCE:
        raise ValueError(f"Export {name} confidence is malformed")
    if status not in _MAPPING_STATUS or review_status not in _MAPPING_REVIEW:
        raise ValueError(f"Export {name} status is malformed")
    if (
        type(mapping.references) is not tuple
        or len(mapping.references) > MAX_MAPPING_REFERENCES
    ):
        raise ValueError(f"Export {name} references are malformed")
    if (
        type(mapping.required_evidence) is not tuple
        or len(mapping.required_evidence) > MAX_MAPPING_REFERENCES
    ):
        raise ValueError(f"Export {name} evidence requirements are malformed")
    return {
        "value": value,
        "confidence": confidence,
        "status": status,
        "review_status": review_status,
        "rationale": rationale,
        "references": [
            _safe_reference(reference, f"{name} reference")
            for reference in mapping.references
        ],
        "required_evidence": [
            _text(item, f"{name} required evidence", MAX_LABEL_CHARS)
            for item in mapping.required_evidence
        ],
    }


def _mapping_list(values: object, name: str) -> list[dict[str, object]]:
    if type(values) is not list or len(values) > MAX_LABELS:
        raise ValueError(f"Export {name} mappings are malformed")
    return [_mapping_payload(mapping, name) for mapping in values]


def _classification_payload(value: ClassificationResult | None) -> dict[str, object] | None:
    if value is None:
        return None
    if type(value) is not ClassificationResult:
        raise ValueError("Export classification is malformed")
    if type(value.source_report) is not SourceClassification:
        raise ValueError("Export source-report classification is malformed")
    if type(value.knowledge_base) is not KnowledgeBaseClassification:
        raise ValueError("Export Knowledge Base classification is malformed")

    source = value.source_report
    knowledge = value.knowledge_base
    mapping_groups = (
        knowledge.categories,
        knowledge.owasp,
        knowledge.cwe,
        knowledge.conditional_cwe,
        knowledge.reference_only_cwe,
    )
    if any(type(group) is not list for group in mapping_groups) or sum(
        len(group) for group in mapping_groups
    ) > MAX_MAPPING_COUNT:
        raise ValueError("Export Knowledge Base mapping count is malformed")
    return {
        "source_report_declared": {
            "category": _optional_text(source.category, "source category", MAX_LABEL_CHARS),
            "owasp": _text_list(source.owasp, "source OWASP"),
            "cwe": _text_list(source.cwe, "source CWE"),
            "cve": _text_list(source.cve, "source CVE"),
        },
        "knowledge_base": {
            "category": (
                _mapping_payload(knowledge.category, "Knowledge Base category")
                if knowledge.category is not None
                else None
            ),
            "categories": _mapping_list(knowledge.categories, "Knowledge Base category"),
            "owasp": _mapping_list(knowledge.owasp, "Knowledge Base OWASP"),
            "cwe": _mapping_list(knowledge.cwe, "Knowledge Base CWE"),
            "conditional_cwe": _mapping_list(
                knowledge.conditional_cwe, "conditional CWE"
            ),
            "reference_only_cwe": _mapping_list(
                knowledge.reference_only_cwe, "reference-only CWE"
            ),
        },
    }


def _evidence_payload(value: object, finding_id: str) -> dict[str, object]:
    if type(value) is not EvidenceItem:
        raise ValueError("Export evidence item is malformed")
    evidence_finding_id = _text(
        value.finding_id, "evidence finding identifier", MAX_FINDING_ID_CHARS
    )
    if evidence_finding_id != finding_id:
        raise ValueError("Export evidence does not belong to its finding")
    if value.evidence_type != "technical_evidence":
        raise ValueError("Export evidence type is unsupported")
    evidence_id = _text(value.evidence_id, "evidence identifier", 128)
    if (
        not evidence_id.startswith("evi_")
        or len(evidence_id) != 28
        or any(character not in _HASH_HEX for character in evidence_id[4:])
    ):
        raise ValueError("Export evidence identifier is malformed")
    content_digest = _hash(value.content_sha256, "recorded evidence digest")
    if type(value.source_reference) is not SourceReference:
        raise ValueError("Export evidence source reference is malformed")
    source = value.source_reference
    document_id = _text(
        source.document_id, "evidence source identifier", MAX_FINDING_ID_CHARS
    )
    if document_id != finding_id:
        raise ValueError("Export evidence source does not belong to its finding")
    locator = _text(source.locator, "evidence source locator", MAX_EVIDENCE_REFERENCE_CHARS)
    document_digest = _hash(
        source.document_sha256, "source document digest", optional=True
    )
    if value.origin is not None and (
        type(value.origin) is not str or value.origin not in EVIDENCE_ORIGINS
    ):
        raise ValueError("Export evidence origin is malformed")
    if (
        type(value.review_status) is not str
        or value.review_status not in EVIDENCE_REVIEW_STATUSES
    ):
        raise ValueError("Export evidence review status is malformed")
    if (
        type(value.verification_status) is not str
        or value.verification_status not in EVIDENCE_VERIFICATION_STATUSES
    ):
        raise ValueError("Export evidence verification status is malformed")
    if value.observed_at is not None:
        if type(value.observed_at) is not datetime:
            raise ValueError("Export evidence observation time is malformed")
        if value.observed_at.tzinfo is None or value.observed_at.utcoffset() is None:
            raise ValueError("Export evidence observation time is malformed")
        observed_at = value.observed_at.isoformat()
    else:
        observed_at = None

    return {
        "evidence_id": evidence_id,
        "type": "technical_evidence",
        "recorded_content_sha256": content_digest,
        "content_included": False,
        "source": {
            "document_id": document_id,
            "locator": locator,
            "document_sha256": document_digest,
            "external_url_included": False,
        },
        "provenance": {
            "explicitly_provided": value.origin is not None,
            "origin_declared": value.origin,
            "observed_at_recorded": observed_at,
            "review_status_recorded": value.review_status,
            "verification_status_recorded": value.verification_status,
        },
    }


def _finding_payload(
    finding: Finding,
    classification: ClassificationResult | None,
    *,
    include_impact: bool,
) -> dict[str, object]:
    if type(finding) is not Finding:
        raise ValueError("Export input must contain Finding objects")
    finding_id = _text(finding.writeup_id, "finding identifier", MAX_FINDING_ID_CHARS)
    title = _text(finding.title, "finding title")
    severity = _text(finding.severity, "finding severity", MAX_LABEL_CHARS)
    confidence = _text(finding.confidence, "declared confidence", MAX_LABEL_CHARS)
    verification_status = _text(
        finding.verification_status, "declared verification status", MAX_LABEL_CHARS
    )
    if type(finding.independently_reproduced) is not bool:
        raise ValueError("Export declared reproduction state is malformed")
    vulnerabilities = _text_list(finding.vulnerabilities, "vulnerability")
    if type(finding.endpoints) is not list or len(finding.endpoints) > MAX_ENDPOINTS:
        raise ValueError("Export endpoint list is malformed")
    endpoints = []
    for endpoint in finding.endpoints:
        if type(endpoint) is not Endpoint:
            raise ValueError("Export endpoint is malformed")
        endpoints.append(
            {
                "method": _text(endpoint.method, "endpoint method", 32),
                "path": _text(endpoint.path, "endpoint path", MAX_EVIDENCE_REFERENCE_CHARS),
            }
        )
    if type(finding.evidence_items) is not list or len(finding.evidence_items) > MAX_EVIDENCE_ITEMS:
        raise ValueError("Export evidence list is malformed")

    impact = _text(finding.impact, "finding impact") if include_impact else None
    if classification is not None and _text(
        classification.writeup_id, "classification finding identifier", MAX_FINDING_ID_CHARS
    ) != finding_id:
        raise ValueError("Export classification does not belong to its finding")
    evidence = [_evidence_payload(item, finding_id) for item in finding.evidence_items]

    return {
        "id": finding_id,
        "title": title,
        "vulnerabilities": vulnerabilities,
        "endpoints": endpoints,
        "severity": severity,
        "confidence_declared": confidence,
        "impact": {"included": include_impact, "text": impact},
        "verification": {
            "status_declared_by_writeup": verification_status,
            "independently_reproduced_declared_by_writeup": (
                finding.independently_reproduced
            ),
            "verification_by_ai_osf": "not_performed",
        },
        "classification": _classification_payload(classification),
        "evidence_summaries": evidence,
        "source_url_included": False,
    }


def _coerce_records(
    value: Finding | PipelineResult | Iterable[Finding | PipelineResult],
) -> list[tuple[Finding, ClassificationResult | None]]:
    if type(value) is Finding:
        return [(value, None)]
    if type(value) is PipelineResult:
        if type(value.finding) is not Finding:
            raise ValueError("Export pipeline finding is malformed")
        if type(value.classification) is not ClassificationResult:
            raise ValueError("Export pipeline classification is malformed")
        return [(value.finding, value.classification)]
    if isinstance(value, (str, bytes, dict)):
        raise ValueError("Export input must be a finding or iterable of findings")
    try:
        iterator = iter(value)
    except TypeError as exc:
        raise ValueError("Export input must be a finding or iterable of findings") from exc

    records: list[tuple[Finding, ClassificationResult | None]] = []
    for item in iterator:
        if len(records) >= MAX_EXPORT_FINDINGS:
            raise ValueError("Export input exceeds the supported finding count")
        if type(item) is Finding:
            records.append((item, None))
        elif type(item) is PipelineResult:
            if type(item.finding) is not Finding:
                raise ValueError("Export pipeline finding is malformed")
            if type(item.classification) is not ClassificationResult:
                raise ValueError("Export pipeline classification is malformed")
            records.append((item.finding, item.classification))
        else:
            raise ValueError("Export input must contain Finding or PipelineResult objects")
    return records


def _count_strings(value: object) -> int:
    if type(value) is str:
        return len(value)
    if type(value) is dict:
        return sum(len(key) + _count_strings(item) for key, item in value.items())
    if type(value) is list:
        return sum(_count_strings(item) for item in value)
    return 0


def _markdown_text(value: object) -> str:
    safe = safe_terminal_text(value)
    escaped = html.escape(safe, quote=False)
    return "".join(
        f"\\{character}" if character in _MARKDOWN_SPECIAL else character
        for character in escaped
    )


def _render_json(payload: dict[str, object]) -> str:
    return json.dumps(
        payload,
        ensure_ascii=False,
        sort_keys=True,
        indent=2,
    ) + "\n"


def _render_markdown(payload: dict[str, object]) -> str:
    lines = [
        "# AI-OSF Intelligence Export",
        "",
        f"Export format: `{EXPORT_FORMAT}`",
        f"Export version: `{EXPORT_VERSION}`",
        f"Findings: {len(payload['findings'])}",
    ]
    for item in payload["findings"]:
        lines.extend(["", f"## {_markdown_text(item['title'])}", ""])
        lines.append(f"- Finding reference: {_markdown_text(item['id'])}")
        lines.append(f"- Severity: {_markdown_text(item['severity'])}")
        lines.append(
            "- Vulnerabilities: "
            + (
                ", ".join(_markdown_text(value) for value in item["vulnerabilities"])
                or "Not provided"
            )
        )
        lines.append(f"- Confidence (declared): {_markdown_text(item['confidence_declared'])}")
        impact = item["impact"]
        if impact["included"]:
            lines.append(f"- Impact/description: {_markdown_text(impact['text']) or 'Empty'}")
        else:
            lines.append("- Impact/description: omitted from export")
        verification = item["verification"]
        lines.append(
            "- Verification status (writeup-declared): "
            + _markdown_text(verification["status_declared_by_writeup"])
        )
        lines.append(
            "- Independently reproduced (writeup-declared): "
            + str(verification["independently_reproduced_declared_by_writeup"]).lower()
        )
        lines.append("- Verification by AI-OSF: not performed")
        if item["endpoints"]:
            lines.extend(["", "### Affected endpoints"])
            for endpoint in item["endpoints"]:
                lines.append(
                    f"- {_markdown_text(endpoint['method'])} {_markdown_text(endpoint['path'])}"
                )
        classification = item["classification"]
        if classification is None:
            lines.extend(["", "### Classification", "Not available in the supplied input."])
        else:
            source = classification["source_report_declared"]
            lines.extend(["", "### Report-declared classification"])
            lines.append(f"- Category: {_markdown_text(source['category'] or 'Not provided')}")
            for key, label in (("owasp", "OWASP"), ("cwe", "CWE"), ("cve", "CVE")):
                values = source[key]
                lines.append(
                    f"- {label}: "
                    + (", ".join(_markdown_text(value) for value in values) or "Not provided")
                )
            knowledge = classification["knowledge_base"]
            lines.extend(["", "### AI-OSF Knowledge Base mappings"])
            mapping_groups = (
                ("categories", "Category"),
                ("owasp", "OWASP"),
                ("cwe", "CWE suggestion"),
                ("conditional_cwe", "Conditional CWE candidate"),
                ("reference_only_cwe", "Reference-only CWE"),
            )
            mapping_count = 0
            category_mappings = knowledge["categories"] or (
                [knowledge["category"]] if knowledge["category"] is not None else []
            )
            for key, label in mapping_groups:
                mappings = category_mappings if key == "categories" else knowledge[key]
                for mapping in mappings:
                    mapping_count += 1
                    lines.append(
                        f"- {label}: {_markdown_text(mapping['value'])} "
                        f"(confidence: {_markdown_text(mapping['confidence'])}; "
                        f"status: {_markdown_text(mapping['status'])}; "
                        f"review: {_markdown_text(mapping['review_status'])})"
                    )
                    lines.append(
                        f"  Rationale: {_markdown_text(mapping['rationale'])}"
                    )
                    for reference in mapping["references"]:
                        lines.append(f"  Reference: {_markdown_text(reference)}")
            if not mapping_count:
                lines.append("- No Knowledge Base mappings available.")
        if item["evidence_summaries"]:
            lines.extend(["", "### Evidence summaries"])
            for evidence in item["evidence_summaries"]:
                source = evidence["source"]
                provenance = evidence["provenance"]
                lines.append(
                    f"- Evidence {_markdown_text(evidence['evidence_id'])}: "
                    f"recorded SHA-256 `{evidence['recorded_content_sha256']}`; "
                    f"source {_markdown_text(source['document_id'])}"
                    f"#{_markdown_text(source['locator'])}. Raw content and external URL omitted."
                )
                lines.append(
                    "  Provenance explicitly provided: "
                    + str(provenance["explicitly_provided"]).lower()
                    + "; origin declared: "
                    + _markdown_text(provenance["origin_declared"] or "Not provided")
                )
                lines.append(
                    "  Recorded review status: "
                    + _markdown_text(provenance["review_status_recorded"])
                    + "; recorded evidence verification status: "
                    + _markdown_text(provenance["verification_status_recorded"])
                )
        else:
            lines.extend(["", "### Evidence summaries", "No evidence metadata recorded."])
    return "\n".join(lines) + "\n"


_RENDERERS = {"json": _render_json, "markdown": _render_markdown}


def export_intelligence(
    value: Finding | PipelineResult | Iterable[Finding | PipelineResult],
    *,
    format: ExportFormat = "json",
    include_impact: bool = False,
) -> str:
    """Export finding intelligence as deterministic JSON or safe Markdown.

    Raw evidence text and source URLs are never exported. Impact/description
    text is omitted unless explicitly requested with ``include_impact=True``.
    Classification, evidence provenance, and verification values are clearly
    labeled by origin; declared values are not treated as independently
    verified facts. Input records are sorted by finding ID and canonical
    representation, with duplicate records retained.
    """
    if type(format) is not str or format not in _RENDERERS:
        raise ValueError("Export format must be 'json' or 'markdown'")
    if type(include_impact) is not bool:
        raise ValueError("include_impact must be a boolean")

    records = _coerce_records(value)
    payload_findings = []
    total_chars = 0
    for finding, classification in records:
        item = _finding_payload(finding, classification, include_impact=include_impact)
        total_chars += _count_strings(item)
        if total_chars > MAX_EXPORT_CHARS:
            raise ValueError("Export data exceeds the supported aggregate size")
        payload_findings.append(item)
    payload_findings.sort(
        key=lambda item: (
            item["id"].casefold(),
            json.dumps(item, ensure_ascii=True, sort_keys=True, separators=(",", ":")),
        )
    )
    payload: dict[str, object] = {
        "export_format": EXPORT_FORMAT,
        "export_version": EXPORT_VERSION,
        "findings": payload_findings,
    }
    rendered = _RENDERERS[format](payload)
    if len(rendered) > MAX_EXPORT_CHARS:
        raise ValueError("Export output exceeds the supported size")
    return rendered
