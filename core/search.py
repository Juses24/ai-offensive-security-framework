"""Deterministic offline search over extracted AI-OSF findings."""

from __future__ import annotations

import hashlib
import json
import unicodedata
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Literal

from core.classification_engine import (
    ClassificationMapping,
    ClassificationResult,
    KnowledgeBaseClassification,
    SourceClassification,
)
from core.pipeline import PipelineResult
from tools.finding_extractor import Endpoint, Finding


MAX_FINDINGS = 2_000
MAX_RESULTS = 1_000
MAX_QUERY_CHARS = 1_024
MAX_FILTER_CHARS = 512
MAX_TOTAL_INDEX_CHARS = 8 * 1024 * 1024
MAX_FINDING_ID_CHARS = 512
MAX_TITLE_CHARS = 4_096
MAX_DESCRIPTION_CHARS = 65_536
MAX_VULNERABILITIES = 64
MAX_LABEL_CHARS = 512
MAX_ENDPOINTS = 128
MAX_METHOD_CHARS = 32
MAX_PATH_CHARS = 2_048
MAX_SEVERITY_CHARS = 128
MAX_VERIFICATION_CHARS = 128
MAX_CLASSIFICATION_VALUES = 128
MAX_CLASSIFICATION_CHARS = 128

MatchMode = Literal["all", "any"]


@dataclass(frozen=True)
class SearchFilters:
    """Optional criteria; every supplied criterion is independently matched."""

    title: str | None = None
    description: str | None = None
    vulnerability: str | None = None
    cwe: str | None = None
    owasp: str | None = None
    severity: str | None = None
    finding_id: str | None = None
    verification_status: str | None = None


@dataclass(frozen=True)
class SearchResult:
    """A result references originals but omits their content from repr/output."""

    finding: Finding = field(repr=False, compare=False)
    classification: ClassificationResult | None = field(
        default=None, repr=False, compare=False
    )
    matched_fields: tuple[str, ...] = ()


@dataclass(frozen=True)
class SearchResponse:
    """Bounded results plus the total number of matching input records."""

    results: tuple[SearchResult, ...]
    total_matches: int
    truncated: bool


@dataclass(frozen=True)
class _Record:
    finding: Finding
    classification: ClassificationResult | None
    finding_id: str
    title: str
    description: str
    vulnerabilities: tuple[str, ...]
    endpoints: tuple[tuple[str, str], ...]
    severity: str
    verification_status: str
    source_cwe: tuple[str, ...]
    knowledge_cwe: tuple[str, ...]
    conditional_cwe: tuple[str, ...]
    reference_cwe: tuple[str, ...]
    source_owasp: tuple[str, ...]
    knowledge_owasp: tuple[str, ...]
    sort_key: tuple[object, ...]

    @property
    def text_fields(self) -> tuple[str, ...]:
        # Evidence content and source URLs are deliberately excluded.
        return (
            self.finding_id,
            self.title,
            self.description,
            *self.vulnerabilities,
            self.severity,
            *(f"{method} {path}" for method, path in self.endpoints),
            self.verification_status,
        )


def _normalize_text(value: object, *, field_name: str, maximum: int) -> str:
    if type(value) is not str:
        raise ValueError(f"Search input {field_name} must be a string")
    if len(value) > maximum:
        raise ValueError(f"Search input {field_name} exceeds the supported size")
    return " ".join(unicodedata.normalize("NFC", value).split()).casefold()


def _normalize_endpoint_path(value: object) -> str:
    if type(value) is not str:
        raise ValueError("Search input endpoint path must be a string")
    if len(value) > MAX_PATH_CHARS:
        raise ValueError("Search input endpoint path exceeds the supported size")
    # Keep internal whitespace distinctions; only the query operation is
    # case-insensitive as required by the public search semantics.
    return unicodedata.normalize("NFC", value).strip().casefold()


def _normalize_query(value: object) -> str:
    if type(value) is not str:
        raise ValueError("Search input query must be a string")
    if len(value) > MAX_QUERY_CHARS:
        raise ValueError("Search input query exceeds the supported size")
    return unicodedata.normalize("NFC", value).strip().casefold()


def _classification_values(
    source: SourceClassification,
    classification: ClassificationResult | None,
) -> tuple[tuple[str, ...], ...]:
    if classification is not None:
        if type(classification.source_report) is not SourceClassification:
            raise ValueError("Search classification source metadata is malformed")
        if type(classification.knowledge_base) is not KnowledgeBaseClassification:
            raise ValueError("Search Knowledge Base metadata is malformed")
    source_cwe = _string_values(source.cwe, "source CWE")
    source_owasp = _string_values(source.owasp, "source OWASP")
    if classification is None:
        return source_cwe, (), (), (), source_owasp, ()
    if type(classification.knowledge_base.cwe) is not list:
        raise ValueError("Search Knowledge Base CWE metadata is malformed")
    if type(classification.knowledge_base.conditional_cwe) is not list:
        raise ValueError("Search conditional CWE metadata is malformed")
    if type(classification.knowledge_base.reference_only_cwe) is not list:
        raise ValueError("Search reference CWE metadata is malformed")
    if type(classification.knowledge_base.owasp) is not list:
        raise ValueError("Search Knowledge Base OWASP metadata is malformed")

    return (
        source_cwe,
        _mapping_values(classification.knowledge_base.cwe, "Knowledge Base CWE"),
        _mapping_values(
            classification.knowledge_base.conditional_cwe, "conditional CWE"
        ),
        _mapping_values(
            classification.knowledge_base.reference_only_cwe, "reference CWE"
        ),
        source_owasp,
        _mapping_values(classification.knowledge_base.owasp, "Knowledge Base OWASP"),
    )


def _string_values(values: object, name: str) -> tuple[str, ...]:
    if type(values) is not list or len(values) > MAX_CLASSIFICATION_VALUES:
        raise ValueError(f"Search {name} metadata is malformed")
    normalized = []
    for value in values:
        normalized.append(
            _normalize_text(value, field_name=name, maximum=MAX_CLASSIFICATION_CHARS)
        )
    return tuple(sorted(set(normalized) - {""}))


def _mapping_values(values: list[ClassificationMapping], name: str) -> tuple[str, ...]:
    if len(values) > MAX_CLASSIFICATION_VALUES:
        raise ValueError(f"Search {name} metadata exceeds the supported size")
    normalized = []
    for mapping in values:
        if type(mapping) is not ClassificationMapping:
            raise ValueError(f"Search {name} metadata is malformed")
        normalized.append(
            _normalize_text(mapping.value, field_name=name, maximum=MAX_CLASSIFICATION_CHARS)
        )
    return tuple(sorted(set(normalized) - {""}))


def _snapshot(value: Finding | PipelineResult) -> _Record:
    if type(value) is PipelineResult:
        finding = value.finding
        classification = value.classification
        if type(finding) is not Finding:
            raise ValueError("Search pipeline finding is malformed")
        if type(classification) is not ClassificationResult:
            raise ValueError("Search pipeline classification is malformed")
    elif type(value) is Finding:
        finding = value
        classification = None
    else:
        raise ValueError("Search inputs must be Finding or PipelineResult objects")

    finding_id = _normalize_text(
        finding.writeup_id, field_name="finding identifier", maximum=MAX_FINDING_ID_CHARS
    )
    title = _normalize_text(finding.title, field_name="title", maximum=MAX_TITLE_CHARS)
    description = _normalize_text(
        finding.impact, field_name="description", maximum=MAX_DESCRIPTION_CHARS
    )
    severity = _normalize_text(
        finding.severity, field_name="severity", maximum=MAX_SEVERITY_CHARS
    )
    verification_status = _normalize_text(
        finding.verification_status,
        field_name="verification status",
        maximum=MAX_VERIFICATION_CHARS,
    )

    if type(finding.vulnerabilities) is not list:
        raise ValueError("Search vulnerability metadata is malformed")
    if len(finding.vulnerabilities) > MAX_VULNERABILITIES:
        raise ValueError("Search vulnerability metadata exceeds the supported size")
    vulnerabilities = tuple(sorted({
        _normalize_text(value, field_name="vulnerability", maximum=MAX_LABEL_CHARS)
        for value in finding.vulnerabilities
    } - {""}))

    if type(finding.endpoints) is not list:
        raise ValueError("Search endpoint metadata is malformed")
    if len(finding.endpoints) > MAX_ENDPOINTS:
        raise ValueError("Search endpoint metadata exceeds the supported size")
    endpoints: set[tuple[str, str]] = set()
    for endpoint in finding.endpoints:
        if type(endpoint) is not Endpoint:
            raise ValueError("Search endpoint metadata is malformed")
        method = _normalize_text(
            endpoint.method, field_name="endpoint method", maximum=MAX_METHOD_CHARS
        )
        path = _normalize_endpoint_path(endpoint.path)
        if method or path:
            endpoints.add((method, path))

    source = (
        classification.source_report
        if classification is not None
        else SourceClassification()
    )
    source_cwe, knowledge_cwe, conditional_cwe, reference_cwe, source_owasp, knowledge_owasp = (
        _classification_values(source, classification)
    )
    all_strings = (
        finding_id,
        title,
        description,
        severity,
        verification_status,
        *vulnerabilities,
        *(f"{method} {path}" for method, path in endpoints),
        *source_cwe,
        *knowledge_cwe,
        *conditional_cwe,
        *reference_cwe,
        *source_owasp,
        *knowledge_owasp,
    )
    canonical = json.dumps(all_strings, ensure_ascii=True, separators=(",", ":"))
    sort_key = (
        finding_id,
        title,
        description,
        vulnerabilities,
        tuple(sorted(endpoints)),
        severity,
        verification_status,
        source_cwe,
        knowledge_cwe,
        conditional_cwe,
        reference_cwe,
        source_owasp,
        knowledge_owasp,
        hashlib.sha256(canonical.encode("ascii")).hexdigest(),
    )
    return _Record(
        finding=finding,
        classification=classification,
        finding_id=finding_id,
        title=title,
        description=description,
        vulnerabilities=vulnerabilities,
        endpoints=tuple(sorted(endpoints)),
        severity=severity,
        verification_status=verification_status,
        source_cwe=source_cwe,
        knowledge_cwe=knowledge_cwe,
        conditional_cwe=conditional_cwe,
        reference_cwe=reference_cwe,
        source_owasp=source_owasp,
        knowledge_owasp=knowledge_owasp,
        sort_key=sort_key,
    )


def _filter_value(value: str | None, name: str) -> str | None:
    if value is None:
        return None
    normalized = _normalize_text(value, field_name=name, maximum=MAX_FILTER_CHARS)
    return normalized or None


def search_findings(
    findings: Iterable[Finding | PipelineResult],
    query: str | None = None,
    *,
    filters: SearchFilters | None = None,
    match: MatchMode = "all",
    limit: int = 100,
) -> SearchResponse:
    """Search extracted findings without changing them or exposing evidence.

    Free text uses case-insensitive substring matching across IDs, title,
    impact/description, vulnerability labels, severity, endpoints, and the
    declared verification status. CWE and OWASP values are excluded from free
    text and use exact matching through structured filters. Evidence prose,
    source URLs, and independently-reproduced booleans are not searched.

    ``match="all"`` requires every active criterion; ``match="any"`` requires
    at least one. Empty query/filter values are ignored. With no active
    criteria, all records are returned up to ``limit``. Duplicate records are
    retained as separate results. Results are ordered by normalized finding
    ID and searchable fields; ties preserve input order.
    """
    if query is not None:
        query = _normalize_query(query)
    if filters is None:
        filters = SearchFilters()
    elif type(filters) is not SearchFilters:
        raise ValueError("filters must be a SearchFilters object")
    if type(match) is not str or match not in {"all", "any"}:
        raise ValueError("match must be 'all' or 'any'")
    if type(limit) is not int or not 1 <= limit <= MAX_RESULTS:
        raise ValueError(f"limit must be an integer from 1 to {MAX_RESULTS}")

    active = {
        name: _filter_value(getattr(filters, name), name)
        for name in (
            "title",
            "description",
            "vulnerability",
            "cwe",
            "owasp",
            "severity",
            "finding_id",
            "verification_status",
        )
    }
    if any(value is not None and type(value) is not str for value in active.values()):
        raise ValueError("search filters must contain strings or None")
    if query == "":
        query = None
    criteria_count = int(query is not None) + sum(value is not None for value in active.values())

    if isinstance(findings, (str, bytes, dict)):
        raise ValueError("findings must be an iterable of Finding or PipelineResult objects")
    try:
        iterator = iter(findings)
    except TypeError as exc:
        raise ValueError(
            "findings must be an iterable of Finding or PipelineResult objects"
        ) from exc

    records: list[_Record] = []
    total_chars = 0
    for value in iterator:
        if len(records) >= MAX_FINDINGS:
            raise ValueError("Search collection exceeds the supported limit")
        record = _snapshot(value)
        total_chars += (
            sum(map(len, record.text_fields))
            + sum(
                map(
                    len,
                    record.source_cwe
                    + record.knowledge_cwe
                    + record.conditional_cwe
                    + record.reference_cwe
                    + record.source_owasp
                    + record.knowledge_owasp,
                )
            )
        )
        if total_chars > MAX_TOTAL_INDEX_CHARS:
            raise ValueError("Search collection exceeds the supported data limit")
        records.append(record)

    records.sort(key=lambda record: record.sort_key)
    matches: list[SearchResult] = []
    total_matches = 0
    for record in records:
        checks: list[tuple[str, bool]] = []
        matched_fields: list[str] = []
        if query is not None:
            checks.append(("text", any(query in value for value in record.text_fields)))
        for name, requested in active.items():
            if requested is None:
                continue
            if name == "title":
                matched = requested in record.title
            elif name == "description":
                matched = requested in record.description
            elif name == "vulnerability":
                matched = requested in record.vulnerabilities
            elif name == "cwe":
                cwe_sources = (
                    ("source_report", record.source_cwe),
                    ("knowledge_base", record.knowledge_cwe),
                    ("conditional", record.conditional_cwe),
                    ("reference_only", record.reference_cwe),
                )
                matched_sources = tuple(
                    source_name
                    for source_name, values in cwe_sources
                    if requested in values
                )
                matched = bool(matched_sources)
                matched_fields.extend(
                    f"cwe.{source_name}" for source_name in matched_sources
                )
            elif name == "owasp":
                owasp_sources = (
                    ("source_report", record.source_owasp),
                    ("knowledge_base", record.knowledge_owasp),
                )
                matched_sources = tuple(
                    source_name
                    for source_name, values in owasp_sources
                    if requested in values
                )
                matched = bool(matched_sources)
                matched_fields.extend(
                    f"owasp.{source_name}" for source_name in matched_sources
                )
            elif name == "severity":
                matched = requested == record.severity
            elif name == "finding_id":
                matched = requested == record.finding_id
            else:
                matched = requested == record.verification_status
            checks.append((name, matched))

        accepted = criteria_count == 0 or (
            all(matched for _, matched in checks)
            if match == "all"
            else any(matched for _, matched in checks)
        )
        if not accepted:
            continue
        total_matches += 1
        if len(matches) < limit:
            matches.append(
                SearchResult(
                    finding=record.finding,
                    classification=record.classification,
                    matched_fields=tuple(
                        name for name, matched in checks if matched
                    ) + tuple(matched_fields),
                )
            )

    return SearchResponse(
        results=tuple(matches),
        total_matches=total_matches,
        truncated=total_matches > limit,
    )
