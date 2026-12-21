"""Deterministic, advisory correlation for extracted writeup findings.

Correlation uses only bounded titles, vulnerability labels, and endpoint
method/path values. Evidence prose, URLs, provenance, and verification claims
are intentionally excluded from comparisons and returned diagnostics.
"""

from __future__ import annotations

import hashlib
import json
import unicodedata
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Literal

from tools.finding_extractor import Endpoint, Finding


ALGORITHM_VERSION = "ai-osf-finding-correlation-v1"
MAX_FINDINGS = 2_000
MAX_PAIRS = 100_000
MAX_CANDIDATES = 20_000
MAX_TOTAL_NORMALIZED_CHARS = 8 * 1024 * 1024
MAX_TITLE_CHARS = 4_096
MAX_VULNERABILITIES = 64
MAX_LABEL_CHARS = 512
MAX_ENDPOINTS = 128
MAX_METHOD_CHARS = 32
MAX_PATH_CHARS = 2_048

MatchStrength = Literal["exact", "strong", "contextual"]
_STRENGTH_ORDER = {"exact": 0, "strong": 1, "contextual": 2}


@dataclass(frozen=True)
class CorrelationCandidate:
    """An explainable possible relationship; never a verified duplicate."""

    candidate_id: str
    algorithm_version: str
    left_finding_id: str
    right_finding_id: str
    left_fingerprint: str
    right_fingerprint: str
    strength: MatchStrength
    reason: str
    matched_fields: tuple[str, ...]
    limitations: tuple[str, ...]


@dataclass(frozen=True)
class _NormalizedFinding:
    finding_id: str
    title: str
    vulnerabilities: tuple[str, ...]
    endpoints: tuple[tuple[str, str], ...]
    fingerprint: str


def _bounded_text(value: object, *, field: str, maximum: int) -> str:
    if type(value) is not str:
        raise ValueError(f"Finding {field} must be a string")
    if len(value) > maximum:
        raise ValueError(f"Finding {field} exceeds the supported size")
    return unicodedata.normalize("NFC", value).strip()


def _is_cwe_identifier(value: str) -> bool:
    prefix, separator, identifier = value.partition("-")
    return (
        separator == "-"
        and prefix.casefold() == "cwe"
        and bool(identifier)
        and identifier.isascii()
        and identifier.isdigit()
    )


def _normalize_finding(finding: Finding) -> _NormalizedFinding:
    if type(finding) is not Finding:
        raise ValueError("findings must contain Finding objects")

    finding_id = _bounded_text(finding.writeup_id, field="identifier", maximum=512)
    if not finding_id:
        raise ValueError("Finding identifier cannot be empty")

    title = " ".join(
        _bounded_text(finding.title, field="title", maximum=MAX_TITLE_CHARS).split()
    ).casefold()
    if type(finding.vulnerabilities) is not list:
        raise ValueError("Finding vulnerabilities must be a list")
    if len(finding.vulnerabilities) > MAX_VULNERABILITIES:
        raise ValueError("Finding has too many vulnerability labels")
    vulnerabilities = tuple(sorted({
        " ".join(
            _bounded_text(
                value, field="vulnerability label", maximum=MAX_LABEL_CHARS
            ).split()
        ).casefold()
        for value in finding.vulnerabilities
    } - {""}))
    # A CWE identifier is a broad weakness taxonomy label, not evidence that
    # two reports describe the same vulnerability behavior or root cause.
    vulnerabilities = tuple(
        value for value in vulnerabilities if not _is_cwe_identifier(value)
    )

    if type(finding.endpoints) is not list:
        raise ValueError("Finding endpoints must be a list")
    if len(finding.endpoints) > MAX_ENDPOINTS:
        raise ValueError("Finding has too many endpoints")
    endpoints: set[tuple[str, str]] = set()
    for endpoint in finding.endpoints:
        if type(endpoint) is not Endpoint:
            raise ValueError("Finding endpoints must contain Endpoint objects")
        method = _bounded_text(
            endpoint.method, field="endpoint method", maximum=MAX_METHOD_CHARS
        ).upper()
        path = _bounded_text(
            endpoint.path, field="endpoint path", maximum=MAX_PATH_CHARS
        )
        if method or path:
            # HTTP path case and slash distinctions are preserved deliberately.
            endpoints.add((method, path))

    normalized_endpoints = tuple(sorted(endpoints))
    canonical = json.dumps(
        [ALGORITHM_VERSION, title, vulnerabilities, normalized_endpoints],
        ensure_ascii=True,
        separators=(",", ":"),
    ).encode("ascii")
    fingerprint = hashlib.sha256(canonical).hexdigest()
    return _NormalizedFinding(
        finding_id=finding_id,
        title=title.casefold(),
        vulnerabilities=vulnerabilities,
        endpoints=normalized_endpoints,
        fingerprint=fingerprint,
    )


def _candidate(
    left: _NormalizedFinding,
    right: _NormalizedFinding,
    *,
    strength: MatchStrength,
    reason: str,
    matched_fields: tuple[str, ...],
) -> CorrelationCandidate:
    if left.finding_id <= right.finding_id:
        first, second = left, right
    else:
        first, second = right, left
    identity = json.dumps(
        [ALGORITHM_VERSION, first.finding_id, second.finding_id],
        ensure_ascii=True,
        separators=(",", ":"),
    ).encode("ascii")
    return CorrelationCandidate(
        candidate_id=hashlib.sha256(identity).hexdigest(),
        algorithm_version=ALGORITHM_VERSION,
        left_finding_id=first.finding_id,
        right_finding_id=second.finding_id,
        left_fingerprint=first.fingerprint,
        right_fingerprint=second.fingerprint,
        strength=strength,
        reason=reason,
        matched_fields=matched_fields,
        limitations=(
            "Correlation is a deterministic heuristic, not proof of duplication.",
            "Root cause, affected technology, and evidence content are not compared.",
            "Human review is required before relating or deduplicating records.",
        ),
    )


def correlate_findings(findings: Iterable[Finding]) -> tuple[CorrelationCandidate, ...]:
    """Return bounded, stable candidates for pairs of extracted findings.

    The operation is offline and side-effect free. It compares normalized
    title, vulnerability labels, and endpoint method/path only. Exact means
    equality on these structured fields (with at least one identifying field);
    strong means the vulnerability set and non-empty endpoint set match while
    titles differ; contextual means there is an exact shared vulnerability and
    endpoint or title context but structured fields conflict. Other pairs are
    omitted. No score, classification, or verification state is inferred.
    """
    if isinstance(findings, (str, bytes, dict)):
        raise ValueError("findings must be an iterable of Finding objects")
    try:
        iterator = iter(findings)
    except TypeError as exc:
        raise ValueError("findings must be an iterable of Finding objects") from exc

    normalized: list[_NormalizedFinding] = []
    ids: set[str] = set()
    total_normalized_chars = 0
    for finding in iterator:
        if len(normalized) >= MAX_FINDINGS:
            raise ValueError("Finding collection exceeds the supported limit")
        item = _normalize_finding(finding)
        total_normalized_chars += (
            len(item.title)
            + sum(map(len, item.vulnerabilities))
            + sum(len(method) + len(path) for method, path in item.endpoints)
        )
        if total_normalized_chars > MAX_TOTAL_NORMALIZED_CHARS:
            raise ValueError("Finding collection exceeds the supported data limit")
        if item.finding_id in ids:
            raise ValueError("Finding identifiers must be unique")
        ids.add(item.finding_id)
        normalized.append(item)

    normalized.sort(key=lambda item: item.finding_id)

    # Candidate pairs are generated only when at least one exact normalized
    # feature is shared. Pair expansion has a strict cap to bound adversarial
    # common-label inputs without allocating a quadratic matrix.
    indexes: dict[tuple[str, object], list[int]] = {}
    for index, item in enumerate(normalized):
        features: set[tuple[str, object]] = set()
        if item.title:
            features.add(("title", item.title))
        features.update(("vulnerability", value) for value in item.vulnerabilities)
        features.update(("endpoint", value) for value in item.endpoints)
        for feature in features:
            indexes.setdefault(feature, []).append(index)

    pairs: set[tuple[int, int]] = set()
    for bucket in indexes.values():
        for offset, left_index in enumerate(bucket):
            for bucket_position in range(offset + 1, len(bucket)):
                right_index = bucket[bucket_position]
                pair = (left_index, right_index)
                if pair in pairs:
                    continue
                if len(pairs) >= MAX_PAIRS:
                    raise ValueError("Finding comparison exceeds the supported limit")
                pairs.add(pair)

    candidates: list[CorrelationCandidate] = []
    for left_index, right_index in sorted(pairs):
        left, right = normalized[left_index], normalized[right_index]
        same_title = bool(left.title) and left.title == right.title
        same_vulnerabilities = bool(left.vulnerabilities) and (
            left.vulnerabilities == right.vulnerabilities
        )
        shared_vulnerabilities = set(left.vulnerabilities) & set(right.vulnerabilities)
        shared_endpoints = set(left.endpoints) & set(right.endpoints)
        same_endpoints = bool(left.endpoints) and left.endpoints == right.endpoints
        left_endpoint_context_complete = bool(left.endpoints) and all(
            method and path for method, path in left.endpoints
        )
        right_endpoint_context_complete = bool(right.endpoints) and all(
            method and path for method, path in right.endpoints
        )
        endpoint_context_comparable = (
            left_endpoint_context_complete and right_endpoint_context_complete
        )

        if (
            same_title
            and same_vulnerabilities
            and same_endpoints
            and endpoint_context_comparable
        ):
            strength: MatchStrength = "exact"
            reason = "same_title_vulnerabilities_and_endpoint_context"
            fields = ("title", "vulnerabilities", "endpoints")
        elif (
            same_vulnerabilities
            and same_endpoints
            and endpoint_context_comparable
            and left.title
            and right.title
        ):
            strength = "strong"
            reason = "same_vulnerabilities_and_endpoint_context_different_title"
            fields = ("vulnerabilities", "endpoints")
        elif (
            same_title
            and same_vulnerabilities
            and endpoint_context_comparable
        ):
            strength = "contextual"
            reason = "same_title_and_vulnerability_with_endpoint_difference"
            fields = ("title", "vulnerabilities")
        elif (
            shared_vulnerabilities
            and shared_endpoints
            and endpoint_context_comparable
        ):
            strength = "contextual"
            reason = "shared_vulnerability_and_endpoint_context"
            fields = ("vulnerabilities", "endpoints")
        elif same_title and shared_vulnerabilities:
            strength = "contextual"
            if not left.endpoints and not right.endpoints:
                reason = "same_title_and_vulnerability_endpoint_context_unavailable"
            else:
                reason = "same_title_and_vulnerability_endpoint_context_incomplete"
            fields = ("title", "vulnerabilities")
        else:
            continue

        candidates.append(
            _candidate(
                left,
                right,
                strength=strength,
                reason=reason,
                matched_fields=fields,
            )
        )
        if len(candidates) > MAX_CANDIDATES:
            raise ValueError("Correlation output exceeds the supported limit")

    candidates.sort(
        key=lambda item: (
            _STRENGTH_ORDER[item.strength],
            item.left_finding_id,
            item.right_finding_id,
            item.reason,
        )
    )
    return tuple(candidates)
