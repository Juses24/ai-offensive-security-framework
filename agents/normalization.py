"""Deterministic normalization for structured external agent results."""

from __future__ import annotations

import json
import unicodedata
from dataclasses import dataclass
from typing import Mapping

from core.evidence import EvidenceItem
from tools.finding_extractor import Endpoint, Finding
from agents.protocol import (
    AgentFindingProposal,
    AgentResponse,
    AGENT_DECLARED_VERIFICATION_STATUSES,
    MAX_AGENT_INPUT_BYTES,
    MAX_AGENT_OUTPUT_ITEMS,
    MAX_AGENT_TEXT_CHARS,
)


NORMALIZATION_FORMAT = "ai-osf-agent-result"
NORMALIZATION_VERSION = "1.0"
MAX_NORMALIZATION_FINDINGS = 50
MAX_NORMALIZATION_LABELS = 128
MAX_NORMALIZATION_ENDPOINTS = 128
MAX_NORMALIZATION_EVIDENCE_REFERENCES = 128
MAX_NORMALIZATION_METADATA_VALUES = 128
MAX_NORMALIZATION_METADATA_CHARS = 16 * 1024
ALLOWED_AGENT_SEVERITIES = frozenset(
    {"critical", "high", "medium", "low", "unknown"}
)
ALLOWED_AGENT_CONFIDENCE = frozenset(
    {"low", "medium", "high", "unknown"}
)
ALLOWED_AGENT_HTTP_METHODS = frozenset(
    {"GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"}
)


@dataclass(frozen=True)
class AgentNormalizationResult:
    """Normalized findings plus explicit unsupported or quarantined input."""

    findings: tuple[Finding, ...]
    quarantined_fields: tuple[str, ...] = ()
    warnings: tuple[str, ...] = ()
    source_agent_id: str | None = None


def _text(value: object, name: str, maximum: int = MAX_AGENT_TEXT_CHARS) -> str:
    if type(value) is not str:
        raise ValueError(f"agent {name} must be a string")
    if not value.strip():
        raise ValueError(f"agent {name} cannot be empty")
    if len(value) > maximum:
        raise ValueError(f"agent {name} exceeds the supported size")
    normalized = unicodedata.normalize("NFC", value)
    try:
        normalized.encode("utf-8")
    except UnicodeEncodeError as error:
        raise ValueError(f"agent {name} contains invalid Unicode") from error
    return normalized


def _optional_text(
    value: object,
    name: str,
    maximum: int = MAX_AGENT_TEXT_CHARS,
) -> str | None:
    if value is None:
        return None
    return _text(value, name, maximum)


def _exact_mapping(value: object, name: str) -> Mapping[str, object]:
    if type(value) is not dict:
        raise ValueError(f"agent {name} must be a mapping")
    if len(value) > 128:
        raise ValueError(f"agent {name} exceeds the supported size")
    if any(type(key) is not str for key in value):
        raise ValueError(f"agent {name} keys must be strings")
    if any(len(key) > 128 for key in value):
        raise ValueError(f"agent {name} key exceeds the supported size")
    return value


def _string_tuple(
    value: object,
    name: str,
    *,
    maximum_items: int,
    maximum_chars: int = MAX_AGENT_TEXT_CHARS,
) -> tuple[str, ...]:
    if type(value) is not list:
        raise ValueError(f"agent {name} must be a list")
    if len(value) > maximum_items:
        raise ValueError(f"agent {name} exceeds the supported size")
    result = []
    for item in value:
        if type(item) is not str:
            raise ValueError(f"agent {name} contains a non-string value")
        if not item.strip():
            raise ValueError(f"agent {name} contains an empty value")
        if len(item) > maximum_chars:
            raise ValueError(f"agent {name} contains an over-limit value")
        normalized = unicodedata.normalize("NFC", item)
        try:
            normalized.encode("utf-8")
        except UnicodeEncodeError as error:
            raise ValueError(f"agent {name} contains invalid Unicode") from error
        result.append(normalized)
    return tuple(result)


def _json_depth(value: object, maximum: int = 32) -> int:
    deepest = 0
    stack = [(value, 0)]
    seen_containers: set[int] = set()
    while stack:
        current, depth = stack.pop()
        deepest = max(deepest, depth)
        if deepest > maximum:
            return deepest
        if type(current) is dict:
            if id(current) in seen_containers:
                return maximum + 1
            seen_containers.add(id(current))
            stack.extend((child, depth + 1) for child in current.values())
        elif type(current) is list:
            if id(current) in seen_containers:
                return maximum + 1
            seen_containers.add(id(current))
            stack.extend((child, depth + 1) for child in current)
    return deepest



def _validate_mapping_bounds(
    value: object,
    *,
    maximum_nodes: int = 10_000,
    maximum_text_chars: int = MAX_AGENT_INPUT_BYTES,
) -> None:
    """Bound total nodes and text in mappings before normalization."""
    stack = [value]
    seen_containers: set[int] = set()
    node_count = 0
    text_chars = 0

    while stack:
        current = stack.pop()
        node_count += 1
        if node_count > maximum_nodes:
            raise ValueError("agent payload exceeds the complexity limit")

        if type(current) is dict:
            if id(current) in seen_containers:
                raise ValueError("agent payload contains cyclic containers")
            seen_containers.add(id(current))
            node_count += len(current)
            if node_count > maximum_nodes:
                raise ValueError("agent payload exceeds the complexity limit")
            for key, child in current.items():
                if type(key) is not str:
                    raise ValueError("agent payload keys must be strings")
                text_chars += len(key)
                stack.append(child)
        elif type(current) is list:
            if id(current) in seen_containers:
                raise ValueError("agent payload contains cyclic containers")
            seen_containers.add(id(current))
            if node_count + len(current) > maximum_nodes:
                raise ValueError("agent payload exceeds the complexity limit")
            stack.extend(current)
        elif type(current) is str:
            text_chars += len(current)

        if text_chars > maximum_text_chars:
            raise ValueError("agent payload exceeds the text size limit")

def _reject_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("agent JSON contains duplicate keys")
        result[key] = value
    return result


def parse_agent_payload(payload: object) -> Mapping[str, object]:
    """Parse bounded JSON or mapping input and return a checked mapping."""
    if isinstance(payload, bytes):
        if len(payload) > MAX_AGENT_INPUT_BYTES:
            raise ValueError("agent payload exceeds the input limit")
        try:
            text = payload.decode("utf-8")
        except UnicodeDecodeError as error:
            raise ValueError("agent payload is not valid UTF-8") from error
    elif type(payload) is str:
        if len(payload.encode("utf-8")) > MAX_AGENT_INPUT_BYTES:
            raise ValueError("agent payload exceeds the input limit")
        text = payload
    elif type(payload) is dict:
        mapping = _exact_mapping(payload, "payload")
        if _json_depth(mapping) > 32:
            raise ValueError("agent payload exceeds the nesting limit")
        _validate_mapping_bounds(mapping)
        return mapping
    else:
        raise ValueError("agent payload must be JSON bytes, text, or a mapping")

    try:
        parsed = json.loads(
            text,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=lambda value: (_ for _ in ()).throw(
                ValueError("agent JSON contains an unsupported numeric value")
            ),
        )
    except (json.JSONDecodeError, RecursionError) as error:
        raise ValueError("agent payload is malformed JSON") from error
    if _json_depth(parsed) > 32:
        raise ValueError("agent payload exceeds the nesting limit")
    mapping = _exact_mapping(parsed, "payload")
    _validate_mapping_bounds(mapping)
    return mapping


def _evidence_reference(value: EvidenceItem) -> tuple[str, ...]:
    source = value.source_reference
    return (
        value.evidence_id,
        f"{source.document_id}#{source.locator}",
        source.locator,
    )


def _match_evidence(
    references: tuple[str, ...],
    evidence_items: tuple[EvidenceItem, ...],
    writeup_id: str,
) -> tuple[tuple[EvidenceItem, ...], tuple[str, ...]]:
    if not evidence_items:
        return (), tuple(
            f"unresolved_evidence_reference:{reference}"
            for reference in references
        )

    matched: dict[str, EvidenceItem] = {}
    unresolved = []
    available = {
        reference: item
        for item in evidence_items
        if item.source_reference.document_id == writeup_id
        for reference in _evidence_reference(item)
    }
    for reference in references:
        item = available.get(reference)
        if item is None:
            unresolved.append(f"unresolved_evidence_reference:{reference}")
            continue
        matched[item.evidence_id] = item
    return tuple(
        matched[key] for key in sorted(matched)
    ), tuple(unresolved)


def _normalize_metadata(
    metadata: object,
) -> tuple[tuple[str, ...], tuple[str, ...]]:
    if metadata is None:
        return (), ()
    if type(metadata) is not dict:
        raise ValueError("agent finding metadata must be a mapping")
    if len(metadata) > MAX_NORMALIZATION_METADATA_VALUES:
        raise ValueError("agent finding metadata exceeds the supported size")

    quarantined = []
    fields = []
    for key, value in metadata.items():
        if type(key) is not str:
            raise ValueError("agent finding metadata keys must be strings")
        if len(key) > 128:
            raise ValueError("agent finding metadata key is over-limit")
        try:
            key.encode("utf-8")
        except UnicodeEncodeError as error:
            raise ValueError("agent finding metadata key contains invalid Unicode") from error
        fields.append(f"finding.metadata.{key}")
        try:
            serialized = json.dumps(
                value,
                ensure_ascii=False,
                sort_keys=True,
                separators=(",", ":"),
            )
            serialized.encode("utf-8")
        except (TypeError, ValueError, UnicodeEncodeError):
            quarantined.append(f"finding.metadata.{key}")
            continue
        if len(serialized.encode("utf-8")) > MAX_NORMALIZATION_METADATA_CHARS:
            quarantined.append(f"finding.metadata.{key}")
            continue
        quarantined.append(f"finding.metadata.{key}")
    return tuple(sorted(fields)), tuple(sorted(set(quarantined)))


def normalize_agent_payload(
    payload: object,
    *,
    evidence_items: tuple[EvidenceItem, ...] | list[EvidenceItem] = (),
) -> AgentNormalizationResult:
    """Normalize a supported external payload into existing Finding models."""
    parsed = parse_agent_payload(payload)
    if parsed.get("format") != NORMALIZATION_FORMAT:
        raise ValueError("unsupported agent result format")
    if parsed.get("version") != NORMALIZATION_VERSION:
        raise ValueError("unsupported agent result version")

    quarantined = []
    top_level = set(parsed)
    supported_top = {
        "format",
        "version",
        "agent",
        "request",
        "findings",
        "warnings",
    }
    quarantined.extend(sorted(top_level - supported_top))

    agent = _exact_mapping(parsed.get("agent"), "agent")
    quarantined.extend(
        f"agent.{field}"
        for field in sorted(set(agent) - {"id"})
    )
    source_agent_id = _optional_text(
        agent.get("id"),
        "agent identifier",
        128,
    )

    request = _exact_mapping(parsed.get("request"), "request")
    supported_request = {
        "id",
        "writeup_id",
        "declared_verification_status",
    }
    quarantined.extend(
        f"request.{field}"
        for field in sorted(set(request) - supported_request)
    )
    request_id = _text(request.get("id"), "request identifier", 128)
    writeup_id = _text(request.get("writeup_id"), "writeup identifier", 512)
    declared_verification = _optional_text(
        request.get("declared_verification_status"),
        "declared verification status",
        128,
    )
    if (
        declared_verification is not None
        and declared_verification
        not in AGENT_DECLARED_VERIFICATION_STATUSES
    ):
        quarantined.append("request.declared_verification_status")
        declared_verification = "unknown"

    if type(evidence_items) not in (tuple, list):
        raise ValueError("agent evidence items must be a tuple or list")
    if len(evidence_items) > 128:
        raise ValueError("agent evidence items exceed the supported size")
    evidence_tuple = tuple(evidence_items)
    for item in evidence_tuple:
        if type(item) is not EvidenceItem:
            raise ValueError("agent evidence item is malformed")
        if not item.verify_integrity():
            raise ValueError("agent evidence item integrity check failed")

    findings_value = parsed.get("findings")
    if type(findings_value) is not list:
        raise ValueError("agent findings must be a list")
    if len(findings_value) > MAX_NORMALIZATION_FINDINGS:
        raise ValueError("agent findings exceed the supported size")

    findings = []
    for index, finding_value in enumerate(findings_value):
        finding_name = f"findings[{index}]"
        finding_map = _exact_mapping(finding_value, finding_name)
        supported_finding = {
            "title",
            "description",
            "vulnerability_labels",
            "severity",
            "confidence",
            "impact",
            "endpoints",
            "evidence_references",
            "metadata",
        }
        quarantined.extend(
            f"{finding_name}.{field}"
            for field in sorted(set(finding_map) - supported_finding)
        )

        title = _text(finding_map.get("title"), "finding title")
        description = _optional_text(
            finding_map.get("description"),
            "finding description",
        )
        impact = _optional_text(
            finding_map.get("impact"),
            "finding impact",
        )
        if impact is None:
            impact = description or ""
        severity_value = _optional_text(
            finding_map.get("severity"),
            "finding severity",
            128,
        )
        severity = severity_value.casefold() if severity_value is not None else "unknown"
        if severity not in ALLOWED_AGENT_SEVERITIES:
            quarantined.append(f"{finding_name}.severity")
            severity = "unknown"
        confidence_value = _optional_text(
            finding_map.get("confidence"),
            "finding confidence",
            128,
        )
        confidence = confidence_value.casefold() if confidence_value is not None else "unknown"
        if confidence not in ALLOWED_AGENT_CONFIDENCE:
            quarantined.append(f"{finding_name}.confidence")
            confidence = "unknown"

        vulnerabilities = finding_map.get("vulnerability_labels")
        if vulnerabilities is None:
            vulnerabilities = []
        normalized_labels = _string_tuple(
            vulnerabilities,
            "finding vulnerability_labels",
            maximum_items=MAX_NORMALIZATION_LABELS,
            maximum_chars=MAX_AGENT_TEXT_CHARS,
        )

        endpoint_values = finding_map.get("endpoints", [])
        if type(endpoint_values) is not list:
            raise ValueError("agent finding endpoints must be a list")
        if len(endpoint_values) > MAX_NORMALIZATION_ENDPOINTS:
            raise ValueError("agent finding endpoints exceed the supported size")
        endpoints = []
        for endpoint_index, endpoint_value in enumerate(endpoint_values):
            endpoint_name = f"{finding_name}.endpoints[{endpoint_index}]"
            endpoint_map = _exact_mapping(endpoint_value, endpoint_name)
            quarantined.extend(
                f"{endpoint_name}.{field}"
                for field in sorted(set(endpoint_map) - {"method", "path"})
            )
            method = _text(endpoint_map.get("method"), "endpoint method", 32)
            method = method.upper()
            if method not in ALLOWED_AGENT_HTTP_METHODS:
                raise ValueError("agent finding endpoint method is unsupported")
            path = _text(endpoint_map.get("path"), "endpoint path", 2048)
            if (
                not path.startswith("/")
                or path.startswith("//")
                or "?" in path
                or "#" in path
                or any(ord(char) <= 32 or ord(char) == 127 for char in path)
            ):
                raise ValueError("agent finding endpoint path is invalid")
            endpoints.append(Endpoint(method=method, path=path))

        references_value = finding_map.get("evidence_references", [])
        references = _string_tuple(
            references_value,
            "finding evidence_references",
            maximum_items=MAX_NORMALIZATION_EVIDENCE_REFERENCES,
            maximum_chars=1024,
        )
        matched_evidence, unresolved = _match_evidence(
            references,
            evidence_tuple,
            writeup_id,
        )
        quarantined.extend(unresolved)

        metadata_fields, metadata_quarantine = _normalize_metadata(
            finding_map.get("metadata")
        )
        quarantined.extend(metadata_fields)
        quarantined.extend(metadata_quarantine)

        finding = Finding(
            writeup_id=writeup_id,
            title=title,
            vulnerabilities=list(normalized_labels),
            endpoints=endpoints,
            severity=severity,
            impact=impact,
            evidence="",
            verification_status=declared_verification or "unknown",
            independently_reproduced=False,
            confidence=confidence,
            source_url=None,
            evidence_items=list(matched_evidence),
        )
        findings.append(finding)

    warnings_value = parsed.get("warnings", [])
    warnings = _string_tuple(
        warnings_value,
        "warnings",
        maximum_items=MAX_AGENT_OUTPUT_ITEMS,
    )

    return AgentNormalizationResult(
        findings=tuple(findings),
        quarantined_fields=tuple(sorted(set(quarantined))),
        warnings=warnings,
        source_agent_id=source_agent_id,
    )


def normalize_agent_response(
    response: AgentResponse,
    *,
    evidence_items: tuple[EvidenceItem, ...] | list[EvidenceItem] = (),
) -> AgentNormalizationResult:
    """Adapt a provider-independent AgentResponse to the normalization payload."""
    if type(response) is not AgentResponse:
        raise ValueError("agent response must be an AgentResponse")
    findings = []
    for proposal in response.proposals:
        if type(proposal) is not AgentFindingProposal:
            raise ValueError("agent proposal is malformed")
        findings.append(
            {
                "title": proposal.title,
                "description": proposal.description,
                "vulnerability_labels": list(proposal.vulnerability_labels),
                "evidence_references": list(proposal.evidence_references),
            }
        )
    payload = {
        "format": NORMALIZATION_FORMAT,
        "version": NORMALIZATION_VERSION,
        "agent": {"id": response.agent_id},
        "request": {
            "id": response.request_id,
            "writeup_id": response.writeup_id,
            "declared_verification_status": (
                response.declared_verification_status
            ),
        },
        "findings": findings,
        "warnings": list(response.warnings),
    }
    return normalize_agent_payload(payload, evidence_items=evidence_items)
