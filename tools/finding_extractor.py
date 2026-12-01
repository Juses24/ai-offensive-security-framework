
#!/usr/bin/env python3

import re
from dataclasses import dataclass, field
from typing import Any

from core.evidence import EvidenceItem, EvidenceProvenance, SourceReference
from tools.writeup_parser import WriteupDocument


@dataclass
class Endpoint:
    method: str
    path: str


@dataclass
class Finding:
    writeup_id: str
    title: str
    vulnerabilities: list[str] = field(default_factory=list)
    endpoints: list[Endpoint] = field(default_factory=list)
    severity: str = "unknown"
    impact: str = ""
    evidence: str = ""
    verification_status: str = "unknown"
    independently_reproduced: bool = False
    confidence: str = "unknown"
    source_url: str | None = None
    evidence_items: list[EvidenceItem] = field(default_factory=list)


def extract_section(body: str, heading: str) -> str:
    """
    Extract a Markdown section by heading.

    Stops at the next heading of the same or higher level.
    """

    pattern = re.compile(
        rf"^#{{1,6}}\s+{re.escape(heading)}\s*$"
        rf"(.*?)(?=^#{{1,6}}\s+|\Z)",
        re.MULTILINE | re.DOTALL | re.IGNORECASE,
    )

    match = pattern.search(body)

    if not match:
        return ""

    return match.group(1).strip()


def extract_finding(document: WriteupDocument) -> Finding:
    """
    Extract structured vulnerability information
    from a parsed writeup.
    """

    metadata: dict[str, Any] = document.metadata

    classification = metadata.get("classification") or {}
    target = metadata.get("target") or {}
    severity = metadata.get("severity") or {}
    verification = metadata.get("verification") or {}
    source = metadata.get("source") or {}

    vulnerabilities = classification.get("vulnerability") or []

    if isinstance(vulnerabilities, str):
        vulnerabilities = [vulnerabilities]

    endpoints = []

    for item in target.get("affected_endpoints") or []:
        if not isinstance(item, dict):
            continue

        endpoints.append(
            Endpoint(
                method=str(item.get("method", "")).upper(),
                path=str(item.get("path", "")),
            )
        )

    independently_reproduced = verification.get(
        "independently_reproduced",
        False,
    )

    if not isinstance(independently_reproduced, bool):
        independently_reproduced = False

    writeup_id = str(metadata.get("id", ""))
    technical_evidence = extract_section(document.body, "Technical Evidence")
    provenance_data = metadata.get("evidence_provenance")
    provenance = None
    if isinstance(provenance_data, dict):
        provenance = EvidenceProvenance(
            origin=provenance_data["origin"],
            observed_at=provenance_data.get("observed_at"),
            review_status=provenance_data.get("review_status", "unreviewed"),
            verification_status=provenance_data.get(
                "verification_status", "unverified"
            ),
        )

    source_url = source.get("url")
    source_reference_url = (
        source_url if isinstance(source_url, str) and source_url.strip() else None
    )
    evidence_items = []
    if technical_evidence:
        source_reference = SourceReference(
            document_id=writeup_id,
            locator="body#Technical Evidence",
            document_sha256=document.source_sha256,
            external_url=source_reference_url,
        )
        evidence_items.append(
            EvidenceItem.create(
                finding_id=writeup_id,
                evidence_type="technical_evidence",
                content=technical_evidence,
                source_reference=source_reference,
                provenance=provenance,
            )
        )

    return Finding(
        writeup_id=writeup_id,
        title=str(metadata.get("title", "")),
        vulnerabilities=list(vulnerabilities),
        endpoints=endpoints,
        severity=str(severity.get("value", "unknown")),
        impact=extract_section(document.body, "Impact Analysis"),
        evidence=technical_evidence,
        verification_status=str(
            verification.get("status", "unknown")
        ),
        independently_reproduced=independently_reproduced,
        confidence=str(metadata.get("confidence", "unknown")),
        source_url=source.get("url"),
        evidence_items=evidence_items,
    )
