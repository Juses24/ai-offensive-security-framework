import subprocess
import sys
from dataclasses import replace
from pathlib import Path

from agents.normalization import (
    NORMALIZATION_FORMAT,
    NORMALIZATION_VERSION,
    normalize_agent_payload,
)
from core.classification_engine import classify_finding
from core.correlation import correlate_findings
from core.export import export_intelligence
from core.pipeline import process_writeup
from core.search import search_findings


PROJECT_ROOT = Path(__file__).resolve().parents[1]
WRITEUP_PATH = (
    PROJECT_ROOT
    / "knowledge/writeups/hackerone/nextcloud-out-of-office-bola.md"
)


def test_agent_normalization_end_to_end_workflow():
    processed = process_writeup(WRITEUP_PATH)
    original = processed.finding
    evidence = tuple(original.evidence_items)
    payload = {
        "format": NORMALIZATION_FORMAT,
        "version": NORMALIZATION_VERSION,
        "agent": {"id": "synthetic-agent"},
        "request": {
            "id": "integration-request-001",
            "writeup_id": original.writeup_id,
            "declared_verification_status": "author_reported",
        },
        "findings": [
            {
                "title": original.title,
                "description": "Synthetic agent description",
                "vulnerability_labels": list(original.vulnerabilities),
                "severity": original.severity,
                "confidence": "medium",
                "endpoints": [
                    {"method": endpoint.method, "path": endpoint.path}
                    for endpoint in original.endpoints
                ],
                "evidence_references": [
                    item.evidence_id
                    for item in original.evidence_items
                ],
            }
        ],
        "warnings": ["Agent output is untrusted."],
    }

    first = normalize_agent_payload(payload, evidence_items=evidence)
    second = normalize_agent_payload(payload, evidence_items=evidence)

    assert first == second
    normalized = first.findings[0]
    assert normalized.writeup_id == original.writeup_id
    assert normalized.title == original.title
    assert normalized.evidence_items == list(evidence)
    assert normalized.verification_status == "author_reported"
    assert normalized.independently_reproduced is False
    assert normalized.evidence_items[0].verification_status == "unverified"

    classification = classify_finding(
        normalized,
        {"category": "api_security", "vulnerability": ["BOLA"]},
        case_evidence={"user_controlled_object_key"},
    )
    assert [item.value for item in classification.knowledge_base.cwe] == [
        "CWE-639"
    ]

    distinct_copy = replace(
        normalized,
        writeup_id="integration-comparison-002",
    )
    candidates = correlate_findings([normalized, distinct_copy])
    assert candidates
    assert all(candidate.strength in {"exact", "strong", "contextual"} for candidate in candidates)

    search = search_findings(
        [normalized],
        query="BOLA",
    )
    assert search.total_matches == 1

    exported = export_intelligence(normalized)
    assert "Synthetic agent description" not in exported
    assert "secret" not in exported
    assert "password" not in exported
    assert "verification_by_ai_osf" in exported
    assert "not_performed" in exported


def test_agent_normalization_rejects_malformed_external_payload():
    payload = {
        "format": NORMALIZATION_FORMAT,
        "version": NORMALIZATION_VERSION,
        "agent": {"id": "synthetic-agent"},
        "request": {
            "id": "integration-request-002",
            "writeup_id": "synthetic-writeup",
            "declared_verification_status": "independently_reproduced",
        },
        "findings": [
            {
                "title": "Synthetic",
                "description": "Synthetic",
                "vulnerability_labels": ["BOLA"],
                "evidence_references": ["missing-secret-token-reference"],
                "metadata": {"unexpected": "quarantined"},
            }
        ],
    }

    result = normalize_agent_payload(payload)
    finding = result.findings[0]

    assert finding.evidence_items == []
    assert finding.independently_reproduced is False
    assert finding.verification_status == "independently_reproduced"
    assert any(
        "unresolved_evidence_reference" in field
        for field in result.quarantined_fields
    )
    assert "finding.metadata.unexpected" in result.quarantined_fields


def test_agent_normalization_cli_paths_remain_available():
    validate = subprocess.run(
        [
            sys.executable,
            "-m",
            "tools.ai_osf",
            "validate",
            str(WRITEUP_PATH),
        ],
        capture_output=True,
        text=True,
        cwd=PROJECT_ROOT,
    )
    process = subprocess.run(
        [
            sys.executable,
            "-m",
            "tools.ai_osf",
            "process",
            str(WRITEUP_PATH),
        ],
        capture_output=True,
        text=True,
        cwd=PROJECT_ROOT,
    )

    assert validate.returncode == 0
    assert validate.stdout.strip() == "Valid writeup."
    assert process.returncode == 0
    assert "External source: omitted" in process.stdout
