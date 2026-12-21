import builtins
from dataclasses import replace
import json
import socket
from datetime import datetime, timezone
from pathlib import Path

import pytest

from core.classification_engine import classify_finding
from core.evidence import EvidenceItem, EvidenceProvenance, SourceReference
from core.export import (
    EXPORT_FORMAT,
    EXPORT_VERSION,
    MAX_EXPORT_FINDINGS,
    MAX_EXPORT_CHARS,
    export_intelligence,
)
from core.pipeline import PipelineResult
from tools.finding_extractor import Endpoint, Finding
from tools.writeup_parser import WriteupDocument


def make_evidence(*, finding_id="writeup-1", content="token=super-secret-evidence"):
    source = SourceReference(
        document_id=finding_id,
        locator="body#Technical Evidence",
        document_sha256="a" * 64,
        external_url="https://user:password@example.test/report?token=source-secret",
    )
    provenance = EvidenceProvenance(
        origin="author_reported",
        observed_at=datetime(2026, 12, 1, 10, 30, tzinfo=timezone.utc),
        review_status="reviewed",
        verification_status="disputed",
    )
    return EvidenceItem.create(
        finding_id=finding_id,
        evidence_type="technical_evidence",
        content=content,
        source_reference=source,
        provenance=provenance,
    )


def make_finding(
    finding_id="writeup-1",
    *,
    title="BOLA: access to another account",
    impact="A user can retrieve another account record.",
    evidence_items=None,
    evidence="secret-evidence-raw-value",
    source_url="https://user:password@example.test/report?token=secret-url-token",
    verification_status="independently_reproduced",
    independently_reproduced=True,
):
    return Finding(
        writeup_id=finding_id,
        title=title,
        vulnerabilities=["BOLA", "IDOR"],
        endpoints=[Endpoint("GET", "/api/records/{id}")],
        severity="high",
        impact=impact,
        evidence=evidence,
        verification_status=verification_status,
        independently_reproduced=independently_reproduced,
        confidence="medium",
        source_url=source_url,
        evidence_items=list(evidence_items or []),
    )


def make_pipeline_result(finding=None):
    finding = finding or make_finding(evidence_items=[make_evidence()])
    classification = classify_finding(
        finding,
        {
            "category": "api_security",
            "owasp": ["API1:2023"],
            "cwe": ["CWE-639", "CWE-862"],
            "cve": [],
        },
    )
    return PipelineResult(
        document=WriteupDocument(Path("export-fixture.md"), {}, ""),
        finding=finding,
        classification=classification,
    )


def test_json_export_is_valid_versioned_and_omits_raw_sensitive_content():
    result = make_pipeline_result()

    rendered = export_intelligence(result)
    payload = json.loads(rendered)
    finding = payload["findings"][0]

    assert payload["export_format"] == EXPORT_FORMAT
    assert payload["export_version"] == EXPORT_VERSION
    assert finding["id"] == result.finding.writeup_id
    assert finding["impact"] == {"included": False, "text": None}
    assert finding["source_url_included"] is False
    assert finding["evidence_summaries"][0]["content_included"] is False
    assert "secret-evidence-raw-value" not in rendered
    assert "super-secret-evidence" not in rendered
    assert "secret-url-token" not in rendered
    assert "password@example.test" not in rendered
    assert result.finding.impact not in rendered


def test_json_preserves_declared_classification_evidence_and_verification_separately():
    result = make_pipeline_result()
    payload = json.loads(export_intelligence(result))["findings"][0]

    assert payload["verification"] == {
        "status_declared_by_writeup": "independently_reproduced",
        "independently_reproduced_declared_by_writeup": True,
        "verification_by_ai_osf": "not_performed",
    }
    assert payload["classification"]["source_report_declared"]["cwe"] == [
        "CWE-639",
        "CWE-862",
    ]
    assert payload["classification"]["knowledge_base"]["conditional_cwe"][0]["value"] == "CWE-639"
    evidence = payload["evidence_summaries"][0]
    assert evidence["provenance"]["explicitly_provided"] is True
    assert evidence["provenance"]["origin_declared"] == "author_reported"
    assert evidence["provenance"]["verification_status_recorded"] == "disputed"
    assert evidence["recorded_content_sha256"] == result.finding.evidence_items[0].content_sha256
    assert evidence["source"]["locator"] == "body#Technical Evidence"


def test_mapping_reference_query_and_fragment_are_removed():
    result = make_pipeline_result()
    mapping = result.classification.knowledge_base.conditional_cwe[0]
    result.classification.knowledge_base.conditional_cwe[0] = replace(
        mapping,
        references=("https://cwe.mitre.org/data/definitions/639.html?token=private#section",),
    )

    payload = json.loads(export_intelligence(result))
    references = payload["findings"][0]["classification"]["knowledge_base"][
        "conditional_cwe"
    ][0]["references"]

    assert references == ["https://cwe.mitre.org/data/definitions/639.html"]
    assert "token=private" not in export_intelligence(result)


def test_json_export_is_deterministic_for_same_and_reordered_inputs():
    first = make_pipeline_result(make_finding("z"))
    second = make_pipeline_result(make_finding("a"))

    rendered = export_intelligence([first, second])
    assert rendered == export_intelligence([first, second])
    assert rendered == export_intelligence([second, first])
    assert [item["id"] for item in json.loads(rendered)["findings"]] == ["a", "z"]


def test_individual_finding_and_empty_input_are_supported():
    finding_payload = json.loads(export_intelligence(make_finding()))["findings"]
    empty_payload = json.loads(export_intelligence([]))

    assert len(finding_payload) == 1
    assert finding_payload[0]["classification"] is None
    assert empty_payload["findings"] == []


def test_empty_markdown_export_is_deterministic():
    first = export_intelligence([], format="markdown")

    assert first == export_intelligence([], format="markdown")
    assert "Findings: 0" in first


def test_duplicate_findings_are_preserved():
    finding = make_finding()
    payload = json.loads(export_intelligence([finding, finding]))
    assert [item["id"] for item in payload["findings"]] == ["writeup-1", "writeup-1"]


def test_impact_requires_explicit_opt_in_and_is_serialized_safely():
    finding = make_finding(impact="line 1\n<script>alert(1)</script>")

    default_payload = json.loads(export_intelligence(finding))["findings"][0]
    opted_in = json.loads(
        export_intelligence(finding, include_impact=True)
    )["findings"][0]

    assert default_payload["impact"] == {"included": False, "text": None}
    assert opted_in["impact"] == {"included": True, "text": "line 1\n<script>alert(1)</script>"}


def test_markdown_export_escapes_untrusted_markdown_html_and_terminal_controls():
    finding = make_finding(
        "hostile\u001b[2J",
        title="# Heading [click](javascript:alert(1)) <script>\u001b[31m",
        impact="password=hunter2\n> injected heading",
        evidence_items=[make_evidence(finding_id="hostile\u001b[2J")],
    )

    rendered = export_intelligence(finding, format="markdown", include_impact=True)

    assert "<script>" not in rendered
    assert "[click](javascript" not in rendered
    assert "\x1b" not in rendered
    assert "\\u001b" in rendered
    assert "\\u000a" in rendered
    assert "hunter2" in rendered
    assert "Verification by AI-OSF: not performed" in rendered
    assert "Raw content and external URL omitted." in rendered


def test_markdown_export_handles_unicode_and_missing_fields():
    finding = make_finding(
        "unicode-id",
        title="Café — BOLA 🔐",
        impact="",
        evidence_items=[],
        verification_status="unknown",
        independently_reproduced=False,
    )

    rendered = export_intelligence(finding, format="markdown")

    assert "Café — BOLA 🔐" in rendered
    assert "Impact/description: omitted from export" in rendered
    assert "Evidence summaries" in rendered
    assert "No evidence metadata recorded." in rendered
    assert "Verification status (writeup-declared): unknown" in rendered


def test_explicit_impact_is_escaped_in_markdown():
    rendered = export_intelligence(
        make_finding(impact="<img src=x onerror=alert(1)>"),
        format="markdown",
        include_impact=True,
    )
    assert "<img" not in rendered
    assert "&lt;img" in rendered
    assert "onerror" in rendered


@pytest.mark.parametrize(
    "kwargs",
    [
        {"format": "yaml"},
        {"format": []},
        {"include_impact": 1},
    ],
)
def test_invalid_export_options_raise_controlled_errors(kwargs):
    with pytest.raises(ValueError):
        export_intelligence(make_finding(), **kwargs)


@pytest.mark.parametrize(
    "value",
    [None, "finding", 12, {"finding": "value"}],
)
def test_invalid_export_input_raises_controlled_error(value):
    with pytest.raises(ValueError, match="Export input"):
        export_intelligence(value)


def test_malformed_finding_fields_raise_sanitized_errors():
    finding = make_finding()
    finding.independently_reproduced = "yes-secret"

    with pytest.raises(ValueError, match="reproduction state is malformed") as error:
        export_intelligence(finding)
    assert "yes-secret" not in str(error.value)


def test_malformed_evidence_provenance_types_do_not_escape_type_errors():
    finding = make_finding(evidence_items=[make_evidence()])
    object.__setattr__(finding.evidence_items[0], "review_status", [])

    with pytest.raises(ValueError, match="review status is malformed"):
        export_intelligence(finding)


def test_malformed_evidence_reference_is_rejected_without_echoing_content():
    finding = make_finding(evidence_items=[make_evidence()])
    object.__setattr__(finding.evidence_items[0].source_reference, "document_id", "wrong")

    with pytest.raises(ValueError, match="does not belong to its finding") as error:
        export_intelligence(finding)
    assert "super-secret-evidence" not in str(error.value)


def test_large_valid_impact_is_bounded_and_can_be_explicitly_exported():
    finding = make_finding(impact="x" * 60_000)
    payload = json.loads(export_intelligence(finding, include_impact=True))

    assert len(payload["findings"][0]["impact"]["text"]) == 60_000


def test_export_input_count_is_bounded():
    findings = [make_finding(f"id-{index}") for index in range(MAX_EXPORT_FINDINGS + 1)]
    with pytest.raises(ValueError, match="finding count"):
        export_intelligence(findings)


def test_aggregate_export_size_is_bounded():
    findings = [
        make_finding(f"id-{index:04d}", title="x" * 5_000)
        for index in range(MAX_EXPORT_FINDINGS)
    ]
    with pytest.raises(ValueError, match="aggregate size"):
        export_intelligence(findings)


@pytest.mark.parametrize("format", ["json", "markdown"])
def test_rendered_export_size_is_bounded_after_escaping(format):
    findings = [
        make_finding(f"control-{index:04d}", title="\x00" * 4_096)
        for index in range(400)
    ]

    with pytest.raises(ValueError, match="output exceeds the supported size"):
        export_intelligence(findings, format=format)


def test_export_does_not_mutate_source_findings_or_classification():
    result = make_pipeline_result()
    finding = result.finding
    before = (
        finding.title,
        list(finding.vulnerabilities),
        list(finding.endpoints),
        finding.evidence_items[0].to_dict(),
        result.classification.source_report.cwe.copy(),
    )

    export_intelligence(result)

    assert (
        finding.title,
        finding.vulnerabilities,
        finding.endpoints,
        finding.evidence_items[0].to_dict(),
        result.classification.source_report.cwe,
    ) == before


def test_export_has_no_filesystem_or_network_side_effects(monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("export attempted external I/O")

    monkeypatch.setattr(builtins, "open", forbidden)
    monkeypatch.setattr(socket, "create_connection", forbidden)

    assert json.loads(export_intelligence(make_finding()))["findings"]
