from agents import (
    AgentCapability,
    AgentFindingProposal,
    AgentRequest,
    AgentResponse,
    MockSecurityAgent,
)
from agents.protocol import MAX_AGENT_INPUT_BYTES
from agents.normalization import (
    NORMALIZATION_FORMAT,
    NORMALIZATION_VERSION,
    normalize_agent_payload,
)
from agents.adapters import AgentResultAdapter, normalize_agent_output
from core.evidence import EvidenceItem, SourceReference
from core.classification_engine import classify_finding
from core.correlation import correlate_findings
from core.export import export_intelligence
from core.search import SearchFilters, search_findings


def test_mock_agent_returns_deterministic_proposal():
    request = AgentRequest(
        request_id="request-001",
        capability=AgentCapability.ANALYZE_WRITEUP,
        writeup_id="test-writeup-001",
        input_text="Synthetic writeup text",
        declared_verification_status="author_reported",
    )

    first = MockSecurityAgent().analyze(request)
    second = MockSecurityAgent().analyze(request)

    assert first == second
    assert first.agent_id == "mock-security-agent"
    assert first.request_id == "request-001"
    assert first.capability == AgentCapability.ANALYZE_WRITEUP
    assert len(first.proposals) == 1
    assert first.proposals[0].evidence_references == (
        "test-writeup-001#technical-evidence",
    )
    assert "independently verified" in first.warnings[0]


def test_agent_contract_rejects_unknown_capability_shape():
    try:
        AgentRequest(
            request_id="request-002",
            capability="execute_arbitrary_command",
            writeup_id="test-writeup-002",
            input_text="Synthetic text",
        )
    except ValueError as error:
        assert "invalid" in str(error)
    else:
        raise AssertionError("invalid agent capability was accepted")


def test_agent_contract_rejects_oversized_input():
    try:
        AgentRequest(
            request_id="request-003",
            capability=AgentCapability.REVIEW_EVIDENCE,
            writeup_id="test-writeup-003",
            input_text="x" * (MAX_AGENT_INPUT_BYTES + 1),
        )
    except ValueError as error:
        assert "input limit" in str(error)
    else:
        raise AssertionError("oversized agent input was accepted")


def test_agent_contract_bounds_output_items():
    try:
        AgentFindingProposal(
            title="Synthetic",
            description="Synthetic",
            vulnerability_labels=("label-" + str(index) for index in range(51)),
        )
    except (TypeError, ValueError):
        pass
    else:
        raise AssertionError("non-tuple output labels were accepted")

    try:
        AgentFindingProposal(
            title="Synthetic",
            description="Synthetic",
            vulnerability_labels=tuple("label" for _ in range(51)),
        )
    except ValueError as error:
        assert "output limit" in str(error)
    else:
        raise AssertionError("over-limit output labels were accepted")


def test_agent_response_has_no_independent_verification_field():
    response = AgentResponse(
        agent_id="mock-security-agent",
        request_id="request-004",
        capability=AgentCapability.REVIEW_EVIDENCE,
        proposals=(
            AgentFindingProposal(
                title="Synthetic",
                description="Synthetic",
            ),
        ),
    )

    assert not hasattr(response, "independently_verified")


def make_evidence(finding_id="test-writeup-001"):
    source = SourceReference(
        document_id=finding_id,
        locator="body#Technical Evidence",
        document_sha256="a" * 64,
        external_url="https://example.com/report?token=secret",
    )
    return EvidenceItem.create(
        finding_id=finding_id,
        evidence_type="technical_evidence",
        content="Synthetic evidence only",
        source_reference=source,
    )


def agent_payload():
    return {
        "format": NORMALIZATION_FORMAT,
        "version": NORMALIZATION_VERSION,
        "agent": {"id": "synthetic-agent"},
        "request": {
            "id": "request-normalize-001",
            "writeup_id": "test-writeup-001",
            "declared_verification_status": "author_reported",
        },
        "findings": [
            {
                "title": "Synthetic BOLA finding",
                "description": "Synthetic description",
                "vulnerability_labels": ["BOLA"],
                "severity": "high",
                "confidence": "medium",
                "endpoints": [
                    {"method": "get", "path": "/api/users/{id}"}
                ],
                "evidence_references": [
                    "evi_placeholder",
                ],
                "metadata": {"provider_case_id": "case-001"},
            }
        ],
        "warnings": ["Synthetic warning"],
    }


def test_normalize_payload_is_deterministic_and_preserves_evidence():
    evidence = make_evidence()
    payload = agent_payload()
    payload["findings"][0]["evidence_references"] = [evidence.evidence_id]

    first = normalize_agent_payload(payload, evidence_items=(evidence,))
    second = normalize_agent_payload(payload, evidence_items=(evidence,))

    assert first == second
    assert len(first.findings) == 1
    finding = first.findings[0]
    assert finding.writeup_id == "test-writeup-001"
    assert finding.title == "Synthetic BOLA finding"
    assert finding.vulnerabilities == ["BOLA"]
    assert finding.endpoints[0].method == "GET"
    assert finding.evidence_items == [evidence]
    assert finding.verification_status == "author_reported"
    assert finding.independently_reproduced is False
    assert evidence.verify_integrity()
    assert first.source_agent_id == "synthetic-agent"
    assert "finding.metadata.provider_case_id" in first.quarantined_fields


def test_normalizer_does_not_attach_evidence_from_another_writeup():
    foreign_evidence = make_evidence("other-writeup-999")
    payload = agent_payload()
    payload["findings"][0]["evidence_references"] = [
        foreign_evidence.evidence_id
    ]

    result = normalize_agent_payload(
        payload,
        evidence_items=(foreign_evidence,),
    )

    assert result.findings[0].evidence_items == []
    assert (
        f"unresolved_evidence_reference:{foreign_evidence.evidence_id}"
        in result.quarantined_fields
    )


def test_normalize_payload_quarantines_unknown_fields_and_bad_references():
    payload = agent_payload()
    payload["unknown_top"] = {"raw": "not discarded silently"}
    payload["findings"][0]["provider_unknown"] = "marker"
    payload["findings"][0]["evidence_references"] = ["missing-reference"]

    result = normalize_agent_payload(payload)

    assert "unknown_top" in result.quarantined_fields
    assert "findings[0].provider_unknown" in result.quarantined_fields
    assert any(
        "unresolved_evidence_reference" in field
        for field in result.quarantined_fields
    )


def test_normalize_payload_rejects_malformed_and_oversized_inputs():
    malformed = [
        b"\xff",
        b'{"format":"bad"}',
        b'{"format":"ai-osf-agent-result","format":"duplicate"}',
    ]
    for payload in malformed:
        try:
            normalize_agent_payload(payload)
        except ValueError:
            pass
        else:
            raise AssertionError("malformed agent payload was accepted")

    deeply_nested = {"format": NORMALIZATION_FORMAT}
    for _ in range(40):
        deeply_nested = {"nested": deeply_nested}
    try:
        normalize_agent_payload(deeply_nested)
    except ValueError as error:
        assert "nesting" in str(error)
    else:
        raise AssertionError("deeply nested agent payload was accepted")

    try:
        normalize_agent_payload("x" * (1024 * 1024 + 1))
    except ValueError as error:
        assert "input limit" in str(error)
    else:
        raise AssertionError("oversized agent payload was accepted")


def test_normalized_finding_integrates_without_verification_escalation():
    evidence = make_evidence()
    payload = agent_payload()
    payload["findings"][0]["evidence_references"] = [evidence.evidence_id]
    result = normalize_agent_payload(payload, evidence_items=(evidence,))
    finding = result.findings[0]
    classification = classify_finding(
        finding,
        {"category": "api_security", "vulnerability": ["BOLA"]},
    )

    assert finding.verification_status == "author_reported"
    assert finding.independently_reproduced is False
    assert finding.evidence_items[0].verification_status == "unverified"
    assert classification.normalized_vulnerabilities == [
        "Broken Object Level Authorization"
    ]

    response = search_findings(
        [finding],
        query="BOLA",
        filters=SearchFilters(severity="high"),
    )
    assert response.total_matches == 1

    exported = export_intelligence(finding)
    assert "Synthetic evidence only" not in exported
    assert "secret" not in exported
    assert "verification_by_ai_osf" in exported


def test_normalizer_rejects_mapping_with_excessive_node_count():
    payload = agent_payload()
    payload["extra_data"] = ["item"] * 10_001

    try:
        normalize_agent_payload(payload)
    except ValueError as error:
        assert "complexity" in str(error)
    else:
        raise AssertionError("oversized mapping payload was accepted")


def test_normalizer_rejects_cyclic_and_non_string_key_payloads():
    cyclic = agent_payload()
    cyclic["cycle"] = cyclic
    try:
        normalize_agent_payload(cyclic)
    except ValueError as error:
        assert "nesting" in str(error)
    else:
        raise AssertionError("cyclic mapping payload was accepted")

    non_string_key = agent_payload()
    non_string_key["findings"][0][17] = "unsupported"
    try:
        normalize_agent_payload(non_string_key)
    except ValueError as error:
        assert "keys" in str(error)
    else:
        raise AssertionError("non-string payload key was accepted")


def test_normalizer_quarantines_invalid_severity_and_confidence():
    payload = agent_payload()
    payload["findings"][0]["severity"] = "nuclear"
    payload["findings"][0]["confidence"] = "certain"

    result = normalize_agent_payload(payload)

    assert result.findings[0].severity == "unknown"
    assert result.findings[0].confidence == "unknown"
    assert "findings[0].severity" in result.quarantined_fields
    assert "findings[0].confidence" in result.quarantined_fields


def test_normalizer_rejects_invalid_endpoint_and_unicode():
    invalid_endpoint = agent_payload()
    invalid_endpoint["findings"][0]["endpoints"] = [
        {"method": "TRACE", "path": "/api/test"}
    ]
    try:
        normalize_agent_payload(invalid_endpoint)
    except ValueError as error:
        assert "method" in str(error)
    else:
        raise AssertionError("unsupported endpoint method was accepted")

    invalid_paths = [
        "relative",
        "//evil.example/path",
        "/api/users?token=secret",
        "/api/users#fragment",
        "/api/users with spaces",
        "/api/users\nadmin",
    ]

    for path in invalid_paths:
        invalid_path = agent_payload()
        invalid_path["findings"][0]["endpoints"] = [
            {"method": "GET", "path": path}
        ]
        try:
            normalize_agent_payload(invalid_path)
        except ValueError as error:
            assert "path" in str(error).lower()
        else:
            raise AssertionError(
                f"invalid endpoint path was accepted: {path!r}"
            )

    surrogate = agent_payload()
    surrogate["findings"][0]["title"] = "\ud800"
    try:
        normalize_agent_payload(surrogate)
    except ValueError as error:
        assert "Unicode" in str(error)
    else:
        raise AssertionError("invalid Unicode text was accepted")


def test_structured_agent_adapter_normalizes_mock_output():
    request = AgentRequest(
        request_id="adapter-request-001",
        capability=AgentCapability.ANALYZE_WRITEUP,
        writeup_id="adapter-writeup-001",
        input_text="Synthetic adapter input",
        declared_verification_status="author_reported",
    )

    adapter = AgentResultAdapter(MockSecurityAgent())
    result = adapter.analyze(request)

    assert result.source_agent_id == "mock-security-agent"
    assert result.findings[0].writeup_id == "adapter-writeup-001"
    assert result.findings[0].verification_status == "author_reported"
    assert result.findings[0].independently_reproduced is False


def test_normalize_agent_output_supports_mapping_and_rejects_unknown():
    payload = agent_payload()
    result = normalize_agent_output(payload)

    assert result.source_agent_id == "synthetic-agent"
    assert len(result.findings) == 1

    try:
        normalize_agent_output(object())
    except ValueError as error:
        assert "unsupported" in str(error)
    else:
        raise AssertionError("unsupported agent output was accepted")


def test_normalizer_quarantines_unknown_declared_verification():
    payload = agent_payload()
    payload["request"]["declared_verification_status"] = "agent_claimed_verified"

    result = normalize_agent_payload(payload)

    assert result.findings[0].verification_status == "unknown"
    assert result.findings[0].independently_reproduced is False
    assert "request.declared_verification_status" in result.quarantined_fields


def test_adapter_rejects_writeup_identity_mismatch():
    class MismatchedAgent(MockSecurityAgent):
        def analyze(self, request):
            response = super().analyze(request)
            return AgentResponse(
                agent_id=response.agent_id,
                request_id=response.request_id,
                capability=response.capability,
                proposals=response.proposals,
                warnings=response.warnings,
                writeup_id="different-writeup",
                declared_verification_status=(
                    response.declared_verification_status
                ),
            )

    request = AgentRequest(
        request_id="adapter-request-002",
        capability=AgentCapability.ANALYZE_WRITEUP,
        writeup_id="adapter-writeup-002",
        input_text="Synthetic",
    )

    try:
        AgentResultAdapter(MismatchedAgent()).analyze(request)
    except ValueError as error:
        assert "writeup ID" in str(error)
    else:
        raise AssertionError("writeup identity mismatch was accepted")
