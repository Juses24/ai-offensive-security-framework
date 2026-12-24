from agents import (
    AgentCapability,
    AgentFindingProposal,
    AgentRequest,
    AgentResponse,
    MockSecurityAgent,
)
from agents.protocol import MAX_AGENT_INPUT_BYTES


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
