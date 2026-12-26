"""Deterministic mock agent for contract tests and local development."""

from .protocol import (
    AgentCapability,
    AgentFindingProposal,
    AgentRequest,
    AgentResponse,
)


class MockSecurityAgent:
    """Offline mock that never executes tools or makes network requests."""

    agent_id = "mock-security-agent"
    capabilities = frozenset(
        {
            AgentCapability.ANALYZE_WRITEUP,
            AgentCapability.REVIEW_EVIDENCE,
        }
    )

    def analyze(self, request: AgentRequest) -> AgentResponse:
        if not isinstance(request, AgentRequest):
            raise ValueError("mock agent request must be an AgentRequest")
        if request.capability not in self.capabilities:
            raise ValueError("mock agent does not support the requested capability")

        proposal = AgentFindingProposal(
            title="Mock finding proposal",
            description="Deterministic offline mock proposal",
            vulnerability_labels=("Mock/Vulnerability",),
            evidence_references=(
                f"{request.writeup_id}#technical-evidence",
            ),
        )
        return AgentResponse(
            agent_id=self.agent_id,
            request_id=request.request_id,
            capability=request.capability,
            proposals=(proposal,),
            warnings=("Mock output is not evidence or independently verified.",),
            writeup_id=request.writeup_id,
            declared_verification_status=(
                request.declared_verification_status
            ),
        )
