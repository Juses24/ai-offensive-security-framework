"""Minimal interoperability boundary for offline agent adapters."""

from __future__ import annotations

from typing import Mapping

from core.evidence import EvidenceItem
from agents.normalization import (
    AgentNormalizationResult,
    normalize_agent_payload,
    normalize_agent_response,
)
from agents.protocol import Agent, AgentRequest, AgentResponse


class AgentResultAdapter:
    """Bind a provider-independent Agent to AI-OSF normalization."""

    def __init__(self, agent: Agent):
        if not hasattr(agent, "agent_id") or not hasattr(agent, "analyze"):
            raise ValueError("agent adapter must provide agent_id and analyze")
        if not hasattr(agent, "capabilities"):
            raise ValueError("agent adapter must provide capabilities")
        self.agent = agent

    def analyze(
        self,
        request: AgentRequest,
        *,
        evidence_items: tuple[EvidenceItem, ...] | list[EvidenceItem] = (),
    ) -> AgentNormalizationResult:
        if type(request) is not AgentRequest:
            raise ValueError("agent request must be an AgentRequest")
        if request.capability not in self.agent.capabilities:
            raise ValueError("agent does not support the requested capability")

        response = self.agent.analyze(request)
        if type(response) is not AgentResponse:
            raise ValueError("agent returned a malformed response")
        if response.request_id != request.request_id:
            raise ValueError("agent response request ID does not match the request")
        if response.capability != request.capability:
            raise ValueError("agent response capability does not match the request")
        if response.agent_id != self.agent.agent_id:
            raise ValueError("agent response identity does not match its adapter")
        if response.writeup_id != request.writeup_id:
            raise ValueError("agent response writeup ID does not match the request")

        return normalize_agent_response(
            response,
            evidence_items=evidence_items,
        )


def normalize_agent_output(
    output: AgentResponse | Mapping[str, object] | str | bytes,
    *,
    evidence_items: tuple[EvidenceItem, ...] | list[EvidenceItem] = (),
) -> AgentNormalizationResult:
    """Normalize a provider-independent response or versioned mapping."""
    if type(output) is AgentResponse:
        return normalize_agent_response(output, evidence_items=evidence_items)
    if type(output) in (dict, str, bytes):
        return normalize_agent_payload(output, evidence_items=evidence_items)
    raise ValueError("unsupported agent output format")
