"""Provider-independent agent integration contracts."""

from .mock import MockSecurityAgent
from .protocol import (
    Agent,
    AgentCapability,
    AgentFindingProposal,
    AgentRequest,
    AgentResponse,
)

__all__ = [
    "Agent",
    "AgentCapability",
    "AgentFindingProposal",
    "AgentRequest",
    "AgentResponse",
    "MockSecurityAgent",
]