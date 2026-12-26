"""Provider-independent agent integration contracts."""

from .mock import MockSecurityAgent
from .protocol import (
    Agent,
    AgentCapability,
    AgentFindingProposal,
    AgentRequest,
    AgentResponse,
)
from .normalization import (
    AgentNormalizationResult,
    NORMALIZATION_FORMAT,
    NORMALIZATION_VERSION,
    normalize_agent_payload,
    normalize_agent_response,
    parse_agent_payload,
)

__all__ = [
    "Agent",
    "AgentCapability",
    "AgentFindingProposal",
    "AgentRequest",
    "AgentResponse",
    "MockSecurityAgent",
    "AgentNormalizationResult",
    "NORMALIZATION_FORMAT",
    "NORMALIZATION_VERSION",
    "normalize_agent_payload",
    "normalize_agent_response",
    "parse_agent_payload",
]