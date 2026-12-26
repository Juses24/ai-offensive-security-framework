"""Provider-independent contracts for future AI-OSF agent integrations."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Protocol


MAX_AGENT_INPUT_BYTES = 1024 * 1024
MAX_AGENT_OUTPUT_ITEMS = 50
MAX_AGENT_TEXT_CHARS = 16 * 1024
MAX_AGENT_REFERENCE_CHARS = 1024
AGENT_DECLARED_VERIFICATION_STATUSES = frozenset(
    {"author_reported", "analyzed", "independently_reproduced", "unknown"}
)


class AgentCapability(str, Enum):
    """Capabilities a provider implementation may advertise."""

    ANALYZE_WRITEUP = "analyze_writeup"
    REVIEW_EVIDENCE = "review_evidence"


@dataclass(frozen=True)
class AgentRequest:
    """Bounded input supplied to an agent without provider-specific fields."""

    request_id: str
    capability: AgentCapability
    writeup_id: str
    input_text: str
    declared_verification_status: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.request_id, str) or not self.request_id.strip():
            raise ValueError("agent request ID cannot be empty")
        if len(self.request_id) > 128:
            raise ValueError("agent request ID is too long")
        if not isinstance(self.capability, AgentCapability):
            raise ValueError("agent capability is invalid")
        if not isinstance(self.writeup_id, str) or not self.writeup_id.strip():
            raise ValueError("agent writeup ID cannot be empty")
        if len(self.writeup_id) > 128:
            raise ValueError("agent writeup ID is too long")
        if not isinstance(self.input_text, str):
            raise ValueError("agent input text must be a string")
        try:
            input_size = len(self.input_text.encode("utf-8"))
        except UnicodeEncodeError as error:
            raise ValueError("agent input text contains invalid Unicode") from error
        if input_size > MAX_AGENT_INPUT_BYTES:
            raise ValueError("agent input text exceeds the input limit")
        if self.declared_verification_status is not None and (
            not isinstance(self.declared_verification_status, str)
            or len(self.declared_verification_status) > 128
        ):
            raise ValueError("declared verification status is invalid")
        if (
            self.declared_verification_status is not None
            and self.declared_verification_status
            not in AGENT_DECLARED_VERIFICATION_STATUSES
        ):
            raise ValueError("declared verification status is unsupported")


@dataclass(frozen=True)
class AgentFindingProposal:
    """An agent-generated proposal, not an AI-OSF finding or verification result."""

    title: str
    description: str
    vulnerability_labels: tuple[str, ...] = ()
    evidence_references: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not isinstance(self.title, str) or not self.title.strip():
            raise ValueError("agent proposal title cannot be empty")
        if len(self.title) > MAX_AGENT_TEXT_CHARS:
            raise ValueError("agent proposal title is too long")
        if not isinstance(self.description, str):
            raise ValueError("agent proposal description must be a string")
        if len(self.description) > MAX_AGENT_TEXT_CHARS:
            raise ValueError("agent proposal description is too long")
        if not isinstance(self.vulnerability_labels, tuple):
            raise ValueError("agent vulnerability labels must be a tuple")
        if len(self.vulnerability_labels) > MAX_AGENT_OUTPUT_ITEMS:
            raise ValueError("agent vulnerability labels exceed the output limit")
        for label in self.vulnerability_labels:
            if not isinstance(label, str) or not label.strip():
                raise ValueError("agent vulnerability label is invalid")
            if len(label) > MAX_AGENT_TEXT_CHARS:
                raise ValueError("agent vulnerability label is too long")
        if not isinstance(self.evidence_references, tuple):
            raise ValueError("agent evidence references must be a tuple")
        if len(self.evidence_references) > MAX_AGENT_OUTPUT_ITEMS:
            raise ValueError("agent evidence references exceed the output limit")
        for reference in self.evidence_references:
            if not isinstance(reference, str) or not reference.strip():
                raise ValueError("agent evidence reference is invalid")
            if len(reference) > MAX_AGENT_REFERENCE_CHARS:
                raise ValueError("agent evidence reference is too long")


@dataclass(frozen=True)
class AgentResponse:
    """Bounded provider-independent output; proposals require AI-OSF normalization."""

    agent_id: str
    request_id: str
    capability: AgentCapability
    proposals: tuple[AgentFindingProposal, ...] = ()
    warnings: tuple[str, ...] = ()
    writeup_id: str = "agent-response"
    declared_verification_status: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.agent_id, str) or not self.agent_id.strip():
            raise ValueError("agent ID cannot be empty")
        if len(self.agent_id) > 128:
            raise ValueError("agent ID is too long")
        if not isinstance(self.request_id, str) or not self.request_id.strip():
            raise ValueError("agent response request ID cannot be empty")
        if len(self.request_id) > 128:
            raise ValueError("agent response request ID is too long")
        if not isinstance(self.capability, AgentCapability):
            raise ValueError("agent response capability is invalid")
        if not isinstance(self.proposals, tuple):
            raise ValueError("agent proposals must be a tuple")
        if len(self.proposals) > MAX_AGENT_OUTPUT_ITEMS:
            raise ValueError("agent proposals exceed the output limit")
        if not isinstance(self.warnings, tuple):
            raise ValueError("agent warnings must be a tuple")
        if len(self.warnings) > MAX_AGENT_OUTPUT_ITEMS:
            raise ValueError("agent warnings exceed the output limit")
        for warning in self.warnings:
            if not isinstance(warning, str) or not warning.strip():
                raise ValueError("agent warning is invalid")
            if len(warning) > MAX_AGENT_TEXT_CHARS:
                raise ValueError("agent warning is too long")
        if not isinstance(self.writeup_id, str) or not self.writeup_id.strip():
            raise ValueError("agent response writeup ID cannot be empty")
        if len(self.writeup_id) > 128:
            raise ValueError("agent response writeup ID is too long")
        if self.declared_verification_status is not None and (
            not isinstance(self.declared_verification_status, str)
            or len(self.declared_verification_status) > 128
        ):
            raise ValueError("declared verification status is invalid")
        if (
            self.declared_verification_status is not None
            and self.declared_verification_status
            not in AGENT_DECLARED_VERIFICATION_STATUSES
        ):
            raise ValueError("declared verification status is unsupported")


class Agent(Protocol):
    """Small provider-independent agent interface."""

    @property
    def agent_id(self) -> str:
        """Stable provider-independent agent identity."""

    @property
    def capabilities(self) -> frozenset[AgentCapability]:
        """Capabilities this implementation supports."""

    def analyze(self, request: AgentRequest) -> AgentResponse:
        """Return bounded proposal-only output for an offline request."""
