"""Immutable, traceable evidence records for local writeup processing."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from datetime import datetime
from typing import Literal, Mapping


EvidenceOrigin = Literal[
    "author_reported",
    "operator_observed",
    "tool_output",
    "third_party",
    "inference",
]
EvidenceReviewStatus = Literal["unreviewed", "reviewed", "rejected"]
EvidenceVerificationStatus = Literal[
    "unverified",
    "independently_verified",
    "disputed",
]
EvidenceType = Literal["technical_evidence"]
EVIDENCE_ORIGINS = frozenset(
    {"author_reported", "operator_observed", "tool_output", "third_party", "inference"}
)
EVIDENCE_REVIEW_STATUSES = frozenset({"unreviewed", "reviewed", "rejected"})
EVIDENCE_VERIFICATION_STATUSES = frozenset(
    {"unverified", "independently_verified", "disputed"}
)
SHA256_PATTERN = re.compile(r"^[a-f0-9]{64}$")
EVIDENCE_ID_PATTERN = re.compile(r"^evi_[a-f0-9]{24}$")


def parse_aware_datetime(value: object) -> datetime:
    """Parse an ISO-8601 timestamp that unambiguously identifies a timezone."""
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, str):
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError as exc:
            raise ValueError("timestamp must be valid ISO-8601") from exc
    else:
        raise ValueError("timestamp must be an ISO-8601 string")

    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError("timestamp must include a timezone")
    return parsed


def _stable_evidence_id(finding_id: str, locator: str) -> str:
    digest = hashlib.sha256(f"{finding_id}\0{locator}".encode("utf-8")).hexdigest()
    return f"evi_{digest[:24]}"


@dataclass(frozen=True)
class EvidenceProvenance:
    """Explicit metadata supplied by the writeup author or operator."""

    origin: EvidenceOrigin
    observed_at: datetime | None = None
    review_status: EvidenceReviewStatus = "unreviewed"
    verification_status: EvidenceVerificationStatus = "unverified"

    def __post_init__(self) -> None:
        if not isinstance(self.origin, str) or self.origin not in EVIDENCE_ORIGINS:
            raise ValueError(f"invalid evidence origin: {self.origin!r}")
        if (
            not isinstance(self.review_status, str)
            or self.review_status not in EVIDENCE_REVIEW_STATUSES
        ):
            raise ValueError(f"invalid evidence review status: {self.review_status!r}")
        if (
            not isinstance(self.verification_status, str)
            or self.verification_status not in EVIDENCE_VERIFICATION_STATUSES
        ):
            raise ValueError(
                f"invalid evidence verification status: {self.verification_status!r}"
            )
        if (
            self.origin == "inference"
            and self.verification_status == "independently_verified"
        ):
            raise ValueError(
                "inferred evidence cannot be marked independently verified"
            )
        if self.observed_at is not None:
            object.__setattr__(self, "observed_at", parse_aware_datetime(self.observed_at))


@dataclass(frozen=True)
class SourceReference:
    """Reference to the source document and exact logical location."""

    document_id: str
    locator: str
    document_sha256: str | None
    external_url: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.document_id, str) or not self.document_id.strip():
            raise ValueError("source document identifier cannot be empty")
        if not isinstance(self.locator, str) or not self.locator.strip():
            raise ValueError("source locator cannot be empty")
        if self.document_sha256 is not None and (
            not isinstance(self.document_sha256, str)
            or not SHA256_PATTERN.fullmatch(self.document_sha256)
        ):
            raise ValueError(
                "source document SHA-256 must be 64 lowercase hex characters"
            )
        if self.external_url is not None and (
            not isinstance(self.external_url, str) or not self.external_url.strip()
        ):
            raise ValueError("external source URL must be non-empty when provided")


@dataclass(frozen=True)
class EvidenceItem:
    """Evidence text with stable identity, provenance, source and integrity data."""

    evidence_id: str
    finding_id: str
    evidence_type: str
    content: str
    content_sha256: str
    source_reference: SourceReference
    origin: EvidenceOrigin | None = None
    observed_at: datetime | None = None
    review_status: EvidenceReviewStatus = "unreviewed"
    verification_status: EvidenceVerificationStatus = "unverified"

    def __post_init__(self) -> None:
        for field_name in ("evidence_id", "finding_id", "evidence_type", "content"):
            value = getattr(self, field_name)
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{field_name} cannot be empty")
        if not EVIDENCE_ID_PATTERN.fullmatch(self.evidence_id):
            raise ValueError("evidence identifier has an invalid format")
        if self.evidence_type != "technical_evidence":
            raise ValueError(f"unsupported evidence type: {self.evidence_type!r}")
        if not isinstance(self.source_reference, SourceReference):
            raise ValueError("source_reference must be a SourceReference")
        if self.source_reference.document_id != self.finding_id:
            raise ValueError(
                "evidence source document must match the associated finding"
            )
        if self.evidence_id != _stable_evidence_id(
            self.finding_id, self.source_reference.locator
        ):
            raise ValueError(
                "evidence identifier does not match its finding and source"
            )
        if not isinstance(self.content_sha256, str) or not SHA256_PATTERN.fullmatch(
            self.content_sha256
        ):
            raise ValueError("content SHA-256 must be 64 lowercase hex characters")
        if self.origin is not None and (
            not isinstance(self.origin, str) or self.origin not in EVIDENCE_ORIGINS
        ):
            raise ValueError(f"invalid evidence origin: {self.origin!r}")
        if (
            not isinstance(self.review_status, str)
            or self.review_status not in EVIDENCE_REVIEW_STATUSES
        ):
            raise ValueError(f"invalid evidence review status: {self.review_status!r}")
        if (
            not isinstance(self.verification_status, str)
            or self.verification_status not in EVIDENCE_VERIFICATION_STATUSES
        ):
            raise ValueError(
                f"invalid evidence verification status: {self.verification_status!r}"
            )
        if (
            self.origin == "inference"
            and self.verification_status == "independently_verified"
        ):
            raise ValueError(
                "inferred evidence cannot be marked independently verified"
            )
        if self.observed_at is not None:
            object.__setattr__(self, "observed_at", parse_aware_datetime(self.observed_at))

    @classmethod
    def create(
        cls,
        *,
        finding_id: str,
        evidence_type: str,
        content: str,
        source_reference: SourceReference,
        provenance: EvidenceProvenance | None = None,
    ) -> "EvidenceItem":
        """Create a deterministic item; identity is stable for its source locator."""
        # Missing provenance remains missing; defaults describe review state only.
        origin = provenance.origin if provenance is not None else None
        observed_at = provenance.observed_at if provenance is not None else None
        review_status = (
            provenance.review_status if provenance is not None else "unreviewed"
        )
        verification_status = (
            provenance.verification_status if provenance is not None else "unverified"
        )
        return cls(
            evidence_id=_stable_evidence_id(finding_id, source_reference.locator),
            finding_id=finding_id,
            evidence_type=evidence_type,
            content=content,
            content_sha256=hashlib.sha256(content.encode("utf-8")).hexdigest(),
            source_reference=source_reference,
            origin=origin,
            observed_at=observed_at,
            review_status=review_status,
            verification_status=verification_status,
        )

    def verify_integrity(self) -> bool:
        """Check content bytes against the recorded digest; this proves no truth claim."""
        return (
            hashlib.sha256(self.content.encode("utf-8")).hexdigest()
            == self.content_sha256
        )

    def to_dict(self) -> dict[str, object]:
        """Return a JSON-serializable representation."""
        return {
            "evidence_id": self.evidence_id,
            "finding_id": self.finding_id,
            "evidence_type": self.evidence_type,
            "content": self.content,
            "content_sha256": self.content_sha256,
            "source_reference": {
                "document_id": self.source_reference.document_id,
                "locator": self.source_reference.locator,
                "document_sha256": self.source_reference.document_sha256,
                "external_url": self.source_reference.external_url,
            },
            "origin": self.origin,
            "observed_at": (
                self.observed_at.isoformat() if self.observed_at else None
            ),
            "review_status": self.review_status,
            "verification_status": self.verification_status,
        }

    @classmethod
    def from_dict(cls, value: Mapping[str, object]) -> "EvidenceItem":
        """Rehydrate a serialized item and reject corrupted/inconsistent content."""
        source = value.get("source_reference")
        if not isinstance(source, Mapping):
            raise ValueError("source_reference must be a mapping")
        source_reference = SourceReference(
            document_id=source.get("document_id"),
            locator=source.get("locator"),
            document_sha256=source.get("document_sha256"),
            external_url=source.get("external_url"),
        )
        observed = value.get("observed_at")
        item = cls(
            evidence_id=value.get("evidence_id"),
            finding_id=value.get("finding_id"),
            evidence_type=value.get("evidence_type"),
            content=value.get("content"),
            content_sha256=value.get("content_sha256"),
            source_reference=source_reference,
            origin=value.get("origin"),
            observed_at=parse_aware_datetime(observed) if observed is not None else None,
            review_status=value.get("review_status", "unreviewed"),
            verification_status=value.get("verification_status", "unverified"),
        )
        if not item.verify_integrity():
            raise ValueError("content SHA-256 does not match evidence content")
        return item
