from dataclasses import replace
from datetime import datetime
import hashlib
import json

import pytest

from core.evidence import EvidenceItem, EvidenceProvenance, SourceReference


def build_evidence(**overrides):
    reference = SourceReference(
        document_id="writeup-001",
        locator="body#Technical Evidence",
        document_sha256="a" * 64,
        external_url="https://example.test/report/1",
    )
    values = {
        "finding_id": "writeup-001",
        "evidence_type": "technical_evidence",
        "content": "Observed response: HTTP 200",
        "source_reference": reference,
        "provenance": None,
    }
    values.update(overrides)
    return EvidenceItem.create(**values)


def test_evidence_has_deterministic_identity_and_content_hash():
    first = build_evidence()
    second = build_evidence()
    edited = build_evidence(content="Changed recorded evidence")

    assert first.evidence_id.startswith("evi_")
    assert first.evidence_id == second.evidence_id
    assert edited.evidence_id == first.evidence_id
    assert edited.content_sha256 != first.content_sha256
    assert first.content_sha256 == hashlib.sha256(
        first.content.encode("utf-8")
    ).hexdigest()
    assert first.verify_integrity()


def test_integrity_check_detects_content_digest_mismatch():
    tampered = replace(build_evidence(), content_sha256="b" * 64)

    assert not tampered.verify_integrity()


def test_evidence_missing_provenance_stays_explicitly_unknown():
    item = build_evidence()

    assert item.origin is None
    assert item.observed_at is None
    assert item.review_status == "unreviewed"
    assert item.verification_status == "unverified"


def test_inference_origin_does_not_claim_verification():
    item = build_evidence(
        provenance=EvidenceProvenance(origin="inference")
    )

    assert item.origin == "inference"
    assert item.verification_status == "unverified"


def test_inference_cannot_be_declared_independently_verified():
    with pytest.raises(ValueError, match="inferred evidence cannot"):
        EvidenceProvenance(
            origin="inference",
            verification_status="independently_verified",
        )


def test_evidence_json_round_trip_preserves_source_and_provenance():
    item = build_evidence(
        provenance=EvidenceProvenance(
            origin="operator_observed",
            observed_at=datetime.fromisoformat("2026-11-30T12:15:00+00:00"),
            review_status="reviewed",
            verification_status="independently_verified",
        )
    )

    encoded = json.dumps(item.to_dict())
    restored = EvidenceItem.from_dict(json.loads(encoded))

    assert restored == item
    assert restored.verify_integrity()


def test_deserialization_rejects_modified_content_digest():
    payload = build_evidence().to_dict()
    payload["content_sha256"] = "b" * 64

    with pytest.raises(ValueError, match="does not match"):
        EvidenceItem.from_dict(payload)


def test_invalid_evidence_identifier_is_rejected():
    item = build_evidence()
    with pytest.raises(ValueError, match="identifier has an invalid format"):
        replace(item, evidence_id="missing-prefix")


def test_evidence_id_must_match_finding_and_source_locator():
    item = build_evidence()
    changed_source = replace(item.source_reference, locator="body#Impact Analysis")

    with pytest.raises(ValueError, match="does not match its finding and source"):
        replace(item, source_reference=changed_source)


def test_evidence_must_reference_its_finding_source_document():
    item = build_evidence()
    mismatched_reference = replace(
        item.source_reference,
        document_id="another-writeup",
    )

    with pytest.raises(ValueError, match="must match the associated finding"):
        replace(item, source_reference=mismatched_reference)


@pytest.mark.parametrize(
    "values, message",
    [
        ({"document_id": " "}, "document identifier cannot be empty"),
        ({"locator": ""}, "source locator cannot be empty"),
        ({"document_sha256": "not-a-hash"}, "document SHA-256"),
    ],
)
def test_source_reference_rejects_invalid_fields(values, message):
    base = {
        "document_id": "writeup-001",
        "locator": "body#Technical Evidence",
        "document_sha256": "a" * 64,
    }
    base.update(values)

    with pytest.raises(ValueError, match=message):
        SourceReference(**base)


def test_evidence_type_is_validated():
    with pytest.raises(ValueError, match="unsupported evidence type"):
        build_evidence(evidence_type="screenshot")


@pytest.mark.parametrize(
    "kwargs, message",
    [
        ({"origin": "model_guess"}, "invalid evidence origin"),
        ({"origin": []}, "invalid evidence origin"),
        ({"origin": "tool_output", "observed_at": "2026-11-30"}, "timezone"),
        ({"origin": "tool_output", "observed_at": "not-a-date"}, "ISO-8601"),
        ({"origin": "tool_output", "observed_at": "2026-11-30T10:00:00"}, "timezone"),
    ],
)
def test_provenance_rejects_invalid_values(kwargs, message):
    with pytest.raises(ValueError, match=message):
        EvidenceProvenance(**kwargs)
