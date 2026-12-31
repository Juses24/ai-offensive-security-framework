"""Writeup processing endpoints with explicit safe response DTOs."""

from pathlib import Path
from typing import Any

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, ConfigDict

from core.pipeline import WriteupValidationError, process_writeup_bytes
from tools.writeup_input import MAX_WRITEUP_SIZE_BYTES


router = APIRouter(prefix="/writeups", tags=["writeups"])


class ProcessWriteupRequest(BaseModel):
    """JSON request containing a Markdown writeup."""

    model_config = ConfigDict(extra="forbid")

    content: str


def _mapping_dto(mapping: Any) -> dict[str, Any]:
    """Serialize a classification mapping without implicit dataclass exposure."""

    return {
        "value": mapping.value,
        "source": mapping.source,
        "confidence": mapping.confidence,
        "status": mapping.status,
        "rationale": mapping.rationale,
        "references": list(mapping.references),
        "review_status": mapping.review_status,
        "required_evidence": list(mapping.required_evidence),
    }


def _registry_mapping_dto(mapping: Any) -> dict[str, Any]:
    """Serialize a registry mapping."""

    return {
        "value": mapping.value,
        "confidence": mapping.confidence,
        "status": mapping.status,
        "rationale": mapping.rationale,
        "references": list(mapping.references),
        "review_status": mapping.review_status,
        "required_evidence": list(mapping.required_evidence),
    }


def _classification_dto(result: Any) -> dict[str, Any]:
    """Serialize source declarations and KB suggestions separately."""

    source = result.source_report
    knowledge_base = result.knowledge_base

    return {
        "writeup_id": result.writeup_id,
        "original_vulnerabilities": list(result.original_vulnerabilities),
        "normalized_vulnerabilities": list(
            result.normalized_vulnerabilities
        ),
        "source_report": {
            "category": source.category,
            "owasp": list(source.owasp),
            "cwe": list(source.cwe),
            "cve": list(source.cve),
        },
        "knowledge_base": {
            "category": (
                _mapping_dto(knowledge_base.category)
                if knowledge_base.category is not None
                else None
            ),
            "categories": [
                _mapping_dto(item) for item in knowledge_base.categories
            ],
            "owasp": [_mapping_dto(item) for item in knowledge_base.owasp],
            "cwe": [_mapping_dto(item) for item in knowledge_base.cwe],
            "conditional_cwe": [
                _mapping_dto(item)
                for item in knowledge_base.conditional_cwe
            ],
            "reference_only_cwe": [
                _mapping_dto(item)
                for item in knowledge_base.reference_only_cwe
            ],
        },
        "related_concepts": list(result.related_concepts),
    }


@router.post("/process")
def process_writeup(request: ProcessWriteupRequest) -> dict[str, Any]:
    """Process a Schema 1.0 Markdown writeup submitted as JSON."""

    source_bytes = request.content.encode("utf-8")

    if len(source_bytes) > MAX_WRITEUP_SIZE_BYTES:
        raise HTTPException(
            status_code=413,
            detail=(
                "Writeup exceeds maximum input size of "
                f"{MAX_WRITEUP_SIZE_BYTES} bytes"
            ),
        )

    try:
        result = process_writeup_bytes(
            source_bytes,
            path=Path("submitted-writeup.md"),
        )
    except WriteupValidationError as exc:
        raise HTTPException(
            status_code=422,
            detail={"errors": exc.errors},
        ) from None

    finding = result.finding

    return {
        "finding": {
            "writeup_id": finding.writeup_id,
            "title": finding.title,
            "vulnerabilities": list(finding.vulnerabilities),
            "endpoints": [
                {"method": endpoint.method, "path": endpoint.path}
                for endpoint in finding.endpoints
            ],
            "severity": finding.severity,
            "verification_status": finding.verification_status,
            "independently_reproduced": finding.independently_reproduced,
            "confidence": finding.confidence,
        },
        "classification": _classification_dto(result.classification),
        "source_sha256": result.document.source_sha256,
    }
