"""Tests for safe writeup processing API responses."""

import json

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("httpx")

from fastapi.testclient import TestClient

from api.main import create_app
from tools.writeup_input import MAX_WRITEUP_SIZE_BYTES


@pytest.fixture
def client():
    return TestClient(create_app())


def valid_writeup():
    return """---
schema_version: "1.0"
id: "api-test-001"
title: "Example BOLA Finding"

source:
  platform: "hackerone"
  url: "https://sensitive.example/report"

target:
  name: "Example Application"
  affected_versions: []
  affected_endpoints:
    - method: "GET"
      path: "/api/users/{id}"

classification:
  category: "api_security"
  vulnerability:
    - "BOLA"
    - "IDOR"
  owasp:
    - "API1:2023"
  cwe:
    - "CWE-639"
    - "CWE-862"
    - "CWE-863"
  cve: []

severity:
  value: "medium"

verification:
  status: "author_reported"
  independently_reproduced: false

confidence: "medium"

intelligence:
  attack_surface: []
  techniques: []
  detection_patterns: []
  related_vulnerabilities: []
  potential_chains: []

research:
  status: "analyzed"
  created_at: "2026-11-24"
  updated_at: "2026-11-24"
---

# Impact Analysis

Sensitive impact description.

# Technical Evidence

SENSITIVE_EVIDENCE_MARKER
"""


def test_process_writeup_returns_safe_dto(client):
    response = client.post(
        "/writeups/process",
        json={"content": valid_writeup()},
    )

    assert response.status_code == 200

    payload = response.json()
    finding = payload["finding"]

    assert finding["writeup_id"] == "api-test-001"
    assert finding["title"] == "Example BOLA Finding"
    assert finding["severity"] == "medium"
    assert finding["verification_status"] == "author_reported"

    classification = payload["classification"]
    assert classification["source_report"]["cwe"] == [
        "CWE-639",
        "CWE-862",
        "CWE-863",
    ]

    assert classification["knowledge_base"]["conditional_cwe"][0][
        "status"
    ] == "potential"

    serialized = json.dumps(payload)
    assert "SENSITIVE_EVIDENCE_MARKER" not in serialized
    assert "sensitive.example" not in serialized
    assert "evidence_items" not in payload["finding"]
    assert "source_url" not in payload["finding"]


def test_process_writeup_rejects_invalid_schema(client):
    content = valid_writeup().replace(
        'title: "Example BOLA Finding"',
        'title: ""',
    )

    response = client.post(
        "/writeups/process",
        json={"content": content},
    )

    assert response.status_code == 422
    assert "Field 'title' cannot be empty" in str(response.json())


def test_process_writeup_rejects_oversized_content(client):
    content = "x" * (MAX_WRITEUP_SIZE_BYTES + 1)

    response = client.post(
        "/writeups/process",
        json={"content": content},
    )

    assert response.status_code == 413
    assert "maximum input size" in response.json()["detail"]


def test_process_writeup_rejects_extra_request_fields(client):
    response = client.post(
        "/writeups/process",
        json={
            "content": valid_writeup(),
            "unexpected": "field",
        },
    )

    assert response.status_code == 422
