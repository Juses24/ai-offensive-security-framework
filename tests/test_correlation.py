from dataclasses import fields
import builtins
import socket

import pytest

from core.correlation import (
    ALGORITHM_VERSION,
    MAX_FINDINGS,
    MAX_PAIRS,
    MAX_TOTAL_NORMALIZED_CHARS,
    CorrelationCandidate,
    correlate_findings,
)
from tools.finding_extractor import Endpoint, Finding


def make_finding(
    finding_id,
    *,
    title="Object access bypass",
    vulnerabilities=("BOLA",),
    endpoints=(Endpoint("GET", "/api/records/{id}"),),
    evidence="cookie=secret-cookie-value",
    source_url="https://user:token@example.test/report?key=secret-token",
):
    return Finding(
        writeup_id=finding_id,
        title=title,
        vulnerabilities=list(vulnerabilities),
        endpoints=list(endpoints),
        evidence=evidence,
        source_url=source_url,
        verification_status="independently_reproduced",
        independently_reproduced=True,
    )


def test_identical_structured_findings_have_stable_exact_candidate():
    first = make_finding("writeup-a")
    second = make_finding("writeup-b")

    candidate, = correlate_findings([first, second])
    again, = correlate_findings([second, first])

    assert candidate == again
    assert candidate.strength == "exact"
    assert candidate.algorithm_version == ALGORITHM_VERSION
    assert candidate.reason == "same_title_vulnerabilities_and_endpoint_context"
    assert candidate.matched_fields == ("title", "vulnerabilities", "endpoints")
    assert candidate.left_fingerprint == candidate.right_fingerprint
    assert len(candidate.candidate_id) == 64


def test_fingerprint_is_independent_of_label_and_endpoint_order():
    first = make_finding(
        "writeup-a",
        vulnerabilities=(" BOLA ", "IDOR"),
        endpoints=(Endpoint("GET", "/one"), Endpoint("POST", "/two")),
    )
    second = make_finding(
        "writeup-b",
        vulnerabilities=("idor", "bola"),
        endpoints=(Endpoint("post", "/two"), Endpoint("get", "/one")),
    )

    candidate, = correlate_findings([first, second])

    assert candidate.strength == "exact"
    assert candidate.left_fingerprint == candidate.right_fingerprint


def test_different_titles_with_equal_vulnerability_and_endpoint_are_strong():
    candidate, = correlate_findings(
        [
            make_finding("a", title="Object access bypass"),
            make_finding("b", title="Insecure record authorisation"),
        ]
    )

    assert candidate.strength == "strong"
    assert candidate.matched_fields == ("vulnerabilities", "endpoints")
    assert "different_title" in candidate.reason


def test_missing_titles_reduce_equal_vulnerability_and_endpoint_to_contextual():
    candidate, = correlate_findings(
        [make_finding("a", title=""), make_finding("b", title="")]
    )

    assert candidate.strength == "contextual"
    assert candidate.reason == "shared_vulnerability_and_endpoint_context"


def test_shared_vulnerability_and_endpoint_with_different_context_is_contextual():
    candidate, = correlate_findings(
        [
            make_finding("a", endpoints=(Endpoint("GET", "/api/records/{id}"),)),
            make_finding(
                "b",
                title="Another record access issue",
                endpoints=(Endpoint("GET", "/api/records/{id}"), Endpoint("PATCH", "/api/records/{id}")),
            ),
        ]
    )

    assert candidate.strength == "contextual"
    assert candidate.reason == "shared_vulnerability_and_endpoint_context"


def test_same_title_and_vulnerability_with_conflicting_endpoint_is_contextual():
    candidate, = correlate_findings(
        [
            make_finding("a", endpoints=(Endpoint("GET", "/api/a"),)),
            make_finding("b", endpoints=(Endpoint("GET", "/api/b"),)),
        ]
    )

    assert candidate.strength == "contextual"
    assert candidate.reason == "same_title_and_vulnerability_with_endpoint_difference"
    assert candidate.matched_fields == ("title", "vulnerabilities")


def test_same_title_and_vulnerability_without_endpoint_data_is_contextual():
    candidate, = correlate_findings(
        [
            make_finding("a", endpoints=()),
            make_finding("b", endpoints=()),
        ]
    )

    assert candidate.strength == "contextual"
    assert candidate.reason == "same_title_and_vulnerability_endpoint_context_unavailable"
    assert candidate.matched_fields == ("title", "vulnerabilities")


def test_one_missing_endpoint_context_is_incomplete_not_different():
    candidate, = correlate_findings(
        [
            make_finding("a", endpoints=()),
            make_finding("b", endpoints=(Endpoint("GET", "/api/records/{id}"),)),
        ]
    )

    assert candidate.strength == "contextual"
    assert candidate.reason == "same_title_and_vulnerability_endpoint_context_incomplete"
    assert candidate.matched_fields == ("title", "vulnerabilities")


def test_partial_endpoint_data_is_not_treated_as_comparable_context():
    candidate, = correlate_findings(
        [
            make_finding("a", endpoints=(Endpoint("GET", ""),)),
            make_finding("b", endpoints=(Endpoint("GET", "/api/records/{id}"),)),
        ]
    )

    assert candidate.strength == "contextual"
    assert candidate.reason == "same_title_and_vulnerability_endpoint_context_incomplete"
    assert candidate.matched_fields == ("title", "vulnerabilities")


@pytest.mark.parametrize(
    "first, second",
    [
        (make_finding("a", title="Similar object access"), make_finding("b", title="Similar object access", vulnerabilities=("BFLA",))),
        (make_finding("a", title="Object access bypass", vulnerabilities=("CWE-639",)), make_finding("b", title="Unrelated behavior", vulnerabilities=("CWE-639",))),
        (make_finding("a", title="Same title", vulnerabilities=(), endpoints=()), make_finding("b", title="Same title", vulnerabilities=(), endpoints=())),
        (make_finding("a", title="", vulnerabilities=(), endpoints=()), make_finding("b", title="", vulnerabilities=(), endpoints=())),
    ],
)
def test_unrelated_or_insufficient_findings_are_not_correlated(first, second):
    assert correlate_findings([first, second]) == ()


def test_exact_duplicate_content_with_distinct_ids_produces_one_candidate():
    candidates = correlate_findings(
        [make_finding("a"), make_finding("b"), make_finding("c")]
    )
    assert len(candidates) == 3
    assert len({candidate.candidate_id for candidate in candidates}) == 3


def test_candidate_order_is_stable_across_input_permutations():
    findings = [
        make_finding("z"),
        make_finding("a", title="A different title"),
        make_finding("m", endpoints=(Endpoint("GET", "/api/other/{id}"),)),
    ]

    first = correlate_findings(findings)
    second = correlate_findings([findings[2], findings[0], findings[1]])

    assert first == second


def test_duplicate_finding_ids_are_rejected_without_echoing_values():
    with pytest.raises(ValueError, match="identifiers must be unique") as error:
        correlate_findings([make_finding("sensitive-id"), make_finding("sensitive-id")])
    assert "sensitive-id" not in str(error.value)


@pytest.mark.parametrize("value", [None, 42, [], {"untrusted": "value"}])
def test_non_finding_input_is_rejected_safely(value):
    with pytest.raises(ValueError, match="Finding objects"):
        correlate_findings([value])


def test_malformed_nested_field_types_are_rejected_safely():
    finding = make_finding("a")
    finding.vulnerabilities = [object()]

    with pytest.raises(ValueError, match="vulnerability label must be a string"):
        correlate_findings([finding])


def test_control_and_unicode_values_are_handled_deterministically():
    first = make_finding("a", title="Cafe\u0301\tBOLA\u001b[31m")
    second = make_finding("b", title="Café BOLA\u001b[31m")

    candidate, = correlate_findings([first, second])
    rendered = repr(candidate)

    assert candidate.strength == "exact"
    assert "secret-cookie-value" not in rendered
    assert "secret-token" not in rendered
    assert "\x1b" not in rendered


def test_evidence_url_and_declared_verification_do_not_affect_fingerprint():
    first = make_finding("a", evidence="token=one", source_url="https://a.test/1")
    second = make_finding(
        "b",
        evidence="password=two",
        source_url="https://b.test/2",
    )
    second.independently_reproduced = False
    second.verification_status = "author_reported"

    candidate, = correlate_findings([first, second])
    assert candidate.left_fingerprint == candidate.right_fingerprint
    assert "token=one" not in repr(candidate)
    assert "password=two" not in repr(candidate)
    assert "a.test" not in repr(candidate)


def test_finding_is_not_mutated():
    finding = make_finding("a", vulnerabilities=(" BOLA ", "IDOR"))
    before = (finding.title, list(finding.vulnerabilities), list(finding.endpoints))

    correlate_findings([finding])

    assert (finding.title, finding.vulnerabilities, finding.endpoints) == before


def test_candidate_output_contains_no_untrusted_content_fields():
    candidate, = correlate_findings([make_finding("a"), make_finding("b")])
    names = {field.name for field in fields(CorrelationCandidate)}

    assert "evidence" not in names
    assert "source_url" not in names
    assert "impact" not in names
    assert "verification_status" not in names
    assert "independently_reproduced" not in names
    assert candidate.limitations


def test_finding_count_and_comparison_work_are_bounded():
    too_many = [make_finding(f"id-{index}") for index in range(MAX_FINDINGS + 1)]
    with pytest.raises(ValueError, match="collection exceeds"):
        correlate_findings(too_many)

    common_label = [
        make_finding(f"pair-{index}", endpoints=(), title="", vulnerabilities=("BOLA",))
        for index in range(450)
    ]
    assert MAX_PAIRS < 450 * 449 // 2
    with pytest.raises(ValueError, match="comparison exceeds"):
        correlate_findings(common_label)


def test_total_normalized_input_size_is_bounded():
    endpoints = tuple(
        Endpoint("GET", f"/{index}/" + "x" * (2_044 - len(str(index))))
        for index in range(128)
    )
    per_finding = sum(len(endpoint.path) for endpoint in endpoints)
    count = MAX_TOTAL_NORMALIZED_CHARS // per_finding + 1
    findings = [
        make_finding(
            f"aggregate-{index}",
            title="",
            vulnerabilities=(),
            endpoints=endpoints,
        )
        for index in range(count)
    ]

    with pytest.raises(ValueError, match="supported data limit"):
        correlate_findings(findings)


@pytest.mark.parametrize(
    "finding",
    [
        make_finding("large-title", title="x" * 4_097),
        make_finding("large-label", vulnerabilities=("x" * 513,)),
        make_finding("large-endpoint", endpoints=(Endpoint("GET", "/" + "x" * 2_048),)),
    ],
)
def test_oversized_fields_are_rejected_without_echoing_content(finding):
    with pytest.raises(ValueError) as error:
        correlate_findings([finding])
    assert "x" * 32 not in str(error.value)


def test_non_string_collection_and_endpoint_objects_are_rejected():
    finding = make_finding("a")
    finding.endpoints = ["GET /path"]
    with pytest.raises(ValueError, match="Endpoint objects"):
        correlate_findings([finding])


@pytest.mark.parametrize(
    "finding",
    [
        make_finding("title-boundary", title="t" * 4_096, endpoints=()),
        make_finding("label-boundary", vulnerabilities=("v" * 512,), endpoints=()),
        make_finding("path-boundary", endpoints=(Endpoint("GET", "/" + "p" * 2_047),)),
    ],
)
def test_maximum_supported_field_sizes_are_accepted(finding):
    assert correlate_findings([finding]) == ()


def test_correlation_has_no_filesystem_or_network_side_effects(monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("correlation attempted external I/O")

    monkeypatch.setattr(builtins, "open", forbidden)
    monkeypatch.setattr(socket, "create_connection", forbidden)

    assert correlate_findings([make_finding("a"), make_finding("b")])
