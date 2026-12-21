import builtins
import socket
from pathlib import Path

import pytest

from core.classification_engine import classify_finding
from core.pipeline import PipelineResult
from core.search import (
    MAX_FINDINGS,
    MAX_QUERY_CHARS,
    MAX_RESULTS,
    MAX_TOTAL_INDEX_CHARS,
    SearchFilters,
    SearchResponse,
    search_findings,
)
from tools.finding_extractor import Endpoint, Finding
from tools.writeup_parser import WriteupDocument


def make_finding(
    finding_id,
    *,
    title="Object access bypass",
    vulnerabilities=("BOLA",),
    endpoints=(Endpoint("GET", "/api/records/{id}"),),
    severity="high",
    impact="A user can read another account record.",
    evidence="secret-evidence-token",
    source_url="https://user:token@example.test/report?key=private",
    verification_status="author_reported",
):
    return Finding(
        writeup_id=finding_id,
        title=title,
        vulnerabilities=list(vulnerabilities),
        endpoints=list(endpoints),
        severity=severity,
        impact=impact,
        evidence=evidence,
        source_url=source_url,
        verification_status=verification_status,
    )


def make_pipeline_result(finding, *, source_cwe=(), source_owasp=()):
    classification = classify_finding(
        finding,
        {
            "cwe": list(source_cwe),
            "owasp": list(source_owasp),
        },
    )
    return PipelineResult(
        document=WriteupDocument(
            path=Path("memory-only.md"),
            metadata={},
            body="",
        ),
        finding=finding,
        classification=classification,
    )


def test_search_returns_original_finding_reference_without_mutation():
    finding = make_finding("writeup-1", vulnerabilities=(" BOLA ", "IDOR"))
    before = (finding.title, list(finding.vulnerabilities), list(finding.endpoints))

    response = search_findings([finding], "OBJECT ACCESS")

    assert response.results[0].finding is finding
    assert response.results[0].classification is None
    assert response.results[0].matched_fields == ("text",)
    assert (finding.title, finding.vulnerabilities, finding.endpoints) == before


@pytest.mark.parametrize(
    "filter_value",
    [
        SearchFilters(cwe="CWE-639"),
        SearchFilters(owasp="API1:2023"),
    ],
)
def test_pipeline_result_supports_exact_source_and_knowledge_classifications(filter_value):
    finding = make_finding("writeup-bola")
    record = make_pipeline_result(
        finding,
        source_cwe=("CWE-639",),
        source_owasp=("API1:2023",),
    )

    response = search_findings([record], filters=filter_value)

    assert response.total_matches == 1
    assert response.results[0].finding is finding
    assert response.results[0].classification is record.classification
    if filter_value.cwe:
        assert "cwe.source_report" in response.results[0].matched_fields
        assert "cwe.conditional" in response.results[0].matched_fields
    else:
        assert "owasp.source_report" in response.results[0].matched_fields
        assert "owasp.knowledge_base" in response.results[0].matched_fields


@pytest.mark.parametrize(
    "filters",
    [
        SearchFilters(cwe="CWE-63"),
        SearchFilters(owasp="API1"),
        SearchFilters(cwe="CWE-6390"),
    ],
)
def test_cwe_and_owasp_filters_are_exact_not_substring(filters):
    record = make_pipeline_result(
        make_finding("writeup-bola"),
        source_cwe=("CWE-639",),
        source_owasp=("API1:2023",),
    )

    assert search_findings([record], filters=filters).results == ()


def test_direct_finding_with_missing_classification_does_not_invent_cwe_or_owasp():
    response = search_findings(
        [make_finding("writeup-1")],
        filters=SearchFilters(cwe="CWE-639"),
    )
    assert response.total_matches == 0


def test_declared_verification_status_does_not_inherit_independent_boolean():
    finding = make_finding(
        "declared-only",
        verification_status="author_reported",
    )
    finding.independently_reproduced = True

    response = search_findings(
        [finding], filters=SearchFilters(verification_status="independently_reproduced")
    )

    assert response.total_matches == 0


@pytest.mark.parametrize(
    "filters",
    [
        SearchFilters(severity="HIGH"),
        SearchFilters(vulnerability="bola"),
        SearchFilters(finding_id="WRITEUP-1"),
        SearchFilters(verification_status="AUTHOR_REPORTED"),
        SearchFilters(description="another account"),
        SearchFilters(title="OBJECT ACCESS"),
    ],
)
def test_structured_text_and_status_filters_are_case_insensitive(filters):
    response = search_findings([make_finding("writeup-1")], filters=filters)
    assert response.total_matches == 1


def test_free_text_matches_safe_fields_but_not_evidence_or_source_url():
    finding = make_finding("writeup-1")

    assert search_findings([finding], "another account").total_matches == 1
    assert search_findings([finding], "secret-evidence-token").total_matches == 0
    assert search_findings([finding], "private").total_matches == 0


def test_filters_combine_with_and_by_default_and_any_is_explicit_or():
    findings = [
        make_finding("a", severity="high", vulnerabilities=("BOLA",)),
        make_finding("b", severity="low", vulnerabilities=("BOLA",)),
        make_finding("c", severity="high", vulnerabilities=("BFLA",)),
    ]
    filters = SearchFilters(severity="high", vulnerability="BOLA")

    and_result = search_findings(findings, filters=filters)
    any_result = search_findings(findings, filters=filters, match="any")

    assert [item.finding.writeup_id for item in and_result.results] == ["a"]
    assert {item.finding.writeup_id for item in any_result.results} == {"a", "b", "c"}


def test_query_and_filters_participate_in_the_same_and_or_semantics():
    findings = [
        make_finding("a", title="BOLA record"),
        make_finding("b", title="BFLA action", vulnerabilities=(), severity="low"),
    ]
    filters = SearchFilters(severity="low")

    assert search_findings(findings, "BOLA", filters=filters).results == ()
    assert search_findings(findings, "BOLA", filters=filters, match="any").total_matches == 2


def test_empty_query_returns_all_records_in_deterministic_order():
    findings = [make_finding("z"), make_finding("a"), make_finding("m")]

    first = search_findings(findings, "   ")
    second = search_findings(reversed(findings), "")

    assert [item.finding.writeup_id for item in first.results] == ["a", "m", "z"]
    assert [item.finding.writeup_id for item in first.results] == [
        item.finding.writeup_id for item in second.results
    ]
    assert first.total_matches == 3


def test_duplicate_inputs_are_preserved_as_separate_results():
    finding = make_finding("duplicate")
    response = search_findings([finding, finding])

    assert len(response.results) == 2
    assert all(result.finding is finding for result in response.results)


def test_result_limit_is_bounded_and_reports_truncation():
    findings = [make_finding(f"id-{index:04d}") for index in range(5)]

    response = search_findings(findings, limit=2)

    assert isinstance(response, SearchResponse)
    assert len(response.results) == 2
    assert response.total_matches == 5
    assert response.truncated is True


def test_empty_input_and_empty_filters_return_empty_and_all_respectively():
    assert search_findings([]).results == ()
    response = search_findings([make_finding("one"), make_finding("two")])
    assert response.total_matches == 2


@pytest.mark.parametrize(
    "kwargs",
    [
        {"query": 42},
        {"query": "x" * (MAX_QUERY_CHARS + 1)},
        {"filters": object()},
        {"filters": SearchFilters(title=[])},
        {"match": []},
        {"match": "or"},
        {"limit": True},
        {"limit": 0},
        {"limit": MAX_RESULTS + 1},
    ],
)
def test_invalid_queries_and_options_raise_controlled_value_error(kwargs):
    with pytest.raises(ValueError):
        search_findings([make_finding("one")], **kwargs)


@pytest.mark.parametrize("value", [None, "findings", 12, {"one": "record"}])
def test_invalid_collection_types_raise_controlled_value_error(value):
    with pytest.raises(ValueError, match="findings must be an iterable"):
        search_findings(value)


def test_malformed_finding_structures_raise_sanitized_errors():
    finding = make_finding("one")
    finding.endpoints = ["GET /path"]

    with pytest.raises(ValueError, match="endpoint metadata is malformed") as error:
        search_findings([finding])
    assert "GET /path" not in str(error.value)


def test_malformed_classification_structure_raises_controlled_error():
    record = make_pipeline_result(make_finding("malformed-classification"))
    record.classification.knowledge_base.cwe = ()

    with pytest.raises(ValueError, match="Knowledge Base CWE metadata is malformed"):
        search_findings([record], filters=SearchFilters(cwe="CWE-639"))


def test_malformed_source_classification_raises_controlled_error():
    record = make_pipeline_result(make_finding("malformed-source"))
    record.classification.source_report = None

    with pytest.raises(ValueError, match="classification source metadata is malformed"):
        search_findings([record], filters=SearchFilters(cwe="CWE-639"))


def test_unicode_case_and_whitespace_matching_is_deterministic():
    finding = make_finding("unicode", title="Cafe\u0301\tBOLA")

    response = search_findings([finding], "CAFÉ BOLA")

    assert response.total_matches == 1
    assert response.results[0].matched_fields == ("text",)


def test_endpoint_search_is_case_insensitive_without_collapsing_path_whitespace():
    finding = make_finding(
        "endpoint-spacing",
        title="Different title",
        vulnerabilities=(),
        endpoints=(Endpoint("GET", "/api/a  b"),),
    )

    assert search_findings([finding], "/API/A  B").total_matches == 1
    assert search_findings([finding], "/api/a b").total_matches == 0


def test_hostile_terminal_controls_and_sensitive_values_do_not_appear_in_repr():
    finding = make_finding(
        "hostile\u001b[2J",
        title="Injected\u001b[31m title",
        impact="password=hunter2 token=abc123",
    )
    response = search_findings([finding], "injected")
    rendered = repr(response)

    assert "\x1b" not in rendered
    assert "hunter2" not in rendered
    assert "abc123" not in rendered
    assert "secret-evidence-token" not in rendered
    assert "user:token" not in rendered


def test_large_valid_description_within_existing_writeup_limit_can_be_searched():
    marker = "safe-search-marker"
    finding = make_finding("large", impact="x" * 60_000 + marker)

    response = search_findings([finding], marker)

    assert response.total_matches == 1
    assert response.results[0].finding is finding
    assert marker not in repr(response)


def test_search_input_count_is_bounded():
    findings = [make_finding(f"finding-{index}") for index in range(MAX_FINDINGS + 1)]
    with pytest.raises(ValueError, match="collection exceeds"):
        search_findings(findings)


def test_aggregate_search_text_size_is_bounded():
    per_finding = 65_536 + 16
    count = MAX_TOTAL_INDEX_CHARS // per_finding + 1
    findings = [
        make_finding(f"large-{index:04d}", impact="x" * 65_536)
        for index in range(count)
    ]

    with pytest.raises(ValueError, match="supported data limit"):
        search_findings(findings)


def test_no_filesystem_or_network_side_effects(monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("search attempted external I/O")

    monkeypatch.setattr(builtins, "open", forbidden)
    monkeypatch.setattr(socket, "create_connection", forbidden)

    assert search_findings([make_finding("one")]).total_matches == 1
