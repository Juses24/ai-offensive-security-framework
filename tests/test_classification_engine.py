from dataclasses import replace

import pytest

from tools.finding_extractor import Finding
from core.classification_engine import (
    VULNERABILITY_REGISTRY,
    _build_alias_index,
    classify_finding,
    classify_vulnerability,
    validate_registry,
    RegistryMapping,
)


def test_classifies_bfla_with_expected_mappings():
    finding = Finding(
        writeup_id="test-bfla",
        title="Example BFLA",
        vulnerabilities=["BFLA"],
    )

    result = classify_finding(finding)

    assert result.normalized_vulnerabilities == [
        "Broken Function Level Authorization"
    ]
    assert result.category.value == "Access Control"
    assert result.owasp[0].value == "API5:2023"
    assert result.cwe == []
    assert result.related_concepts == [
        "Function-level access control",
        "Privilege escalation",
        "Role-based access control",
        "Administrative function authorization",
    ]
    cwe_mapping = result.knowledge_base.reference_only_cwe[0]
    assert cwe_mapping.status == "reference_only"
    assert cwe_mapping.review_status == "needs_review"
    assert "discouraged" in cwe_mapping.rationale
    assert any("owasp.org" in ref for ref in cwe_mapping.references)
    assert any(
        "cwe.mitre.org/data/definitions/285" in ref
        for ref in cwe_mapping.references
    )


def test_bola_cwe_mapping_is_explicitly_conditional():
    result = classify_finding(
        Finding("test-bola-evidence", "BOLA", vulnerabilities=["BOLA"])
    )

    assert result.knowledge_base.cwe == []
    mapping = result.knowledge_base.conditional_cwe[0]
    assert mapping.value == "CWE-639"
    assert mapping.review_status == "conditional"
    assert "user-controlled key" in mapping.rationale
    assert any("owasp.org" in ref for ref in mapping.references)
    assert any(
        "cwe.mitre.org/data/definitions/639" in ref
        for ref in mapping.references
    )


def test_idor_mapping_identifies_general_owasp_top_ten_taxonomy():
    result = classify_finding(
        Finding("test-idor-evidence", "IDOR", vulnerabilities=["IDOR"])
    )

    owasp_mapping = result.knowledge_base.owasp[0]
    assert owasp_mapping.value == "A01:2025"
    assert owasp_mapping.review_status == "reviewed"
    assert "not an API Top 10" in owasp_mapping.rationale
    assert owasp_mapping.references == (
        "https://top10.owasp.org/2025/A01_2025-Broken_Access_Control/",
    )


def test_normalizes_full_bfla_name():
    finding = Finding(
        writeup_id="test-bfla-full-name",
        title="Example",
        vulnerabilities=["  BROKEN FUNCTION LEVEL AUTHORIZATION  "],
    )

    result = classify_finding(finding)

    assert result.normalized_vulnerabilities == [
        "Broken Function Level Authorization"
    ]


def test_bfla_is_independent_from_bola_and_idor():
    finding = Finding(
        writeup_id="test-bfla-independence",
        title="Example BFLA, BOLA, and IDOR",
        vulnerabilities=["BFLA", "BOLA", "IDOR"],
    )

    result = classify_finding(finding)

    assert result.normalized_vulnerabilities == [
        "Broken Function Level Authorization",
        "Broken Object Level Authorization",
        "Insecure Direct Object Reference",
    ]
    assert result.category is None
    assert sorted(item.value for item in result.knowledge_base.categories) == [
        "API Security",
        "Access Control",
    ]
    assert [item.value for item in result.knowledge_base.owasp] == [
        "API5:2023",
        "API1:2023",
        "A01:2025",
    ]
    assert result.knowledge_base.cwe == []
    assert [item.value for item in result.knowledge_base.conditional_cwe] == ["CWE-639"]
    assert [item.value for item in result.knowledge_base.reference_only_cwe] == ["CWE-285"]
    cwe_639 = result.knowledge_base.conditional_cwe[0]
    assert cwe_639.review_status == "conditional"
    assert "Broken Object Level Authorization" in cwe_639.rationale
    assert "Insecure Direct Object Reference" in cwe_639.rationale
    assert len(cwe_639.references) == 2


def test_registry_rejects_ambiguous_aliases():
    bola = VULNERABILITY_REGISTRY["bola"]
    idor = VULNERABILITY_REGISTRY["idor"]
    registry = {
        "bola": replace(bola, aliases=("shared alias",)),
        "idor": replace(idor, aliases=(" shared alias ",)),
    }

    with pytest.raises(ValueError, match="Ambiguous vulnerability alias"):
        _build_alias_index(registry)


def test_registry_rejects_empty_aliases():
    definition = replace(VULNERABILITY_REGISTRY["bola"], aliases=("  ",))

    with pytest.raises(ValueError, match="has an empty alias"):
        _build_alias_index({"bola": definition})


def test_classification_remains_exact_match_only():
    assert classify_vulnerability("BFLA") is not None
    assert classify_vulnerability("Broken Function Authorization") is None


def test_same_category_mappings_are_deduplicated_with_combined_rationale():
    result = classify_finding(
        Finding(
            "test-same-category",
            "BFLA and IDOR",
            vulnerabilities=["BFLA", "IDOR"],
        )
    )

    assert len(result.knowledge_base.categories) == 1
    assert result.category.value == "Access Control"
    rationale = result.category.rationale
    assert "Broken Function Level Authorization" in rationale
    assert "Insecure Direct Object Reference" in rationale


def test_all_registry_mappings_have_rationale_reference_and_review_state():
    valid_review_states = {"reviewed", "conditional", "needs_review"}

    for definition in VULNERABILITY_REGISTRY.values():
        mappings = [definition.category]
        if definition.owasp is not None:
            mappings.append(definition.owasp)
        mappings.extend(definition.cwe)
        mappings.extend(definition.conditional_cwe)
        mappings.extend(definition.reference_only_cwe)

        for mapping in mappings:
            assert mapping.rationale
            assert mapping.references
            assert all(
                reference.startswith("https://")
                for reference in mapping.references
            )
            assert mapping.review_status in valid_review_states


def test_bfla_preserves_original_label_and_source_classification():
    finding = Finding(
        writeup_id="test-bfla-source",
        title="Example",
        vulnerabilities=["Broken Function-Level Authorization"],
    )
    source_classification = {
        "category": "reported category",
        "owasp": ["API5:2023"],
        "cwe": ["CWE-285", "CWE-862"],
    }

    result = classify_finding(finding, source_classification)

    assert result.original_vulnerabilities == [
        "Broken Function-Level Authorization"
    ]
    assert finding.vulnerabilities == [
        "Broken Function-Level Authorization"
    ]
    assert result.source_report.category == "reported category"
    assert result.source_report.owasp == ["API5:2023"]
    assert result.source_report.cwe == ["CWE-285", "CWE-862"]
    assert result.knowledge_base.owasp[0].value == "API5:2023"
    assert result.knowledge_base.cwe == []
    assert [item.value for item in result.knowledge_base.reference_only_cwe] == ["CWE-285"]


def test_classifies_bola():
    finding = Finding(
        writeup_id="test-001",
        title="Example BOLA",
        vulnerabilities=["BOLA"],
    )

    result = classify_finding(finding)

    assert result.normalized_vulnerabilities == [
        "Broken Object Level Authorization"
    ]
    assert result.category.value == "API Security"
    assert result.owasp[0].value == "API1:2023"
    assert result.cwe == []
    assert result.knowledge_base.conditional_cwe[0].value == "CWE-639"
    assert result.knowledge_base.conditional_cwe[0].status == "potential"


def test_normalizes_full_bola_name():
    finding = Finding(
        writeup_id="test-002",
        title="Example",
        vulnerabilities=[
            " broken object level authorization "
        ],
    )

    result = classify_finding(finding)

    assert result.normalized_vulnerabilities == [
        "Broken Object Level Authorization"
    ]


def test_classifies_idor_independently_from_bola():
    finding = Finding(
        writeup_id="test-003",
        title="Example IDOR",
        vulnerabilities=["IDOR"],
    )

    result = classify_finding(finding)

    assert result.normalized_vulnerabilities == [
        "Insecure Direct Object Reference"
    ]

    assert result.normalized_vulnerabilities != [
        "Broken Object Level Authorization"
    ]

    assert result.category.value == "Access Control"
    assert result.owasp[0].value == "A01:2025"

    assert result.cwe == []
    assert result.knowledge_base.conditional_cwe[0].value == "CWE-639"
    assert result.knowledge_base.conditional_cwe[0].confidence == "medium"
    assert result.knowledge_base.conditional_cwe[0].status == "potential"

def test_preserves_original_vulnerability_labels():
    finding = Finding(
        writeup_id="test-004",
        title="Example",
        vulnerabilities=["BOLA", "IDOR"],
    )

    result = classify_finding(finding)

    assert result.original_vulnerabilities == ["BOLA", "IDOR"]
    assert finding.vulnerabilities == ["BOLA", "IDOR"]


def test_unknown_vulnerability_is_not_classified():
    finding = Finding(
        writeup_id="test-005",
        title="Example",
        vulnerabilities=["Unknown Vulnerability"],
    )

    result = classify_finding(finding)

    assert result.normalized_vulnerabilities == []
    assert result.category is None
    assert result.owasp == []
    assert result.cwe == []

def test_preserves_source_report_classifications():
    finding = Finding(
        writeup_id="nextcloud-001",
        title="Nextcloud BOLA",
        vulnerabilities=["BOLA", "IDOR"],
    )

    source_classification = {
        "category": "api_security",
        "owasp": ["API1:2023"],
        "cwe": ["CWE-639", "CWE-862", "CWE-863"],
        "cve": [],
    }

    result = classify_finding(
        finding,
        source_classification,
    )

    assert result.source_report.category == "api_security"
    assert result.source_report.owasp == ["API1:2023"]
    assert result.source_report.cwe == [
        "CWE-639",
        "CWE-862",
        "CWE-863",
    ]


def test_separates_source_references_from_knowledge_base():
    finding = Finding(
        writeup_id="nextcloud-002",
        title="Nextcloud BOLA",
        vulnerabilities=["BOLA"],
    )

    source_classification = {
        "category": "api_security",
        "owasp": ["API1:2023"],
        "cwe": ["CWE-639", "CWE-862", "CWE-863"],
    }

    result = classify_finding(
        finding,
        source_classification,
    )

    assert result.source_report.cwe == [
        "CWE-639",
        "CWE-862",
        "CWE-863",
    ]

    assert result.knowledge_base.cwe == []
    assert [item.value for item in result.knowledge_base.conditional_cwe] == ["CWE-639"]


def test_source_classification_is_optional():
    finding = Finding(
        writeup_id="test-optional",
        title="Unknown vulnerability",
        vulnerabilities=["Unknown Vulnerability"],
    )

    result = classify_finding(finding)

    assert result.source_report.cwe == []
    assert result.source_report.owasp == []
    assert result.knowledge_base.category is None


@pytest.mark.parametrize("label", ["IDOR", "BOLA"])
def test_user_controlled_key_evidence_promotes_cwe639_candidate(label):
    result = classify_finding(
        Finding("key-evidence", label, vulnerabilities=[label]),
        case_evidence={"user_controlled_object_key"},
    )
    assert [mapping.value for mapping in result.knowledge_base.cwe] == ["CWE-639"]
    assert result.knowledge_base.conditional_cwe == []
    assert result.knowledge_base.cwe[0].required_evidence == ("user_controlled_object_key",)


def test_invalid_case_evidence_is_rejected():
    with pytest.raises(ValueError, match="unsupported evidence fact"):
        classify_finding(
            Finding("bad-evidence", "IDOR", vulnerabilities=["IDOR"]),
            case_evidence={"text resembles an IDOR"},
        )


def test_registry_and_alias_index_are_immutable():
    from core.classification_engine import VULNERABILITY_ALIAS_INDEX

    with pytest.raises(TypeError):
        VULNERABILITY_REGISTRY["new"] = VULNERABILITY_REGISTRY["idor"]
    with pytest.raises(TypeError):
        VULNERABILITY_ALIAS_INDEX["new alias"] = "idor"
    assert VULNERABILITY_ALIAS_INDEX["idor"] == "idor"


@pytest.mark.parametrize(
    "mapping",
    [
        RegistryMapping("Access Control", "certain", "suggested", "rationale", ("https://example.org/ref",), "reviewed"),
        RegistryMapping("Access Control", "high", "invalid", "rationale", ("https://example.org/ref",), "reviewed"),
        RegistryMapping("Access Control", "high", "suggested", "rationale", ("https://example.org/ref",), "unknown"),
        RegistryMapping("Access Control", "high", "suggested", " ", ("https://example.org/ref",), "reviewed"),
        RegistryMapping("Access Control", "high", "suggested", "rationale", ("http://example.org/ref",), "reviewed"),
        RegistryMapping("Access Control", "high", "suggested", "rationale", (), "reviewed"),
    ],
)
def test_registry_rejects_invalid_mapping_metadata(mapping):
    definition = replace(VULNERABILITY_REGISTRY["idor"], category=mapping)
    with pytest.raises(ValueError):
        validate_registry({"idor": definition})
