<div align="center">
  <img src="assets/ai-osf-mark.svg" alt="AI-OSF geometric shield logo" width="148">
  <h1>AI Offensive Security Framework</h1>
  <p><strong>Structured security research. Traceable findings. Explicit classifications.</strong></p>
  <p>A Python research framework for organizing vulnerability knowledge and processing security writeups.</p>
</div>

---

AI-OSF currently provides a deterministic workflow for validating Markdown writeups, extracting structured findings, and mapping known vulnerability labels to knowledge-base suggestions. It preserves the report's original labels and classifications separately from AI-OSF's own mappings.

The project is under active development. It does not currently scan targets, run penetration tests, or provide AI-driven analysis.

## Contents

- [Current capabilities](#current-capabilities)
- [How processing works](#how-processing-works)
- [Quick start](#quick-start)
- [Install](#install)
- [Use the CLI](#use-the-cli)
- [Use the Python API](#use-the-python-api)
- [Knowledge base](#knowledge-base)
- [Project layout](#project-layout)
- [Tests and CI](#tests-and-ci)
- [Roadmap](#roadmap)
- [Responsible use](#responsible-use)
- [Contributing](#contributing)

## Current capabilities

| Area | Available now |
|---|---|
| Writeup input | Markdown files with YAML Front Matter |
| Validation | 5 MiB raw input limit, required fields and types, endpoint method/path, severity, verification consistency, duplicate YAML key rejection, UTF-8/read errors |
| Extraction | Vulnerability labels, affected endpoints, severity, impact, evidence, verification state, confidence, and source URL |
| Evidence provenance | Stable evidence IDs, source-section locators, source-document and content SHA-256 digests; optional explicit origin, observation time, review and evidence verification state |
| Classification | Exact alias matching for BOLA, IDOR, and BFLA; unknown labels remain unclassified |
| Intelligence search | Optional offline search over extracted findings with bounded text and structured filters |
| Finding correlation | Optional deterministic API for explainable exact, strong, and contextual candidates; never merges findings |
| Provenance | Original labels and source-declared references remain distinct from Knowledge Base suggestions; mappings carry rationale, source links, and review state |
| Output | Structured Python result and human-readable CLI output with mapping evidence |
| Intelligence export | Deterministic JSON and Markdown exports for findings and pipeline results; raw evidence and source URLs are omitted |

The classifier uses explicit aliases, not fuzzy text similarity. The current mappings are:

| Classification | Category | OWASP taxonomy | CWE suggestion / candidate | CWE review status |
|---|---|---|---|---|
| BOLA | API Security | [API1:2023](https://api-security.owasp.org/editions/2023/en/0xa1-broken-object-level-authorization/) | CWE-639 (medium confidence, potential; conditional candidate until evidence is supplied) | Conditional: requires `user_controlled_object_key` evidence |
| IDOR | Access Control | [A01:2025](https://top10.owasp.org/2025/A01_2025-Broken_Access_Control/) — general Web Top 10, not API taxonomy | CWE-639 (medium confidence, potential; conditional candidate until evidence is supplied) | Conditional: CWE-639 only covers bypass through a user-controlled key; generic IDOR is broader |
| BFLA | Access Control | [API5:2023](https://api-security.owasp.org/editions/2023/en/0xa5-broken-function-level-authorization/) | CWE-285 is reference-only and is never emitted as a suggestion | Needs review: MITRE discourages CWE-285 for real-world mapping because it is abstract |

Each registry mapping carries a rationale, authoritative source URL, and review status. The CLI separates ordinary CWE suggestions, conditional candidates, and reference-only entries. CWE-639 moves from conditional candidate to suggestion only when the caller provides explicit structured evidence; the engine never infers this from prose. These are Knowledge Base mappings, not claims that a writeup's finding was independently verified. BOLA, IDOR, and BFLA are represented separately; the engine does not infer one from another.

## How processing works

The command-line interface calls the same pipeline exposed by the Python API. The pipeline validates the input, parses its Front Matter and body, extracts a finding, then classifies recognized labels.

Writeup files are limited to **5 MiB (5 × 1024 × 1024 bytes)**, measured before UTF-8 decoding. Path-based reads are bounded and detect files that change while being read; callers that provide `source_bytes` to `parse_writeup` or `validate_writeup` receive the same size check. Oversized inputs are rejected without truncation: validation returns a stable error, parsing raises `WriteupParseError`, and the processing pipeline raises `WriteupValidationError`. This limit does not alter Schema 1.0 handling for inputs within the bound.

When a writeup contains non-empty `Technical Evidence`, AI-OSF creates an immutable evidence item linked to the finding and source document. Its ID is deterministic for the writeup ID and section locator. The model stores a content digest and a digest of the original Markdown bytes; integrity checks detect content changes but do not establish that a claim is true. Legacy writeups remain valid: absent provenance is represented as `origin=None`, `unreviewed`, and `unverified`; no observation time or origin is inferred.

New writeups may explicitly describe the evidence section in Front Matter:

```yaml
evidence_provenance:
  origin: "author_reported" # author_reported | operator_observed | tool_output | third_party | inference
  observed_at: "2026-11-24T10:30:00Z" # timezone required
  review_status: "unreviewed" # unreviewed | reviewed | rejected
  verification_status: "unverified" # unverified | independently_verified | disputed
```

These are declarations supplied by the writeup author or operator; AI-OSF does not independently validate their truth. In particular, `inference` remains an inference and does not become an observation because it has a hash.

```mermaid
flowchart LR
    MD[Markdown writeup] --> CLI[CLI or Python API]
    CLI --> PIPE[Processing pipeline]
    PIPE --> VAL[Writeup validator]
    VAL --> PARSE[Writeup parser]
    PARSE --> EXT[Finding extractor]
    EXT --> CLASS[Classification engine]
    CLASS --> RESULT[Pipeline result]
    REG[(Explicit vulnerability registry)] --> CLASS
    SRC[Source report references] --> RESULT
    KB[Knowledge Base suggestions] --> RESULT
```

`Source report` values come from the writeup. `Knowledge Base` values come from the in-code registry. The Markdown knowledge entries are curated reference material; the classifier does not load or derive mappings from those Markdown files.

## Quick start

From a shell with Python 3.14 installed (the version used by the current CI workflow):

```bash
git clone https://github.com/Juses24/ai-offensive-security-framework.git
cd ai-offensive-security-framework
python3.14 -m venv .venv
source .venv/bin/activate
python -m pip install .
ai-osf process knowledge/writeups/hackerone/nextcloud-out-of-office-bola.md
```

On Windows PowerShell, activate the environment with:

```powershell
.venv\Scripts\Activate.ps1
```

The sample writeup is an analysis of a public report. Its technical claims are marked as author-reported and have not been independently reproduced by AI-OSF.

## Install

AI-OSF can be installed from a source checkout; the repository does not publish release artifacts. Supported Python versions are CPython 3.11 through 3.15.

For a standard local install, run this from the repository root in an activated virtual environment:

```bash
python -m pip install .
ai-osf --help
```

For development, install the pinned `uv` version (`0.13.17`), then sync the committed lockfile. This installs the project and its console command in the environment:

```bash
uv sync --locked --all-groups
```

The lockfile contains exact versions and artifact hashes for runtime and development dependencies. `requirements.txt` is an exported, hash-checked pip-compatible lock for users who prefer pip; install it with `python -m pip install --require-hashes -r requirements.txt`. Regenerate it after dependency changes with `uv export --locked --all-groups --no-emit-project --format requirements-txt --output-file requirements.txt`.

## Use the CLI

Inspect the command structure and installed version:

```bash
ai-osf --help
ai-osf --version
```

### Command reference

| Command | Purpose | Exit status |
|---|---|---|
| `ai-osf process <writeup> [--case-evidence FACT]` | Validate, parse, extract, and classify a writeup | `0` on success; non-zero on validation or input failure |
| `ai-osf validate <writeup>` | Run Schema 1.0 validation only | `0` for valid input; non-zero for invalid or inaccessible input |
| `ai-osf --help` | Display commands and options | `0` |
| `ai-osf --version` | Display the installed version | `0` |
| `python -m tools.ai_osf <command>` | Run the CLI from a source checkout | Same exit behavior as the installed command |

Process and classify a writeup:

```bash
ai-osf process knowledge/writeups/hackerone/nextcloud-out-of-office-bola.md
```

When a report supports the structured fact that a user-controlled key selects another user's object, explicitly provide it on the command line:

```bash
ai-osf process --case-evidence user_controlled_object_key knowledge/writeups/hackerone/nextcloud-out-of-office-bola.md
```

This evidence fact is accepted only for classification; it does not independently verify the writeup or any evidence item. Unknown evidence facts are rejected by the CLI.

`python -m tools.ai_osf` remains available for source-checkout use.

Validate a writeup without running extraction or classification:

```bash
ai-osf validate knowledge/writeups/hackerone/nextcloud-out-of-office-bola.md
```

The `validate` command reuses the Schema 1.0 validator and does not extract or classify findings. Valid writeups print a concise success message; invalid or unreadable files return a non-zero status with diagnostics that do not echo the file path or writeup content. Inputs larger than 5 MiB are rejected. The standalone `python -m tools.writeup_validator` command remains available.

The processing command prints finding fields, source-report classifications, Knowledge Base suggestions, and related concepts. It omits external evidence URLs from normal CLI output because URLs can contain credentials or tokens; the full reference remains available on the Python result. Validation errors are reported in the terminal and return a non-zero exit status.

## Use the Python API

```python
from pathlib import Path

from core.pipeline import process_writeup

result = process_writeup(
    Path("knowledge/writeups/hackerone/nextcloud-out-of-office-bola.md"),
    case_evidence={"user_controlled_object_key"},
)

print(result.finding.title)
print(result.classification.original_vulnerabilities)
print(result.classification.normalized_vulnerabilities)
print([item.value for item in result.classification.knowledge_base.categories])
print([item.value for item in result.classification.knowledge_base.cwe])
print([item.value for item in result.classification.knowledge_base.conditional_cwe])
```

`process_writeup` raises `WriteupValidationError` when schema validation fails. The returned `PipelineResult` contains the parsed document, extracted finding, and classification result.
The optional `case_evidence` argument accepts the structured fact `user_controlled_object_key`; provide it only when the report supports that mechanism. Without it, CWE-639 remains a conditional candidate.

## Export intelligence

The offline export API produces a versioned JSON or Markdown representation of one or more findings. It accepts a `Finding`, a `PipelineResult`, or an iterable of either:

```python
from core.export import export_intelligence

json_report = export_intelligence(result)
markdown_report = export_intelligence([result], format="markdown")
```

The JSON root identifies the format as `ai-osf-intelligence` version `1.0`. Findings are ordered by identifier and canonical exported content; duplicate inputs are retained. Writeup-declared verification and classification are labeled separately from Knowledge Base mappings, and AI-OSF verification is explicitly reported as not performed. Evidence exports contain bounded provenance and integrity metadata, not raw evidence content or external source URLs. Impact/description text is omitted unless `include_impact=True`; enabling it may include untrusted writeup text, so callers should handle the returned string accordingly.

Markdown output escapes untrusted strings for readable rendering. The aggregate export payload and final rendered output are each limited to 8 MiB, including any expansion caused by JSON or Markdown escaping. Neither format asserts that a finding is valid or independently verified: matching hashes establish recorded integrity only, and deterministic export does not establish factual accuracy. This representation is an AI-OSF format and does not claim compatibility with external reporting platforms. The API returns text and does not access files, networks, or external services.

## Search findings

The optional Intelligence Search API searches already-extracted `Finding` or `PipelineResult` objects. It does not read files, contact services, invoke AI, modify findings, or change classification. Search is lexical and structured; it is not semantic similarity or proof that findings are related.

```python
from core.search import SearchFilters, search_findings
from tools.cli_utils import safe_terminal_text

response = search_findings(
    processed_results,
    query="object access",
    filters=SearchFilters(cwe="CWE-639", severity="high"),
    match="all",
    limit=50,
)

for result in response.results:
    print(safe_terminal_text(result.finding.writeup_id), result.matched_fields)
print(response.total_matches, response.truncated)
```

Free text is a case-insensitive substring search over the finding ID, title, impact/description, vulnerability labels, severity, endpoint method/path, and declared `verification_status`. Evidence content, source URLs, and the `independently_reproduced` boolean are excluded. Search results do not include snippets or content in their normal representation. A result retains the original finding and optional classification object for deliberate use; callers should still handle those source values as untrusted and sensitive.

`SearchFilters` supports title and description substring filters, and exact case-insensitive vulnerability, CWE, OWASP, severity, finding ID, and declared verification status filters. CWE and OWASP matching is exact after conservative Unicode NFC, whitespace, and case normalization; a partial identifier does not match. CWE/OWASP search is available when a `PipelineResult` supplies classification data; direct `Finding` inputs do not have those fields. Source-declared classifications, ordinary Knowledge Base mappings, conditional CWE candidates, and reference-only CWE entries remain distinguishable in `matched_fields`. No technology filter is available because the current finding model has no structured technology field.

Criteria use AND by default; `match="any"` uses OR across the supplied query and filters. An empty query/filter is ignored, and no active criteria returns all input records up to the result limit. Duplicate input occurrences are retained. Results sort deterministically by normalized finding ID and searchable fields; exact ties retain input order. The response includes the total matching count and whether `limit` truncated the results.

Input collections, text fields, aggregate indexed text, query size, and result limits are bounded. Invalid structures and over-limit inputs raise sanitized `ValueError`s. Declared verification status is searchable only as declared input; search never verifies or elevates trust. Matching text is not evidence that findings share a cause or are duplicates.

## Correlate findings

Correlation is an optional, offline API. It does not change `process_writeup`, Schema 1.0, extracted findings, or classification results. It compares only bounded title, vulnerability-label, and endpoint method/path fields from existing `Finding` objects:

```python
from core.correlation import correlate_findings

candidates = correlate_findings([first_result.finding, second_result.finding])
for candidate in candidates:
    print(candidate.left_finding_id, candidate.right_finding_id)
    print(candidate.strength, candidate.reason, candidate.matched_fields)
```

The versioned fingerprint uses Unicode NFC normalization, case folding and whitespace normalization for titles and vulnerability labels, and uppercasing for endpoint methods. Endpoint path case and slash distinctions are preserved. Evidence text, impact prose, URLs, provenance, severity, and verification declarations are excluded. Results are ordered deterministically and include stable candidate IDs, finding fingerprints, match reasons, matched field names, and limitations; they do not include normalized raw values.

`exact` means the compared structured fields match. `strong` means vulnerability labels and complete endpoint context (each endpoint has a method and path) match while titles differ. `contextual` means vulnerability and complete endpoint context overlap, or the same title and vulnerability labels provide a candidate when endpoint context is unavailable, incomplete, or differs. Missing or partial endpoint data is never described as an endpoint difference and does not count as a matched field. With the same title and vulnerability labels, no endpoints on either finding yields `same_title_and_vulnerability_endpoint_context_unavailable`; endpoint data present on only one side, or any endpoint missing a method or path, yields `same_title_and_vulnerability_endpoint_context_incomplete`. Complete but conflicting endpoint sets yield `same_title_and_vulnerability_with_endpoint_difference`. In these cases only `title` and `vulnerabilities` appear in `matched_fields`. For different titles, candidates require matching vulnerability labels and complete matching endpoint context; incomplete endpoint data is insufficient. These are deterministic rule names, not probabilities. They do not establish that two findings share a root cause or are verified duplicates; review candidates before relating records. The engine never merges, edits, or reclassifies findings. Input, field, comparison, and result counts are bounded; over-limit or malformed inputs raise a sanitized `ValueError`.

## Agent integration foundation

The `agents` package provides a minimal, provider-independent contract for future offline integrations. Providers implement the `Agent` protocol and advertise capabilities from `AgentCapability`; AI-OSF does not execute provider commands or make network requests.

```python
from agents import (
    AgentCapability,
    AgentRequest,
    MockSecurityAgent,
)

request = AgentRequest(
    request_id="synthetic-request-001",
    capability=AgentCapability.ANALYZE_WRITEUP,
    writeup_id="synthetic-writeup-001",
    input_text="Synthetic local writeup text",
    declared_verification_status="author_reported",
)

response = MockSecurityAgent().analyze(request)
```

`AgentRequest` contains a bounded logical writeup identifier, one declared capability, bounded untrusted input text, and the writeup's declared verification status. `AgentResponse` contains proposal-only findings, logical evidence references, and warnings. It has no independent-verification field, and agent proposals do not modify AI-OSF findings or elevate declared evidence verification.

The `normalize_agent_payload` API accepts JSON text/bytes or a mapping with `format: "ai-osf-agent-result"` and `version: "1.0"`. Supported findings use `title`, optional `description`, `vulnerability_labels`, `severity`, `confidence`, `endpoints`, `evidence_references`, and `metadata`. Unknown fields are reported in `quarantined_fields`; they are not silently interpreted or promoted to AI-OSF evidence.

Normalization returns existing `Finding` objects and attaches only supplied, integrity-checked `EvidenceItem` objects whose IDs or source locators match an evidence reference. External payload metadata and evidence text cannot create evidence or establish verification; `independently_reproduced` remains false. The result never adds an external URL or raw evidence content to ordinary exports.

Use `AgentResultAdapter` to bind a provider-independent `Agent` implementation to the normalizer. The adapter verifies the response agent identity, request ID, and capability, then reuses `normalize_agent_response`. `normalize_agent_output` can alternatively accept an `AgentResponse`, JSON text/bytes, or a supported mapping directly. Adapters should keep provider SDK calls and network behavior outside the `agents` core contract and must treat every result as untrusted input.

The current `MockSecurityAgent` is deterministic and performs no external operations. It is for contract tests and local integration development only. Provider implementations must preserve source identity and provenance, reject malformed or over-limit input, emit no raw secret-bearing URLs, and remain separate from core parsing, classification, correlation, search, export, and schema validation.

## Knowledge base

The current knowledge base combines Markdown research references with a small deterministic classification registry in `core/classification_engine.py`.

```text
knowledge/
├── README.md
├── vulnerabilities/
│   └── api/
│       └── bola.md
└── writeups/
    ├── WRITEUP_TEMPLATE.md
    └── hackerone/
        └── nextcloud-out-of-office-bola.md
```

- `knowledge/vulnerabilities/` contains reusable vulnerability notes.
- `knowledge/writeups/` contains the writeup template and sourced case studies.
- `skills/` contains research guidance; the current web/API skill is at [`skills/webapi/SKILL.md`](skills/webapi/SKILL.md).
- The registry contains only explicit aliases and mappings. A Markdown note does not automatically add a classifier entry.

When adding research, retain source attribution, distinguish author-reported from independently reproduced information, remove secrets and personal data, and label hypotheses clearly.

## Project layout

```text
.
├── agents/                       # Reserved for future agent modules
├── assets/ai-osf-mark.svg        # Project mark used above
├── core/
│   ├── classification_engine.py  # Exact alias registry and result models
│   ├── correlation.py            # Deterministic finding correlation candidates
│   ├── export.py                 # Deterministic JSON and Markdown intelligence exports
│   ├── search.py                 # Deterministic offline finding search
│   └── pipeline.py               # Validation, parsing, extraction, classification
├── integrations/                 # Integration package placeholder
├── knowledge/                    # Research notes and writeups
├── skills/                       # Security research guidance
├── tests/                        # Automated test suite
├── tools/
│   ├── ai_osf.py                 # CLI entry point
│   ├── finding_extractor.py
│   ├── writeup_parser.py
│   └── writeup_validator.py
└── .github/workflows/tests.yml   # CI test workflow
```

## Tests and CI

Run the test suite from the repository root with the locked development environment:

```bash
uv run --locked python -m pytest -v
```

The tests cover parsing, validation, extraction, classification, pipeline behavior, and CLI outcomes. The [GitHub Actions workflow](.github/workflows/tests.yml) runs the full suite on Python 3.11 through 3.15 for pushes and pull requests targeting `main`, and supports manual dispatch. CI uses `uv sync --locked` so dependency drift fails instead of silently updating the lock.

## Roadmap

The following items are planned; they are not current capabilities:

1. Expand the classification registry through explicit, reviewed mappings with focused tests.
2. Define a versioned knowledge-entry schema and contribution guidance.
3. Improve structured reporting and vulnerability relationship analysis.
4. Evaluate AI-assisted analysis and external integrations after their data boundaries, configuration, and review requirements are designed.

[Broken Authentication (API2:2023)](https://api-security.owasp.org/editions/2023/en/0xa2-broken-authentication/) and [Broken Object Property Level Authorization (API3:2023)](https://api-security.owasp.org/editions/2023/en/0xa3-broken-object-property-level-authorization/) are candidate additions because they fit the existing Web/API research scope. They remain unclassified until their aliases, mapping rationale, CWE fit, and source references have been reviewed.

No active target testing, autonomous attack execution, AI provider integration, or MCP integration is currently implemented.

## Responsible use

AI-OSF currently processes local writeups and bundled research material; it does not execute security tests against targets. Use findings and research workflows only for systems and data you are authorized to assess.

When documenting or later extending active testing capabilities, keep scope explicit, use controlled accounts and test data, avoid destructive actions, preserve operation logs, and require human approval for testing activity. Never include credentials, tokens, private data, or other secrets in writeups or commits.

## Contributing

Contributions should keep behavior reproducible and claims traceable. Before opening a change:

1. Keep classification aliases explicit and avoid similarity-based automatic matches.
2. Include a rationale, authoritative references, and a review status for each mapping; explain any context limits.
3. Preserve original report labels and keep source references separate from Knowledge Base suggestions.
4. Include tests for behavior changes and update documentation when commands or capabilities change.
5. Run `python -m pytest -v` and `git diff --check` from the repository root.
6. Attribute external research and remove secrets or personal data from examples.

There is no separate contribution guide at this time.
