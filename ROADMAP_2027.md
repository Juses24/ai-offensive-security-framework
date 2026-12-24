# AI-OSF 2027 Technical Roadmap

## Verified current capabilities

The following capabilities are present in the current `main` branch:

- Schema 1.0 Markdown writeups with bounded 5 MiB input reads.
- Required-field, type, YAML, endpoint, severity, verification, and evidence-provenance validation.
- Deterministic finding extraction and explicit-vulnerability classification.
- Evidence records with source locators, provenance, verification state, and SHA-256 integrity metadata.
- Separate source-report classifications and Knowledge Base mappings.
- Deterministic finding correlation.
- Bounded offline finding search.
- Versioned JSON and Markdown export.
- Installable `ai-osf` CLI and `python -m tools.ai_osf` source-checkout support.
- `ai-osf process <writeup>` and merged `ai-osf validate <writeup>` commands.
- Python 3.11–3.15 CI coverage.

The repository does not currently execute security tests, exploitation, network agent workflows, or autonomous orchestration.

## Recommendations

### Agent integration maturity

The next maturity step is a provider-independent agent contract, not direct provider orchestration. PR #13 proposes that foundation but is not yet merged. Until it is merged, agent normalization, provider adapters, and CLI agent commands remain blocked.

After the foundation merges, normalize external results through explicit, deterministic mapping rules. Preserve source identity, evidence references, provenance, and declared verification. Unknown metadata must be retained or reported rather than silently discarded.

### Security and evidence handling

1. Centralize safe terminal diagnostics and make every CLI path produce bounded, secret-free errors.
2. Add regression tests for malformed UTF-8, oversized input, changed files, unreadable files, symlinks, terminal controls, source URLs, PII markers, and evidence metadata.
3. Keep evidence content and external URLs out of normal CLI and export surfaces unless an explicitly reviewed API requires it.
4. Keep declared verification, evidence review state, evidence provenance, and AI-OSF independently established verification separate.
5. Use safe synthetic fixtures in tests and documentation. Never commit credentials or real report secrets.

### Architecture improvements

- Extract stable CLI rendering and error helpers into a small CLI package surface.
- Keep provider adapters outside core engines and do not import external agent providers in core modules.
- Add a versioned internal normalization envelope before introducing external agent results.
- Preserve deterministic sorting and bounded inputs across all engines.
- Expand public API documentation only after behavior is stable and tested.
- Add package-level deprecation and compatibility tests before any later schema transition.

### Prioritized development tasks

| Priority | Task | Dependency |
|---|---|---|
| P0 | Merge the `ai-osf validate` command and verify it on `main` | None |
| P0 | Add safe missing/read-error and malformed-input regressions | None |
| P1 | Merge the provider-independent agent contract | None |
| P1 | Implement bounded external-agent result normalization | Agent contract merged |
| P1 | Add evidence/provenance migration and compatibility fixtures | Existing Schema 1.0 remains stable |
| P1 | Add CLI case-evidence usability and invalid-fact redaction tests | Independent PR #12 review |
| P2 | Unify CLI help, diagnostics, and output destination behavior | Existing CLI stable |
| P2 | Expand search/export/correlation interoperability tests | Existing engines |
| P2 | Add a focused documentation and examples validation suite | Documentation structure is stable |
| P3 | Evaluate Schema 2.0 in a separate proposal | Existing Schema 1.0 compatibility work complete |

Small tasks should remain isolated in separate branches and PRs. Schema changes require explicit approval and a documented migration path.

## Features that remain out of scope

Until the foundation is mature, AI-OSF should not add:

- Autonomous target scanning or exploitation.
- Arbitrary command execution from agent output.
- Agent-driven scheduling or hidden background services.
- Provider marketplaces or automatic provider selection.
- Network calls in core engines.
- Automatic promotion of agent claims to independently verified findings.
- Silent metadata merging or provenance loss.
- Breaking changes to Schema 1.0 or existing public Python APIs.
- Schema 2.0 implementation without an approved migration and compatibility plan.

## Dependencies

- PR #11 is merged and should remain the baseline for validation CLI behavior.
- PR #12 is open and must merge before `main` is treated as having structured process-case evidence CLI support.
- PR #13 is open and must merge before agent normalization is implemented.
- PR #14 is open and independently improves process read-diagnostic safety.
- Documentation work should be revised after the open CLI and agent PRs merge to avoid duplicate or conflicting instructions.
