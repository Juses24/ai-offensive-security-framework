
# AI-OSF Knowledge Base

Central repository for offensive security research
and reusable technical knowledge.

## Bug Bounty

- Web Security
- API Security
- Authentication
- Authorization
- Business Logic

## Writeup Intelligence

- Hack The Box
- Bugcrowd
- HackerOne
- Personal Research
- [Nextcloud Out-of-Office API — BOLA](writeups/hackerone/nextcloud-out-of-office-bola.md)

## Vulnerabilities

### API Security
- BOLA: [research note](vulnerabilities/api/bola.md) and separate registry classification.
- IDOR: registry classification; related to object-level authorization but not treated as a BOLA alias.
- BFLA: separate registry classification; a dedicated Markdown research note is not yet present.

Potential future API classifications include [Broken Authentication (API2:2023)](https://api-security.owasp.org/editions/2023/en/0xa2-broken-authentication/) and [Broken Object Property Level Authorization (API3:2023)](https://api-security.owasp.org/editions/2023/en/0xa3-broken-object-property-level-authorization/). They are not registry entries; mappings must be researched and reviewed before automatic suggestions are added.

The classifier registry in `core/classification_engine.py` is the source of automatic suggestions. Each mapping records its rationale, source references, and review status. Registry classifications are separate from classifications written in a report. Results distinguish CWE suggestions, conditional candidates, and reference-only entries. CWE-639 requires explicit `user_controlled_object_key` case evidence before it is promoted from candidate to suggestion; BFLA's CWE-285 is reference-only.

### Web Security
- To be added

## Exploitation Research

- Payloads
- Vulnerability Chains

## Methodologies

- Web Application Assessment
- API Security Assessment

## Knowledge Management Rules

1. Record original sources.
2. Separate verified facts from hypotheses.
3. Remove secrets and personal information.
4. Record reproducible evidence where available.
5. Link related vulnerabilities and techniques.
6. Keep entries updated as new information emerges.
