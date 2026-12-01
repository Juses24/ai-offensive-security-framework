
# BOLA - Broken Object Level Authorization

## Metadata

- Category: API Security
- OWASP: API1:2023 (reviewed mapping)
- CWE: CWE-639 (potential, conditional mapping)
- Severity: Context-dependent
- Status: Knowledge Base Entry
- Tags: BOLA, IDOR, API, Authorization, Access Control

## 1. Description

Broken Object Level Authorization occurs when an API
does not correctly verify whether the authenticated
user is authorized to access a requested object.

The vulnerability may allow users to access objects
belonging to other users or tenants.

## 2. Root Cause

Missing or insufficient authorization checks
at the object level.

## 3. Common Attack Surface

- GET /users/{id}
- GET /invoices/{id}
- GET /orders/{id}
- GET /documents/{id}
- PUT /profiles/{id}
- DELETE /resources/{id}

## 4. Discovery Methodology

1. Identify object identifiers.
2. Understand ownership relationships.
3. Identify two controlled test accounts.
4. Create test objects under each account.
5. Compare authorized and unauthorized access.
6. Test read and write operations where permitted.
7. Record HTTP evidence.
8. Evaluate the impact.

## 5. Evidence Requirements

- Account A and Account B ownership.
- Original request.
- Modified request.
- HTTP response.
- Proof that the object belongs to another account.
- Confirmation that access was unauthorized.

## 6. Important Distinctions

BOLA:
Authorization failure involving access to objects.

BFLA:
Authorization failure involving access to functions.

IDOR:
An insecure direct object reference is a common
implementation pattern associated with BOLA.

## 7. Potential Impact

- Unauthorized data disclosure.
- Unauthorized modification.
- Unauthorized deletion.
- Cross-tenant data exposure.
- Business impact depending on affected resources.

## 8. Remediation

- Enforce object-level authorization server-side.
- Validate ownership on every relevant operation.
- Apply tenant isolation.
- Avoid relying on unpredictable identifiers
  as an authorization mechanism.
- Add authorization regression tests.

## 9. Vulnerability Chaining

Potential combinations to investigate:

- BOLA + Sensitive Information Disclosure.
- BOLA + Mass Assignment.
- BOLA + Business Logic Abuse.
- BOLA + Broken Function Level Authorization.

Each combination requires independent validation.

## 10. References

- [OWASP API Security Top 10 — API1:2023](https://api-security.owasp.org/editions/2023/en/0xa1-broken-object-level-authorization/)
- [CWE-639 — Authorization Bypass Through User-Controlled Key](https://cwe.mitre.org/data/definitions/639.html)
- [CWE-862 — Missing Authorization](https://cwe.mitre.org/data/definitions/862.html)
- [CWE-863 — Incorrect Authorization](https://cwe.mitre.org/data/definitions/863.html)

## 11. AI-OSF Classification

- Category: API Security (reviewed; supported by the API1:2023 scope).
- OWASP: API1:2023 (reviewed; API1 covers object-level authorization failures).
- CWE: CWE-639, medium confidence, potential and conditional.
- CWE rationale: CWE-639 applies when authorization is bypassed through a user-controlled key. BOLA is broader than this mechanism, so the engine exposes CWE-639 only as a conditional candidate until structured `user_controlled_object_key` evidence is provided.
- Review status: The OWASP mapping is reviewed. CWE-639 remains conditional; after explicit case evidence it can be emitted as a potential suggestion while retaining its conditional review state.
- CWE-862 and CWE-863 are contextual references in this note; the registry does not suggest them automatically without case-specific evidence.
## Related Writeups

### Nextcloud Out-of-Office API — BOLA

- Platform: HackerOne
- Vulnerability: Broken Object Level Authorization
- OWASP: API1:2023
- CWE: CWE-639 (proposed)
- Verification: Author-reported, not independently verified

Detailed analysis:

[Nextcloud Out-of-Office API — BOLA](../../writeups/hackerone/nextcloud-out-of-office-bola.md)

### Reusable Security Patterns

- User-controlled object identifiers.
- Missing ownership validation.
- Cross-user access to private resources.
- Authorization inconsistencies across API endpoints.
