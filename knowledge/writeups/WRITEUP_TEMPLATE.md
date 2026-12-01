
---
schema_version: "1.0"

id: "unique-writeup-id"
title: "Writeup title"

source:
  platform: ""
  author: null
  url: ""
  report_id: null
  published_at: null

target:
  name: ""
  application_type: ""
  technology_stack: []
  affected_versions: []
  affected_endpoints: []

classification:
  category: ""
  vulnerability: []
  owasp: []
  cwe: []
  cve: []

severity:
  value: "unknown"
  cvss: null
  source: ""

verification:
  status: "author_reported"
  independently_reproduced: false

# Optional metadata for the Markdown Technical Evidence section.
# Omit this block when provenance is not explicitly known.
# evidence_provenance:
#   origin: "author_reported" # author_reported | operator_observed | tool_output | third_party | inference
#   observed_at: "2026-11-24T10:30:00Z" # ISO-8601 timestamp with timezone
#   review_status: "unreviewed" # unreviewed | reviewed | rejected
#   verification_status: "unverified" # unverified | independently_verified | disputed

confidence: "medium"

intelligence:
  attack_surface: []
  techniques: []
  detection_patterns: []
  related_vulnerabilities: []
  potential_chains: []

tags: []
related_skills: []

research:
  status: "analyzed"
  created_at: ""
  updated_at: ""

---

# Executive Summary

Brief description of the vulnerability and discovery.

# Target Context

- Application type:
- Technology stack:
- Authentication required:
- Attack surface:
- Scope / authorization context:

# Affected Endpoints

List affected endpoints, HTTP methods and parameters.

# Vulnerability Details

- Vulnerability:
- Root cause:
- Affected component:
- Preconditions:
- Security boundary violated:

# Discovery Methodology

Step-by-step explanation of how the vulnerability was identified.

# Technical Evidence

- HTTP requests:
- HTTP responses:
- Parameters:
- Relevant headers:
- Logs:
- Screenshots:

Remove credentials, tokens and personal data.

# Exploitation Analysis

- Exploitation conditions:
- Reproducibility:
- Potential impact:
- Limitations:

# Impact Analysis

- Confidentiality:
- Integrity:
- Availability:
- Business impact:

# Vulnerability Chaining

- Initial vulnerability:
- Secondary vulnerability:
- Required conditions:
- Combined impact:
- Chain validation:

# Lessons Learned

- What was overlooked?
- What indicators revealed the vulnerability?
- What alternative tests could have helped?

# Detection Patterns

Reusable indicators and techniques for future assessments.

# Remediation

Technical recommendations.

# References

- Original writeup:
- OWASP:
- CWE:
- CVE:
- Additional research:

# Research Notes

Separate verified facts, author-reported claims and AI-OSF hypotheses.
