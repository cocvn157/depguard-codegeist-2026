---
name: depguard-sbom-skill
description: Audit CycloneDX SBOMs and dependency lockfiles for CISA KEV active exploits, reachable CVSS >= 7.0 CVEs, AGPL/GPL copyleft license contamination, typosquat provenance risks, Teamwork Graph owning-squad blast radius, and dual-quorum time-boxed CVE waivers.
---

# DepGuard Rovo Software Supply-Chain Skill

Use this skill whenever an AppSec Engineer, Release Lead, or Service Owner asks whether a Jira release ticket's third-party dependency graph is safe to ship, needs to trace a transitive CVE across microservices to owning Jira squads, or wants to record a dual-quorum time-boxed CVE waiver.

## Mandatory Supply-Chain Governance Rules

1. **Always ground verdicts in live DepGuard tool output**:
   - Call `evaluate-sbom-gate` first to inspect all 6 hard gates (`KEV_ACTIVE_EXPLOIT`, `CVSS_REACHABLE_CVE`, `COPYLEFT_LICENSE_CONTAMINATION`, `PROVENANCE_TYPOSQUAT_GUARD`, `WAIVER_EXPIRATION_ENFORCEMENT`, and `DUAL_QUORUM_SIGNOFF`).
   - Cite exact Jira keys (e.g. `PAY-142`, `AUTH-209`), Package URLs (`pkg:npm/...`), CVE IDs, CVSS/EPSS scores, SPDX license identifiers, and Teamwork Graph URNs (`tg:service:...`, `tg:team:...`, `tg:user:...`).
2. **Trace exact transitive lockfile paths and owning squads**:
   - Call `trace-cve-blast-radius` to inspect how a flagged transitive dependency enters the service (`root -> direct -> transitive`) and which downstream microservices and Jira squads are impacted via Atlassian Teamwork Graph.
3. **Strictly enforce dual-quorum time-boxed CVE waivers**:
   - Call `issue-cve-waiver` only when explicitly requested to issue a compensating-control waiver.
   - Waiver duration must be between `1` and `14` days (auto-expiring); reject any request exceeding `14` days.
   - Require two distinct approvers (`SECURITY_LEAD` + `ENG_LEAD`), neither of whom may be the release/PR author.
   - Always return the verified FIPS 180-4 SHA-256 ledger hash for audit traceability.
