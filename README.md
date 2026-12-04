# DepGuard Rovo

**Deterministic Software Supply-Chain SBOM, Transitive CVE Blast-Radius, Copyleft License Gate, and Dual-Quorum CVE Waiver Workbench on Atlassian Forge.**

[![Live Demo](https://img.shields.io/badge/Live_Demo-GitHub_Pages-0052CC?style=flat-square)](https://cocvn157.github.io/depguard-codegeist-2026/)
[![Atlassian Forge](https://img.shields.io/badge/Atlassian_Forge-nodejs22.x-006644?style=flat-square)](./manifest.yml)
[![Vitest](https://img.shields.io/badge/Vitest-71_Passing-006644?style=flat-square)](#verification-and-tests)
[![License: MIT](https://img.shields.io/badge/License-MIT-42526E?style=flat-square)](./LICENSE)

![DepGuard Rovo Workbench](./demo/screenshot.png)

- **Live Standalone App (GitHub Pages):** https://cocvn157.github.io/depguard-codegeist-2026/
- **HD Demo Video (1280×720 30fps H.264):** https://cdn.jsdelivr.net/gh/cocvn157/depguard-codegeist-2026@media/depguard-demo.mp4
- **Hackathon Entry:** Atlassian Codegeist 2026 — Track 1 (`Apps for Software Teams`) + Best Rovo Agent & Skill / Best Rovo MCP Server / Best Teamwork Graph Integration Bonuses.

---

## Why DepGuard Rovo

Third-party dependency risk routinely slips through Jira release gates because vulnerability scanners emit noisy flat lists without answering four release-blocking questions:

1. **Is the vulnerability actively exploited and reachable?** DepGuard Rovo enforces deterministic CISA KEV and `CVSS >= 7.0` reachable call-graph + EPSS gates directly from CycloneDX 1.5 SBOMs and `package-lock.json` graphs.
2. **Does a transitive dependency contaminate proprietary code or provenance?** It detects strong copyleft licenses (`AGPL-3.0`, `GPL-3.0`, `GPL-2.0`, `SSPL-1.0`), Levenshtein typosquatting variants, and unsigned / maintainer-takeover packages.
3. **Which Jira squads and downstream microservices are in the blast radius?** It traces exact BFS lockfile paths (`root -> direct -> transitive`) and maps exposed services to owning Jira squads and open tickets via Atlassian Teamwork Graph URNs (`tg:service:...`, `tg:team:...`, `tg:user:...`).
4. **Who authorized an exception, for how long, and can the audit trail be tampered with?** Time-boxed CVE waivers strictly enforce `1–14` day auto-expiring TTLs and independent dual-quorum sign-off (`Security Lead` + `Engineering Lead`, blocking release-author self-approval), sealed into a FIPS 180-4 SHA-256 hash-chained ledger in `@forge/kvs`.

---

## Atlassian Forge Architecture (`manifest.yml`)

| Module | Key | Role |
| :--- | :--- | :--- |
| `jira:issuePanel` | `depguard-issue-panel` | Embedded SBOM gate, SVG blast-radius map, waiver desk & SHA-256 ledger inside Jira issues |
| `jira:globalPage` | `depguard-control-desk` | Full-viewport Supply-Chain Workbench across all microservices |
| `rovo:agent` | `depguard-supplychain-copilot` | Grounded AppSec Co-Pilot wired to `depguard-sbom-skill` and 3 Forge actions |
| `rovo:skill` | `depguard-sbom-skill` | Structured governance rules at `skills/depguard-sbom-skill/SKILL.md` |
| `rovo:mcp` | `depguard-mcp-server` | Native Forge MCP Server exposing `evaluate-sbom-gate`, `trace-cve-blast-radius`, `issue-cve-waiver` |
| `action` (×3) | `evaluate-sbom-gate`, `trace-cve-blast-radius`, `issue-cve-waiver` | Typed Forge actions backing both Rovo Agent and Rovo MCP Server |
| `trigger` | `depguard-issue-sbom-trigger` | Automated Jira `created` / `updated` issue re-audit appending SHA-256 receipts |
| `webtrigger` | `depguard-mcp-webtrigger` | Standards-compliant HTTP POST MCP JSON-RPC 2.0 endpoint (`initialize`, `tools/list`, `tools/call`) |

### Six Hard Policy Gates

1. **`KEV_ACTIVE_EXPLOIT`** — Blocks unwaived CISA KEV actively exploited vulnerabilities.
2. **`CVSS_REACHABLE_CVE`** — Blocks unwaived `CVSS >= 7.0` CVEs with reachable call-graph execution or `EPSS >= 0.50`.
3. **`COPYLEFT_LICENSE_CONTAMINATION`** — Blocks strong copyleft SPDX licenses (`AGPL`/`GPL`/`SSPL`) in proprietary services.
4. **`PROVENANCE_TYPOSQUAT_GUARD`** — Blocks unsigned packages, typosquats, or maintainer-takeover anomalies.
5. **`WAIVER_EXPIRATION_ENFORCEMENT`** — Rejects expired waivers and enforces the `<= 14-day` auto-expiring TTL ceiling.
6. **`DUAL_QUORUM_SIGNOFF`** — Requires distinct `SECURITY_LEAD` and `ENG_LEAD` approvers, strictly blocking author self-approval.

---

## Local Development & Verification (Windows PowerShell)

```powershell
# Install dependencies
npm.cmd install

# Type-check and build Custom UI bundle into static/dist/
npm.cmd run build

# Run 71 deterministic Vitest unit & integration tests
npx.cmd vitest run

# Run official @forge/manifest schema validation & @forge/lint AST checks
npm.cmd run validate:manifest
```

### Verification Summary

- **TypeScript (`tsc --noEmit`):** `0` errors
- **Vitest Suite (`npx.cmd vitest run`):** `71 / 71` passed across 5 test files (`sbomPolicyEngine`, `waiverQuorumAndLedger`, `blastRadiusAndMcp`, `forgeHandlers`, `edgeCases`)
- **Atlassian Forge Lint (`npm.cmd run validate:manifest`):** `Manifest validation: success=true, errors=0, warnings=0` and `Forge client-side AST lint: errors=0, warnings=0, approvals=0`
- **Chrome QA:** `1280×720` desktop & `390×844` mobile verified with `0` console errors, `0` page errors, `0px` horizontal overflow

---

## Deploy to Your Shared 90-Day Atlassian Forge Developer Site

```powershell
forge login
npm.cmd run build
npm.cmd run validate:manifest
forge register --name "DepGuard Rovo"
forge deploy -e development
forge install --site <your-90day-site>.atlassian.net --product jira --environment development
```

---

## Project Layout

```text
manifest.yml                       # Atlassian Forge manifest (nodejs22.x, Jira, Rovo, MCP, trigger, webtrigger)
skills/depguard-sbom-skill/SKILL.md# Rovo Skill governance specification
src/
  engine/
    types.ts                       # SBOM, CVE, Teamwork Graph, Waiver, Ledger, CycloneDX types
    sha256.ts                      # Deterministic FIPS 180-4 SHA-256 & canonical JSON
    fixtures.ts                    # 4 realistic microservice SBOM snapshots (PAY-142, AUTH-209, DATA-315, CORE-401)
    depGuardEngine.ts              # 6-gate evaluator, CycloneDX/lockfile parsers, BFS lineage, waivers, SHA-256 ledger
  mcpHandler.ts                    # Pure MCP JSON-RPC 2.0 handler (initialize, tools/list, tools/call)
  forgeDataService.ts              # @forge/kvs + @forge/api Jira integration layer
  rovoActions.ts                   # Rovo action handlers, Jira issue trigger, MCP webtrigger HTTP adapter
  index.ts                         # Forge Custom UI resolver & module entry exports
static/                            # React + Vite + IBM Plex + Lucide Custom UI & GitHub Pages standalone app
scripts/validate-manifest.mjs      # @forge/manifest + @forge/lint automated validator
tests/                             # 71 Vitest unit & integration tests
demo/screenshot.png                # 1280×720 verified workbench screenshot
```
