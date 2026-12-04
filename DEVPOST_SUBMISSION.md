# Atlassian Codegeist 2026 Submission — DepGuard Rovo

- **App Name:** DepGuard Rovo
- **Primary Track:** Track 1 — Apps for Software Teams (`$120,000` cash prize pool)
- **Bonus Categories Targeted (`$1,500` each):**
  - Best Rovo Agent & Skill (`rovo:agent` + `rovo:skill`)
  - Best Rovo MCP Server Integration (`rovo:mcp` + `webtrigger` MCP JSON-RPC 2.0 endpoint + 3 typed Forge `action` modules)
  - Best Teamwork Graph Integration (`read:graph:issue:jira`, `read:graph:issue-comment:jira`, `read:graph:issue-remote-link:jira`, `read:graph:project:jira`, `read:graph:page:confluence`, `read:graph:team:atlassian`, `read:graph:user:atlassian`)
- **Submission Deadline:** December 23, 2026 (`03:00 VN`)

## Problem Statement

Software teams ship microservices built from hundreds of transitive third-party dependencies, yet Jira release tickets rarely enforce deterministic software supply-chain gates. An actively exploited CISA KEV vulnerability hidden two levels deep in a lockfile, an `AGPL-3.0-only` copyleft dependency pulled into a proprietary service, or an unsigned typosquat package can slip past review while expired or self-approved waivers leave teams exposed across downstream microservices without knowing which Jira squads own the blast radius.

## What DepGuard Rovo Delivers

1. **Deterministic 6-Gate SBOM & Lockfile Engine (`jira:issuePanel` + `jira:globalPage`):**
   - Evaluates CycloneDX 1.5 SBOMs and `package-lock.json` dependency graphs across 6 hard policy gates (`KEV_ACTIVE_EXPLOIT`, `CVSS_REACHABLE_CVE`, `COPYLEFT_LICENSE_CONTAMINATION`, `PROVENANCE_TYPOSQUAT_GUARD`, `WAIVER_EXPIRATION_ENFORCEMENT`, `DUAL_QUORUM_SIGNOFF`), producing an auditable verdict (`BLOCKED`, `WAIVED`, `CLEARED`) and `0–100` gate score.
2. **Interactive SVG Transitive Dependency & Teamwork Graph Squad Blast-Radius Map:**
   - Visualizes exact BFS dependency paths (`Root Service -> Direct Deps -> Flagged Transitive Packages -> Impacted Microservices & Owning Jira Squads`). Clicking any package isolates its lineage, CVSS/EPSS/KEV telemetry, call-graph entry symbol, and affected Teamwork Graph squad URNs (`tg:service:...`, `tg:team:...`, `tg:user:...`).
3. **Dual-Quorum Time-Boxed CVE Waiver Desk (Max 14 Days):**
   - Enforces strict separation of duties: requires both an independent `SECURITY_LEAD` and `ENG_LEAD` (neither being the release author), rejects TTLs exceeding `14` days, auto-expires past `expiresAt`, and flips blocked releases cleanly to `WAIVED` when compensating controls are sealed.
4. **Rovo Agent (`DepGuard Rovo Co-Pilot`), Rovo Skill, Forge Trigger & MCP JSON-RPC 2.0 Webtrigger:**
   - Exposes `evaluate_sbom_gate`, `trace_cve_blast_radius`, and `issue_cve_waiver` via `rovo:mcp`, Forge `action` modules, and an HTTP POST `webtrigger` implementing MCP JSON-RPC 2.0 (`initialize`, `tools/list`, `tools/call`), plus an automated Jira `trigger` (`avi:jira:created:issue`, `avi:jira:updated:issue`).
5. **FIPS 180-4 SHA-256 Tamper-Evident Audit Ledger & CycloneDX 1.5 Export:**
   - Chains every evaluation, remediation, Jira trigger, and waiver into `@forge/kvs` with SHA-256 integrity verification, includes an interactive **Tamper Drill** (demonstrating fail-closed `BLOCKED` defense on payload alteration), and exports signed CycloneDX 1.5 SBOM JSON, Audit Ledger JSON, Markdown, and Jira ADF v1 comments.

## Forge Deployment Steps (Shared 90-Day Developer Site — PowerShell)

DepGuard Rovo ships with a synthetic placeholder app ID (`ari:cloud:ecosystem::app/00000000-0000-4000-8000-000000000000`) and deploys cleanly alongside other apps on your shared 90-day Atlassian developer site:

```powershell
# 1. Authenticate Forge CLI (skip if already signed in)
forge login

# 2. Build Custom UI bundle, run 71 Vitest tests & Forge AST lint
npm.cmd run build
npx.cmd vitest run
npm.cmd run validate:manifest

# 3. Register a new Forge App ID into manifest.yml, deploy, and install into Jira
forge register --name "DepGuard Rovo"
forge deploy -e development
forge install --site <your-90day-site>.atlassian.net --product jira --environment development
```

## Links

- **GitHub Repository:** https://github.com/cocvn157/depguard-codegeist-2026
- **Live Standalone App (GitHub Pages):** https://cocvn157.github.io/depguard-codegeist-2026/
- **HD Demo Video (Direct CDN):** https://cdn.jsdelivr.net/gh/cocvn157/depguard-codegeist-2026@media/depguard-demo.mp4
