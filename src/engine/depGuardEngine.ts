import { APPROVER_DIRECTORY, DEFAULT_EVAL_TIME } from './fixtures';
import { canonicalJson, sha256Hex } from './sha256';
import type {
  AuditLedgerEntry,
  BlastRadiusGraph,
  CveAdvisory,
  CveWaiverRecord,
  CycloneDxDocument,
  DependencyEdge,
  FlaggedPackageFinding,
  GateId,
  GateVerdict,
  IssueWaiverInput,
  IssueWaiverResult,
  LedgerEventType,
  LedgerVerificationResult,
  LicenseCategory,
  PolicyGateResult,
  RemediatePackageInput,
  RemediatePackageResult,
  SbomGateEvaluation,
  SbomPackage,
  SbomServiceSnapshot
} from './types';

export const GENESIS_HASH = '0'.repeat(64);
export const MAX_WAIVER_DAYS = 14;
export const CVSS_BLOCK_THRESHOLD = 7.0;
export const EPSS_HIGH_THRESHOLD = 0.5;

const STRONG_COPYLEFT_LICENSES = new Set([
  'AGPL-3.0-ONLY',
  'AGPL-3.0-OR-LATER',
  'AGPL-3.0',
  'GPL-3.0-ONLY',
  'GPL-3.0-OR-LATER',
  'GPL-3.0',
  'GPL-2.0-ONLY',
  'GPL-2.0-OR-LATER',
  'GPL-2.0',
  'SSPL-1.0'
]);

const WEAK_COPYLEFT_LICENSES = new Set([
  'LGPL-2.1-ONLY',
  'LGPL-2.1-OR-LATER',
  'LGPL-3.0-ONLY',
  'LGPL-3.0-OR-LATER',
  'MPL-2.0',
  'EPL-2.0'
]);

const PERMISSIVE_LICENSES = new Set([
  'MIT',
  'APACHE-2.0',
  'BSD-2-CLAUSE',
  'BSD-3-CLAUSE',
  'ISC',
  '0BSD',
  'UNLICENSE',
  'CC0-1.0',
  'ZLIB'
]);

const POPULAR_NPM_PACKAGES = [
  'jsonwebtoken',
  'commander',
  'lodash-es',
  'express',
  'lodash',
  'axios',
  'react',
  'chalk',
  'debug',
  'jose',
  'uuid',
  'zod'
];

export function classifySpdxLicense(spdxLicense: string): LicenseCategory {
  const normalized = spdxLicense.trim().toUpperCase();
  if (!normalized || normalized === 'UNKNOWN' || normalized === 'NOASSERTION') {
    return 'UNKNOWN';
  }
  if (STRONG_COPYLEFT_LICENSES.has(normalized)) {
    return 'STRONG_COPYLEFT';
  }
  if (WEAK_COPYLEFT_LICENSES.has(normalized)) {
    return 'WEAK_COPYLEFT';
  }
  if (PERMISSIVE_LICENSES.has(normalized)) {
    return 'PERMISSIVE';
  }
  if (normalized.includes('AGPL') || normalized.includes('GPL-')) {
    return 'STRONG_COPYLEFT';
  }
  return 'UNKNOWN';
}

export function levenshteinDistance(a: string, b: string): number {
  const m = a.length;
  const n = b.length;
  const dp: number[][] = Array.from({ length: m + 1 }, () => new Array<number>(n + 1).fill(0));
  for (let i = 0; i <= m; i += 1) dp[i][0] = i;
  for (let j = 0; j <= n; j += 1) dp[0][j] = j;
  for (let i = 1; i <= m; i += 1) {
    for (let j = 1; j <= n; j += 1) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      dp[i][j] = Math.min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + cost);
    }
  }
  return dp[m][n];
}

export function detectTyposquatTarget(packageName: string): string | undefined {
  const normalized = packageName.toLowerCase().trim();
  if (POPULAR_NPM_PACKAGES.includes(normalized)) return undefined;

  for (const popular of POPULAR_NPM_PACKAGES) {
    const dist = levenshteinDistance(normalized, popular);
    if (dist > 0 && dist <= 2) {
      return popular;
    }
    if (
      normalized.startsWith(`${popular}-`) &&
      (normalized.endsWith('-fast') || normalized.endsWith('-pro') || normalized.endsWith('-next'))
    ) {
      return popular;
    }
  }
  return undefined;
}

export function computeTransitivePaths(
  rootId: string,
  edges: DependencyEdge[],
  targetPackageId: string,
  maxDepth = 8
): string[][] {
  const adj = new Map<string, string[]>();
  for (const edge of edges) {
    const list = adj.get(edge.from) ?? [];
    if (!list.includes(edge.to)) {
      list.push(edge.to);
    }
    adj.set(edge.from, list);
  }

  const paths: string[][] = [];
  const queue: string[][] = [[rootId]];

  while (queue.length > 0) {
    const currentPath = queue.shift()!;
    const lastNode = currentPath[currentPath.length - 1];

    if (lastNode === targetPackageId) {
      paths.push(currentPath);
      continue;
    }
    if (currentPath.length >= maxDepth) {
      continue;
    }

    const neighbors = adj.get(lastNode) ?? [];
    for (const next of neighbors) {
      if (!currentPath.includes(next)) {
        queue.push([...currentPath, next]);
      }
    }
  }

  return paths.sort((a, b) => a.length - b.length);
}

function isWaiverDualQuorumValid(waiver: CveWaiverRecord, authorAccountId: string): {
  valid: boolean;
  reason?: string;
} {
  if (!waiver.securitySignature || !waiver.engSignature) {
    return { valid: false, reason: 'Missing Security Lead or Engineering Lead signature' };
  }
  if (waiver.securitySignature.role !== 'SECURITY_LEAD') {
    return { valid: false, reason: 'First approver must hold SECURITY_LEAD role' };
  }
  if (waiver.engSignature.role !== 'ENG_LEAD') {
    return { valid: false, reason: 'Second approver must hold ENG_LEAD role' };
  }
  if (waiver.securitySignature.accountId === waiver.engSignature.accountId) {
    return { valid: false, reason: 'Security Lead and Engineering Lead must be distinct accounts' };
  }
  if (
    waiver.securitySignature.accountId === authorAccountId ||
    waiver.engSignature.accountId === authorAccountId
  ) {
    return { valid: false, reason: 'Release author cannot self-approve a CVE waiver' };
  }
  return { valid: true };
}

function isWaiverWithinPolicyTimebox(waiver: CveWaiverRecord, evalTimestampMs: number): {
  notExpired: boolean;
  withinCap: boolean;
} {
  const issuedMs = Date.parse(waiver.issuedAt);
  const expiresMs = Date.parse(waiver.expiresAt);
  const spanDays = Number.isFinite(issuedMs) && Number.isFinite(expiresMs)
    ? (expiresMs - issuedMs) / (1000 * 60 * 60 * 24)
    : waiver.durationDays;

  const withinCap =
    waiver.durationDays >= 1 &&
    waiver.durationDays <= MAX_WAIVER_DAYS &&
    spanDays > 0 &&
    spanDays <= MAX_WAIVER_DAYS + 0.001;

  const notExpired = Number.isFinite(expiresMs) && expiresMs > evalTimestampMs;
  return { notExpired, withinCap };
}

export function isCvePolicyBlocking(cve: CveAdvisory): boolean {
  return (
    cve.kev ||
    (cve.cvssScore >= CVSS_BLOCK_THRESHOLD &&
      (cve.reachableCallGraph || cve.epssScore >= EPSS_HIGH_THRESHOLD))
  );
}

export function evaluateSbomGate(
  snapshot: SbomServiceSnapshot,
  ledgerValid = true,
  nowIso?: string
): SbomGateEvaluation {
  const evalIso = nowIso ?? snapshot.evaluatedAt ?? DEFAULT_EVAL_TIME;
  const evalMs = Date.parse(evalIso);

  const packageMap = new Map<string, SbomPackage>();
  for (const pkg of snapshot.packages) {
    packageMap.set(pkg.id, pkg);
  }

  const labelForNode = (id: string): string => {
    if (id === snapshot.serviceId) return `${snapshot.serviceName}@${snapshot.serviceVersion}`;
    const pkg = packageMap.get(id);
    return pkg ? `${pkg.name}@${pkg.version}` : id;
  };

  // Group waivers by (packageId, cveId)
  const activeValidWaiverByKey = new Map<string, CveWaiverRecord>();
  const expiredWaiverByKey = new Map<string, CveWaiverRecord>();
  const invalidQuorumWaivers: CveWaiverRecord[] = [];
  const overCapWaivers: CveWaiverRecord[] = [];

  for (const waiver of snapshot.waivers) {
    const key = `${waiver.packageId}::${waiver.cveId}`;
    const quorum = isWaiverDualQuorumValid(waiver, snapshot.author.accountId);
    const timebox = isWaiverWithinPolicyTimebox(waiver, evalMs);

    if (!timebox.withinCap) {
      overCapWaivers.push(waiver);
    }
    if (!quorum.valid) {
      invalidQuorumWaivers.push(waiver);
    }
    if (!timebox.notExpired) {
      expiredWaiverByKey.set(key, waiver);
    } else if (quorum.valid && timebox.withinCap) {
      activeValidWaiverByKey.set(key, waiver);
    }
  }

  const unwaivedKevPkgIds = new Set<string>();
  const unwaivedKevCveIds = new Set<string>();
  const waivedKevCveIds = new Set<string>();

  const unwaivedCvssPkgIds = new Set<string>();
  const unwaivedCvssCveIds = new Set<string>();
  const waivedCvssCveIds = new Set<string>();

  const copyleftPkgIds = new Set<string>();
  const provenancePkgIds = new Set<string>();
  const expiredGatePkgIds = new Set<string>();
  const expiredGateCveIds = new Set<string>();
  const quorumGatePkgIds = new Set<string>();
  const quorumGateCveIds = new Set<string>();

  let kevCount = 0;
  let reachableHighCveCount = 0;
  let copyleftCount = 0;
  let provenanceRiskCount = 0;

  const findings: FlaggedPackageFinding[] = [];

  for (const pkg of snapshot.packages) {
    const licenseCategory = classifySpdxLicense(pkg.spdxLicense);
    const triggeredGates = new Set<GateId>();
    let activeWaiver: CveWaiverRecord | null = null;
    let expiredWaiver: CveWaiverRecord | null = null;
    let pendingWaiver: CveWaiverRecord | null = null;

    for (const cve of pkg.vulnerabilities) {
      const key = `${pkg.id}::${cve.cveId}`;
      const validWaiver = activeValidWaiverByKey.get(key) ?? null;
      const expWaiver = expiredWaiverByKey.get(key) ?? null;
      const invalidQ = invalidQuorumWaivers.find(
        (w) => w.packageId === pkg.id && w.cveId === cve.cveId
      );

      if (validWaiver) {
        activeWaiver = validWaiver;
      } else {
        if (expWaiver) {
          expiredWaiver = expWaiver;
          triggeredGates.add('WAIVER_EXPIRATION_ENFORCEMENT');
          expiredGatePkgIds.add(pkg.id);
          expiredGateCveIds.add(cve.cveId);
        }
        if (invalidQ) {
          pendingWaiver = invalidQ;
          triggeredGates.add('DUAL_QUORUM_SIGNOFF');
          quorumGatePkgIds.add(pkg.id);
          quorumGateCveIds.add(cve.cveId);
        }
      }

      if (cve.kev) {
        kevCount += 1;
        triggeredGates.add('KEV_ACTIVE_EXPLOIT');
        if (validWaiver) {
          waivedKevCveIds.add(cve.cveId);
        } else {
          unwaivedKevPkgIds.add(pkg.id);
          unwaivedKevCveIds.add(cve.cveId);
        }
      }

      if (
        cve.cvssScore >= CVSS_BLOCK_THRESHOLD &&
        (cve.reachableCallGraph || cve.epssScore >= EPSS_HIGH_THRESHOLD)
      ) {
        reachableHighCveCount += 1;
        triggeredGates.add('CVSS_REACHABLE_CVE');
        if (validWaiver) {
          waivedCvssCveIds.add(cve.cveId);
        } else {
          unwaivedCvssPkgIds.add(pkg.id);
          unwaivedCvssCveIds.add(cve.cveId);
        }
      }
    }

    if (snapshot.proprietaryService && licenseCategory === 'STRONG_COPYLEFT') {
      copyleftCount += 1;
      triggeredGates.add('COPYLEFT_LICENSE_CONTAMINATION');
      copyleftPkgIds.add(pkg.id);
    }

    if (pkg.provenanceStatus !== 'VERIFIED') {
      provenanceRiskCount += 1;
      triggeredGates.add('PROVENANCE_TYPOSQUAT_GUARD');
      provenancePkgIds.add(pkg.id);
    }

    if (triggeredGates.size > 0) {
      const rawPaths = computeTransitivePaths(snapshot.serviceId, snapshot.edges, pkg.id);
      const allPaths = rawPaths.length > 0
        ? rawPaths.map((p) => p.map(labelForNode))
        : [[labelForNode(snapshot.serviceId), labelForNode(pkg.id)]];

      const impactedSquadIds = snapshot.squadImpacts
        .filter((sq) => sq.exposedPackageIds.includes(pkg.id))
        .map((sq) => sq.squadId);

      let severityRank = 1;
      if (triggeredGates.has('KEV_ACTIVE_EXPLOIT') && !activeWaiver) severityRank = 5;
      else if (triggeredGates.has('PROVENANCE_TYPOSQUAT_GUARD')) severityRank = 4;
      else if (triggeredGates.has('COPYLEFT_LICENSE_CONTAMINATION')) severityRank = 4;
      else if (triggeredGates.has('CVSS_REACHABLE_CVE') && !activeWaiver) severityRank = 3;
      else if (activeWaiver) severityRank = 2;

      findings.push({
        packageId: pkg.id,
        packageName: pkg.name,
        version: pkg.version,
        purl: pkg.purl,
        spdxLicense: pkg.spdxLicense,
        licenseCategory,
        provenanceStatus: pkg.provenanceStatus,
        shortestPath: allPaths[0],
        allPaths,
        cves: pkg.vulnerabilities,
        triggeredGates: Array.from(triggeredGates),
        activeWaiver,
        expiredWaiver,
        pendingWaiver,
        severityRank,
        impactedSquadIds,
        remediationHint: pkg.remediationHint
      });
    }
  }

  // Also include over-cap waivers even if their CVE was remediated or still present
  for (const w of overCapWaivers) {
    if (!activeValidWaiverByKey.has(`${w.packageId}::${w.cveId}`)) {
      expiredGatePkgIds.add(w.packageId);
      expiredGateCveIds.add(w.cveId);
    }
  }
  for (const w of invalidQuorumWaivers) {
    if (!activeValidWaiverByKey.has(`${w.packageId}::${w.cveId}`)) {
      quorumGatePkgIds.add(w.packageId);
      quorumGateCveIds.add(w.cveId);
    }
  }

  findings.sort((a, b) => b.severityRank - a.severityRank || a.packageName.localeCompare(b.packageName));

  const gates: PolicyGateResult[] = [
    {
      gateId: 'KEV_ACTIVE_EXPLOIT',
      title: 'CISA KEV',
      status:
        unwaivedKevCveIds.size > 0
          ? 'FAIL'
          : waivedKevCveIds.size > 0
            ? 'WAIVED'
            : 'PASS',
      severity: 'CRITICAL',
      detail:
        unwaivedKevCveIds.size > 0
          ? `${unwaivedKevCveIds.size} unwaived CISA KEV vulnerability (${Array.from(unwaivedKevCveIds).join(', ')})`
          : waivedKevCveIds.size > 0
            ? `${waivedKevCveIds.size} KEV CVE covered by active dual-quorum time-boxed waiver`
            : 'Zero CISA KEV actively exploited vulnerabilities in SBOM graph',
      affectedPackageIds: Array.from(unwaivedKevPkgIds),
      affectedCveIds: Array.from(unwaivedKevCveIds)
    },
    {
      gateId: 'CVSS_REACHABLE_CVE',
      title: 'CVSS >= 7.0',
      status:
        unwaivedCvssCveIds.size > 0
          ? 'FAIL'
          : waivedCvssCveIds.size > 0
            ? 'WAIVED'
            : 'PASS',
      severity: 'CRITICAL',
      detail:
        unwaivedCvssCveIds.size > 0
          ? `${unwaivedCvssCveIds.size} unwaived reachable high-CVSS CVE (${Array.from(unwaivedCvssCveIds).join(', ')})`
          : waivedCvssCveIds.size > 0
            ? `${waivedCvssCveIds.size} reachable CVE mitigated under active time-boxed waiver`
            : 'No unwaived reachable CVSS >= 7.0 vulnerabilities detected',
      affectedPackageIds: Array.from(unwaivedCvssPkgIds),
      affectedCveIds: Array.from(unwaivedCvssCveIds)
    },
    {
      gateId: 'COPYLEFT_LICENSE_CONTAMINATION',
      title: 'Copyleft license',
      status: copyleftPkgIds.size > 0 ? 'FAIL' : 'PASS',
      severity: 'HIGH',
      detail:
        copyleftPkgIds.size > 0
          ? `${copyleftPkgIds.size} strong copyleft dependency (AGPL/GPL) detected in proprietary service`
          : 'All resolved SPDX licenses are permissive or approved weak-copyleft',
      affectedPackageIds: Array.from(copyleftPkgIds),
      affectedCveIds: []
    },
    {
      gateId: 'PROVENANCE_TYPOSQUAT_GUARD',
      title: 'Provenance',
      status: provenancePkgIds.size > 0 ? 'FAIL' : 'PASS',
      severity: 'HIGH',
      detail:
        provenancePkgIds.size > 0
          ? `${provenancePkgIds.size} unsigned package with typosquat or maintainer-takeover anomaly`
          : 'All packages verified with signed Sigstore Rekor attestations',
      affectedPackageIds: Array.from(provenancePkgIds),
      affectedCveIds: []
    },
    {
      gateId: 'WAIVER_EXPIRATION_ENFORCEMENT',
      title: 'Waiver TTL',
      status: expiredGateCveIds.size > 0 ? 'FAIL' : 'PASS',
      severity: 'HIGH',
      detail:
        expiredGateCveIds.size > 0
          ? `${expiredGateCveIds.size} expired or over-14-day waiver requires renewal or remediation`
          : activeValidWaiverByKey.size > 0
            ? `${activeValidWaiverByKey.size} active waiver within strict <= 14-day TTL ceiling`
            : 'No expired or over-cap waivers present',
      affectedPackageIds: Array.from(expiredGatePkgIds),
      affectedCveIds: Array.from(expiredGateCveIds)
    },
    {
      gateId: 'DUAL_QUORUM_SIGNOFF',
      title: 'Dual-quorum',
      status: quorumGateCveIds.size > 0 ? 'FAIL' : 'PASS',
      severity: 'HIGH',
      detail:
        quorumGateCveIds.size > 0
          ? `${quorumGateCveIds.size} waiver missing independent Security Lead + Eng Lead quorum`
          : activeValidWaiverByKey.size > 0
            ? 'Independent Security Lead + Engineering Lead dual-quorum verified'
            : 'Separation-of-duties quorum policy satisfied',
      affectedPackageIds: Array.from(quorumGatePkgIds),
      affectedCveIds: Array.from(quorumGateCveIds)
    }
  ];

  const failedGates = gates.filter((g) => g.status === 'FAIL');
  const waivedGates = gates.filter((g) => g.status === 'WAIVED');

  const blockingReasons = failedGates.map((g) => `${g.title}: ${g.detail}`);
  if (!ledgerValid) {
    blockingReasons.push('SHA-256 audit ledger verification failed; release halted until chain restored');
  }

  let verdict: GateVerdict = 'CLEARED';
  if (failedGates.length > 0 || !ledgerValid) {
    verdict = 'BLOCKED';
  } else if (waivedGates.length > 0 || activeValidWaiverByKey.size > 0) {
    verdict = 'WAIVED';
  }

  let score = 100;
  score -= unwaivedKevCveIds.size * 34;
  score -= unwaivedCvssCveIds.size * 22;
  score -= copyleftPkgIds.size * 18;
  score -= provenancePkgIds.size * 16;
  score -= expiredGateCveIds.size * 12;
  score -= quorumGateCveIds.size * 12;
  score -= activeValidWaiverByKey.size * 8;
  if (!ledgerValid) score -= 40;
  const readinessScore = Math.max(0, Math.min(100, Math.round(score)));

  const directPackages = snapshot.packages.filter((p) => p.direct).length;

  return {
    serviceId: snapshot.serviceId,
    jiraIssueKey: snapshot.jiraIssueKey,
    evaluatedAt: evalIso,
    verdict,
    readinessScore,
    totalPackages: snapshot.packages.length,
    directPackages,
    transitivePackages: snapshot.packages.length - directPackages,
    kevCount,
    reachableHighCveCount,
    copyleftCount,
    provenanceRiskCount,
    activeWaiverCount: activeValidWaiverByKey.size,
    expiredWaiverCount: expiredGateCveIds.size,
    pendingQuorumCount: quorumGateCveIds.size,
    gates,
    findings,
    blockingReasons,
    ledgerValid
  };
}

export function traceCveBlastRadius(
  snapshot: SbomServiceSnapshot,
  evaluation: SbomGateEvaluation,
  packageOrCve?: string | null
): BlastRadiusGraph {
  let focusPackageId: string | null = null;
  let focusCveId: string | null = null;

  if (packageOrCve && packageOrCve.trim().length > 0) {
    const q = packageOrCve.trim().toLowerCase();
    for (const pkg of snapshot.packages) {
      if (
        pkg.id.toLowerCase() === q ||
        pkg.name.toLowerCase() === q ||
        pkg.purl.toLowerCase().includes(q)
      ) {
        focusPackageId = pkg.id;
        focusCveId = pkg.vulnerabilities[0]?.cveId ?? null;
        break;
      }
      const matchedCve = pkg.vulnerabilities.find((c) => c.cveId.toLowerCase() === q);
      if (matchedCve) {
        focusPackageId = pkg.id;
        focusCveId = matchedCve.cveId;
        break;
      }
    }
  }

  if (!focusPackageId && evaluation.findings.length > 0) {
    focusPackageId = evaluation.findings[0].packageId;
    focusCveId = evaluation.findings[0].cves[0]?.cveId ?? null;
  }

  const findingById = new Map(evaluation.findings.map((f) => [f.packageId, f]));

  const focusRawPaths = focusPackageId
    ? computeTransitivePaths(snapshot.serviceId, snapshot.edges, focusPackageId)
    : [];
  const focusNodeIds = new Set<string>([snapshot.serviceId]);
  const focusEdgeKeys = new Set<string>();
  for (const path of focusRawPaths) {
    for (let i = 0; i < path.length; i += 1) {
      focusNodeIds.add(path[i]);
      if (i > 0) {
        focusEdgeKeys.add(`${path[i - 1]}->${path[i]}`);
      }
    }
  }
  if (focusPackageId) {
    focusNodeIds.add(focusPackageId);
  }

  const directNodes = snapshot.packages
    .filter((p) => p.direct)
    .map((p) => ({
      id: p.id,
      name: p.name,
      version: p.version,
      flagged: findingById.has(p.id),
      onFocusPath: focusNodeIds.has(p.id)
    }));

  const transitiveNodes = snapshot.packages
    .filter((p) => !p.direct)
    .map((p) => {
      const finding = findingById.get(p.id);
      let riskKind: BlastRadiusGraph['transitiveNodes'][number]['riskKind'] = 'CLEAN';
      let primaryLabel = p.spdxLicense;

      if (finding) {
        if (finding.activeWaiver && !finding.triggeredGates.includes('COPYLEFT_LICENSE_CONTAMINATION') && !finding.triggeredGates.includes('PROVENANCE_TYPOSQUAT_GUARD')) {
          riskKind = 'WAIVED';
          primaryLabel = `${finding.cves[0]?.cveId ?? 'CVE'} waived`;
        } else if (finding.triggeredGates.includes('KEV_ACTIVE_EXPLOIT')) {
          riskKind = 'KEV';
          primaryLabel = `${finding.cves[0]?.cveId ?? 'KEV'} · CVSS ${finding.cves[0]?.cvssScore.toFixed(1) ?? '9.0'}`;
        } else if (finding.triggeredGates.includes('CVSS_REACHABLE_CVE')) {
          riskKind = 'CVSS';
          primaryLabel = `${finding.cves[0]?.cveId ?? 'CVE'} · CVSS ${finding.cves[0]?.cvssScore.toFixed(1) ?? '7.0'}`;
        } else if (finding.triggeredGates.includes('COPYLEFT_LICENSE_CONTAMINATION')) {
          riskKind = 'COPYLEFT';
          primaryLabel = p.spdxLicense;
        } else if (finding.triggeredGates.includes('PROVENANCE_TYPOSQUAT_GUARD')) {
          riskKind = 'TYPOSQUAT';
          primaryLabel = 'Typosquat suspect';
        }
      }

      return {
        id: p.id,
        name: p.name,
        version: p.version,
        purl: p.purl,
        flagged: Boolean(finding),
        riskKind,
        primaryLabel,
        shortestPath: finding?.shortestPath ?? [
          `${snapshot.serviceName}@${snapshot.serviceVersion}`,
          `${p.name}@${p.version}`
        ],
        onFocusPath: focusNodeIds.has(p.id)
      };
    });

  const impactedServices = snapshot.squadImpacts.map((impact) => ({
    serviceId: impact.serviceId,
    serviceName: impact.serviceName,
    serviceGraphNodeId: impact.serviceGraphNodeId,
    tier: impact.tier,
    squadId: impact.squadId,
    squadName: impact.squadName,
    squadGraphNodeId: impact.graphNodeId,
    leadName: impact.leadName,
    jiraIssueKeys: impact.jiraIssueKeys,
    confluenceRunbookId: impact.confluenceRunbookId,
    exposedPackageIds: impact.exposedPackageIds,
    onFocusPath: focusPackageId ? impact.exposedPackageIds.includes(focusPackageId) : false
  }));

  const packageEdges = snapshot.edges.map((e) => ({
    from: e.from,
    to: e.to,
    onFocusPath: focusEdgeKeys.has(`${e.from}->${e.to}`)
  }));

  const serviceExposureEdges: BlastRadiusGraph['serviceExposureEdges'] = [];
  for (const svc of impactedServices) {
    for (const pkgId of svc.exposedPackageIds) {
      serviceExposureEdges.push({
        packageId: pkgId,
        serviceId: svc.serviceId,
        onFocusPath: pkgId === focusPackageId
      });
    }
  }

  const activeImpactedServices = focusPackageId
    ? impactedServices.filter((s) => s.exposedPackageIds.includes(focusPackageId!))
    : impactedServices.filter((s) => s.exposedPackageIds.length > 0);

  const uniqueSquads = new Set(activeImpactedServices.map((s) => s.squadId));
  const uniqueJiraIssues = new Set(activeImpactedServices.flatMap((s) => s.jiraIssueKeys));

  const pkgById = new Map(snapshot.packages.map((p) => [p.id, p]));
  const highlightedPathLabels =
    focusRawPaths[0]?.map((nodeId) => {
      if (nodeId === snapshot.serviceId) return `${snapshot.serviceName}@${snapshot.serviceVersion}`;
      const pkg = pkgById.get(nodeId);
      return pkg ? `${pkg.name}@${pkg.version}` : nodeId;
    }) ?? [];

  return {
    serviceId: snapshot.serviceId,
    jiraIssueKey: snapshot.jiraIssueKey,
    focusPackageId,
    focusCveId,
    rootNode: {
      id: snapshot.serviceId,
      label: snapshot.serviceName,
      version: snapshot.serviceVersion,
      graphNodeId: snapshot.serviceGraphNodeId
    },
    directNodes,
    transitiveNodes,
    impactedServices,
    packageEdges,
    serviceExposureEdges,
    summary: {
      impactedServiceCount: activeImpactedServices.length,
      impactedSquadCount: uniqueSquads.size,
      openJiraIssueCount: uniqueJiraIssues.size,
      highlightedPathLabels
    }
  };
}

export function computeEntryHash(params: {
  seq: number;
  prevHash: string;
  timestamp: string;
  eventType: LedgerEventType;
  serviceId: string;
  verdictAfter: GateVerdict;
  payloadCanonical: string;
}): string {
  const preimage = [
    String(params.seq),
    params.prevHash,
    params.timestamp,
    params.eventType,
    params.serviceId,
    params.verdictAfter,
    params.payloadCanonical
  ].join('|');
  return sha256Hex(preimage);
}

export function appendLedgerEntry(
  existingLedger: AuditLedgerEntry[],
  input: {
    serviceId: string;
    jiraIssueKey: string;
    timestamp: string;
    eventType: LedgerEventType;
    actorSummary: string;
    summary: string;
    verdictAfter: GateVerdict;
    payload: Record<string, unknown>;
  }
): AuditLedgerEntry[] {
  const seq = existingLedger.length + 1;
  const prevHash = existingLedger.length > 0 ? existingLedger[existingLedger.length - 1].hash : GENESIS_HASH;
  const payloadCanonical = canonicalJson(input.payload);
  const hash = computeEntryHash({
    seq,
    prevHash,
    timestamp: input.timestamp,
    eventType: input.eventType,
    serviceId: input.serviceId,
    verdictAfter: input.verdictAfter,
    payloadCanonical
  });

  const entry: AuditLedgerEntry = {
    seq,
    entryId: `LDG-${input.jiraIssueKey}-${String(seq).padStart(3, '0')}`,
    serviceId: input.serviceId,
    jiraIssueKey: input.jiraIssueKey,
    timestamp: input.timestamp,
    eventType: input.eventType,
    actorSummary: input.actorSummary,
    summary: input.summary,
    verdictAfter: input.verdictAfter,
    payloadCanonical,
    prevHash,
    hash
  };

  return [...existingLedger, entry];
}

export function verifyLedgerChain(entries: AuditLedgerEntry[]): LedgerVerificationResult {
  if (entries.length === 0) {
    return {
      valid: true,
      entryCount: 0,
      latestHash: GENESIS_HASH,
      brokenAtSeq: null,
      reason: 'Empty ledger at genesis state'
    };
  }

  let expectedPrev = GENESIS_HASH;
  for (let i = 0; i < entries.length; i += 1) {
    const entry = entries[i];
    const expectedSeq = i + 1;
    if (entry.seq !== expectedSeq) {
      return {
        valid: false,
        entryCount: entries.length,
        latestHash: entries[entries.length - 1].hash,
        brokenAtSeq: entry.seq,
        reason: `Sequence mismatch at index ${i}: expected #${expectedSeq}, found #${entry.seq}`
      };
    }
    if (entry.prevHash !== expectedPrev) {
      return {
        valid: false,
        entryCount: entries.length,
        latestHash: entries[entries.length - 1].hash,
        brokenAtSeq: entry.seq,
        reason: `Broken prevHash link at entry #${entry.seq}`
      };
    }
    const recomputed = computeEntryHash({
      seq: entry.seq,
      prevHash: entry.prevHash,
      timestamp: entry.timestamp,
      eventType: entry.eventType,
      serviceId: entry.serviceId,
      verdictAfter: entry.verdictAfter,
      payloadCanonical: entry.payloadCanonical
    });
    if (recomputed !== entry.hash) {
      return {
        valid: false,
        entryCount: entries.length,
        latestHash: entries[entries.length - 1].hash,
        brokenAtSeq: entry.seq,
        reason: `SHA-256 digest mismatch at entry #${entry.seq}: payload tampered`
      };
    }
    expectedPrev = entry.hash;
  }

  return {
    valid: true,
    entryCount: entries.length,
    latestHash: entries[entries.length - 1].hash,
    brokenAtSeq: null,
    reason: `All ${entries.length} FIPS 180-4 SHA-256 ledger entries verified`
  };
}

export function simulateLedgerTamper(entries: AuditLedgerEntry[], targetSeq?: number): AuditLedgerEntry[] {
  if (entries.length === 0) return entries;
  const idx = targetSeq ? Math.max(0, Math.min(entries.length - 1, targetSeq - 1)) : entries.length - 1;
  return entries.map((entry, i) =>
    i === idx
      ? {
          ...entry,
          payloadCanonical: entry.payloadCanonical.replace('}', ',"tampered":"unauthorized-waiver-override"}')
        }
      : entry
  );
}

export function buildSeedLedgers(snapshots: SbomServiceSnapshot[]): Record<string, AuditLedgerEntry[]> {
  const result: Record<string, AuditLedgerEntry[]> = {};
  for (const snapshot of snapshots) {
    const evalResult = evaluateSbomGate(snapshot, true);
    let ledger = appendLedgerEntry([], {
      serviceId: snapshot.serviceId,
      jiraIssueKey: snapshot.jiraIssueKey,
      timestamp: snapshot.evaluatedAt,
      eventType: 'SBOM_GATE_EVALUATED',
      actorSummary: 'DepGuard Rovo Policy Engine',
      summary: `Evaluated ${snapshot.totalPackageSummary ?? `${snapshot.packages.length} packages`} across 6 gates -> ${evalResult.verdict} (${evalResult.readinessScore}/100)`,
      verdictAfter: evalResult.verdict,
      payload: {
        serviceVersion: snapshot.serviceVersion,
        lockfileSource: snapshot.lockfileSource,
        readinessScore: evalResult.readinessScore,
        failedGates: evalResult.gates.filter((g) => g.status === 'FAIL').map((g) => g.gateId)
      }
    });

    for (const w of snapshot.waivers) {
      ledger = appendLedgerEntry(ledger, {
        serviceId: snapshot.serviceId,
        jiraIssueKey: snapshot.jiraIssueKey,
        timestamp: w.issuedAt,
        eventType: 'CVE_WAIVER_ISSUED',
        actorSummary: [w.securitySignature?.displayName, w.engSignature?.displayName]
          .filter(Boolean)
          .join(' + '),
        summary: `Recorded waiver ${w.waiverId} for ${w.cveId} (${w.packageName}, TTL ${w.durationDays}d, status ${w.status})`,
        verdictAfter: evalResult.verdict,
        payload: {
          waiverId: w.waiverId,
          cveId: w.cveId,
          packageId: w.packageId,
          durationDays: w.durationDays,
          expiresAt: w.expiresAt,
          securityApproverId: w.securitySignature?.accountId ?? null,
          engApproverId: w.engSignature?.accountId ?? null
        }
      });
    }
    result[snapshot.serviceId] = ledger;
  }
  return result;
}

// Helper optional augmentation avoided cleanly
declare module './types' {
  interface SbomServiceSnapshot {
    totalPackageSummary?: string;
  }
}

export function issueCveWaiver(
  snapshot: SbomServiceSnapshot,
  existingLedger: AuditLedgerEntry[],
  input: IssueWaiverInput
): IssueWaiverResult {
  const clonedSnapshot = JSON.parse(JSON.stringify(snapshot)) as SbomServiceSnapshot;
  const nowIso = input.issuedAt ?? clonedSnapshot.evaluatedAt ?? DEFAULT_EVAL_TIME;
  const currentVerification = verifyLedgerChain(existingLedger);
  const currentEval = evaluateSbomGate(clonedSnapshot, currentVerification.valid, nowIso);

  const reject = (error: string): IssueWaiverResult => ({
    ok: false,
    error,
    snapshot: clonedSnapshot,
    evaluation: currentEval,
    ledger: existingLedger,
    verification: currentVerification
  });

  if (!Number.isInteger(input.durationDays) || input.durationDays < 1 || input.durationDays > MAX_WAIVER_DAYS) {
    return reject(`Waiver duration must be an integer between 1 and ${MAX_WAIVER_DAYS} days.`);
  }

  const secId = input.securityApproverId.trim();
  const engId = input.engApproverId.trim();
  if (!secId || !engId) {
    return reject('Dual-quorum requires both a Security Lead and an Engineering Lead account ID.');
  }
  if (secId === engId) {
    return reject('Dual-quorum violation: Security Lead and Engineering Lead must be two distinct individuals.');
  }
  if (secId === clonedSnapshot.author.accountId || engId === clonedSnapshot.author.accountId) {
    return reject(
      `Separation-of-duties violation: release author ${clonedSnapshot.author.displayName} (${clonedSnapshot.author.accountId}) cannot approve a waiver.`
    );
  }
  if (!input.compensatingControl || input.compensatingControl.trim().length < 12) {
    return reject('Compensating control rationale must be at least 12 characters.');
  }

  const targetPkg = clonedSnapshot.packages.find(
    (p) =>
      p.name.toLowerCase() === input.packageName.trim().toLowerCase() ||
      p.id.toLowerCase() === input.packageName.trim().toLowerCase()
  );
  if (!targetPkg) {
    return reject(`Package "${input.packageName}" was not found in ${clonedSnapshot.serviceName} SBOM.`);
  }

  const targetCve = targetPkg.vulnerabilities.find(
    (c) => c.cveId.toLowerCase() === input.cveId.trim().toLowerCase()
  );
  if (!targetCve) {
    return reject(`CVE "${input.cveId}" is not attached to package ${targetPkg.name}@${targetPkg.version}.`);
  }

  const secProfile = APPROVER_DIRECTORY.find((a) => a.accountId === secId);
  const engProfile = APPROVER_DIRECTORY.find((a) => a.accountId === engId);

  const issuedMs = Date.parse(nowIso);
  const expiresIso = new Date(issuedMs + input.durationDays * 24 * 60 * 60 * 1000).toISOString();

  const waiverRecord: CveWaiverRecord = {
    waiverId: `WVR-${clonedSnapshot.projectKey}-${String(clonedSnapshot.waivers.length + 101)}`,
    serviceId: clonedSnapshot.serviceId,
    cveId: targetCve.cveId,
    packageId: targetPkg.id,
    packageName: targetPkg.name,
    durationDays: input.durationDays,
    issuedAt: nowIso,
    expiresAt: expiresIso,
    compensatingControl: input.compensatingControl.trim(),
    securitySignature: {
      accountId: secId,
      displayName: input.securityApproverName.trim() || secProfile?.displayName || secId,
      role: 'SECURITY_LEAD',
      graphNodeId: secProfile?.graphNodeId ?? `tg:user:${secId}`,
      signedAt: nowIso
    },
    engSignature: {
      accountId: engId,
      displayName: input.engApproverName.trim() || engProfile?.displayName || engId,
      role: 'ENG_LEAD',
      graphNodeId: engProfile?.graphNodeId ?? `tg:user:${engId}`,
      signedAt: nowIso
    },
    status: 'ACTIVE'
  };

  // Replace any older expired/pending waiver for the same package + CVE
  clonedSnapshot.waivers = [
    ...clonedSnapshot.waivers.filter(
      (w) => !(w.packageId === targetPkg.id && w.cveId.toLowerCase() === targetCve.cveId.toLowerCase())
    ),
    waiverRecord
  ];

  const preliminaryEval = evaluateSbomGate(clonedSnapshot, currentVerification.valid, nowIso);
  const nextLedger = appendLedgerEntry(existingLedger, {
    serviceId: clonedSnapshot.serviceId,
    jiraIssueKey: clonedSnapshot.jiraIssueKey,
    timestamp: nowIso,
    eventType: 'CVE_WAIVER_ISSUED',
    actorSummary: `${waiverRecord.securitySignature!.displayName} (Security) + ${waiverRecord.engSignature!.displayName} (Eng)`,
    summary: `Issued ${input.durationDays}d dual-quorum waiver ${waiverRecord.waiverId} for ${targetCve.cveId} on ${targetPkg.name}@${targetPkg.version}`,
    verdictAfter: preliminaryEval.verdict,
    payload: {
      waiverId: waiverRecord.waiverId,
      cveId: targetCve.cveId,
      packageId: targetPkg.id,
      durationDays: input.durationDays,
      expiresAt: expiresIso,
      securityApproverId: secId,
      engApproverId: engId,
      compensatingControl: waiverRecord.compensatingControl
    }
  });

  const nextVerification = verifyLedgerChain(nextLedger);
  const finalEval = evaluateSbomGate(clonedSnapshot, nextVerification.valid, nowIso);

  return {
    ok: true,
    waiver: waiverRecord,
    snapshot: clonedSnapshot,
    evaluation: finalEval,
    ledger: nextLedger,
    verification: nextVerification
  };
}

export function remediatePackage(
  snapshot: SbomServiceSnapshot,
  existingLedger: AuditLedgerEntry[],
  input: RemediatePackageInput
): RemediatePackageResult {
  const clonedSnapshot = JSON.parse(JSON.stringify(snapshot)) as SbomServiceSnapshot;
  const currentVerification = verifyLedgerChain(existingLedger);
  const currentEval = evaluateSbomGate(clonedSnapshot, currentVerification.valid);

  const pkgIdx = clonedSnapshot.packages.findIndex(
    (p) => p.id === input.packageId || p.name.toLowerCase() === input.packageId.toLowerCase()
  );
  if (pkgIdx === -1) {
    return {
      ok: false,
      error: `Package "${input.packageId}" not found in ${clonedSnapshot.serviceName}.`,
      snapshot: clonedSnapshot,
      evaluation: currentEval,
      ledger: existingLedger,
      verification: currentVerification
    };
  }

  const target = clonedSnapshot.packages[pkgIdx];
  const prevLabel = `${target.name}@${target.version} (${target.spdxLicense})`;
  const hint = target.remediationHint;

  const nextName = hint?.targetPackage ?? target.name;
  const nextVersion = hint?.targetVersion ?? target.vulnerabilities[0]?.fixedVersion ?? `${target.version}-patched`;
  const nextLicense = hint?.targetLicense ?? (classifySpdxLicense(target.spdxLicense) === 'STRONG_COPYLEFT' ? 'Apache-2.0' : target.spdxLicense);

  clonedSnapshot.packages[pkgIdx] = {
    ...target,
    name: nextName,
    version: nextVersion,
    purl: `pkg:${target.ecosystem}/${nextName}@${nextVersion}`,
    spdxLicense: nextLicense,
    provenanceStatus: 'VERIFIED',
    typosquatTarget: undefined,
    maintainerChangedDaysAgo: undefined,
    signedAttestationRef: target.signedAttestationRef ?? `sigstore:rekor:91900${pkgIdx + 10}`,
    vulnerabilities: [],
    remediationHint: undefined
  };

  // Remove stale waivers attached to remediated package
  clonedSnapshot.waivers = clonedSnapshot.waivers.filter((w) => w.packageId !== target.id);

  // Remove remediated package from downstream exposure list
  clonedSnapshot.squadImpacts = clonedSnapshot.squadImpacts.map((sq) => ({
    ...sq,
    exposedPackageIds: sq.exposedPackageIds.filter((id) => id !== target.id)
  }));

  const updatedEval = evaluateSbomGate(clonedSnapshot, currentVerification.valid);
  const nextLedger = appendLedgerEntry(existingLedger, {
    serviceId: clonedSnapshot.serviceId,
    jiraIssueKey: clonedSnapshot.jiraIssueKey,
    timestamp: clonedSnapshot.evaluatedAt,
    eventType: 'PACKAGE_REMEDIATED',
    actorSummary: input.actorName ?? 'AppSec Remediation Bot',
    summary: `Remediated ${prevLabel} -> ${nextName}@${nextVersion} (${nextLicense}, Sigstore verified)`,
    verdictAfter: updatedEval.verdict,
    payload: {
      packageId: target.id,
      previous: prevLabel,
      replacement: `${nextName}@${nextVersion}`,
      spdxLicense: nextLicense
    }
  });

  const nextVerification = verifyLedgerChain(nextLedger);
  const finalEval = evaluateSbomGate(clonedSnapshot, nextVerification.valid);

  return {
    ok: true,
    snapshot: clonedSnapshot,
    evaluation: finalEval,
    ledger: nextLedger,
    verification: nextVerification
  };
}

export function parseCycloneDxSbom(rawJson: string): SbomServiceSnapshot {
  const parsed = JSON.parse(rawJson) as {
    bomFormat?: string;
    metadata?: {
      timestamp?: string;
      component?: { name?: string; version?: string };
    };
    components?: Array<{
      'bom-ref'?: string;
      name: string;
      version: string;
      purl?: string;
      licenses?: Array<{ license?: { id?: string; name?: string } }>;
      properties?: Array<{ name: string; value: string }>;
    }>;
    dependencies?: Array<{ ref: string; dependsOn?: string[] }>;
    vulnerabilities?: Array<{
      id: string;
      ratings?: Array<{ score?: number }>;
      description?: string;
      affects?: Array<{ ref: string }>;
      properties?: Array<{ name: string; value: string }>;
    }>;
  };

  if (parsed.bomFormat !== 'CycloneDX' || !Array.isArray(parsed.components)) {
    throw new Error('Invalid CycloneDX SBOM JSON: expected bomFormat="CycloneDX" and components array.');
  }

  const serviceName = parsed.metadata?.component?.name ?? 'custom-imported-service';
  const serviceVersion = parsed.metadata?.component?.version ?? '1.0.0';
  const serviceId = serviceName.toLowerCase().replace(/[^a-z0-9-]+/g, '-');

  const directRefSet = new Set<string>();
  const rootDepEntry = (parsed.dependencies ?? []).find(
    (d) => d.ref === serviceId || d.ref === serviceName || d.ref.startsWith('root')
  );
  for (const dep of rootDepEntry?.dependsOn ?? []) {
    directRefSet.add(dep);
  }

  const vulnMap = new Map<string, CveAdvisory[]>();
  for (const v of parsed.vulnerabilities ?? []) {
    const score = v.ratings?.[0]?.score ?? 7.5;
    const propMap = new Map((v.properties ?? []).map((p) => [p.name, p.value]));
    const advisory: CveAdvisory = {
      cveId: v.id,
      cvssScore: score,
      epssScore: Number(propMap.get('depguard:epss') ?? (score >= 9 ? '0.82' : '0.45')),
      kev: propMap.get('depguard:kev') === 'true',
      reachableCallGraph: propMap.get('depguard:reachable') !== 'false',
      entrySymbol: propMap.get('depguard:entrySymbol') ?? 'importedEntry()',
      fixedVersion: propMap.get('depguard:fixedVersion') ?? null,
      summary: v.description ?? 'Imported CycloneDX vulnerability advisory.'
    };
    for (const affect of v.affects ?? []) {
      const list = vulnMap.get(affect.ref) ?? [];
      list.push(advisory);
      vulnMap.set(affect.ref, list);
    }
  }

  const packages: SbomPackage[] = parsed.components.map((comp, idx) => {
    const id = comp['bom-ref'] ?? `pkg:${comp.name}`;
    const spdx = comp.licenses?.[0]?.license?.id ?? comp.licenses?.[0]?.license?.name ?? 'UNKNOWN';
    const propMap = new Map((comp.properties ?? []).map((p) => [p.name, p.value]));
    const typosquat = detectTyposquatTarget(comp.name);
    const explicitProv = propMap.get('depguard:provenance') as SbomPackage['provenanceStatus'] | undefined;
    const provenanceStatus: SbomPackage['provenanceStatus'] =
      explicitProv ?? (typosquat ? 'TYPOSQUAT_SUSPECT' : 'VERIFIED');

    return {
      id,
      name: comp.name,
      version: comp.version,
      purl: comp.purl ?? `pkg:npm/${comp.name}@${comp.version}`,
      ecosystem: 'npm',
      direct: directRefSet.size > 0 ? directRefSet.has(id) : idx < 2,
      spdxLicense: spdx,
      provenanceStatus,
      typosquatTarget: typosquat,
      signedAttestationRef: provenanceStatus === 'VERIFIED' ? `sigstore:rekor:custom-${idx + 1}` : undefined,
      vulnerabilities: vulnMap.get(id) ?? vulnMap.get(comp.purl ?? '') ?? []
    };
  });

  const edges: DependencyEdge[] = [];
  if (Array.isArray(parsed.dependencies) && parsed.dependencies.length > 0) {
    for (const dep of parsed.dependencies) {
      const fromId = dep.ref === serviceName || dep.ref.startsWith('root') ? serviceId : dep.ref;
      for (const toId of dep.dependsOn ?? []) {
        edges.push({ from: fromId, to: toId });
      }
    }
  } else {
    for (const pkg of packages) {
      edges.push({ from: serviceId, to: pkg.id });
    }
  }

  const exposedPackageIds = packages
    .filter(
      (p) =>
        p.vulnerabilities.length > 0 ||
        classifySpdxLicense(p.spdxLicense) === 'STRONG_COPYLEFT' ||
        p.provenanceStatus !== 'VERIFIED'
    )
    .map((p) => p.id);

  return {
    serviceId,
    serviceName,
    serviceVersion,
    serviceGraphNodeId: `tg:service:${serviceId}`,
    jiraIssueKey: 'SBOM-901',
    projectKey: 'SBOM',
    repositoryUrl: `https://bitbucket.org/acme-fin/${serviceId}`,
    lockfileSource: 'Imported CycloneDX 1.5 JSON',
    proprietaryService: true,
    evaluatedAt: parsed.metadata?.timestamp ?? DEFAULT_EVAL_TIME,
    author: {
      accountId: 'acc-author-custom',
      displayName: 'Imported SBOM Owner',
      graphNodeId: 'tg:user:custom.owner'
    },
    confluenceAdrId: 'CONF-ADR-CUSTOM',
    packages,
    edges,
    squadImpacts: [
      {
        squadId: 'squad-imported-service',
        squadName: 'Platform Security Squad',
        graphNodeId: 'tg:team:platform-security',
        leadName: 'Devon Brooks',
        leadGraphNodeId: 'tg:user:devon.brooks',
        serviceId: `svc-${serviceId}`,
        serviceName,
        serviceGraphNodeId: `tg:service:${serviceId}`,
        tier: 'Tier-1',
        jiraIssueKeys: ['SBOM-901'],
        confluenceRunbookId: 'CONF-RB-901',
        exposedPackageIds
      }
    ],
    waivers: []
  };
}

export function parseLockfileGraph(rawJson: string): SbomServiceSnapshot {
  const parsed = JSON.parse(rawJson) as {
    name?: string;
    version?: string;
    packages?: Record<
      string,
      {
        version?: string;
        license?: string;
        dependencies?: Record<string, string>;
      }
    >;
  };

  if (!parsed.packages || typeof parsed.packages !== 'object') {
    throw new Error('Invalid package-lock.json: expected packages map.');
  }

  const rootMeta = parsed.packages[''] ?? {};
  const serviceName = parsed.name ?? 'lockfile-service';
  const serviceVersion = parsed.version ?? rootMeta.version ?? '1.0.0';
  const serviceId = serviceName.toLowerCase().replace(/[^a-z0-9-]+/g, '-');
  const directNames = new Set(Object.keys(rootMeta.dependencies ?? {}));

  const packages: SbomPackage[] = [];
  const edges: DependencyEdge[] = [];
  const nameToId = new Map<string, string>();

  for (const [pkgPath, meta] of Object.entries(parsed.packages)) {
    if (!pkgPath) continue;
    const cleanName = pkgPath.replace(/^.*node_modules\//, '');
    const id = `pkg:${cleanName}`;
    nameToId.set(cleanName, id);
    const typosquat = detectTyposquatTarget(cleanName);
    packages.push({
      id,
      name: cleanName,
      version: meta.version ?? '0.0.0',
      purl: `pkg:npm/${cleanName}@${meta.version ?? '0.0.0'}`,
      ecosystem: 'npm',
      direct: directNames.has(cleanName),
      spdxLicense: meta.license ?? 'MIT',
      provenanceStatus: typosquat ? 'TYPOSQUAT_SUSPECT' : 'VERIFIED',
      typosquatTarget: typosquat,
      vulnerabilities: []
    });
  }

  for (const dName of directNames) {
    const id = nameToId.get(dName);
    if (id) edges.push({ from: serviceId, to: id });
  }
  for (const [pkgPath, meta] of Object.entries(parsed.packages)) {
    if (!pkgPath) continue;
    const fromName = pkgPath.replace(/^.*node_modules\//, '');
    const fromId = nameToId.get(fromName);
    if (!fromId) continue;
    for (const depName of Object.keys(meta.dependencies ?? {})) {
      const toId = nameToId.get(depName);
      if (toId && toId !== fromId) {
        edges.push({ from: fromId, to: toId });
      }
    }
  }

  return {
    serviceId,
    serviceName,
    serviceVersion,
    serviceGraphNodeId: `tg:service:${serviceId}`,
    jiraIssueKey: 'LOCK-902',
    projectKey: 'LOCK',
    repositoryUrl: `https://bitbucket.org/acme-fin/${serviceId}`,
    lockfileSource: 'Imported package-lock.json',
    proprietaryService: true,
    evaluatedAt: DEFAULT_EVAL_TIME,
    author: {
      accountId: 'acc-author-lock',
      displayName: 'Lockfile Importer',
      graphNodeId: 'tg:user:lockfile.importer'
    },
    confluenceAdrId: 'CONF-ADR-LOCK',
    packages,
    edges,
    squadImpacts: [],
    waivers: []
  };
}

export function exportCycloneDxSbom(
  snapshot: SbomServiceSnapshot,
  evaluation: SbomGateEvaluation,
  verification: LedgerVerificationResult
): CycloneDxDocument {
  const depsByFrom = new Map<string, string[]>();
  for (const edge of snapshot.edges) {
    const list = depsByFrom.get(edge.from) ?? [];
    list.push(edge.to);
    depsByFrom.set(edge.from, list);
  }

  return {
    bomFormat: 'CycloneDX',
    specVersion: '1.5',
    serialNumber: `urn:uuid:${sha256Hex(`${snapshot.serviceId}:${snapshot.serviceVersion}`).slice(0, 32)}`,
    version: 1,
    metadata: {
      timestamp: evaluation.evaluatedAt,
      tools: [
        {
          vendor: 'Atlassian Forge / DepGuard',
          name: 'DepGuard Rovo',
          version: '1.0.0'
        }
      ],
      component: {
        type: 'application',
        name: snapshot.serviceName,
        version: snapshot.serviceVersion,
        'bom-ref': snapshot.serviceId
      },
      properties: [
        { name: 'depguard:jiraIssueKey', value: snapshot.jiraIssueKey },
        { name: 'depguard:verdict', value: evaluation.verdict },
        { name: 'depguard:readinessScore', value: String(evaluation.readinessScore) },
        { name: 'depguard:ledgerHash', value: verification.latestHash }
      ]
    },
    components: snapshot.packages.map((pkg) => ({
      type: 'library',
      name: pkg.name,
      version: pkg.version,
      purl: pkg.purl,
      licenses: [{ license: { id: pkg.spdxLicense } }],
      properties: [
        { name: 'depguard:direct', value: String(pkg.direct) },
        { name: 'depguard:provenance', value: pkg.provenanceStatus },
        { name: 'depguard:cveCount', value: String(pkg.vulnerabilities.length) }
      ]
    })),
    dependencies: Array.from(depsByFrom.entries()).map(([ref, dependsOn]) => ({
      ref,
      dependsOn
    }))
  };
}

export function exportAuditBriefMarkdown(
  snapshot: SbomServiceSnapshot,
  evaluation: SbomGateEvaluation,
  blast: BlastRadiusGraph,
  ledger: AuditLedgerEntry[],
  verification: LedgerVerificationResult
): string {
  const lines: string[] = [
    `# DepGuard Rovo SBOM Gate Brief — ${snapshot.serviceName}@${snapshot.serviceVersion} (${snapshot.jiraIssueKey})`,
    '',
    `- **Gate Verdict:** ${evaluation.verdict} (${evaluation.readinessScore}/100)`,
    `- **Lockfile Source:** ${snapshot.lockfileSource}`,
    `- **Impacted Microservices / Squads:** ${blast.summary.impactedServiceCount} services / ${blast.summary.impactedSquadCount} squads`,
    `- **SHA-256 Audit Ledger:** ${verification.valid ? 'VERIFIED' : 'TAMPERED'} (${verification.entryCount} entries, head \`${verification.latestHash.slice(0, 16)}...\`)`,
    '',
    '## Policy Gates',
    ...evaluation.gates.map((g) => `- [${g.status}] **${g.title}**: ${g.detail}`),
    '',
    '## Audit Ledger Tail',
    ...ledger.slice(-5).map(
      (e) => `- #${e.seq} (${e.eventType}) ${e.summary} — \`${e.hash.slice(0, 16)}...\``
    )
  ];
  return lines.join('\n');
}

export function exportAuditBriefAdf(
  snapshot: SbomServiceSnapshot,
  evaluation: SbomGateEvaluation,
  blast: BlastRadiusGraph,
  ledger: AuditLedgerEntry[],
  verification: LedgerVerificationResult
): Record<string, unknown> {
  const latest = ledger[ledger.length - 1];
  return {
    type: 'doc',
    version: 1,
    content: [
      {
        type: 'heading',
        attrs: { level: 3 },
        content: [
          {
            type: 'text',
            text: `DepGuard Rovo SBOM Gate: ${snapshot.serviceName}@${snapshot.serviceVersion} -> ${evaluation.verdict} (${evaluation.readinessScore}/100)`
          }
        ]
      },
      {
        type: 'paragraph',
        content: [
          {
            type: 'text',
            text: `Jira ${snapshot.jiraIssueKey} | Impacted Squads: ${blast.summary.impactedSquadCount} | SHA-256 Ledger: ${verification.valid ? 'VERIFIED' : 'TAMPERED'} (${verification.latestHash.slice(0, 16)}...)`
          }
        ]
      },
      {
        type: 'bulletList',
        content: evaluation.gates.map((gate) => ({
          type: 'listItem',
          content: [
            {
              type: 'paragraph',
              content: [
                {
                  type: 'text',
                  text: `[${gate.status}] ${gate.title}: ${gate.detail}`
                }
              ]
            }
          ]
        }))
      },
      ...(latest
        ? [
            {
              type: 'paragraph',
              content: [
                {
                  type: 'text',
                  text: `Latest sealed receipt #${latest.seq}: ${latest.summary} (sha256:${latest.hash})`
                }
              ]
            }
          ]
        : [])
    ]
  };
}
