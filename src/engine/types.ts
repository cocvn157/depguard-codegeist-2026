export type GateVerdict = 'BLOCKED' | 'WAIVED' | 'CLEARED';

export type GateId =
  | 'KEV_ACTIVE_EXPLOIT'
  | 'CVSS_REACHABLE_CVE'
  | 'COPYLEFT_LICENSE_CONTAMINATION'
  | 'PROVENANCE_TYPOSQUAT_GUARD'
  | 'WAIVER_EXPIRATION_ENFORCEMENT'
  | 'DUAL_QUORUM_SIGNOFF';

export type GateStatus = 'PASS' | 'WAIVED' | 'FAIL';

export type LicenseCategory = 'PERMISSIVE' | 'WEAK_COPYLEFT' | 'STRONG_COPYLEFT' | 'UNKNOWN';

export type ProvenanceStatus = 'VERIFIED' | 'UNSIGNED' | 'TYPOSQUAT_SUSPECT' | 'MAINTAINER_TAKEOVER';

export type ApproverRole = 'SECURITY_LEAD' | 'ENG_LEAD';

export interface ApproverProfile {
  accountId: string;
  displayName: string;
  role: ApproverRole;
  teamName: string;
  graphNodeId: string;
}

export interface CveAdvisory {
  cveId: string;
  cvssScore: number;
  epssScore: number;
  kev: boolean;
  reachableCallGraph: boolean;
  entrySymbol: string;
  fixedVersion: string | null;
  summary: string;
}

export interface SbomPackage {
  id: string;
  name: string;
  version: string;
  purl: string;
  ecosystem: 'npm' | 'pypi' | 'maven' | 'go';
  direct: boolean;
  spdxLicense: string;
  provenanceStatus: ProvenanceStatus;
  typosquatTarget?: string;
  maintainerChangedDaysAgo?: number;
  signedAttestationRef?: string;
  vulnerabilities: CveAdvisory[];
  remediationHint?: {
    actionLabel: string;
    targetPackage: string;
    targetVersion: string;
    targetLicense: string;
  };
}

export interface DependencyEdge {
  from: string;
  to: string;
}

export interface TeamworkSquadImpact {
  squadId: string;
  squadName: string;
  graphNodeId: string;
  leadName: string;
  leadGraphNodeId: string;
  serviceId: string;
  serviceName: string;
  serviceGraphNodeId: string;
  tier: 'Tier-0' | 'Tier-1' | 'Tier-2';
  jiraIssueKeys: string[];
  confluenceRunbookId: string;
  exposedPackageIds: string[];
}

export interface WaiverSignature {
  accountId: string;
  displayName: string;
  role: ApproverRole;
  graphNodeId: string;
  signedAt: string;
}

export interface CveWaiverRecord {
  waiverId: string;
  serviceId: string;
  cveId: string;
  packageId: string;
  packageName: string;
  durationDays: number;
  issuedAt: string;
  expiresAt: string;
  compensatingControl: string;
  securitySignature: WaiverSignature | null;
  engSignature: WaiverSignature | null;
  status: 'ACTIVE' | 'EXPIRED' | 'PENDING_QUORUM';
}

export interface SbomServiceSnapshot {
  serviceId: string;
  serviceName: string;
  serviceVersion: string;
  serviceGraphNodeId: string;
  jiraIssueKey: string;
  projectKey: string;
  repositoryUrl: string;
  lockfileSource: string;
  proprietaryService: boolean;
  evaluatedAt: string;
  author: {
    accountId: string;
    displayName: string;
    graphNodeId: string;
  };
  confluenceAdrId: string;
  packages: SbomPackage[];
  edges: DependencyEdge[];
  squadImpacts: TeamworkSquadImpact[];
  waivers: CveWaiverRecord[];
}

export interface PolicyGateResult {
  gateId: GateId;
  title: string;
  status: GateStatus;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM';
  detail: string;
  affectedPackageIds: string[];
  affectedCveIds: string[];
}

export interface FlaggedPackageFinding {
  packageId: string;
  packageName: string;
  version: string;
  purl: string;
  spdxLicense: string;
  licenseCategory: LicenseCategory;
  provenanceStatus: ProvenanceStatus;
  shortestPath: string[];
  allPaths: string[][];
  cves: CveAdvisory[];
  triggeredGates: GateId[];
  activeWaiver: CveWaiverRecord | null;
  expiredWaiver: CveWaiverRecord | null;
  pendingWaiver: CveWaiverRecord | null;
  severityRank: number;
  impactedSquadIds: string[];
  remediationHint?: SbomPackage['remediationHint'];
}

export interface SbomGateEvaluation {
  serviceId: string;
  jiraIssueKey: string;
  evaluatedAt: string;
  verdict: GateVerdict;
  readinessScore: number;
  totalPackages: number;
  directPackages: number;
  transitivePackages: number;
  kevCount: number;
  reachableHighCveCount: number;
  copyleftCount: number;
  provenanceRiskCount: number;
  activeWaiverCount: number;
  expiredWaiverCount: number;
  pendingQuorumCount: number;
  gates: PolicyGateResult[];
  findings: FlaggedPackageFinding[];
  blockingReasons: string[];
  ledgerValid: boolean;
}

export interface BlastRadiusGraph {
  serviceId: string;
  jiraIssueKey: string;
  focusPackageId: string | null;
  focusCveId: string | null;
  rootNode: {
    id: string;
    label: string;
    version: string;
    graphNodeId: string;
  };
  directNodes: Array<{
    id: string;
    name: string;
    version: string;
    flagged: boolean;
    onFocusPath: boolean;
  }>;
  transitiveNodes: Array<{
    id: string;
    name: string;
    version: string;
    purl: string;
    flagged: boolean;
    riskKind: 'KEV' | 'CVSS' | 'COPYLEFT' | 'TYPOSQUAT' | 'WAIVED' | 'CLEAN';
    primaryLabel: string;
    shortestPath: string[];
    onFocusPath: boolean;
  }>;
  impactedServices: Array<{
    serviceId: string;
    serviceName: string;
    serviceGraphNodeId: string;
    tier: 'Tier-0' | 'Tier-1' | 'Tier-2';
    squadId: string;
    squadName: string;
    squadGraphNodeId: string;
    leadName: string;
    jiraIssueKeys: string[];
    confluenceRunbookId: string;
    exposedPackageIds: string[];
    onFocusPath: boolean;
  }>;
  packageEdges: Array<{
    from: string;
    to: string;
    onFocusPath: boolean;
  }>;
  serviceExposureEdges: Array<{
    packageId: string;
    serviceId: string;
    onFocusPath: boolean;
  }>;
  summary: {
    impactedServiceCount: number;
    impactedSquadCount: number;
    openJiraIssueCount: number;
    highlightedPathLabels: string[];
  };
}

export type LedgerEventType =
  | 'SBOM_GATE_EVALUATED'
  | 'CVE_WAIVER_ISSUED'
  | 'PACKAGE_REMEDIATED'
  | 'JIRA_TRIGGER_AUDIT'
  | 'WAIVER_REJECTED';

export interface AuditLedgerEntry {
  seq: number;
  entryId: string;
  serviceId: string;
  jiraIssueKey: string;
  timestamp: string;
  eventType: LedgerEventType;
  actorSummary: string;
  summary: string;
  verdictAfter: GateVerdict;
  payloadCanonical: string;
  prevHash: string;
  hash: string;
}

export interface LedgerVerificationResult {
  valid: boolean;
  entryCount: number;
  latestHash: string;
  brokenAtSeq: number | null;
  reason: string;
}

export interface IssueWaiverInput {
  serviceOrIssueKey: string;
  cveId: string;
  packageName: string;
  durationDays: number;
  securityApproverId: string;
  securityApproverName: string;
  engApproverId: string;
  engApproverName: string;
  compensatingControl: string;
  issuedAt?: string;
}

export interface IssueWaiverResult {
  ok: boolean;
  error?: string;
  waiver?: CveWaiverRecord;
  snapshot: SbomServiceSnapshot;
  evaluation: SbomGateEvaluation;
  ledger: AuditLedgerEntry[];
  verification: LedgerVerificationResult;
}

export interface RemediatePackageInput {
  serviceOrIssueKey: string;
  packageId: string;
  actorName?: string;
}

export interface RemediatePackageResult {
  ok: boolean;
  error?: string;
  snapshot: SbomServiceSnapshot;
  evaluation: SbomGateEvaluation;
  ledger: AuditLedgerEntry[];
  verification: LedgerVerificationResult;
}

export interface McpToolExecutionResult {
  ok: boolean;
  tool: 'evaluate_sbom_gate' | 'trace_cve_blast_radius' | 'issue_cve_waiver';
  summary: string;
  reasoningTrace: string[];
  citations: {
    jiraKeys: string[];
    confluenceIds: string[];
    teamworkGraphNodes: string[];
    purls: string[];
    ledgerHash: string;
  };
  data: Record<string, unknown>;
}

export interface WorkspaceState {
  mode: 'forge-live' | 'standalone-demo';
  activeServiceId: string;
  activeIssueKey: string | null;
  activeProjectKey: string | null;
  snapshots: SbomServiceSnapshot[];
  evaluations: Record<string, SbomGateEvaluation>;
  blastGraphs: Record<string, BlastRadiusGraph>;
  ledgers: Record<string, AuditLedgerEntry[]>;
  ledgerVerifications: Record<string, LedgerVerificationResult>;
  approverDirectory: ApproverProfile[];
}

export interface CycloneDxComponent {
  type: 'library';
  name: string;
  version: string;
  purl: string;
  licenses: Array<{ license: { id: string } }>;
  properties: Array<{ name: string; value: string }>;
}

export interface CycloneDxDocument {
  bomFormat: 'CycloneDX';
  specVersion: '1.5';
  serialNumber: string;
  version: number;
  metadata: {
    timestamp: string;
    tools: Array<{ vendor: string; name: string; version: string }>;
    component: {
      type: 'application';
      name: string;
      version: string;
      'bom-ref': string;
    };
    properties: Array<{ name: string; value: string }>;
  };
  components: CycloneDxComponent[];
  dependencies: Array<{ ref: string; dependsOn: string[] }>;
}
