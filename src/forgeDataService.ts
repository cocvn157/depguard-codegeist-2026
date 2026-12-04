import api, { route } from '@forge/api';
import { kvs } from '@forge/kvs';
import {
  appendLedgerEntry,
  buildSeedLedgers,
  evaluateSbomGate,
  exportAuditBriefAdf,
  issueCveWaiver,
  remediatePackage,
  traceCveBlastRadius,
  verifyLedgerChain
} from './engine/depGuardEngine';
import { APPROVER_DIRECTORY, cloneSnapshots, findSnapshotByKeyOrId } from './engine/fixtures';
import type {
  AuditLedgerEntry,
  BlastRadiusGraph,
  IssueWaiverInput,
  LedgerVerificationResult,
  SbomGateEvaluation,
  SbomServiceSnapshot,
  WorkspaceState
} from './engine/types';

const KVS_SNAPSHOTS_KEY = 'depguard:snapshots:v1';
const ledgerStorageKey = (serviceId: string): string => `depguard:ledger:${serviceId}:v1`;

export async function loadSnapshotsAndLedgers(): Promise<{
  snapshots: SbomServiceSnapshot[];
  ledgers: Record<string, AuditLedgerEntry[]>;
}> {
  let snapshots: SbomServiceSnapshot[] = cloneSnapshots();
  try {
    const stored = await kvs.get<SbomServiceSnapshot[]>(KVS_SNAPSHOTS_KEY);
    if (Array.isArray(stored) && stored.length > 0) {
      snapshots = stored;
    } else {
      await kvs.set(KVS_SNAPSHOTS_KEY, snapshots);
    }
  } catch {
    // Graceful fallback outside Forge KVS runtime
  }

  const defaults = buildSeedLedgers(snapshots);
  const ledgers: Record<string, AuditLedgerEntry[]> = {};

  for (const snapshot of snapshots) {
    try {
      const storedLedger = await kvs.get<AuditLedgerEntry[]>(ledgerStorageKey(snapshot.serviceId));
      if (Array.isArray(storedLedger) && storedLedger.length > 0) {
        ledgers[snapshot.serviceId] = storedLedger;
      } else {
        ledgers[snapshot.serviceId] = defaults[snapshot.serviceId] ?? [];
        await kvs.set(ledgerStorageKey(snapshot.serviceId), ledgers[snapshot.serviceId]);
      }
    } catch {
      ledgers[snapshot.serviceId] = defaults[snapshot.serviceId] ?? [];
    }
  }

  return { snapshots, ledgers };
}

export async function persistSnapshotAndLedger(
  updatedSnapshot: SbomServiceSnapshot,
  updatedLedger: AuditLedgerEntry[],
  allSnapshots: SbomServiceSnapshot[]
): Promise<SbomServiceSnapshot[]> {
  const nextSnapshots = allSnapshots.map((s) =>
    s.serviceId === updatedSnapshot.serviceId ? updatedSnapshot : s
  );
  try {
    await kvs.set(KVS_SNAPSHOTS_KEY, nextSnapshots);
    await kvs.set(ledgerStorageKey(updatedSnapshot.serviceId), updatedLedger);
  } catch {
    // Graceful fallback outside Forge KVS runtime
  }
  return nextSnapshots;
}

export async function enrichSnapshotFromJira(
  snapshot: SbomServiceSnapshot,
  issueKey?: string | null
): Promise<SbomServiceSnapshot> {
  if (!issueKey) return snapshot;
  try {
    const response = await api.asApp().requestJira(route`/rest/api/3/issue/${issueKey}`, {
      headers: { Accept: 'application/json' }
    });
    if (!response.ok) return snapshot;
    const issueJson = (await response.json()) as {
      key?: string;
      fields?: { project?: { key?: string } };
    };
    return {
      ...snapshot,
      jiraIssueKey: issueJson.key ?? snapshot.jiraIssueKey,
      projectKey: issueJson.fields?.project?.key ?? snapshot.projectKey
    };
  } catch {
    return snapshot;
  }
}

export async function buildForgeWorkspaceState(options: {
  serviceOrIssueKey?: string;
  issueKey?: string | null;
  projectKey?: string | null;
}): Promise<WorkspaceState> {
  const { snapshots, ledgers } = await loadSnapshotsAndLedgers();
  const targetKey = options.serviceOrIssueKey ?? options.issueKey ?? 'PAY-142';
  const baseActive = findSnapshotByKeyOrId(snapshots, targetKey);
  const enrichedActive = await enrichSnapshotFromJira(baseActive, options.issueKey);

  const resolvedSnapshots = snapshots.map((s) =>
    s.serviceId === enrichedActive.serviceId ? enrichedActive : s
  );

  const evaluations: Record<string, SbomGateEvaluation> = {};
  const blastGraphs: Record<string, BlastRadiusGraph> = {};
  const ledgerVerifications: Record<string, LedgerVerificationResult> = {};

  for (const snapshot of resolvedSnapshots) {
    const ledger = ledgers[snapshot.serviceId] ?? [];
    const verification = verifyLedgerChain(ledger);
    const evaluation = evaluateSbomGate(snapshot, verification.valid);
    evaluations[snapshot.serviceId] = evaluation;
    blastGraphs[snapshot.serviceId] = traceCveBlastRadius(snapshot, evaluation);
    ledgerVerifications[snapshot.serviceId] = verification;
  }

  return {
    mode: 'forge-live',
    activeServiceId: enrichedActive.serviceId,
    activeIssueKey: options.issueKey ?? null,
    activeProjectKey: options.projectKey ?? null,
    snapshots: resolvedSnapshots,
    evaluations,
    blastGraphs,
    ledgers,
    ledgerVerifications,
    approverDirectory: APPROVER_DIRECTORY
  };
}

export async function persistWaiverIssuance(
  input: IssueWaiverInput & { postJiraComment?: boolean }
) {
  const { snapshots, ledgers } = await loadSnapshotsAndLedgers();
  const snapshot = findSnapshotByKeyOrId(snapshots, input.serviceOrIssueKey);
  const existingLedger = ledgers[snapshot.serviceId] ?? [];

  const result = issueCveWaiver(snapshot, existingLedger, input);
  if (!result.ok) {
    return result;
  }

  await persistSnapshotAndLedger(result.snapshot, result.ledger, snapshots);

  if (input.postJiraComment) {
    try {
      const blast = traceCveBlastRadius(result.snapshot, result.evaluation);
      const adfBody = exportAuditBriefAdf(
        result.snapshot,
        result.evaluation,
        blast,
        result.ledger,
        result.verification
      );
      await api.asApp().requestJira(route`/rest/api/3/issue/${result.snapshot.jiraIssueKey}/comment`, {
        method: 'POST',
        headers: {
          Accept: 'application/json',
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({ body: adfBody })
      });
    } catch {
      // Best-effort Jira comment outside live Jira context
    }
  }

  return result;
}

export async function persistPackageRemediation(params: {
  serviceOrIssueKey: string;
  packageId: string;
  actorName?: string;
}) {
  const { snapshots, ledgers } = await loadSnapshotsAndLedgers();
  const snapshot = findSnapshotByKeyOrId(snapshots, params.serviceOrIssueKey);
  const existingLedger = ledgers[snapshot.serviceId] ?? [];

  const result = remediatePackage(snapshot, existingLedger, params);
  if (!result.ok) {
    return result;
  }

  await persistSnapshotAndLedger(result.snapshot, result.ledger, snapshots);
  return result;
}

export async function recordJiraTriggerAudit(issueKey: string): Promise<{
  serviceId: string;
  jiraIssueKey: string;
  verdict: string;
  ledgerHash: string;
}> {
  const { snapshots, ledgers } = await loadSnapshotsAndLedgers();
  const snapshot = findSnapshotByKeyOrId(snapshots, issueKey);
  const existingLedger = ledgers[snapshot.serviceId] ?? [];
  const verification = verifyLedgerChain(existingLedger);
  const evaluation = evaluateSbomGate(snapshot, verification.valid);

  const nextLedger = appendLedgerEntry(existingLedger, {
    serviceId: snapshot.serviceId,
    jiraIssueKey: snapshot.jiraIssueKey,
    timestamp: new Date().toISOString(),
    eventType: 'JIRA_TRIGGER_AUDIT',
    actorSummary: 'Forge Issue Trigger',
    summary: `Automated Jira issue trigger re-audited ${snapshot.serviceName}@${snapshot.serviceVersion} -> ${evaluation.verdict} (${evaluation.readinessScore}/100)`,
    verdictAfter: evaluation.verdict,
    payload: {
      triggeredIssueKey: issueKey,
      readinessScore: evaluation.readinessScore,
      blockingCount: evaluation.blockingReasons.length
    }
  });

  await persistSnapshotAndLedger(snapshot, nextLedger, snapshots);
  const nextVerification = verifyLedgerChain(nextLedger);
  return {
    serviceId: snapshot.serviceId,
    jiraIssueKey: snapshot.jiraIssueKey,
    verdict: evaluation.verdict,
    ledgerHash: nextVerification.latestHash
  };
}
