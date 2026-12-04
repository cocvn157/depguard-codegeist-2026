import {
  buildSeedLedgers,
  evaluateSbomGate,
  exportAuditBriefMarkdown,
  exportCycloneDxSbom,
  issueCveWaiver,
  parseCycloneDxSbom,
  parseLockfileGraph,
  remediatePackage,
  simulateLedgerTamper,
  traceCveBlastRadius,
  verifyLedgerChain
} from '@engine/depGuardEngine';
import { APPROVER_DIRECTORY, cloneSnapshots } from '@engine/fixtures';
import type {
  AuditLedgerEntry,
  BlastRadiusGraph,
  IssueWaiverInput,
  LedgerVerificationResult,
  SbomGateEvaluation,
  SbomServiceSnapshot,
  WorkspaceState
} from '@engine/types';
import { handleMcpJsonRpcRequest, type JsonRpcResponse } from '@mcp';

function isRunningInsideForgeIframe(): boolean {
  try {
    return typeof window !== 'undefined' && window.parent !== window && Boolean((window as unknown as { __BRIDGE__?: unknown }).__BRIDGE__);
  } catch {
    return false;
  }
}

export function buildStandaloneWorkspace(
  snapshots: SbomServiceSnapshot[],
  ledgers: Record<string, AuditLedgerEntry[]>,
  activeServiceId?: string,
  focusPackageMap?: Record<string, string | null>
): WorkspaceState {
  const evaluations: Record<string, SbomGateEvaluation> = {};
  const blastGraphs: Record<string, BlastRadiusGraph> = {};
  const ledgerVerifications: Record<string, LedgerVerificationResult> = {};

  for (const snapshot of snapshots) {
    const ledger = ledgers[snapshot.serviceId] ?? [];
    const verification = verifyLedgerChain(ledger);
    const evaluation = evaluateSbomGate(snapshot, verification.valid);
    evaluations[snapshot.serviceId] = evaluation;
    blastGraphs[snapshot.serviceId] = traceCveBlastRadius(
      snapshot,
      evaluation,
      focusPackageMap?.[snapshot.serviceId] ?? null
    );
    ledgerVerifications[snapshot.serviceId] = verification;
  }

  const resolvedActive =
    snapshots.find((s) => s.serviceId === activeServiceId)?.serviceId ?? snapshots[0].serviceId;

  return {
    mode: isRunningInsideForgeIframe() ? 'forge-live' : 'standalone-demo',
    activeServiceId: resolvedActive,
    activeIssueKey: snapshots.find((s) => s.serviceId === resolvedActive)?.jiraIssueKey ?? null,
    activeProjectKey: snapshots.find((s) => s.serviceId === resolvedActive)?.projectKey ?? null,
    snapshots,
    evaluations,
    blastGraphs,
    ledgers,
    ledgerVerifications,
    approverDirectory: APPROVER_DIRECTORY
  };
}

export async function loadInitialWorkspace(): Promise<WorkspaceState> {
  if (isRunningInsideForgeIframe()) {
    try {
      const bridge = await import('@forge/bridge');
      const liveState = (await bridge.invoke('getWorkspaceState', {})) as unknown as WorkspaceState;
      if (liveState && Array.isArray(liveState.snapshots) && liveState.snapshots.length > 0) {
        return liveState;
      }
    } catch {
      // Fallback cleanly to deterministic standalone workspace
    }
  }
  const snapshots = cloneSnapshots();
  const ledgers = buildSeedLedgers(snapshots);
  return buildStandaloneWorkspace(snapshots, ledgers, snapshots[0].serviceId);
}

export function applyWaiverLocally(
  state: WorkspaceState,
  input: IssueWaiverInput,
  focusMap: Record<string, string | null>
): { ok: boolean; error?: string; nextState: WorkspaceState } {
  const snapshot = state.snapshots.find(
    (s) => s.serviceId === input.serviceOrIssueKey || s.jiraIssueKey === input.serviceOrIssueKey
  );
  if (!snapshot) {
    return { ok: false, error: 'Target service snapshot not found.', nextState: state };
  }
  const ledger = state.ledgers[snapshot.serviceId] ?? [];
  const res = issueCveWaiver(snapshot, ledger, input);
  if (!res.ok) {
    return { ok: false, error: res.error, nextState: state };
  }
  const nextSnapshots = state.snapshots.map((s) =>
    s.serviceId === res.snapshot.serviceId ? res.snapshot : s
  );
  const nextLedgers = {
    ...state.ledgers,
    [res.snapshot.serviceId]: res.ledger
  };
  return {
    ok: true,
    nextState: buildStandaloneWorkspace(nextSnapshots, nextLedgers, res.snapshot.serviceId, focusMap)
  };
}

export function applyRemediationLocally(
  state: WorkspaceState,
  serviceId: string,
  packageId: string,
  focusMap: Record<string, string | null>
): { ok: boolean; error?: string; nextState: WorkspaceState } {
  const snapshot = state.snapshots.find((s) => s.serviceId === serviceId);
  if (!snapshot) {
    return { ok: false, error: 'Service snapshot not found.', nextState: state };
  }
  const ledger = state.ledgers[snapshot.serviceId] ?? [];
  const res = remediatePackage(snapshot, ledger, {
    serviceOrIssueKey: snapshot.serviceId,
    packageId,
    actorName: 'AppSec Workbench Operator'
  });
  if (!res.ok) {
    return { ok: false, error: res.error, nextState: state };
  }
  const nextSnapshots = state.snapshots.map((s) =>
    s.serviceId === res.snapshot.serviceId ? res.snapshot : s
  );
  const nextLedgers = {
    ...state.ledgers,
    [res.snapshot.serviceId]: res.ledger
  };
  return {
    ok: true,
    nextState: buildStandaloneWorkspace(nextSnapshots, nextLedgers, res.snapshot.serviceId, {
      ...focusMap,
      [serviceId]: null
    })
  };
}

export function executeLiveMcpJsonRpc(
  state: WorkspaceState,
  requestJson: string,
  focusMap: Record<string, string | null>
): {
  response: JsonRpcResponse;
  nextState: WorkspaceState;
} {
  const outcome = handleMcpJsonRpcRequest(requestJson, {
    snapshots: state.snapshots,
    ledgers: state.ledgers
  });

  if (outcome.updatedSnapshot && outcome.updatedLedger) {
    const nextSnapshots = state.snapshots.map((s) =>
      s.serviceId === outcome.updatedSnapshot!.serviceId ? outcome.updatedSnapshot! : s
    );
    const nextLedgers = {
      ...state.ledgers,
      [outcome.updatedSnapshot.serviceId]: outcome.updatedLedger
    };
    return {
      response: outcome.response,
      nextState: buildStandaloneWorkspace(
        nextSnapshots,
        nextLedgers,
        outcome.updatedSnapshot.serviceId,
        focusMap
      )
    };
  }

  return { response: outcome.response, nextState: state };
}

export function importCustomSbomLocally(
  state: WorkspaceState,
  rawJson: string,
  focusMap: Record<string, string | null>
): { ok: boolean; error?: string; nextState: WorkspaceState } {
  try {
    const parsedObj = JSON.parse(rawJson) as { bomFormat?: string; packages?: unknown };
    const snapshot =
      parsedObj.bomFormat === 'CycloneDX'
        ? parseCycloneDxSbom(rawJson)
        : parseLockfileGraph(rawJson);

    const existingFiltered = state.snapshots.filter((s) => s.serviceId !== snapshot.serviceId);
    const nextSnapshots = [snapshot, ...existingFiltered];
    const seed = buildSeedLedgers([snapshot]);
    const nextLedgers = {
      ...state.ledgers,
      [snapshot.serviceId]: seed[snapshot.serviceId]
    };
    return {
      ok: true,
      nextState: buildStandaloneWorkspace(nextSnapshots, nextLedgers, snapshot.serviceId, focusMap)
    };
  } catch (err) {
    return {
      ok: false,
      error: err instanceof Error ? err.message : 'Unable to parse SBOM JSON.',
      nextState: state
    };
  }
}

export {
  exportAuditBriefMarkdown,
  exportCycloneDxSbom,
  simulateLedgerTamper,
  traceCveBlastRadius,
  verifyLedgerChain
};
