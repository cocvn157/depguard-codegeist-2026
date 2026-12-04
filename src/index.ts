import Resolver from '@forge/resolver';
import {
  evaluateSbomGate,
  exportAuditBriefAdf,
  exportAuditBriefMarkdown,
  exportCycloneDxSbom,
  traceCveBlastRadius,
  verifyLedgerChain
} from './engine/depGuardEngine';
import { findSnapshotByKeyOrId } from './engine/fixtures';
import {
  buildForgeWorkspaceState,
  loadSnapshotsAndLedgers,
  persistPackageRemediation,
  persistSnapshotAndLedger,
  persistWaiverIssuance
} from './forgeDataService';
import { executeMcpTool, handleMcpJsonRpcRequest } from './mcpHandler';
import type { IssueWaiverInput } from './engine/types';

const resolver = new Resolver();

resolver.define('getWorkspaceState', async (req) => {
  const payload = (req.payload ?? {}) as { serviceOrIssueKey?: string };
  const ctx = (req.context ?? {}) as {
    extension?: {
      issue?: { key?: string };
      project?: { key?: string };
    };
  };
  return buildForgeWorkspaceState({
    serviceOrIssueKey: payload.serviceOrIssueKey,
    issueKey: ctx.extension?.issue?.key ?? null,
    projectKey: ctx.extension?.project?.key ?? null
  });
});

resolver.define('issueCveWaiver', async (req) => {
  const payload = (req.payload ?? {}) as IssueWaiverInput & { postJiraComment?: boolean };
  return persistWaiverIssuance(payload);
});

resolver.define('remediatePackage', async (req) => {
  const payload = (req.payload ?? {}) as {
    serviceOrIssueKey: string;
    packageId: string;
    actorName?: string;
  };
  return persistPackageRemediation(payload);
});

resolver.define('runMcpJsonRpc', async (req) => {
  const payload = (req.payload ?? {}) as { requestBody?: string };
  const store = await loadSnapshotsAndLedgers();
  const outcome = handleMcpJsonRpcRequest(payload.requestBody ?? '{}', store);
  if (outcome.updatedSnapshot && outcome.updatedLedger) {
    await persistSnapshotAndLedger(outcome.updatedSnapshot, outcome.updatedLedger, store.snapshots);
  }
  return outcome.response;
});

resolver.define('runMcpTool', async (req) => {
  const payload = (req.payload ?? {}) as {
    tool?: string;
    args?: Record<string, unknown>;
  };
  const store = await loadSnapshotsAndLedgers();
  const outcome = executeMcpTool(payload.tool ?? 'evaluate_sbom_gate', payload.args ?? {}, store);
  if (outcome.updatedSnapshot && outcome.updatedLedger) {
    await persistSnapshotAndLedger(outcome.updatedSnapshot, outcome.updatedLedger, store.snapshots);
  }
  return outcome.execution;
});

resolver.define('exportAuditPacket', async (req) => {
  const payload = (req.payload ?? {}) as { serviceOrIssueKey?: string };
  const { snapshots, ledgers } = await loadSnapshotsAndLedgers();
  const snapshot = findSnapshotByKeyOrId(snapshots, payload.serviceOrIssueKey);
  const ledger = ledgers[snapshot.serviceId] ?? [];
  const verification = verifyLedgerChain(ledger);
  const evaluation = evaluateSbomGate(snapshot, verification.valid);
  const blast = traceCveBlastRadius(snapshot, evaluation);

  return {
    serviceId: snapshot.serviceId,
    cycloneDx: exportCycloneDxSbom(snapshot, evaluation, verification),
    markdown: exportAuditBriefMarkdown(snapshot, evaluation, blast, ledger, verification),
    adf: exportAuditBriefAdf(snapshot, evaluation, blast, ledger, verification),
    ledger,
    verification
  };
});

export const handler = resolver.getDefinitions();
export {
  evaluateSbomGateAction,
  issueCveWaiverAction,
  mcpWebtriggerHandler,
  onJiraIssueEvent,
  traceCveBlastRadiusAction
} from './rovoActions';
