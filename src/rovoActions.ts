import {
  loadSnapshotsAndLedgers,
  persistSnapshotAndLedger,
  persistWaiverIssuance,
  recordJiraTriggerAudit
} from './forgeDataService';
import { executeMcpTool, handleMcpJsonRpcRequest } from './mcpHandler';

function extractPayload(event: unknown): Record<string, unknown> {
  if (!event || typeof event !== 'object') return {};
  const obj = event as Record<string, unknown>;
  if (obj.payload && typeof obj.payload === 'object') {
    return obj.payload as Record<string, unknown>;
  }
  return obj;
}

export async function evaluateSbomGateAction(event: unknown) {
  const args = extractPayload(event);
  const store = await loadSnapshotsAndLedgers();
  return executeMcpTool('evaluate_sbom_gate', args, store).execution;
}

export async function traceCveBlastRadiusAction(event: unknown) {
  const args = extractPayload(event);
  const store = await loadSnapshotsAndLedgers();
  return executeMcpTool('trace_cve_blast_radius', args, store).execution;
}

export async function issueCveWaiverAction(event: unknown) {
  const args = extractPayload(event);
  const persisted = await persistWaiverIssuance({
    serviceOrIssueKey: String(args.serviceOrIssueKey ?? 'PAY-142'),
    cveId: String(args.cveId ?? ''),
    packageName: String(args.packageName ?? ''),
    durationDays: Number(args.durationDays ?? 7),
    securityApproverId: String(args.securityApproverId ?? ''),
    securityApproverName: String(args.securityApproverName ?? ''),
    engApproverId: String(args.engApproverId ?? ''),
    engApproverName: String(args.engApproverName ?? ''),
    compensatingControl: String(args.compensatingControl ?? ''),
    postJiraComment: Boolean(args.postJiraComment)
  });

  const store = await loadSnapshotsAndLedgers();
  if (!persisted.ok) {
    return executeMcpTool('issue_cve_waiver', args, store).execution;
  }

  return executeMcpTool(
    'evaluate_sbom_gate',
    { serviceOrIssueKey: persisted.snapshot.serviceId },
    store
  ).execution;
}

export async function onJiraIssueEvent(event: unknown) {
  const payload = extractPayload(event);
  const issueObj = (payload.issue ?? {}) as { key?: string };
  const issueKey = typeof issueObj.key === 'string' ? issueObj.key : 'PAY-142';
  return recordJiraTriggerAudit(issueKey);
}

export async function mcpWebtriggerHandler(request: {
  method?: string;
  body?: string;
}) {
  if (request.method && request.method.toUpperCase() !== 'POST') {
    return {
      statusCode: 405,
      headers: { 'Content-Type': ['application/json'] },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: null,
        error: { code: -32600, message: 'Method Not Allowed: POST JSON-RPC 2.0 required' }
      })
    };
  }

  const store = await loadSnapshotsAndLedgers();
  const outcome = handleMcpJsonRpcRequest(request.body ?? '', store);

  if (outcome.updatedSnapshot && outcome.updatedLedger) {
    await persistSnapshotAndLedger(outcome.updatedSnapshot, outcome.updatedLedger, store.snapshots);
  }

  return {
    statusCode: outcome.response.error ? 400 : 200,
    headers: { 'Content-Type': ['application/json'] },
    body: JSON.stringify(outcome.response)
  };
}
