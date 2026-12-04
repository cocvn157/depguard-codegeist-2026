import { describe, expect, it, vi } from 'vitest';

vi.mock('@forge/kvs', () => {
  const memory = new Map<string, unknown>();
  return {
    kvs: {
      get: async <T,>(key: string) => memory.get(key) as T | undefined,
      set: async (key: string, value: unknown) => {
        memory.set(key, value);
      }
    }
  };
});

vi.mock('@forge/api', () => ({
  default: {
    asApp: () => ({
      requestJira: async () => ({ ok: false, json: async () => ({}) })
    })
  },
  route: (strings: TemplateStringsArray, ...values: unknown[]) =>
    strings.reduce((acc, s, i) => acc + s + String(values[i] ?? ''), '')
}));

import {
  buildForgeWorkspaceState,
  persistPackageRemediation,
  persistWaiverIssuance
} from '../src/forgeDataService';
import {
  evaluateSbomGateAction,
  issueCveWaiverAction,
  mcpWebtriggerHandler,
  onJiraIssueEvent,
  traceCveBlastRadiusAction
} from '../src/rovoActions';

describe('Atlassian Forge Rovo Actions, Jira Triggers, and MCP Webtrigger', () => {
  it('builds complete Forge workspace state with 4 services and verified ledgers', async () => {
    const ws = await buildForgeWorkspaceState({ serviceOrIssueKey: 'PAY-142' });
    expect(ws.mode).toBe('forge-live');
    expect(ws.activeServiceId).toBe('payments-checkout-api');
    expect(ws.snapshots).toHaveLength(4);
    expect(ws.evaluations['payments-checkout-api'].verdict).toBe('BLOCKED');
    expect(ws.ledgerVerifications['payments-checkout-api'].valid).toBe(true);
  });

  it('executes evaluateSbomGateAction from Rovo event payload', async () => {
    const res = await evaluateSbomGateAction({ payload: { serviceOrIssueKey: 'PAY-142' } });
    expect(res.ok).toBe(true);
    expect(res.tool).toBe('evaluate_sbom_gate');
    expect(res.summary).toContain('PAY-142');
  });

  it('executes traceCveBlastRadiusAction from Rovo event payload', async () => {
    const res = await traceCveBlastRadiusAction({
      payload: { serviceOrIssueKey: 'PAY-142', packageOrCve: 'CVE-2026-21891' }
    });
    expect(res.ok).toBe(true);
    expect(res.tool).toBe('trace_cve_blast_radius');
    expect(res.citations.jiraKeys).toContain('RISK-512');
  });

  it('handles Jira issue update trigger and appends automated SHA-256 audit receipt', async () => {
    const audit = await onJiraIssueEvent({ issue: { key: 'CORE-401' } });
    expect(audit.jiraIssueKey).toBe('CORE-401');
    expect(audit.verdict).toBe('CLEARED');
    expect(audit.ledgerHash).toMatch(/^[a-f0-9]{64}$/);
  });

  it('handles HTTP POST MCP JSON-RPC webtrigger requests cleanly', async () => {
    const resp = await mcpWebtriggerHandler({
      method: 'POST',
      body: JSON.stringify({ jsonrpc: '2.0', id: 'wt-1', method: 'tools/list' })
    });
    expect(resp.statusCode).toBe(200);
    const parsed = JSON.parse(resp.body) as { result: { tools: unknown[] } };
    expect(parsed.result.tools).toHaveLength(3);
  });

  it('rejects HTTP GET on MCP webtrigger with 405 Method Not Allowed', async () => {
    const resp = await mcpWebtriggerHandler({ method: 'GET' });
    expect(resp.statusCode).toBe(405);
  });

  it('returns HTTP 400 on malformed JSON sent to MCP webtrigger', async () => {
    const resp = await mcpWebtriggerHandler({ method: 'POST', body: 'not-json' });
    expect(resp.statusCode).toBe(400);
  });

  it('persists dual-quorum waiver via issueCveWaiverAction and unlocks AUTH-209 in KVS', async () => {
    const res = await issueCveWaiverAction({
      payload: {
        serviceOrIssueKey: 'AUTH-209',
        cveId: 'CVE-2026-19402',
        packageName: 'xml-dsig-parser',
        durationDays: 10,
        securityApproverId: 'acc-sec-maya',
        securityApproverName: 'Maya Lin',
        engApproverId: 'acc-eng-claire',
        engApproverName: 'Claire Novak',
        compensatingControl: 'WAF rule strips duplicate SAML assertions across SSO ingress.'
      }
    });
    expect(res.ok).toBe(true);
    expect(res.summary).toContain('WAIVED');
  });

  it('rejects author self-waiver through persistWaiverIssuance', async () => {
    const res = await persistWaiverIssuance({
      serviceOrIssueKey: 'PAY-142',
      cveId: 'CVE-2026-21891',
      packageName: 'jose-jwt-utils',
      durationDays: 7,
      securityApproverId: 'acc-author-alex',
      securityApproverName: 'Alex Rivera',
      engApproverId: 'acc-eng-devon',
      engApproverName: 'Devon Brooks',
      compensatingControl: 'Gateway rejects crit headers.'
    });
    expect(res.ok).toBe(false);
  });

  it('persists package remediation through persistPackageRemediation', async () => {
    const res = await persistPackageRemediation({
      serviceOrIssueKey: 'PAY-142',
      packageId: 'pkg:pdf-renderer-core',
      actorName: 'AppSec Lead'
    });
    expect(res.ok).toBe(true);
    expect(res.evaluation.copyleftCount).toBe(0);
    expect(res.verification.valid).toBe(true);
  });
});
