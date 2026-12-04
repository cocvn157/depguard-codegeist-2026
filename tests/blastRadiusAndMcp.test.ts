import { describe, expect, it } from 'vitest';
import {
  buildSeedLedgers,
  evaluateSbomGate,
  traceCveBlastRadius
} from '../src/engine/depGuardEngine';
import { cloneSnapshots, findSnapshotByKeyOrId } from '../src/engine/fixtures';
import {
  MCP_PROTOCOL_VERSION,
  MCP_TOOL_DEFINITIONS,
  executeMcpTool,
  handleMcpJsonRpcRequest,
  normalizeToolName
} from '../src/mcpHandler';

describe('Teamwork Graph CVE blast-radius tracing', () => {
  it('traces CVE-2026-21891 on PAY-142 to 3 dependent services and 3 owning Jira squads', () => {
    const pay = findSnapshotByKeyOrId(cloneSnapshots(), 'PAY-142');
    const ev = evaluateSbomGate(pay, true);
    const blast = traceCveBlastRadius(pay, ev, 'CVE-2026-21891');

    expect(blast.focusPackageId).toBe('pkg:jose-jwt-utils');
    expect(blast.focusCveId).toBe('CVE-2026-21891');
    expect(blast.summary.impactedServiceCount).toBe(3);
    expect(blast.summary.impactedSquadCount).toBe(3);
    expect(blast.summary.openJiraIssueCount).toBe(4);
    expect(blast.summary.highlightedPathLabels).toEqual([
      'payments-checkout-api@4.18.0',
      'oauth-bridge@3.2.1',
      'jose-jwt-utils@2.1.4'
    ]);
  });

  it('traces pdf-renderer-core by package name to Billing Ledger Squad only', () => {
    const pay = findSnapshotByKeyOrId(cloneSnapshots(), 'PAY-142');
    const ev = evaluateSbomGate(pay, true);
    const blast = traceCveBlastRadius(pay, ev, 'pdf-renderer-core');

    expect(blast.focusPackageId).toBe('pkg:pdf-renderer-core');
    expect(blast.summary.impactedSquadCount).toBe(1);
    const exposed = blast.impactedServices.filter((s) => s.onFocusPath);
    expect(exposed[0].squadName).toBe('Billing Ledger Squad');
  });

  it('traces package by PURL substring', () => {
    const pay = findSnapshotByKeyOrId(cloneSnapshots(), 'PAY-142');
    const ev = evaluateSbomGate(pay, true);
    const blast = traceCveBlastRadius(pay, ev, 'pkg:npm/lodash-es-fast');
    expect(blast.focusPackageId).toBe('pkg:lodash-es-fast');
    expect(blast.summary.impactedSquadCount).toBe(1);
  });

  it('defaults to highest severity finding when no focus argument is supplied', () => {
    const pay = findSnapshotByKeyOrId(cloneSnapshots(), 'PAY-142');
    const ev = evaluateSbomGate(pay, true);
    const blast = traceCveBlastRadius(pay, ev);
    expect(blast.focusPackageId).toBe('pkg:jose-jwt-utils');
  });

  it('returns zero impacted squads for CLEARED service CORE-401', () => {
    const core = findSnapshotByKeyOrId(cloneSnapshots(), 'CORE-401');
    const ev = evaluateSbomGate(core, true);
    const blast = traceCveBlastRadius(core, ev);
    expect(blast.focusPackageId).toBeNull();
    expect(blast.summary.impactedSquadCount).toBe(0);
    expect(blast.summary.impactedServiceCount).toBe(0);
  });
});

describe('MCP JSON-RPC 2.0 handler and Rovo tool execution', () => {
  const makeStore = () => {
    const snapshots = cloneSnapshots();
    return { snapshots, ledgers: buildSeedLedgers(snapshots) };
  };

  it('normalizes both snake_case and kebab-case tool names', () => {
    expect(normalizeToolName('evaluate_sbom_gate')).toBe('evaluate_sbom_gate');
    expect(normalizeToolName('evaluate-sbom-gate')).toBe('evaluate_sbom_gate');
    expect(normalizeToolName('trace-cve-blast-radius')).toBe('trace_cve_blast_radius');
    expect(normalizeToolName('issue-cve-waiver')).toBe('issue_cve_waiver');
    expect(normalizeToolName('unknown_tool')).toBeNull();
  });

  it('responds to JSON-RPC initialize with MCP protocol metadata', () => {
    const res = handleMcpJsonRpcRequest(
      { jsonrpc: '2.0', id: 1, method: 'initialize', params: {} },
      makeStore()
    );
    expect(res.response.error).toBeUndefined();
    const result = res.response.result as { protocolVersion: string; serverInfo: { name: string } };
    expect(result.protocolVersion).toBe(MCP_PROTOCOL_VERSION);
    expect(result.serverInfo.name).toBe('depguard-rovo-mcp');
  });

  it('lists all 3 MCP tools on tools/list', () => {
    const res = handleMcpJsonRpcRequest(
      { jsonrpc: '2.0', id: 2, method: 'tools/list' },
      makeStore()
    );
    const result = res.response.result as { tools: typeof MCP_TOOL_DEFINITIONS };
    expect(result.tools.map((t) => t.name)).toEqual([
      'evaluate_sbom_gate',
      'trace_cve_blast_radius',
      'issue_cve_waiver'
    ]);
  });

  it('executes evaluate_sbom_gate via JSON-RPC tools/call with grounded reasoning trace and citations', () => {
    const res = handleMcpJsonRpcRequest(
      JSON.stringify({
        jsonrpc: '2.0',
        id: 10,
        method: 'tools/call',
        params: { name: 'evaluate_sbom_gate', arguments: { serviceOrIssueKey: 'PAY-142' } }
      }),
      makeStore()
    );
    const result = res.response.result as {
      isError: boolean;
      structuredContent: {
        ok: boolean;
        reasoningTrace: string[];
        citations: { jiraKeys: string[]; teamworkGraphNodes: string[]; purls: string[] };
      };
    };
    expect(result.isError).toBe(false);
    expect(result.structuredContent.ok).toBe(true);
    expect(result.structuredContent.reasoningTrace).toHaveLength(5);
    expect(result.structuredContent.citations.jiraKeys).toContain('PAY-142');
    expect(result.structuredContent.citations.teamworkGraphNodes).toContain('tg:team:core-payments');
    expect(result.structuredContent.citations.purls.length).toBeGreaterThan(0);
  });

  it('executes trace_cve_blast_radius via JSON-RPC tools/call', () => {
    const res = handleMcpJsonRpcRequest(
      {
        jsonrpc: '2.0',
        id: 11,
        method: 'tools/call',
        params: {
          name: 'trace_cve_blast_radius',
          arguments: { serviceOrIssueKey: 'PAY-142', packageOrCve: 'CVE-2026-21891' }
        }
      },
      makeStore()
    );
    const result = res.response.result as {
      isError: boolean;
      content: Array<{ text: string }>;
    };
    expect(result.isError).toBe(false);
    expect(result.content[0].text).toContain('3 dependent microservices');
    expect(result.content[0].text).toContain('3 owning Jira squads');
  });

  it('executes issue_cve_waiver via JSON-RPC tools/call and returns updated snapshot + SHA-256 ledger', () => {
    const res = handleMcpJsonRpcRequest(
      {
        jsonrpc: '2.0',
        id: 12,
        method: 'tools/call',
        params: {
          name: 'issue_cve_waiver',
          arguments: {
            serviceOrIssueKey: 'AUTH-209',
            cveId: 'CVE-2026-19402',
            packageName: 'xml-dsig-parser',
            durationDays: 12,
            securityApproverId: 'acc-sec-maya',
            securityApproverName: 'Maya Lin',
            engApproverId: 'acc-eng-claire',
            engApproverName: 'Claire Novak',
            compensatingControl: 'WAF enforces strict single Assertion XML schema validation.'
          }
        }
      },
      makeStore()
    );
    expect(res.updatedSnapshot).toBeDefined();
    expect(res.updatedLedger).toHaveLength(3);
    const result = res.response.result as { isError: boolean; content: Array<{ text: string }> };
    expect(result.isError).toBe(false);
    expect(result.content[0].text).toContain('WAIVED');
  });

  it('marks isError=true when issue_cve_waiver violates policy via tools/call', () => {
    const res = handleMcpJsonRpcRequest(
      {
        jsonrpc: '2.0',
        id: 13,
        method: 'tools/call',
        params: {
          name: 'issue_cve_waiver',
          arguments: {
            serviceOrIssueKey: 'AUTH-209',
            cveId: 'CVE-2026-19402',
            packageName: 'xml-dsig-parser',
            durationDays: 30,
            securityApproverId: 'acc-sec-maya',
            engApproverId: 'acc-eng-claire',
            compensatingControl: 'Long duration waiver request should fail.'
          }
        }
      },
      makeStore()
    );
    expect(res.updatedSnapshot).toBeUndefined();
    const result = res.response.result as { isError: boolean };
    expect(result.isError).toBe(true);
  });

  it('returns standard JSON-RPC error codes for parse, invalid request, unknown method, and unknown tool', () => {
    const store = makeStore();

    const parseErr = handleMcpJsonRpcRequest('{not-valid-json', store);
    expect(parseErr.response.error?.code).toBe(-32700);

    const invalidReq = handleMcpJsonRpcRequest(
      JSON.stringify({ jsonrpc: '1.0', id: 1, method: 'initialize' }),
      store
    );
    expect(invalidReq.response.error?.code).toBe(-32600);

    const methodErr = handleMcpJsonRpcRequest(
      { jsonrpc: '2.0', id: 5, method: 'resources/unknown' },
      store
    );
    expect(methodErr.response.error?.code).toBe(-32601);

    const toolErr = handleMcpJsonRpcRequest(
      { jsonrpc: '2.0', id: 6, method: 'tools/call', params: { name: 'delete_everything' } },
      store
    );
    expect(toolErr.response.error?.code).toBe(-32602);
  });

  it('executes executeMcpTool directly with kebab-case Rovo action key', () => {
    const outcome = executeMcpTool('evaluate-sbom-gate', { serviceOrIssueKey: 'CORE-401' }, makeStore());
    expect(outcome.execution.ok).toBe(true);
    expect(outcome.execution.summary).toContain('CLEARED');
  });
});
