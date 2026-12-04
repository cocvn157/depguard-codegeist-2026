import { describe, expect, it } from 'vitest';
import {
  buildSeedLedgers,
  computeTransitivePaths,
  evaluateSbomGate,
  exportCycloneDxSbom,
  issueCveWaiver,
  simulateLedgerTamper,
  traceCveBlastRadius,
  verifyLedgerChain
} from '../src/engine/depGuardEngine';
import { cloneSnapshots, findSnapshotByKeyOrId } from '../src/engine/fixtures';
import { handleMcpJsonRpcRequest } from '../src/mcpHandler';

describe('Supply-chain edge cases and diamond dependency graphs', () => {
  it('resolves snapshots by Jira issue key, service ID, project key, and safe default fallback', () => {
    const snaps = cloneSnapshots();
    expect(findSnapshotByKeyOrId(snaps, 'PAY').serviceId).toBe('payments-checkout-api');
    expect(findSnapshotByKeyOrId(snaps, 'auth-209').serviceId).toBe('identity-session-gateway');
    expect(findSnapshotByKeyOrId(snaps, 'analytics-ingest-worker').jiraIssueKey).toBe('DATA-315');
    expect(findSnapshotByKeyOrId(snaps, 'UNKNOWN-999').serviceId).toBe('payments-checkout-api');
    expect(findSnapshotByKeyOrId(snaps, null).serviceId).toBe('payments-checkout-api');
  });

  it('orders diamond transitive paths shortest-first via BFS', () => {
    const edges = [
      { from: 'root', to: 'direct-a' },
      { from: 'root', to: 'direct-b' },
      { from: 'direct-a', to: 'mid' },
      { from: 'mid', to: 'vuln' },
      { from: 'direct-b', to: 'vuln' }
    ];
    const paths = computeTransitivePaths('root', edges, 'vuln');
    expect(paths).toHaveLength(2);
    expect(paths[0]).toEqual(['root', 'direct-b', 'vuln']);
    expect(paths[1]).toEqual(['root', 'direct-a', 'mid', 'vuln']);
  });

  it('allows AGPL-3.0-only dependency when proprietaryService is false', () => {
    const pay = findSnapshotByKeyOrId(cloneSnapshots(), 'PAY-142');
    pay.proprietaryService = false;
    const ev = evaluateSbomGate(pay, true);
    expect(ev.copyleftCount).toBe(0);
    expect(ev.gates.find((g) => g.gateId === 'COPYLEFT_LICENSE_CONTAMINATION')?.status).toBe('PASS');
  });

  it('blocks UNSIGNED and MAINTAINER_TAKEOVER provenance statuses', () => {
    const core = findSnapshotByKeyOrId(cloneSnapshots(), 'CORE-401');
    core.packages[0].provenanceStatus = 'UNSIGNED';
    core.packages[1].provenanceStatus = 'MAINTAINER_TAKEOVER';
    const ev = evaluateSbomGate(core, true);
    expect(ev.verdict).toBe('BLOCKED');
    expect(ev.provenanceRiskCount).toBe(2);
    expect(ev.gates.find((g) => g.gateId === 'PROVENANCE_TYPOSQUAT_GUARD')?.status).toBe('FAIL');
  });

  it('rejects non-integer and NaN waiver durations', () => {
    const snaps = cloneSnapshots();
    const ledgers = buildSeedLedgers(snaps);
    const auth = findSnapshotByKeyOrId(snaps, 'AUTH-209');

    const fractional = issueCveWaiver(auth, ledgers[auth.serviceId], {
      serviceOrIssueKey: 'AUTH-209',
      cveId: 'CVE-2026-19402',
      packageName: 'xml-dsig-parser',
      durationDays: 4.5,
      securityApproverId: 'acc-sec-maya',
      securityApproverName: 'Maya Lin',
      engApproverId: 'acc-eng-claire',
      engApproverName: 'Claire Novak',
      compensatingControl: 'WAF rule strips duplicate Assertion nodes at ingress.'
    });
    expect(fractional.ok).toBe(false);

    const nanRes = issueCveWaiver(auth, ledgers[auth.serviceId], {
      serviceOrIssueKey: 'AUTH-209',
      cveId: 'CVE-2026-19402',
      packageName: 'xml-dsig-parser',
      durationDays: Number.NaN,
      securityApproverId: 'acc-sec-maya',
      securityApproverName: 'Maya Lin',
      engApproverId: 'acc-eng-claire',
      engApproverName: 'Claire Novak',
      compensatingControl: 'WAF rule strips duplicate Assertion nodes at ingress.'
    });
    expect(nanRes.ok).toBe(false);
  });

  it('rejects blank approver IDs in dual-quorum waiver issuance', () => {
    const snaps = cloneSnapshots();
    const ledgers = buildSeedLedgers(snaps);
    const auth = findSnapshotByKeyOrId(snaps, 'AUTH-209');

    const res = issueCveWaiver(auth, ledgers[auth.serviceId], {
      serviceOrIssueKey: 'AUTH-209',
      cveId: 'CVE-2026-19402',
      packageName: 'xml-dsig-parser',
      durationDays: 7,
      securityApproverId: '   ',
      securityApproverName: '',
      engApproverId: 'acc-eng-claire',
      engApproverName: 'Claire Novak',
      compensatingControl: 'WAF rule strips duplicate Assertion nodes at ingress.'
    });
    expect(res.ok).toBe(false);
    expect(res.error).toMatch(/both a Security Lead and an Engineering Lead/i);
  });

  it('handles simulateLedgerTamper safely on an empty ledger', () => {
    expect(simulateLedgerTamper([])).toEqual([]);
  });

  it('marks over-14-day pre-existing waiver in snapshot as failing WAIVER_EXPIRATION_ENFORCEMENT', () => {
    const data = findSnapshotByKeyOrId(cloneSnapshots(), 'DATA-315');
    data.waivers[0].durationDays = 30;
    data.waivers[0].expiresAt = '2026-12-31T10:00:00Z';
    const ev = evaluateSbomGate(data, true);
    expect(ev.verdict).toBe('BLOCKED');
    expect(ev.gates.find((g) => g.gateId === 'WAIVER_EXPIRATION_ENFORCEMENT')?.status).toBe('FAIL');
  });

  it('includes all dependency edges in exported CycloneDX 1.5 document', () => {
    const snaps = cloneSnapshots();
    const ledgers = buildSeedLedgers(snaps);
    const pay = findSnapshotByKeyOrId(snaps, 'PAY-142');
    const ver = verifyLedgerChain(ledgers[pay.serviceId]);
    const ev = evaluateSbomGate(pay, ver.valid);
    const cdx = exportCycloneDxSbom(pay, ev, ver);

    const rootDeps = cdx.dependencies.find((d) => d.ref === 'payments-checkout-api');
    expect(rootDeps?.dependsOn).toContain('pkg:oauth-bridge');
    expect(rootDeps?.dependsOn).toContain('pkg:invoice-kit');
    expect(cdx.serialNumber.startsWith('urn:uuid:')).toBe(true);
  });

  it('keeps blast-radius graph edges highlighted along exact focus path only', () => {
    const pay = findSnapshotByKeyOrId(cloneSnapshots(), 'PAY-142');
    const ev = evaluateSbomGate(pay, true);
    const blast = traceCveBlastRadius(pay, ev, 'pkg:jose-jwt-utils');
    const highlightedEdges = blast.packageEdges.filter((e) => e.onFocusPath);
    expect(highlightedEdges).toHaveLength(2);
    expect(highlightedEdges.map((e) => `${e.from}->${e.to}`)).toEqual([
      'payments-checkout-api->pkg:oauth-bridge',
      'pkg:oauth-bridge->pkg:jose-jwt-utils'
    ]);

    const rpc = handleMcpJsonRpcRequest(
      {
        jsonrpc: '2.0',
        id: 'edge-1',
        method: 'tools/call',
        params: { name: 'trace-cve-blast-radius', arguments: { serviceOrIssueKey: 'AUTH-209' } }
      },
      { snapshots: cloneSnapshots(), ledgers: buildSeedLedgers(cloneSnapshots()) }
    );
    expect(rpc.response.error).toBeUndefined();
  });
});
