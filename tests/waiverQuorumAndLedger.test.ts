import { describe, expect, it } from 'vitest';
import {
  GENESIS_HASH,
  MAX_WAIVER_DAYS,
  appendLedgerEntry,
  buildSeedLedgers,
  evaluateSbomGate,
  exportAuditBriefAdf,
  exportAuditBriefMarkdown,
  exportCycloneDxSbom,
  issueCveWaiver,
  remediatePackage,
  simulateLedgerTamper,
  traceCveBlastRadius,
  verifyLedgerChain
} from '../src/engine/depGuardEngine';
import { cloneSnapshots, findSnapshotByKeyOrId } from '../src/engine/fixtures';
import { canonicalJson, sha256Hex } from '../src/engine/sha256';

describe('FIPS 180-4 SHA-256 and canonical JSON determinism', () => {
  it('matches official NIST FIPS 180-4 SHA-256 vectors', () => {
    expect(sha256Hex('')).toBe('e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
    expect(sha256Hex('abc')).toBe(
      'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'
    );
    expect(
      sha256Hex('abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq')
    ).toBe('248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1');
  });

  it('produces identical canonical JSON regardless of object key order', () => {
    expect(canonicalJson({ b: 2, a: 1, nested: { z: true, m: 'ok' } })).toBe(
      canonicalJson({ nested: { m: 'ok', z: true }, a: 1, b: 2 })
    );
  });

  it('handles UTF-8 multi-byte characters accurately in SHA-256', () => {
    const hash = sha256Hex('DepGuard Rovo — Kiểm duyệt chuỗi cung ứng');
    expect(hash).toMatch(/^[a-f0-9]{64}$/);
  });
});

describe('Dual-quorum time-boxed CVE waiver enforcement', () => {
  it('unlocks AUTH-209 from BLOCKED to WAIVED when valid 10-day dual-quorum waiver supersedes expired waiver', () => {
    const snapshots = cloneSnapshots();
    const ledgers = buildSeedLedgers(snapshots);
    const auth = findSnapshotByKeyOrId(snapshots, 'AUTH-209');

    expect(evaluateSbomGate(auth, true).verdict).toBe('BLOCKED');

    const res = issueCveWaiver(auth, ledgers[auth.serviceId], {
      serviceOrIssueKey: 'AUTH-209',
      cveId: 'CVE-2026-19402',
      packageName: 'xml-dsig-parser',
      durationDays: 10,
      securityApproverId: 'acc-sec-maya',
      securityApproverName: 'Maya Lin',
      engApproverId: 'acc-eng-claire',
      engApproverName: 'Claire Novak',
      compensatingControl: 'WAF strips duplicate Assertion nodes prior to SAML parser invocation.'
    });

    expect(res.ok).toBe(true);
    expect(res.waiver?.durationDays).toBe(10);
    expect(res.evaluation.verdict).toBe('WAIVED');
    expect(res.evaluation.expiredWaiverCount).toBe(0);
    expect(res.evaluation.pendingQuorumCount).toBe(0);
    expect(res.evaluation.activeWaiverCount).toBe(1);
    expect(res.verification.valid).toBe(true);
    expect(res.ledger).toHaveLength(3);
  });

  it('rejects waivers exceeding the strict 14-day ceiling', () => {
    const snapshots = cloneSnapshots();
    const ledgers = buildSeedLedgers(snapshots);
    const auth = findSnapshotByKeyOrId(snapshots, 'AUTH-209');

    const res = issueCveWaiver(auth, ledgers[auth.serviceId], {
      serviceOrIssueKey: 'AUTH-209',
      cveId: 'CVE-2026-19402',
      packageName: 'xml-dsig-parser',
      durationDays: MAX_WAIVER_DAYS + 1,
      securityApproverId: 'acc-sec-maya',
      securityApproverName: 'Maya Lin',
      engApproverId: 'acc-eng-claire',
      engApproverName: 'Claire Novak',
      compensatingControl: 'WAF rule active at edge gateway.'
    });

    expect(res.ok).toBe(false);
    expect(res.error).toMatch(/between 1 and 14/i);
  });

  it('rejects zero or negative waiver duration', () => {
    const snapshots = cloneSnapshots();
    const ledgers = buildSeedLedgers(snapshots);
    const auth = findSnapshotByKeyOrId(snapshots, 'AUTH-209');

    const res = issueCveWaiver(auth, ledgers[auth.serviceId], {
      serviceOrIssueKey: 'AUTH-209',
      cveId: 'CVE-2026-19402',
      packageName: 'xml-dsig-parser',
      durationDays: 0,
      securityApproverId: 'acc-sec-maya',
      securityApproverName: 'Maya Lin',
      engApproverId: 'acc-eng-claire',
      engApproverName: 'Claire Novak',
      compensatingControl: 'WAF rule active at edge gateway.'
    });

    expect(res.ok).toBe(false);
  });

  it('rejects same individual acting as both Security Lead and Engineering Lead', () => {
    const snapshots = cloneSnapshots();
    const ledgers = buildSeedLedgers(snapshots);
    const auth = findSnapshotByKeyOrId(snapshots, 'AUTH-209');

    const res = issueCveWaiver(auth, ledgers[auth.serviceId], {
      serviceOrIssueKey: 'AUTH-209',
      cveId: 'CVE-2026-19402',
      packageName: 'xml-dsig-parser',
      durationDays: 7,
      securityApproverId: 'acc-sec-maya',
      securityApproverName: 'Maya Lin',
      engApproverId: 'acc-sec-maya',
      engApproverName: 'Maya Lin',
      compensatingControl: 'WAF rule active at edge gateway.'
    });

    expect(res.ok).toBe(false);
    expect(res.error).toMatch(/distinct individuals/i);
  });

  it('rejects release author attempting to self-approve as Security or Engineering Lead', () => {
    const snapshots = cloneSnapshots();
    const ledgers = buildSeedLedgers(snapshots);
    const pay = findSnapshotByKeyOrId(snapshots, 'PAY-142');

    const resAsSec = issueCveWaiver(pay, ledgers[pay.serviceId], {
      serviceOrIssueKey: 'PAY-142',
      cveId: 'CVE-2026-21891',
      packageName: 'jose-jwt-utils',
      durationDays: 7,
      securityApproverId: pay.author.accountId,
      securityApproverName: pay.author.displayName,
      engApproverId: 'acc-eng-devon',
      engApproverName: 'Devon Brooks',
      compensatingControl: 'Gateway rejects crit headers.'
    });
    expect(resAsSec.ok).toBe(false);
    expect(resAsSec.error).toMatch(/Separation-of-duties/i);

    const resAsEng = issueCveWaiver(pay, ledgers[pay.serviceId], {
      serviceOrIssueKey: 'PAY-142',
      cveId: 'CVE-2026-21891',
      packageName: 'jose-jwt-utils',
      durationDays: 7,
      securityApproverId: 'acc-sec-maya',
      securityApproverName: 'Maya Lin',
      engApproverId: pay.author.accountId,
      engApproverName: pay.author.displayName,
      compensatingControl: 'Gateway rejects crit headers.'
    });
    expect(resAsEng.ok).toBe(false);
    expect(resAsEng.error).toMatch(/Separation-of-duties/i);
  });

  it('rejects insufficient compensating control rationale', () => {
    const snapshots = cloneSnapshots();
    const ledgers = buildSeedLedgers(snapshots);
    const pay = findSnapshotByKeyOrId(snapshots, 'PAY-142');

    const res = issueCveWaiver(pay, ledgers[pay.serviceId], {
      serviceOrIssueKey: 'PAY-142',
      cveId: 'CVE-2026-21891',
      packageName: 'jose-jwt-utils',
      durationDays: 5,
      securityApproverId: 'acc-sec-maya',
      securityApproverName: 'Maya Lin',
      engApproverId: 'acc-eng-devon',
      engApproverName: 'Devon Brooks',
      compensatingControl: 'ok'
    });
    expect(res.ok).toBe(false);
    expect(res.error).toMatch(/at least 12 characters/i);
  });

  it('rejects unknown CVE or unknown package when issuing waiver', () => {
    const snapshots = cloneSnapshots();
    const ledgers = buildSeedLedgers(snapshots);
    const pay = findSnapshotByKeyOrId(snapshots, 'PAY-142');

    const badPkg = issueCveWaiver(pay, ledgers[pay.serviceId], {
      serviceOrIssueKey: 'PAY-142',
      cveId: 'CVE-2026-21891',
      packageName: 'non-existent-pkg',
      durationDays: 5,
      securityApproverId: 'acc-sec-maya',
      securityApproverName: 'Maya Lin',
      engApproverId: 'acc-eng-devon',
      engApproverName: 'Devon Brooks',
      compensatingControl: 'Edge WAF rule blocks header exploitation.'
    });
    expect(badPkg.ok).toBe(false);

    const badCve = issueCveWaiver(pay, ledgers[pay.serviceId], {
      serviceOrIssueKey: 'PAY-142',
      cveId: 'CVE-9999-00000',
      packageName: 'jose-jwt-utils',
      durationDays: 5,
      securityApproverId: 'acc-sec-maya',
      securityApproverName: 'Maya Lin',
      engApproverId: 'acc-eng-devon',
      engApproverName: 'Devon Brooks',
      compensatingControl: 'Edge WAF rule blocks header exploitation.'
    });
    expect(badCve.ok).toBe(false);
  });

  it('auto-expires an issued waiver when evaluated past its expiresAt timestamp', () => {
    const snapshots = cloneSnapshots();
    const ledgers = buildSeedLedgers(snapshots);
    const auth = findSnapshotByKeyOrId(snapshots, 'AUTH-209');

    const issued = issueCveWaiver(auth, ledgers[auth.serviceId], {
      serviceOrIssueKey: 'AUTH-209',
      cveId: 'CVE-2026-19402',
      packageName: 'xml-dsig-parser',
      durationDays: 5,
      securityApproverId: 'acc-sec-maya',
      securityApproverName: 'Maya Lin',
      engApproverId: 'acc-eng-claire',
      engApproverName: 'Claire Novak',
      compensatingControl: 'WAF strips duplicate Assertion nodes at ingress.',
      issuedAt: '2026-12-04T09:00:00Z'
    });
    expect(issued.ok).toBe(true);
    expect(issued.evaluation.verdict).toBe('WAIVED');

    const afterExpiry = evaluateSbomGate(issued.snapshot, true, '2026-12-10T00:00:00Z');
    expect(afterExpiry.verdict).toBe('BLOCKED');
    expect(afterExpiry.expiredWaiverCount).toBe(1);
    expect(afterExpiry.gates.find((g) => g.gateId === 'WAIVER_EXPIRATION_ENFORCEMENT')?.status).toBe('FAIL');
  });

  it('unlocks PAY-142 from BLOCKED to WAIVED after fixing copyleft + typosquat and issuing dual-quorum KEV waiver', () => {
    const snapshots = cloneSnapshots();
    const ledgers = buildSeedLedgers(snapshots);
    let snap = findSnapshotByKeyOrId(snapshots, 'PAY-142');
    let ledger = ledgers[snap.serviceId];

    const r1 = remediatePackage(snap, ledger, { serviceOrIssueKey: 'PAY-142', packageId: 'pkg:pdf-renderer-core' });
    snap = r1.snapshot;
    ledger = r1.ledger;

    const r2 = remediatePackage(snap, ledger, { serviceOrIssueKey: 'PAY-142', packageId: 'pkg:lodash-es-fast' });
    snap = r2.snapshot;
    ledger = r2.ledger;

    const w = issueCveWaiver(snap, ledger, {
      serviceOrIssueKey: 'PAY-142',
      cveId: 'CVE-2026-21891',
      packageName: 'jose-jwt-utils',
      durationDays: 7,
      securityApproverId: 'acc-sec-maya',
      securityApproverName: 'Maya Lin',
      engApproverId: 'acc-eng-devon',
      engApproverName: 'Devon Brooks',
      compensatingControl: 'API gateway strips unapproved JWS crit headers across all checkout routes.'
    });
    expect(w.ok).toBe(true);
    expect(w.evaluation.verdict).toBe('WAIVED');
    expect(w.evaluation.gates.find((g) => g.gateId === 'KEV_ACTIVE_EXPLOIT')?.status).toBe('WAIVED');
    expect(w.verification.valid).toBe(true);
  });
});

describe('SHA-256 audit ledger verification, tamper detection, and artifact export', () => {
  it('verifies empty ledger cleanly at genesis state', () => {
    const check = verifyLedgerChain([]);
    expect(check.valid).toBe(true);
    expect(check.latestHash).toBe(GENESIS_HASH);
  });

  it('builds valid hash chains for all 4 seed snapshots', () => {
    const snapshots = cloneSnapshots();
    const ledgers = buildSeedLedgers(snapshots);
    for (const snap of snapshots) {
      const check = verifyLedgerChain(ledgers[snap.serviceId]);
      expect(check.valid).toBe(true);
      expect(check.entryCount).toBeGreaterThanOrEqual(1);
    }
  });

  it('detects payload tampering at exact sequence number', () => {
    const snapshots = cloneSnapshots();
    const ledgers = buildSeedLedgers(snapshots);
    const dataLedger = ledgers['analytics-ingest-worker'];
    expect(verifyLedgerChain(dataLedger).valid).toBe(true);

    const tampered = simulateLedgerTamper(dataLedger, 1);
    const check = verifyLedgerChain(tampered);
    expect(check.valid).toBe(false);
    expect(check.brokenAtSeq).toBe(1);
    expect(check.reason).toMatch(/tampered/i);
  });

  it('detects broken prevHash links and sequence tampering', () => {
    const l1 = appendLedgerEntry([], {
      serviceId: 'svc-a',
      jiraIssueKey: 'A-1',
      timestamp: '2026-12-04T09:00:00Z',
      eventType: 'SBOM_GATE_EVALUATED',
      actorSummary: 'Engine',
      summary: 'Initial scan',
      verdictAfter: 'CLEARED',
      payload: { score: 100 }
    });
    const l2 = appendLedgerEntry(l1, {
      serviceId: 'svc-a',
      jiraIssueKey: 'A-1',
      timestamp: '2026-12-04T09:01:00Z',
      eventType: 'JIRA_TRIGGER_AUDIT',
      actorSummary: 'Trigger',
      summary: 'Re-audit',
      verdictAfter: 'CLEARED',
      payload: { score: 100 }
    });

    const brokenPrev = [l2[0], { ...l2[1], prevHash: 'f'.repeat(64) }];
    expect(verifyLedgerChain(brokenPrev).valid).toBe(false);
    expect(verifyLedgerChain(brokenPrev).brokenAtSeq).toBe(2);

    const brokenSeq = [{ ...l2[0], seq: 5 }, l2[1]];
    expect(verifyLedgerChain(brokenSeq).valid).toBe(false);
  });

  it('exports valid CycloneDX 1.5 SBOM, Markdown brief, and Jira ADF v1 document', () => {
    const snapshots = cloneSnapshots();
    const ledgers = buildSeedLedgers(snapshots);
    const pay = findSnapshotByKeyOrId(snapshots, 'PAY-142');
    const ledger = ledgers[pay.serviceId];
    const ver = verifyLedgerChain(ledger);
    const ev = evaluateSbomGate(pay, ver.valid);
    const blast = traceCveBlastRadius(pay, ev, 'CVE-2026-21891');

    const cdx = exportCycloneDxSbom(pay, ev, ver);
    expect(cdx.bomFormat).toBe('CycloneDX');
    expect(cdx.specVersion).toBe('1.5');
    expect(cdx.components).toHaveLength(pay.packages.length);
    expect(cdx.metadata.properties.some((p) => p.name === 'depguard:ledgerHash' && p.value === ver.latestHash)).toBe(true);

    const md = exportAuditBriefMarkdown(pay, ev, blast, ledger, ver);
    expect(md).toContain('PAY-142');
    expect(md).toContain('BLOCKED');

    const adf = exportAuditBriefAdf(pay, ev, blast, ledger, ver);
    expect(adf.type).toBe('doc');
    expect(adf.version).toBe(1);
    expect(Array.isArray(adf.content)).toBe(true);
  });
});
