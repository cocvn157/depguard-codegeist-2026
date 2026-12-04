import { describe, expect, it } from 'vitest';
import {
  buildSeedLedgers,
  classifySpdxLicense,
  computeTransitivePaths,
  detectTyposquatTarget,
  evaluateSbomGate,
  isCvePolicyBlocking,
  levenshteinDistance,
  parseCycloneDxSbom,
  parseLockfileGraph,
  remediatePackage
} from '../src/engine/depGuardEngine';
import { cloneSnapshots, findSnapshotByKeyOrId } from '../src/engine/fixtures';

describe('SPDX license classifier and typosquat provenance heuristics', () => {
  it('classifies permissive licenses accurately', () => {
    expect(classifySpdxLicense('MIT')).toBe('PERMISSIVE');
    expect(classifySpdxLicense('Apache-2.0')).toBe('PERMISSIVE');
    expect(classifySpdxLicense('BSD-3-Clause')).toBe('PERMISSIVE');
    expect(classifySpdxLicense('ISC')).toBe('PERMISSIVE');
  });

  it('classifies strong copyleft licenses accurately', () => {
    expect(classifySpdxLicense('AGPL-3.0-only')).toBe('STRONG_COPYLEFT');
    expect(classifySpdxLicense('GPL-3.0-only')).toBe('STRONG_COPYLEFT');
    expect(classifySpdxLicense('GPL-2.0-or-later')).toBe('STRONG_COPYLEFT');
    expect(classifySpdxLicense('SSPL-1.0')).toBe('STRONG_COPYLEFT');
  });

  it('classifies weak copyleft and unknown licenses', () => {
    expect(classifySpdxLicense('LGPL-2.1-only')).toBe('WEAK_COPYLEFT');
    expect(classifySpdxLicense('MPL-2.0')).toBe('WEAK_COPYLEFT');
    expect(classifySpdxLicense('')).toBe('UNKNOWN');
    expect(classifySpdxLicense('NOASSERTION')).toBe('UNKNOWN');
  });

  it('computes Levenshtein distance deterministically', () => {
    expect(levenshteinDistance('lodash', 'lodash')).toBe(0);
    expect(levenshteinDistance('lodahs', 'lodash')).toBe(2);
    expect(levenshteinDistance('express', 'expres')).toBe(1);
  });

  it('detects typosquatting variants without flagging canonical popular packages', () => {
    expect(detectTyposquatTarget('lodash-es')).toBeUndefined();
    expect(detectTyposquatTarget('express')).toBeUndefined();
    expect(detectTyposquatTarget('lodash-es-fast')).toBe('lodash-es');
    expect(detectTyposquatTarget('expres')).toBe('express');
    expect(detectTyposquatTarget('axois')).toBe('axios');
  });
});

describe('Transitive lockfile graph traversal and SBOM parsers', () => {
  it('computes exact shortest transitive path for jose-jwt-utils', () => {
    const pay = findSnapshotByKeyOrId(cloneSnapshots(), 'PAY-142');
    const paths = computeTransitivePaths(pay.serviceId, pay.edges, 'pkg:jose-jwt-utils');
    expect(paths).toHaveLength(1);
    expect(paths[0]).toEqual(['payments-checkout-api', 'pkg:oauth-bridge', 'pkg:jose-jwt-utils']);
  });

  it('handles cycles safely without infinite recursion', () => {
    const edges = [
      { from: 'root', to: 'a' },
      { from: 'a', to: 'b' },
      { from: 'b', to: 'a' },
      { from: 'b', to: 'target' }
    ];
    const paths = computeTransitivePaths('root', edges, 'target');
    expect(paths).toEqual([['root', 'a', 'b', 'target']]);
  });

  it('returns empty paths when target is disconnected', () => {
    const paths = computeTransitivePaths('root', [{ from: 'root', to: 'a' }], 'orphan');
    expect(paths).toEqual([]);
  });

  it('parses CycloneDX 1.5 JSON with vulnerabilities, copyleft, and typosquat heuristics', () => {
    const raw = JSON.stringify({
      bomFormat: 'CycloneDX',
      specVersion: '1.5',
      metadata: {
        component: { name: 'billing-edge', version: '2.0.1' }
      },
      components: [
        {
          'bom-ref': 'pkg:router',
          name: 'router-kit',
          version: '1.0.0',
          licenses: [{ license: { id: 'MIT' } }]
        },
        {
          'bom-ref': 'pkg:gpl-pdf',
          name: 'gpl-pdf',
          version: '0.5.0',
          licenses: [{ license: { id: 'GPL-3.0-only' } }]
        },
        {
          'bom-ref': 'pkg:axois',
          name: 'axois',
          version: '1.2.0',
          licenses: [{ license: { id: 'MIT' } }]
        }
      ],
      dependencies: [
        { ref: 'billing-edge', dependsOn: ['pkg:router'] },
        { ref: 'pkg:router', dependsOn: ['pkg:gpl-pdf', 'pkg:axois'] }
      ],
      vulnerabilities: [
        {
          id: 'CVE-2026-99001',
          ratings: [{ score: 9.4 }],
          affects: [{ ref: 'pkg:gpl-pdf' }],
          properties: [
            { name: 'depguard:kev', value: 'true' },
            { name: 'depguard:epss', value: '0.91' },
            { name: 'depguard:reachable', value: 'true' }
          ]
        }
      ]
    });

    const snap = parseCycloneDxSbom(raw);
    expect(snap.serviceName).toBe('billing-edge');
    expect(snap.packages).toHaveLength(3);
    const ev = evaluateSbomGate(snap, true);
    expect(ev.verdict).toBe('BLOCKED');
    expect(ev.kevCount).toBe(1);
    expect(ev.copyleftCount).toBe(1);
    expect(ev.provenanceRiskCount).toBe(1);
  });

  it('rejects malformed CycloneDX JSON missing bomFormat', () => {
    expect(() => parseCycloneDxSbom(JSON.stringify({ components: [] }))).toThrow(/Invalid CycloneDX/);
  });

  it('parses package-lock.json v3 graph and flags AGPL and typosquat packages', () => {
    const lock = JSON.stringify({
      name: 'checkout-worker',
      version: '3.1.0',
      packages: {
        '': { version: '3.1.0', dependencies: { 'api-client': '^1.0.0' } },
        'node_modules/api-client': {
          version: '1.0.4',
          license: 'Apache-2.0',
          dependencies: { 'express-fast': '^1.0.0', 'pdf-agpl': '^2.0.0' }
        },
        'node_modules/express-fast': { version: '1.0.1', license: 'MIT' },
        'node_modules/pdf-agpl': { version: '2.0.0', license: 'AGPL-3.0-only' }
      }
    });

    const snap = parseLockfileGraph(lock);
    expect(snap.serviceId).toBe('checkout-worker');
    expect(snap.packages).toHaveLength(3);
    const ev = evaluateSbomGate(snap, true);
    expect(ev.verdict).toBe('BLOCKED');
    expect(ev.copyleftCount).toBe(1);
    expect(ev.provenanceRiskCount).toBe(1);
  });

  it('rejects invalid package-lock.json without packages map', () => {
    expect(() => parseLockfileGraph(JSON.stringify({ name: 'bad' }))).toThrow(/Invalid package-lock/);
  });
});

describe('6 Hard Policy Gates evaluation across all 4 built-in service snapshots', () => {
  it('blocks PAY-142 across KEV, reachable CVSS, AGPL copyleft, and typosquat gates', () => {
    const pay = findSnapshotByKeyOrId(cloneSnapshots(), 'PAY-142');
    const ev = evaluateSbomGate(pay, true);
    expect(ev.verdict).toBe('BLOCKED');
    expect(ev.readinessScore).toBeLessThan(30);
    expect(ev.gates.find((g) => g.gateId === 'KEV_ACTIVE_EXPLOIT')?.status).toBe('FAIL');
    expect(ev.gates.find((g) => g.gateId === 'CVSS_REACHABLE_CVE')?.status).toBe('FAIL');
    expect(ev.gates.find((g) => g.gateId === 'COPYLEFT_LICENSE_CONTAMINATION')?.status).toBe('FAIL');
    expect(ev.gates.find((g) => g.gateId === 'PROVENANCE_TYPOSQUAT_GUARD')?.status).toBe('FAIL');
    expect(ev.findings).toHaveLength(3);
  });

  it('blocks AUTH-209 for expired waiver, incomplete dual-quorum, and reachable CVSS 8.2 CVE', () => {
    const auth = findSnapshotByKeyOrId(cloneSnapshots(), 'AUTH-209');
    const ev = evaluateSbomGate(auth, true);
    expect(ev.verdict).toBe('BLOCKED');
    expect(ev.expiredWaiverCount).toBe(1);
    expect(ev.pendingQuorumCount).toBe(1);
    expect(ev.gates.find((g) => g.gateId === 'WAIVER_EXPIRATION_ENFORCEMENT')?.status).toBe('FAIL');
    expect(ev.gates.find((g) => g.gateId === 'DUAL_QUORUM_SIGNOFF')?.status).toBe('FAIL');
    expect(ev.gates.find((g) => g.gateId === 'CVSS_REACHABLE_CVE')?.status).toBe('FAIL');
  });

  it('marks DATA-315 as WAIVED when active dual-quorum time-boxed waiver covers CVSS 7.4 CVE', () => {
    const data = findSnapshotByKeyOrId(cloneSnapshots(), 'DATA-315');
    const ev = evaluateSbomGate(data, true);
    expect(ev.verdict).toBe('WAIVED');
    expect(ev.activeWaiverCount).toBe(1);
    expect(ev.gates.find((g) => g.gateId === 'CVSS_REACHABLE_CVE')?.status).toBe('WAIVED');
    expect(ev.gates.find((g) => g.gateId === 'WAIVER_EXPIRATION_ENFORCEMENT')?.status).toBe('PASS');
    expect(ev.gates.find((g) => g.gateId === 'DUAL_QUORUM_SIGNOFF')?.status).toBe('PASS');
  });

  it('marks CORE-401 as CLEARED with 100/100 score and zero findings', () => {
    const core = findSnapshotByKeyOrId(cloneSnapshots(), 'CORE-401');
    const ev = evaluateSbomGate(core, true);
    expect(ev.verdict).toBe('CLEARED');
    expect(ev.readinessScore).toBe(100);
    expect(ev.findings).toHaveLength(0);
    expect(ev.gates.every((g) => g.status === 'PASS')).toBe(true);
  });

  it('forces BLOCKED verdict whenever audit ledger integrity is false', () => {
    const core = findSnapshotByKeyOrId(cloneSnapshots(), 'CORE-401');
    const ev = evaluateSbomGate(core, false);
    expect(ev.verdict).toBe('BLOCKED');
    expect(ev.ledgerValid).toBe(false);
    expect(ev.readinessScore).toBe(60);
  });

  it('does not block non-KEV CVEs below CVSS 7.0 or unreachable low-EPSS CVEs', () => {
    expect(
      isCvePolicyBlocking({
        cveId: 'CVE-2026-10001',
        cvssScore: 6.8,
        epssScore: 0.4,
        kev: false,
        reachableCallGraph: true,
        entrySymbol: 'fn()',
        fixedVersion: '1.0.1',
        summary: 'Moderate'
      })
    ).toBe(false);

    expect(
      isCvePolicyBlocking({
        cveId: 'CVE-2026-10002',
        cvssScore: 7.5,
        epssScore: 0.1,
        kev: false,
        reachableCallGraph: false,
        entrySymbol: 'deadCode()',
        fixedVersion: '1.0.1',
        summary: 'Unreachable'
      })
    ).toBe(false);

    expect(
      isCvePolicyBlocking({
        cveId: 'CVE-2026-10003',
        cvssScore: 7.5,
        epssScore: 0.55,
        kev: false,
        reachableCallGraph: false,
        entrySymbol: 'entry()',
        fixedVersion: '1.0.1',
        summary: 'High EPSS'
      })
    ).toBe(true);
  });

  it('remediates all 3 flagged packages on PAY-142 sequentially to unlock CLEARED 100/100', () => {
    const snapshots = cloneSnapshots();
    const ledgers = buildSeedLedgers(snapshots);
    let snap = findSnapshotByKeyOrId(snapshots, 'PAY-142');
    let ledger = ledgers[snap.serviceId];

    const r1 = remediatePackage(snap, ledger, { serviceOrIssueKey: 'PAY-142', packageId: 'pkg:jose-jwt-utils' });
    expect(r1.ok).toBe(true);
    expect(r1.evaluation.verdict).toBe('BLOCKED'); // copyleft + typosquat still present
    snap = r1.snapshot;
    ledger = r1.ledger;

    const r2 = remediatePackage(snap, ledger, { serviceOrIssueKey: 'PAY-142', packageId: 'pkg:pdf-renderer-core' });
    expect(r2.ok).toBe(true);
    expect(r2.evaluation.copyleftCount).toBe(0);
    snap = r2.snapshot;
    ledger = r2.ledger;

    const r3 = remediatePackage(snap, ledger, { serviceOrIssueKey: 'PAY-142', packageId: 'pkg:lodash-es-fast' });
    expect(r3.ok).toBe(true);
    expect(r3.evaluation.verdict).toBe('CLEARED');
    expect(r3.evaluation.readinessScore).toBe(100);
    expect(r3.verification.valid).toBe(true);
    expect(r3.ledger).toHaveLength(4);
  });

  it('returns error when remediating an unknown package ID', () => {
    const snapshots = cloneSnapshots();
    const ledgers = buildSeedLedgers(snapshots);
    const snap = findSnapshotByKeyOrId(snapshots, 'PAY-142');
    const res = remediatePackage(snap, ledgers[snap.serviceId], {
      serviceOrIssueKey: 'PAY-142',
      packageId: 'pkg:does-not-exist'
    });
    expect(res.ok).toBe(false);
    expect(res.error).toMatch(/not found/i);
  });
});
