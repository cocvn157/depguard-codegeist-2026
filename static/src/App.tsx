import React, { useEffect, useMemo, useState } from 'react';
import {
  AlertOctagon,
  AlertTriangle,
  CheckCircle2,
  Download,
  FileCheck2,
  FileJson,
  KeyRound,
  Lock,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  Upload,
  Wrench
} from 'lucide-react';
import {
  applyRemediationLocally,
  applyWaiverLocally,
  buildStandaloneWorkspace,
  executeLiveMcpJsonRpc,
  exportAuditBriefMarkdown,
  exportCycloneDxSbom,
  importCustomSbomLocally,
  loadInitialWorkspace,
  simulateLedgerTamper,
  traceCveBlastRadius,
  verifyLedgerChain
} from './bridge';
import { BlastRadiusMap } from './components/BlastRadiusMap';
import { RovoMcpDrawer } from './components/RovoMcpDrawer';
import { SbomImportModal } from './components/SbomImportModal';
import type { FlaggedPackageFinding, GateStatus, WorkspaceState } from '@engine/types';

function downloadTextFile(filename: string, content: string, mime: string) {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}

export const App: React.FC = () => {
  const [workspace, setWorkspace] = useState<WorkspaceState | null>(null);
  const [focusMap, setFocusMap] = useState<Record<string, string | null>>({});
  const [mcpDrawerOpen, setMcpDrawerOpen] = useState(false);
  const [importModalOpen, setImportModalOpen] = useState(false);
  const [tamperedBackup, setTamperedBackup] = useState<WorkspaceState['ledgers'] | null>(null);
  const [statusNotice, setStatusNotice] = useState<string | null>(null);

  // Dual-quorum waiver form state
  const [waiverPkgName, setWaiverPkgName] = useState('');
  const [waiverCveId, setWaiverCveId] = useState('');
  const [waiverDays, setWaiverDays] = useState(10);
  const [securityApproverId, setSecurityApproverId] = useState('acc-sec-maya');
  const [engApproverId, setEngApproverId] = useState('acc-eng-devon');
  const [compensatingControl, setCompensatingControl] = useState(
    'Edge WAF enforces strict token header validation while patched release rolls out.'
  );
  const [waiverError, setWaiverError] = useState<string | null>(null);
  const [waiverSuccess, setWaiverSuccess] = useState<string | null>(null);

  useEffect(() => {
    void loadInitialWorkspace().then((initial) => {
      setWorkspace(initial);
    });
  }, []);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      const target = e.target as HTMLElement | null;
      const inField =
        target &&
        (target.tagName === 'INPUT' ||
          target.tagName === 'TEXTAREA' ||
          target.tagName === 'SELECT');
      if (inField) return;
      if (e.key.toLowerCase() === 'm') {
        e.preventDefault();
        setMcpDrawerOpen((prev) => !prev);
      } else if (e.key === 'Escape') {
        setMcpDrawerOpen(false);
        setImportModalOpen(false);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, []);

  const activeSnapshot = useMemo(() => {
    if (!workspace) return null;
    return (
      workspace.snapshots.find((s) => s.serviceId === workspace.activeServiceId) ??
      workspace.snapshots[0]
    );
  }, [workspace]);

  const activeEvaluation = useMemo(() => {
    if (!workspace || !activeSnapshot) return null;
    return workspace.evaluations[activeSnapshot.serviceId];
  }, [workspace, activeSnapshot]);

  const activeLedger = useMemo(() => {
    if (!workspace || !activeSnapshot) return [];
    return workspace.ledgers[activeSnapshot.serviceId] ?? [];
  }, [workspace, activeSnapshot]);

  const activeVerification = useMemo(() => {
    if (!workspace || !activeSnapshot) return null;
    return workspace.ledgerVerifications[activeSnapshot.serviceId];
  }, [workspace, activeSnapshot]);

  const activeBlast = useMemo(() => {
    if (!activeSnapshot || !activeEvaluation) return null;
    const focusPkgId = focusMap[activeSnapshot.serviceId] ?? null;
    return traceCveBlastRadius(activeSnapshot, activeEvaluation, focusPkgId);
  }, [activeSnapshot, activeEvaluation, focusMap]);

  const focusedFinding = useMemo(() => {
    if (!activeEvaluation || !activeBlast?.focusPackageId) return null;
    return (
      activeEvaluation.findings.find((f) => f.packageId === activeBlast.focusPackageId) ?? null
    );
  }, [activeEvaluation, activeBlast]);

  // Sync waiver desk defaults when switching service snapshots
  useEffect(() => {
    if (!activeSnapshot || !activeEvaluation) return;
    const cveFinding = activeEvaluation.findings.find((f) => f.cves.length > 0);
    if (cveFinding && cveFinding.cves[0]) {
      setWaiverPkgName(cveFinding.packageName);
      setWaiverCveId(cveFinding.cves[0].cveId);
    } else {
      setWaiverPkgName('');
      setWaiverCveId('');
    }
    setWaiverError(null);
    setWaiverSuccess(null);
  }, [activeSnapshot?.serviceId]);

  if (!workspace || !activeSnapshot || !activeEvaluation || !activeBlast || !activeVerification) {
    return (
      <div className="app-loading">
        <span>Loading DepGuard Rovo workbench</span>
      </div>
    );
  }

  const securityApprovers = workspace.approverDirectory.filter((a) => a.role === 'SECURITY_LEAD');
  const engApprovers = workspace.approverDirectory.filter((a) => a.role === 'ENG_LEAD');
  const cveFindings = activeEvaluation.findings.filter((f) => f.cves.length > 0);

  const selectService = (serviceId: string) => {
    setTamperedBackup(null);
    setStatusNotice(null);
    setWorkspace((prev) => (prev ? { ...prev, activeServiceId: serviceId } : prev));
  };

  const selectPackage = (packageId: string) => {
    setFocusMap((prev) => ({ ...prev, [activeSnapshot.serviceId]: packageId }));
    const found = activeEvaluation.findings.find((f) => f.packageId === packageId);
    if (found && found.cves[0]) {
      setWaiverPkgName(found.packageName);
      setWaiverCveId(found.cves[0].cveId);
    }
  };

  const handleQuickStageWaiver = (finding: FlaggedPackageFinding) => {
    if (finding.cves[0]) {
      setWaiverPkgName(finding.packageName);
      setWaiverCveId(finding.cves[0].cveId);
      setWaiverError(null);
      setWaiverSuccess(null);
      const el = document.getElementById('waiver-desk-panel');
      el?.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
    }
  };

  const handleRemediate = (packageId: string) => {
    const res = applyRemediationLocally(workspace, activeSnapshot.serviceId, packageId, focusMap);
    if (!res.ok) {
      setStatusNotice(res.error ?? 'Remediation failed');
      return;
    }
    setTamperedBackup(null);
    setWorkspace(res.nextState);
    const updatedEval = res.nextState.evaluations[activeSnapshot.serviceId];
    setStatusNotice(
      `Remediated package and sealed SHA-256 ledger receipt — verdict is now ${updatedEval.verdict} (${updatedEval.readinessScore}/100)`
    );
  };

  const handleIssueWaiver = (e: React.FormEvent) => {
    e.preventDefault();
    setWaiverError(null);
    setWaiverSuccess(null);

    const secProfile = workspace.approverDirectory.find((a) => a.accountId === securityApproverId);
    const engProfile = workspace.approverDirectory.find((a) => a.accountId === engApproverId);

    const res = applyWaiverLocally(
      workspace,
      {
        serviceOrIssueKey: activeSnapshot.serviceId,
        cveId: waiverCveId,
        packageName: waiverPkgName,
        durationDays: Number(waiverDays),
        securityApproverId,
        securityApproverName: secProfile?.displayName ?? securityApproverId,
        engApproverId,
        engApproverName: engProfile?.displayName ?? engApproverId,
        compensatingControl
      },
      focusMap
    );

    if (!res.ok) {
      setWaiverError(res.error ?? 'Waiver validation failed');
      return;
    }

    setTamperedBackup(null);
    setWorkspace(res.nextState);
    const updatedEval = res.nextState.evaluations[activeSnapshot.serviceId];
    setWaiverSuccess(
      `Dual-quorum ${waiverDays}-day waiver sealed for ${waiverCveId} -> ${updatedEval.verdict} (${updatedEval.readinessScore}/100)`
    );
    setStatusNotice(
      `Sealed SHA-256 waiver receipt for ${waiverCveId} (${secProfile?.displayName ?? securityApproverId} + ${engProfile?.displayName ?? engApproverId})`
    );
  };

  const handleTamperDrill = () => {
    if (tamperedBackup) return;
    setTamperedBackup(workspace.ledgers);
    const corrupted = simulateLedgerTamper(activeLedger);
    const nextLedgers = {
      ...workspace.ledgers,
      [activeSnapshot.serviceId]: corrupted
    };
    setWorkspace(
      buildStandaloneWorkspace(
        workspace.snapshots,
        nextLedgers,
        activeSnapshot.serviceId,
        focusMap
      )
    );
    setStatusNotice('Tamper drill active: altered ledger payload detected by SHA-256 verification');
  };

  const handleRestoreLedger = () => {
    if (!tamperedBackup) return;
    setWorkspace(
      buildStandaloneWorkspace(
        workspace.snapshots,
        tamperedBackup,
        activeSnapshot.serviceId,
        focusMap
      )
    );
    setTamperedBackup(null);
    setStatusNotice('Restored verified SHA-256 ledger chain');
  };

  const handleVerifyChain = () => {
    const check = verifyLedgerChain(activeLedger);
    setStatusNotice(check.reason);
  };

  const handleExportCycloneDx = () => {
    const doc = exportCycloneDxSbom(activeSnapshot, activeEvaluation, activeVerification);
    downloadTextFile(
      `${activeSnapshot.serviceId}-cyclonedx-1.5.json`,
      JSON.stringify(doc, null, 2),
      'application/json'
    );
    setStatusNotice(`Exported CycloneDX 1.5 SBOM for ${activeSnapshot.serviceName}`);
  };

  const handleExportLedger = () => {
    const brief = exportAuditBriefMarkdown(
      activeSnapshot,
      activeEvaluation,
      activeBlast,
      activeLedger,
      activeVerification
    );
    downloadTextFile(
      `${activeSnapshot.serviceId}-audit-ledger.json`,
      JSON.stringify(
        {
          serviceId: activeSnapshot.serviceId,
          jiraIssueKey: activeSnapshot.jiraIssueKey,
          verification: activeVerification,
          ledger: activeLedger,
          markdownBrief: brief
        },
        null,
        2
      ),
      'application/json'
    );
    setStatusNotice(`Exported SHA-256 audit ledger (${activeLedger.length} entries)`);
  };

  const gateIcon = (status: GateStatus) => {
    if (status === 'PASS') return <CheckCircle2 size={15} strokeWidth={1.5} className="emerald-icon" />;
    if (status === 'WAIVED') return <AlertTriangle size={15} strokeWidth={1.5} className="amber-icon" />;
    return <AlertOctagon size={15} strokeWidth={1.5} className="crimson-icon" />;
  };

  const verdictTone =
    activeEvaluation.verdict === 'CLEARED'
      ? 'verdict-cleared'
      : activeEvaluation.verdict === 'WAIVED'
        ? 'verdict-waived'
        : 'verdict-blocked';

  return (
    <div className="app-shell">
      {/* Quiet Top Workbench Header */}
      <header className="topbar">
        <div className="topbar-left">
          <div className="brand-mark" aria-hidden="true">
            <img src="./icon.svg" alt="" width={24} height={24} />
          </div>
          <div className="brand-copy">
            <span className="brand-name">DepGuard Rovo</span>
            <span className="brand-meta">
              {workspace.mode === 'forge-live' ? 'Atlassian Forge' : 'SBOM & waiver gate'}
            </span>
          </div>

          <nav className="service-tabs" aria-label="Service SBOM snapshots">
            {workspace.snapshots.map((snap) => {
              const ev = workspace.evaluations[snap.serviceId];
              const isSelected = snap.serviceId === activeSnapshot.serviceId;
              const dotClass =
                ev.verdict === 'CLEARED'
                  ? 'dot-emerald'
                  : ev.verdict === 'WAIVED'
                    ? 'dot-amber'
                    : 'dot-crimson';
              return (
                <button
                  key={snap.serviceId}
                  type="button"
                  data-testid={`service-tab-${snap.jiraIssueKey}`}
                  className={`service-tab ${isSelected ? 'service-tab-active' : ''}`}
                  onClick={() => selectService(snap.serviceId)}
                >
                  <span className={`status-dot ${dotClass}`} />
                  <span className="tab-key">{snap.jiraIssueKey}</span>
                  <span className="tab-score">{ev.readinessScore}</span>
                </button>
              );
            })}
          </nav>
        </div>

        <div className="topbar-actions">
          <button
            type="button"
            className="btn-ghost"
            onClick={() => setImportModalOpen(true)}
          >
            <Upload size={15} strokeWidth={1.5} />
            <span>Import SBOM</span>
          </button>
          <button
            type="button"
            className="btn-ghost"
            onClick={handleExportCycloneDx}
          >
            <Download size={15} strokeWidth={1.5} />
            <span>CycloneDX</span>
          </button>
          <button
            type="button"
            className="btn-primary"
            data-testid="open-rovo-mcp-btn"
            onClick={() => setMcpDrawerOpen(true)}
          >
            <Terminal size={15} strokeWidth={1.5} />
            <span>Rovo MCP</span>
            <kbd className="keycap">M</kbd>
          </button>
        </div>
      </header>

      {/* Main Content Container */}
      <main className="main-container">
        {statusNotice && (
          <div className="status-toast" role="status" data-testid="status-toast">
            <span>{statusNotice}</span>
            <button
              type="button"
              className="toast-dismiss"
              onClick={() => setStatusNotice(null)}
            >
              Dismiss
            </button>
          </div>
        )}

        {/* Authoritative Policy Gate Verdict Banner */}
        <section className={`verdict-banner ${verdictTone}`} data-testid="verdict-banner">
          <div className="verdict-top">
            <div className="verdict-identity">
              <div className="verdict-badge-row">
                <span className={`verdict-pill ${verdictTone}`} data-testid="verdict-label">
                  {activeEvaluation.verdict === 'CLEARED' && <ShieldCheck size={16} strokeWidth={1.5} />}
                  {activeEvaluation.verdict === 'WAIVED' && <AlertTriangle size={16} strokeWidth={1.5} />}
                  {activeEvaluation.verdict === 'BLOCKED' && <ShieldAlert size={16} strokeWidth={1.5} />}
                  <span>{activeEvaluation.verdict}</span>
                </span>
                <h1 className="service-heading">
                  {activeSnapshot.serviceName}
                  <span className="version-tag">v{activeSnapshot.serviceVersion}</span>
                </h1>
              </div>
              <p className="verdict-meta-line">
                Jira <code>{activeSnapshot.jiraIssueKey}</code> · {activeSnapshot.lockfileSource} · Author{' '}
                {activeSnapshot.author.displayName} · {activeEvaluation.totalPackages} packages (
                {activeEvaluation.directPackages} direct, {activeEvaluation.transitivePackages} transitive)
              </p>
            </div>

            <div className="verdict-metrics">
              <div className="metric-cell">
                <span className="metric-label">Gate score</span>
                <span className="metric-value" data-testid="readiness-score">
                  {activeEvaluation.readinessScore}
                  <span className="metric-denom">/100</span>
                </span>
              </div>
              <div className="metric-cell">
                <span className="metric-label">Impacted squads</span>
                <span className="metric-value">{activeBlast.summary.impactedSquadCount}</span>
              </div>
              <div className="metric-cell">
                <span className="metric-label">Active waivers</span>
                <span className="metric-value">{activeEvaluation.activeWaiverCount}</span>
              </div>
              <div className="metric-cell">
                <span className="metric-label">Ledger head</span>
                <span className="metric-mono">
                  {activeVerification.valid ? 'Verified' : 'Tampered'} ·{' '}
                  {activeVerification.latestHash.slice(0, 8)}
                </span>
              </div>
            </div>
          </div>

          {/* 6 Hard Policy Gates Strip */}
          <div className="gates-strip" role="list" aria-label="Six hard SBOM policy gates">
            {activeEvaluation.gates.map((gate) => (
              <div
                key={gate.gateId}
                role="listitem"
                data-testid={`gate-${gate.gateId}`}
                className={`gate-cell gate-${gate.status.toLowerCase()}`}
              >
                <div className="gate-cell-head">
                  {gateIcon(gate.status)}
                  <span className="gate-title">{gate.title}</span>
                  <span className={`gate-state-text state-${gate.status.toLowerCase()}`}>
                    {gate.status}
                  </span>
                </div>
                <p className="gate-detail">{gate.detail}</p>
              </div>
            ))}
          </div>
        </section>

        {/* Asymmetric Workbench Grid: Left (62%) Visual + Findings | Right (38%) Waiver Desk + Ledger */}
        <div className="workspace-grid">
          <div className="primary-col">
            <BlastRadiusMap
              snapshot={activeSnapshot}
              blast={activeBlast}
              focusedFinding={focusedFinding}
              onSelectPackage={selectPackage}
              onQuickWaive={handleQuickStageWaiver}
              onQuickRemediate={handleRemediate}
            />

            {/* Flagged Dependency Findings Table */}
            <section className="panel" aria-label="Flagged dependencies and lockfile findings">
              <div className="panel-header">
                <div>
                  <h2 className="panel-title">Flagged packages and policy findings</h2>
                  <p className="panel-subtitle">
                    Select any row to trace its transitive lineage on the map or apply package remediation
                  </p>
                </div>
                <span className="count-meta">
                  {activeEvaluation.findings.length} flagged of {activeEvaluation.totalPackages}
                </span>
              </div>

              {activeEvaluation.findings.length === 0 ? (
                <div className="empty-table-state">
                  <CheckCircle2 size={18} strokeWidth={1.5} className="emerald-icon" />
                  <span>No policy violations found in {activeSnapshot.serviceName}</span>
                </div>
              ) : (
                <div className="table-scroll">
                  <table className="findings-table">
                    <thead>
                      <tr>
                        <th>Package and lineage</th>
                        <th>CVSS / EPSS</th>
                        <th>License and provenance</th>
                        <th>Status</th>
                        <th className="col-right">Action</th>
                      </tr>
                    </thead>
                    <tbody>
                      {activeEvaluation.findings.map((finding) => {
                        const isSelected = activeBlast.focusPackageId === finding.packageId;
                        const cve = finding.cves[0];
                        return (
                          <tr
                            key={finding.packageId}
                            tabIndex={0}
                            data-testid={`finding-row-${finding.packageName}`}
                            className={isSelected ? 'row-selected' : ''}
                            onClick={() => selectPackage(finding.packageId)}
                            onKeyDown={(e) => {
                              if (e.key === 'Enter' || e.key === ' ') {
                                e.preventDefault();
                                selectPackage(finding.packageId);
                              }
                            }}
                          >
                            <td>
                              <div className="pkg-cell-name">
                                {finding.packageName}
                                <span className="pkg-cell-ver">@{finding.version}</span>
                              </div>
                              <div className="pkg-cell-path">
                                {finding.shortestPath.join(' -> ')}
                              </div>
                            </td>
                            <td className="mono-cell">
                              {cve ? (
                                <div>
                                  <div className="cve-id-text">
                                    {cve.cveId}
                                    {cve.kev ? ' · KEV' : ''}
                                  </div>
                                  <div className="cell-sub">
                                    CVSS {cve.cvssScore.toFixed(1)} · EPSS {Math.round(cve.epssScore * 100)}%
                                  </div>
                                </div>
                              ) : (
                                <span className="cell-muted">No CVE</span>
                              )}
                            </td>
                            <td>
                              <div className="cell-main">{finding.spdxLicense}</div>
                              <div className="cell-sub">
                                {finding.provenanceStatus === 'VERIFIED'
                                  ? 'Sigstore verified'
                                  : finding.provenanceStatus}
                              </div>
                            </td>
                            <td>
                              {finding.activeWaiver ? (
                                <span className="inline-state state-waived">
                                  Waived ({finding.activeWaiver.durationDays}d)
                                </span>
                              ) : finding.expiredWaiver ? (
                                <span className="inline-state state-fail">Waiver expired</span>
                              ) : (
                                <span className="inline-state state-fail">Blocking</span>
                              )}
                            </td>
                            <td className="col-right">
                              <div className="row-actions">
                                {finding.remediationHint && (
                                  <button
                                    type="button"
                                    className="btn-secondary btn-compact"
                                    data-testid={`table-remediate-${finding.packageName}`}
                                    onClick={(e) => {
                                      e.stopPropagation();
                                      handleRemediate(finding.packageId);
                                    }}
                                  >
                                    <Wrench size={14} strokeWidth={1.5} />
                                    Fix
                                  </button>
                                )}
                              </div>
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              )}
            </section>
          </div>

          {/* Right Governance Column */}
          <div className="secondary-col">
            {/* Dual-Quorum Time-Boxed CVE Waiver Desk */}
            <section className="panel" id="waiver-desk-panel" aria-label="Dual-quorum time-boxed CVE waiver desk">
              <div className="panel-header">
                <div>
                  <h2 className="panel-title">Dual-quorum CVE waiver desk</h2>
                  <p className="panel-subtitle">
                    Requires Security Lead and Engineering Lead sign-off, max 14-day auto-expiring TTL
                  </p>
                </div>
                <KeyRound size={16} strokeWidth={1.5} className="muted-icon" />
              </div>

              {cveFindings.length === 0 ? (
                <div className="waiver-empty">
                  <FileCheck2 size={16} strokeWidth={1.5} className="emerald-icon" />
                  <span>No active CVE findings require a waiver for {activeSnapshot.jiraIssueKey}</span>
                </div>
              ) : (
                <form className="waiver-form" onSubmit={handleIssueWaiver}>
                  <div className="form-row-2">
                    <div className="field-block">
                      <label htmlFor="waiver-target" className="field-label">
                        Flagged CVE target
                      </label>
                      <select
                        id="waiver-target"
                        className="field-control"
                        value={`${waiverPkgName}::${waiverCveId}`}
                        onChange={(e) => {
                          const [pkg, cve] = e.target.value.split('::');
                          setWaiverPkgName(pkg);
                          setWaiverCveId(cve);
                        }}
                      >
                        {cveFindings.flatMap((f) =>
                          f.cves.map((c) => (
                            <option key={`${f.packageName}::${c.cveId}`} value={`${f.packageName}::${c.cveId}`}>
                              {c.cveId} — {f.packageName}
                            </option>
                          ))
                        )}
                      </select>
                    </div>

                    <div className="field-block">
                      <label htmlFor="waiver-days" className="field-label">
                        TTL days (1–14)
                      </label>
                      <input
                        id="waiver-days"
                        type="number"
                        min={1}
                        max={21}
                        className="field-control mono-input"
                        value={waiverDays}
                        onChange={(e) => setWaiverDays(Number(e.target.value))}
                      />
                    </div>
                  </div>

                  <div className="form-row-2">
                    <div className="field-block">
                      <label htmlFor="sec-approver" className="field-label">
                        Security Lead sign-off
                      </label>
                      <select
                        id="sec-approver"
                        className="field-control"
                        value={securityApproverId}
                        onChange={(e) => setSecurityApproverId(e.target.value)}
                      >
                        {securityApprovers.map((ap) => (
                          <option key={ap.accountId} value={ap.accountId}>
                            {ap.displayName} ({ap.teamName})
                          </option>
                        ))}
                        <option value={activeSnapshot.author.accountId}>
                          {activeSnapshot.author.displayName} (Release author — blocked)
                        </option>
                      </select>
                    </div>

                    <div className="field-block">
                      <label htmlFor="eng-approver" className="field-label">
                        Engineering Lead sign-off
                      </label>
                      <select
                        id="eng-approver"
                        className="field-control"
                        value={engApproverId}
                        onChange={(e) => setEngApproverId(e.target.value)}
                      >
                        {engApprovers.map((ap) => (
                          <option key={ap.accountId} value={ap.accountId}>
                            {ap.displayName} ({ap.teamName})
                          </option>
                        ))}
                        <option value={securityApproverId}>
                          Duplicate signer (quorum test)
                        </option>
                      </select>
                    </div>
                  </div>

                  <div className="field-block">
                    <label htmlFor="waiver-control" className="field-label">
                      Compensating control rationale
                    </label>
                    <textarea
                      id="waiver-control"
                      rows={2}
                      className="field-control"
                      value={compensatingControl}
                      onChange={(e) => setCompensatingControl(e.target.value)}
                    />
                  </div>

                  {waiverError && (
                    <div className="form-alert-error" role="alert" data-testid="waiver-error">
                      {waiverError}
                    </div>
                  )}
                  {waiverSuccess && (
                    <div className="form-alert-success" role="status" data-testid="waiver-success">
                      {waiverSuccess}
                    </div>
                  )}

                  <button
                    type="submit"
                    className="btn-primary btn-full"
                    data-testid="issue-waiver-btn"
                  >
                    <Lock size={15} strokeWidth={1.5} />
                    Seal dual-quorum waiver to SHA-256 ledger
                  </button>
                </form>
              )}

              {/* Active / Historical Waivers Summary */}
              {activeSnapshot.waivers.length > 0 && (
                <div className="waiver-list">
                  {activeSnapshot.waivers.map((w) => (
                    <div key={w.waiverId} className="waiver-item">
                      <div className="waiver-item-top">
                        <code className="inline-code">
                          {w.waiverId} · {w.cveId}
                        </code>
                        <span
                          className={`inline-state ${
                            w.status === 'ACTIVE' ? 'state-waived' : 'state-fail'
                          }`}
                        >
                          {w.status === 'ACTIVE' ? `Active ${w.durationDays}d` : 'Expired'}
                        </span>
                      </div>
                      <div className="waiver-item-meta">
                        <span>
                          Signers: {w.securitySignature?.displayName ?? 'Missing'} +{' '}
                          {w.engSignature?.displayName ?? 'Missing Eng Lead'}
                        </span>
                        <span className="mono-small">Expires {w.expiresAt.slice(0, 10)}</span>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </section>

            {/* SHA-256 Tamper-Evident Waiver & Gate Audit Ledger */}
            <section className="panel" aria-label="SHA-256 tamper-evident audit ledger">
              <div className="panel-header">
                <div>
                  <h2 className="panel-title">SHA-256 audit ledger</h2>
                  <p className="panel-subtitle" data-testid="ledger-status-text">
                    {activeVerification.reason}
                  </p>
                </div>
                <span
                  data-testid="ledger-badge"
                  className={`inline-state ${
                    activeVerification.valid ? 'state-pass' : 'state-fail'
                  }`}
                >
                  {activeVerification.valid ? 'Chain verified' : 'Tamper detected'}
                </span>
              </div>

              <div className="ledger-toolbar">
                <button
                  type="button"
                  className="btn-secondary btn-compact"
                  data-testid="verify-ledger-btn"
                  onClick={handleVerifyChain}
                >
                  <ShieldCheck size={14} strokeWidth={1.5} />
                  Verify chain
                </button>
                {!tamperedBackup ? (
                  <button
                    type="button"
                    className="btn-secondary btn-compact"
                    data-testid="tamper-drill-btn"
                    onClick={handleTamperDrill}
                  >
                    <AlertOctagon size={14} strokeWidth={1.5} />
                    Tamper drill
                  </button>
                ) : (
                  <button
                    type="button"
                    className="btn-primary btn-compact"
                    data-testid="restore-ledger-btn"
                    onClick={handleRestoreLedger}
                  >
                    <RotateCcw size={14} strokeWidth={1.5} />
                    Restore chain
                  </button>
                )}
                <button
                  type="button"
                  className="btn-secondary btn-compact"
                  onClick={handleExportLedger}
                >
                  <FileJson size={14} strokeWidth={1.5} />
                  Export JSON
                </button>
              </div>

              <ol className="ledger-list" data-testid="ledger-entries">
                {activeLedger.slice().reverse().map((entry) => {
                  const isBroken = activeVerification.brokenAtSeq === entry.seq;
                  return (
                    <li
                      key={entry.entryId}
                      className={`ledger-entry ${isBroken ? 'ledger-entry-broken' : ''}`}
                    >
                      <div className="ledger-entry-top">
                        <span className="ledger-seq">
                          #{entry.seq} · {entry.eventType}
                        </span>
                        <code className="ledger-hash">sha256:{entry.hash.slice(0, 12)}</code>
                      </div>
                      <p className="ledger-summary">{entry.summary}</p>
                      <div className="ledger-meta">
                        <span>{entry.actorSummary}</span>
                        <span>{entry.timestamp.slice(0, 16).replace('T', ' ')} UTC</span>
                      </div>
                    </li>
                  );
                })}
              </ol>
            </section>
          </div>
        </div>
      </main>

      <RovoMcpDrawer
        open={mcpDrawerOpen}
        snapshot={activeSnapshot}
        onClose={() => setMcpDrawerOpen(false)}
        onExecuteJsonRpc={(reqJson) => {
          const outcome = executeLiveMcpJsonRpc(workspace, reqJson, focusMap);
          setWorkspace(outcome.nextState);
          return outcome.response;
        }}
      />

      <SbomImportModal
        open={importModalOpen}
        onClose={() => setImportModalOpen(false)}
        onImport={(rawJson) => {
          const res = importCustomSbomLocally(workspace, rawJson, focusMap);
          if (res.ok) {
            setTamperedBackup(null);
            setWorkspace(res.nextState);
            setStatusNotice('Evaluated imported SBOM across all 6 hard policy gates');
          }
          return { ok: res.ok, error: res.error };
        }}
      />
    </div>
  );
};
