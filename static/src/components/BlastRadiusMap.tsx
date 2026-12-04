import React from 'react';
import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  GitBranch,
  Layers,
  ShieldAlert,
  ShieldCheck,
  Users,
  Wrench
} from 'lucide-react';
import type {
  BlastRadiusGraph,
  FlaggedPackageFinding,
  SbomServiceSnapshot
} from '@engine/types';

interface BlastRadiusMapProps {
  snapshot: SbomServiceSnapshot;
  blast: BlastRadiusGraph;
  focusedFinding: FlaggedPackageFinding | null;
  onSelectPackage: (packageId: string) => void;
  onQuickWaive: (finding: FlaggedPackageFinding) => void;
  onQuickRemediate: (packageId: string) => void;
}

interface BoxCoords {
  x: number;
  y: number;
  w: number;
  h: number;
}

function distributeVertical(count: number, boxH: number, totalH: number): number[] {
  if (count <= 0) return [];
  const gap = Math.min(18, Math.max(10, (totalH - count * boxH) / Math.max(1, count + 1)));
  const used = count * boxH + (count - 1) * gap;
  const startY = Math.max(38, (totalH - used) / 2 + 12);
  return Array.from({ length: count }, (_, idx) => startY + idx * (boxH + gap));
}

function bezierPath(x1: number, y1: number, x2: number, y2: number): string {
  const dx = Math.max(28, (x2 - x1) * 0.5);
  return `M ${x1} ${y1} C ${x1 + dx} ${y1}, ${x2 - dx} ${y2}, ${x2} ${y2}`;
}

export const BlastRadiusMap: React.FC<BlastRadiusMapProps> = ({
  snapshot,
  blast,
  focusedFinding,
  onSelectPackage,
  onQuickWaive,
  onQuickRemediate
}) => {
  const svgW = 840;
  const maxRows = Math.max(
    blast.directNodes.length,
    blast.transitiveNodes.length,
    blast.impactedServices.length,
    2
  );
  const svgH = Math.max(272, maxRows * 66 + 48);

  const rootBox: BoxCoords = { x: 16, y: svgH / 2 - 28, w: 168, h: 64 };

  const directYs = distributeVertical(blast.directNodes.length, 46, svgH - 24);
  const directCoords = new Map<string, BoxCoords>();
  blast.directNodes.forEach((n, idx) => {
    directCoords.set(n.id, { x: 224, y: directYs[idx], w: 152, h: 46 });
  });

  const transYs = distributeVertical(blast.transitiveNodes.length, 54, svgH - 24);
  const transCoords = new Map<string, BoxCoords>();
  blast.transitiveNodes.forEach((n, idx) => {
    transCoords.set(n.id, { x: 416, y: transYs[idx], w: 186, h: 54 });
  });

  const svcYs = distributeVertical(blast.impactedServices.length, 56, svgH - 24);
  const svcCoords = new Map<string, BoxCoords>();
  blast.impactedServices.forEach((s, idx) => {
    svcCoords.set(s.serviceId, { x: 642, y: svcYs[idx], w: 182, h: 56 });
  });

  const getNodeCoords = (id: string): BoxCoords | undefined => {
    if (id === blast.rootNode.id) return rootBox;
    return directCoords.get(id) ?? transCoords.get(id);
  };

  const riskColors = (
    kind: BlastRadiusGraph['transitiveNodes'][number]['riskKind'],
    isSelected: boolean
  ) => {
    if (kind === 'KEV' || kind === 'CVSS') {
      return {
        fill: isSelected ? '#FFEBE6' : '#FFF7F5',
        stroke: isSelected ? '#BF2600' : '#DE350B',
        dot: '#BF2600',
        sub: '#BF2600'
      };
    }
    if (kind === 'COPYLEFT' || kind === 'TYPOSQUAT') {
      return {
        fill: isSelected ? '#FFFBEB' : '#FFFDF5',
        stroke: isSelected ? '#B45309' : '#D97706',
        dot: '#B45309',
        sub: '#92400E'
      };
    }
    if (kind === 'WAIVED') {
      return {
        fill: isSelected ? '#FFFBEB' : '#FFFFFF',
        stroke: isSelected ? '#B45309' : '#D97706',
        dot: '#B45309',
        sub: '#92400E'
      };
    }
    return {
      fill: '#FFFFFF',
      stroke: isSelected ? '#0052CC' : '#DFE1E6',
      dot: '#006644',
      sub: '#6B778C'
    };
  };

  const activeFocusImpactServices = blast.impactedServices.filter((s) => s.onFocusPath);

  return (
    <section className="panel" aria-label="Transitive dependency and Teamwork Graph blast-radius map">
      <div className="panel-header">
        <div>
          <h2 className="panel-title">Transitive dependency and Teamwork Graph blast radius</h2>
          <p className="panel-subtitle">
            Click any package node to isolate its lockfile lineage and affected Jira squads
          </p>
        </div>
        <div className="map-legend" aria-label="Graph risk legend">
          <span className="legend-item">
            <span className="status-dot dot-crimson" />
            KEV / CVSS
          </span>
          <span className="legend-item">
            <span className="status-dot dot-amber" />
            License / Waiver
          </span>
          <span className="legend-item">
            <span className="status-dot dot-emerald" />
            Verified
          </span>
        </div>
      </div>

      <div className="svg-canvas-frame">
        <svg
          className="blast-svg"
          viewBox={`0 0 ${svgW} ${svgH}`}
          role="img"
          aria-label={`Dependency graph for ${snapshot.serviceName} showing ${blast.summary.impactedSquadCount} affected Jira squads`}
        >
          <defs>
            <pattern id="draft-grid" width="20" height="20" patternUnits="userSpaceOnUse">
              <circle cx="1" cy="1" r="0.8" fill="#D5DBE3" />
            </pattern>
          </defs>
          <rect x="0" y="0" width={svgW} height={svgH} fill="#FAFBFC" />
          <rect x="0" y="0" width={svgW} height={svgH} fill="url(#draft-grid)" />

          {/* Column headers inside drafting canvas */}
          <text x="16" y="22" className="svg-col-head">
            Root service
          </text>
          <text x="224" y="22" className="svg-col-head">
            Direct deps
          </text>
          <text x="416" y="22" className="svg-col-head">
            Transitive packages
          </text>
          <text x="642" y="22" className="svg-col-head">
            Teamwork Graph squads
          </text>

          {/* Package-to-package edges */}
          {blast.packageEdges.map((edge) => {
            const fromBox = getNodeCoords(edge.from);
            const toBox = getNodeCoords(edge.to);
            if (!fromBox || !toBox) return null;
            return (
              <path
                key={`${edge.from}->${edge.to}`}
                d={bezierPath(
                  fromBox.x + fromBox.w,
                  fromBox.y + fromBox.h / 2,
                  toBox.x,
                  toBox.y + toBox.h / 2
                )}
                fill="none"
                stroke={edge.onFocusPath ? '#0052CC' : '#D5DBE3'}
                strokeWidth={edge.onFocusPath ? 2.2 : 1.3}
                strokeDasharray={edge.onFocusPath ? undefined : 'none'}
              />
            );
          })}

          {/* Transitive package -> Downstream Teamwork Graph Service/Squad edges */}
          {blast.serviceExposureEdges.map((edge) => {
            const fromBox = transCoords.get(edge.packageId);
            const toBox = svcCoords.get(edge.serviceId);
            if (!fromBox || !toBox) return null;
            return (
              <path
                key={`${edge.packageId}=>${edge.serviceId}`}
                d={bezierPath(
                  fromBox.x + fromBox.w,
                  fromBox.y + fromBox.h / 2,
                  toBox.x,
                  toBox.y + toBox.h / 2
                )}
                fill="none"
                stroke={edge.onFocusPath ? '#BF2600' : '#E2E6EC'}
                strokeWidth={edge.onFocusPath ? 2.2 : 1.2}
                strokeDasharray={edge.onFocusPath ? '5 3' : '3 3'}
              />
            );
          })}

          {/* Root node */}
          <g>
            <rect
              x={rootBox.x}
              y={rootBox.y}
              width={rootBox.w}
              height={rootBox.h}
              rx="10"
              fill="#FFFFFF"
              stroke="#0052CC"
              strokeWidth="1.6"
            />
            <rect x={rootBox.x} y={rootBox.y + 10} width="3.5" height={rootBox.h - 20} rx="1.5" fill="#0052CC" />
            <text x={rootBox.x + 12} y={rootBox.y + 23} className="svg-node-title">
              {blast.rootNode.label.length > 20
                ? `${blast.rootNode.label.slice(0, 19)}…`
                : blast.rootNode.label}
            </text>
            <text x={rootBox.x + 12} y={rootBox.y + 40} className="svg-node-mono">
              v{blast.rootNode.version} · {snapshot.jiraIssueKey}
            </text>
            <text x={rootBox.x + 12} y={rootBox.y + 55} className="svg-node-muted">
              {blast.rootNode.graphNodeId.slice(0, 24)}
            </text>
          </g>

          {/* Direct dependency nodes */}
          {blast.directNodes.map((node) => {
            const box = directCoords.get(node.id);
            if (!box) return null;
            return (
              <g key={node.id}>
                <rect
                  x={box.x}
                  y={box.y}
                  width={box.w}
                  height={box.h}
                  rx="8"
                  fill={node.onFocusPath ? '#F0F6FF' : '#FFFFFF'}
                  stroke={node.onFocusPath ? '#0052CC' : '#DFE1E6'}
                  strokeWidth={node.onFocusPath ? 1.5 : 1}
                />
                <text x={box.x + 10} y={box.y + 20} className="svg-node-title">
                  {node.name.length > 18 ? `${node.name.slice(0, 17)}…` : node.name}
                </text>
                <text x={box.x + 10} y={box.y + 36} className="svg-node-mono">
                  v{node.version} · direct
                </text>
              </g>
            );
          })}

          {/* Transitive dependency nodes (clickable!) */}
          {blast.transitiveNodes.map((node) => {
            const box = transCoords.get(node.id);
            if (!box) return null;
            const isSelected = blast.focusPackageId === node.id;
            const tone = riskColors(node.riskKind, isSelected);
            return (
              <g
                key={node.id}
                role="button"
                tabIndex={0}
                data-testid={`svg-pkg-${node.name}`}
                aria-label={`Inspect package ${node.name} version ${node.version}`}
                className="svg-clickable-node"
                onClick={() => onSelectPackage(node.id)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter' || e.key === ' ') {
                    e.preventDefault();
                    onSelectPackage(node.id);
                  }
                }}
              >
                <rect
                  x={box.x}
                  y={box.y}
                  width={box.w}
                  height={box.h}
                  rx="8"
                  fill={tone.fill}
                  stroke={tone.stroke}
                  strokeWidth={isSelected ? 2 : 1.2}
                />
                <circle cx={box.x + 13} cy={box.y + 20} r="4" fill={tone.dot} />
                <text x={box.x + 24} y={box.y + 24} className="svg-node-title">
                  {node.name.length > 19 ? `${node.name.slice(0, 18)}…` : node.name}
                </text>
                <text x={box.x + 12} y={box.y + 42} className="svg-node-mono" fill={tone.sub}>
                  {node.primaryLabel.length > 26
                    ? `${node.primaryLabel.slice(0, 25)}…`
                    : node.primaryLabel}
                </text>
              </g>
            );
          })}

          {/* Teamwork Graph Impacted Services & Owning Squads */}
          {blast.impactedServices.map((svc) => {
            const box = svcCoords.get(svc.serviceId);
            if (!box) return null;
            const active = svc.onFocusPath;
            return (
              <g key={svc.serviceId}>
                <rect
                  x={box.x}
                  y={box.y}
                  width={box.w}
                  height={box.h}
                  rx="8"
                  fill={active ? '#FFF7F5' : '#FFFFFF'}
                  stroke={active ? '#BF2600' : '#DFE1E6'}
                  strokeWidth={active ? 1.6 : 1}
                />
                <text x={box.x + 10} y={box.y + 19} className="svg-node-title">
                  {svc.squadName.length > 21 ? `${svc.squadName.slice(0, 20)}…` : svc.squadName}
                </text>
                <text x={box.x + 10} y={box.y + 35} className="svg-node-mono">
                  {svc.serviceName.length > 22
                    ? `${svc.serviceName.slice(0, 21)}…`
                    : svc.serviceName}
                </text>
                <text x={box.x + 10} y={box.y + 49} className="svg-node-muted">
                  {svc.tier} · {svc.jiraIssueKeys.join(', ')}
                </text>
              </g>
            );
          })}
        </svg>
      </div>

      {/* Focused Forensic Callout Strip */}
      <div className="forensic-strip" data-testid="blast-forensic-strip">
        {focusedFinding ? (
          <>
            <div className="forensic-main">
              <div className="forensic-head-row">
                <span className="mono-pill">
                  <GitBranch size={14} strokeWidth={1.5} />
                  {focusedFinding.purl}
                </span>
                {focusedFinding.cves[0] ? (
                  <span className={`severity-tag ${focusedFinding.activeWaiver ? 'tag-amber' : 'tag-crimson'}`}>
                    {focusedFinding.cves[0].cveId} · CVSS {focusedFinding.cves[0].cvssScore.toFixed(1)} · EPSS{' '}
                    {Math.round(focusedFinding.cves[0].epssScore * 100)}%
                    {focusedFinding.cves[0].kev ? ' · CISA KEV' : ''}
                  </span>
                ) : (
                  <span className="severity-tag tag-amber">
                    {focusedFinding.licenseCategory === 'STRONG_COPYLEFT'
                      ? `Copyleft ${focusedFinding.spdxLicense}`
                      : `Provenance: ${focusedFinding.provenanceStatus}`}
                  </span>
                )}
              </div>

              <div className="lineage-row" aria-label="Transitive lockfile path">
                {focusedFinding.shortestPath.map((hop, idx) => (
                  <React.Fragment key={hop}>
                    {idx > 0 && <ArrowRight size={14} strokeWidth={1.5} className="muted-icon" />}
                    <code className="lineage-hop">{hop}</code>
                  </React.Fragment>
                ))}
              </div>

              <div className="forensic-meta-row">
                <span className="meta-pair">
                  <Users size={15} strokeWidth={1.5} className="muted-icon" />
                  <span>
                    {activeFocusImpactServices.length > 0
                      ? `${activeFocusImpactServices.length} impacted squads (${activeFocusImpactServices.map((s) => s.squadName).join(', ')})`
                      : 'Contained within current service boundary'}
                  </span>
                </span>
                {focusedFinding.cves[0] && (
                  <span className="meta-pair">
                    <Layers size={15} strokeWidth={1.5} className="muted-icon" />
                    <code className="inline-code">{focusedFinding.cves[0].entrySymbol}</code>
                  </span>
                )}
              </div>
            </div>

            <div className="forensic-actions">
              {focusedFinding.cves.length > 0 && !focusedFinding.activeWaiver && (
                <button
                  type="button"
                  className="btn-secondary"
                  onClick={() => onQuickWaive(focusedFinding)}
                >
                  <ShieldAlert size={16} strokeWidth={1.5} />
                  Stage CVE waiver
                </button>
              )}
              {focusedFinding.remediationHint && (
                <button
                  type="button"
                  className="btn-primary"
                  data-testid={`remediate-focused-${focusedFinding.packageName}`}
                  onClick={() => onQuickRemediate(focusedFinding.packageId)}
                >
                  <Wrench size={16} strokeWidth={1.5} />
                  {focusedFinding.remediationHint.actionLabel}
                </button>
              )}
            </div>
          </>
        ) : (
          <div className="forensic-clean">
            <CheckCircle2 size={18} strokeWidth={1.5} className="emerald-icon" />
            <div>
              <div className="forensic-clean-title">Zero flagged transitive packages in this SBOM</div>
              <div className="forensic-clean-sub">
                All {snapshot.packages.length} packages pass Sigstore provenance, SPDX license, and CVE reachability gates.
              </div>
            </div>
            <span className="mono-pill">
              <ShieldCheck size={14} strokeWidth={1.5} />
              {snapshot.serviceGraphNodeId}
            </span>
          </div>
        )}
      </div>

      {blast.summary.impactedSquadCount > 0 && focusedFinding && (
        <div className="squad-impact-strip">
          <div className="squad-strip-label">
            <AlertTriangle size={15} strokeWidth={1.5} className="crimson-icon" />
            <span>Teamwork Graph owning squads exposed to {focusedFinding.packageName}</span>
          </div>
          <div className="squad-pills">
            {activeFocusImpactServices.map((sq) => (
              <div key={sq.serviceId} className="squad-card-mini">
                <div className="squad-card-top">
                  <span className="squad-name">{sq.squadName}</span>
                  <span className="tier-text">{sq.tier}</span>
                </div>
                <div className="squad-card-meta">
                  <code>{sq.squadGraphNodeId}</code>
                  <span>{sq.jiraIssueKeys.join(', ')}</span>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}
    </section>
  );
};
