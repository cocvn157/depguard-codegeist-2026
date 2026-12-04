import React, { useState } from 'react';
import { CheckCircle2, Play, Terminal, X, XCircle } from 'lucide-react';
import type { McpToolExecutionResult, SbomServiceSnapshot } from '@engine/types';
import type { JsonRpcResponse } from '@mcp';

interface RovoMcpDrawerProps {
  open: boolean;
  snapshot: SbomServiceSnapshot;
  onClose: () => void;
  onExecuteJsonRpc: (requestJson: string) => JsonRpcResponse;
}

type ToolPresetKey =
  | 'evaluate_sbom_gate'
  | 'trace_cve_blast_radius'
  | 'issue_cve_waiver'
  | 'tools_list';

export const RovoMcpDrawer: React.FC<RovoMcpDrawerProps> = ({
  open,
  snapshot,
  onClose,
  onExecuteJsonRpc
}) => {
  const firstVulnPkg = snapshot.packages.find((p) => p.vulnerabilities.length > 0);
  const firstCve = firstVulnPkg?.vulnerabilities[0];

  const buildPresetPayload = (preset: ToolPresetKey): string => {
    if (preset === 'tools_list') {
      return JSON.stringify(
        {
          jsonrpc: '2.0',
          id: 1,
          method: 'tools/list',
          params: {}
        },
        null,
        2
      );
    }
    if (preset === 'evaluate_sbom_gate') {
      return JSON.stringify(
        {
          jsonrpc: '2.0',
          id: 2,
          method: 'tools/call',
          params: {
            name: 'evaluate_sbom_gate',
            arguments: {
              serviceOrIssueKey: snapshot.jiraIssueKey
            }
          }
        },
        null,
        2
      );
    }
    if (preset === 'trace_cve_blast_radius') {
      return JSON.stringify(
        {
          jsonrpc: '2.0',
          id: 3,
          method: 'tools/call',
          params: {
            name: 'trace_cve_blast_radius',
            arguments: {
              serviceOrIssueKey: snapshot.jiraIssueKey,
              packageOrCve: firstCve?.cveId ?? firstVulnPkg?.name ?? ''
            }
          }
        },
        null,
        2
      );
    }
    return JSON.stringify(
      {
        jsonrpc: '2.0',
        id: 4,
        method: 'tools/call',
        params: {
          name: 'issue_cve_waiver',
          arguments: {
            serviceOrIssueKey: snapshot.jiraIssueKey,
            cveId: firstCve?.cveId ?? 'CVE-2026-21891',
            packageName: firstVulnPkg?.name ?? 'jose-jwt-utils',
            durationDays: 7,
            securityApproverId: 'acc-sec-maya',
            securityApproverName: 'Maya Lin',
            engApproverId: 'acc-eng-devon',
            engApproverName: 'Devon Brooks',
            compensatingControl:
              'Edge WAF blocks malformed crit headers while 2.2.0 canary deploys to production.'
          }
        }
      },
      null,
      2
    );
  };

  const [activePreset, setActivePreset] = useState<ToolPresetKey>('evaluate_sbom_gate');
  const [requestText, setRequestText] = useState<string>(() =>
    buildPresetPayload('evaluate_sbom_gate')
  );
  const [lastResponse, setLastResponse] = useState<JsonRpcResponse | null>(null);

  if (!open) return null;

  const selectPreset = (preset: ToolPresetKey) => {
    setActivePreset(preset);
    const payload = buildPresetPayload(preset);
    setRequestText(payload);
    const resp = onExecuteJsonRpc(payload);
    setLastResponse(resp);
  };

  const runCurrent = () => {
    const resp = onExecuteJsonRpc(requestText);
    setLastResponse(resp);
  };

  const structured = (
    lastResponse?.result as { structuredContent?: McpToolExecutionResult } | undefined
  )?.structuredContent;

  return (
    <div className="drawer-backdrop" role="dialog" aria-modal="true" aria-label="Rovo Agent and MCP JSON-RPC tool drawer">
      <div className="drawer-sheet">
        <div className="drawer-header">
          <div className="drawer-title-group">
            <Terminal size={18} strokeWidth={1.5} className="cobalt-icon" />
            <div>
              <h2 className="drawer-title">Rovo Agent and MCP JSON-RPC 2.0 endpoint</h2>
              <p className="drawer-sub">
                Live Forge webtrigger and Rovo MCP tool bridge for {snapshot.jiraIssueKey}
              </p>
            </div>
          </div>
          <button type="button" className="icon-btn" aria-label="Close Rovo MCP drawer" onClick={onClose}>
            <X size={18} strokeWidth={1.5} />
          </button>
        </div>

        <div className="drawer-body">
          <div className="preset-row" role="group" aria-label="MCP tool presets">
            <button
              type="button"
              data-testid="mcp-preset-evaluate"
              className={`chip-btn ${activePreset === 'evaluate_sbom_gate' ? 'chip-active' : ''}`}
              onClick={() => selectPreset('evaluate_sbom_gate')}
            >
              evaluate_sbom_gate
            </button>
            <button
              type="button"
              data-testid="mcp-preset-trace"
              className={`chip-btn ${activePreset === 'trace_cve_blast_radius' ? 'chip-active' : ''}`}
              onClick={() => selectPreset('trace_cve_blast_radius')}
            >
              trace_cve_blast_radius
            </button>
            <button
              type="button"
              data-testid="mcp-preset-waiver"
              className={`chip-btn ${activePreset === 'issue_cve_waiver' ? 'chip-active' : ''}`}
              onClick={() => selectPreset('issue_cve_waiver')}
            >
              issue_cve_waiver
            </button>
            <button
              type="button"
              data-testid="mcp-preset-list"
              className={`chip-btn ${activePreset === 'tools_list' ? 'chip-active' : ''}`}
              onClick={() => selectPreset('tools_list')}
            >
              tools/list
            </button>
          </div>

          <div className="field-block">
            <div className="field-head">
              <label htmlFor="mcp-rpc-input" className="field-label">
                JSON-RPC 2.0 request payload
              </label>
              <button
                type="button"
                className="btn-primary btn-compact"
                data-testid="mcp-run-btn"
                onClick={runCurrent}
              >
                <Play size={14} strokeWidth={1.5} />
                Execute tool
              </button>
            </div>
            <textarea
              id="mcp-rpc-input"
              className="code-textarea"
              rows={9}
              value={requestText}
              onChange={(e) => setRequestText(e.target.value)}
            />
          </div>

          {structured && (
            <div className="rovo-trace-card" data-testid="rovo-reasoning-trace">
              <div className="rovo-trace-head">
                {structured.ok ? (
                  <CheckCircle2 size={16} strokeWidth={1.5} className="emerald-icon" />
                ) : (
                  <XCircle size={16} strokeWidth={1.5} className="crimson-icon" />
                )}
                <span className="rovo-trace-summary">{structured.summary}</span>
              </div>
              <ol className="trace-steps">
                {structured.reasoningTrace.map((line) => (
                  <li key={line}>{line}</li>
                ))}
              </ol>
              <div className="citation-row">
                {structured.citations.jiraKeys.map((k) => (
                  <code key={k} className="citation-chip">
                    {k}
                  </code>
                ))}
                {structured.citations.teamworkGraphNodes.slice(0, 3).map((urn) => (
                  <code key={urn} className="citation-chip">
                    {urn}
                  </code>
                ))}
                <code className="citation-chip">
                  sha256:{structured.citations.ledgerHash.slice(0, 12)}
                </code>
              </div>
            </div>
          )}

          {lastResponse && (
            <div className="field-block">
              <div className="field-label">JSON-RPC 2.0 response</div>
              <pre className="code-pre" data-testid="mcp-rpc-response">
                {JSON.stringify(lastResponse, null, 2)}
              </pre>
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
