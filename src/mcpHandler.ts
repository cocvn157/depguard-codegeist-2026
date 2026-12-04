import {
  evaluateSbomGate,
  issueCveWaiver,
  traceCveBlastRadius,
  verifyLedgerChain
} from './engine/depGuardEngine';
import { findSnapshotByKeyOrId } from './engine/fixtures';
import type {
  AuditLedgerEntry,
  McpToolExecutionResult,
  SbomServiceSnapshot
} from './engine/types';

export interface McpRuntimeStore {
  snapshots: SbomServiceSnapshot[];
  ledgers: Record<string, AuditLedgerEntry[]>;
}

export interface JsonRpcRequest {
  jsonrpc: '2.0';
  id?: string | number | null;
  method: string;
  params?: Record<string, unknown>;
}

export interface JsonRpcResponse {
  jsonrpc: '2.0';
  id: string | number | null;
  result?: unknown;
  error?: {
    code: number;
    message: string;
    data?: unknown;
  };
}

export const MCP_PROTOCOL_VERSION = '2025-03-26';

export const MCP_TOOL_DEFINITIONS = [
  {
    name: 'evaluate_sbom_gate',
    description:
      'Evaluates a service CycloneDX SBOM or lockfile across all 6 hard supply-chain policy gates (CISA KEV, CVSS >= 7.0 reachable CVE, copyleft license, provenance/typosquat, waiver TTL <= 14d, and dual-quorum sign-off).',
    inputSchema: {
      type: 'object',
      properties: {
        serviceOrIssueKey: {
          type: 'string',
          description: 'Service ID or Jira issue key (e.g. PAY-142, AUTH-209, DATA-315, CORE-401)'
        }
      },
      required: ['serviceOrIssueKey']
    }
  },
  {
    name: 'trace_cve_blast_radius',
    description:
      'Traces transitive lockfile paths from root service to a flagged package or CVE and maps impacted microservices and owning Jira squads via Atlassian Teamwork Graph.',
    inputSchema: {
      type: 'object',
      properties: {
        serviceOrIssueKey: {
          type: 'string',
          description: 'Service ID or Jira issue key whose dependency graph should be traced'
        },
        packageOrCve: {
          type: 'string',
          description: 'Optional package name, PURL, or CVE identifier (e.g. jose-jwt-utils or CVE-2026-21891)'
        }
      },
      required: ['serviceOrIssueKey']
    }
  },
  {
    name: 'issue_cve_waiver',
    description:
      'Issues a strictly time-boxed (1 to 14 days) dual-quorum CVE waiver signed by an independent Security Lead and Engineering Lead, sealing a FIPS 180-4 SHA-256 ledger receipt.',
    inputSchema: {
      type: 'object',
      properties: {
        serviceOrIssueKey: { type: 'string' },
        cveId: { type: 'string' },
        packageName: { type: 'string' },
        durationDays: { type: 'integer', minimum: 1, maximum: 14 },
        securityApproverId: { type: 'string' },
        securityApproverName: { type: 'string' },
        engApproverId: { type: 'string' },
        engApproverName: { type: 'string' },
        compensatingControl: { type: 'string' }
      },
      required: [
        'serviceOrIssueKey',
        'cveId',
        'packageName',
        'durationDays',
        'securityApproverId',
        'engApproverId',
        'compensatingControl'
      ]
    }
  }
] as const;

export function normalizeToolName(
  rawName: string
): 'evaluate_sbom_gate' | 'trace_cve_blast_radius' | 'issue_cve_waiver' | null {
  const cleaned = rawName.trim().toLowerCase().replace(/-/g, '_');
  if (cleaned === 'evaluate_sbom_gate') return 'evaluate_sbom_gate';
  if (cleaned === 'trace_cve_blast_radius') return 'trace_cve_blast_radius';
  if (cleaned === 'issue_cve_waiver') return 'issue_cve_waiver';
  return null;
}

export function executeMcpTool(
  rawToolName: string,
  args: Record<string, unknown>,
  store: McpRuntimeStore
): {
  execution: McpToolExecutionResult;
  updatedSnapshot?: SbomServiceSnapshot;
  updatedLedger?: AuditLedgerEntry[];
} {
  const tool = normalizeToolName(rawToolName) ?? 'evaluate_sbom_gate';
  const serviceKey = String(args.serviceOrIssueKey ?? args.issueKey ?? 'PAY-142');
  const snapshot = findSnapshotByKeyOrId(store.snapshots, serviceKey);
  const ledger = store.ledgers[snapshot.serviceId] ?? [];
  const verification = verifyLedgerChain(ledger);

  if (tool === 'evaluate_sbom_gate') {
    const evaluation = evaluateSbomGate(snapshot, verification.valid);
    const failedCount = evaluation.gates.filter((g) => g.status === 'FAIL').length;
    const waivedCount = evaluation.gates.filter((g) => g.status === 'WAIVED').length;

    return {
      execution: {
        ok: true,
        tool,
        summary: `${snapshot.serviceName}@${snapshot.serviceVersion} (${snapshot.jiraIssueKey}) verdict: ${evaluation.verdict} (${evaluation.readinessScore}/100) — ${failedCount} failed, ${waivedCount} waived across 6 policy gates.`,
        reasoningTrace: [
          `1. Loaded SBOM snapshot ${snapshot.serviceName}@${snapshot.serviceVersion} (${snapshot.totalPackages ?? snapshot.packages.length} packages from ${snapshot.lockfileSource}).`,
          `2. Evaluated KEV (${evaluation.kevCount}), reachable CVSS >= 7.0 (${evaluation.reachableHighCveCount}), strong copyleft (${evaluation.copyleftCount}), and provenance anomalies (${evaluation.provenanceRiskCount}).`,
          `3. Checked active waivers (${evaluation.activeWaiverCount}) against <= 14-day TTL ceiling and dual-quorum rules (${evaluation.expiredWaiverCount} expired, ${evaluation.pendingQuorumCount} incomplete).`,
          `4. Verified SHA-256 audit ledger (${verification.entryCount} entries, valid=${verification.valid}, head=${verification.latestHash.slice(0, 12)}...).`,
          `5. Emitted deterministic verdict ${evaluation.verdict} with readiness score ${evaluation.readinessScore}/100.`
        ],
        citations: {
          jiraKeys: Array.from(
            new Set([snapshot.jiraIssueKey, ...snapshot.squadImpacts.flatMap((s) => s.jiraIssueKeys)])
          ),
          confluenceIds: Array.from(
            new Set([snapshot.confluenceAdrId, ...snapshot.squadImpacts.map((s) => s.confluenceRunbookId)])
          ),
          teamworkGraphNodes: Array.from(
            new Set([
              snapshot.serviceGraphNodeId,
              snapshot.author.graphNodeId,
              ...snapshot.squadImpacts.map((s) => s.graphNodeId)
            ])
          ),
          purls: evaluation.findings.map((f) => f.purl),
          ledgerHash: verification.latestHash
        },
        data: {
          evaluation,
          verification
        }
      }
    };
  }

  if (tool === 'trace_cve_blast_radius') {
    const evaluation = evaluateSbomGate(snapshot, verification.valid);
    const packageOrCve =
      typeof args.packageOrCve === 'string' && args.packageOrCve.trim().length > 0
        ? args.packageOrCve.trim()
        : undefined;
    const blast = traceCveBlastRadius(snapshot, evaluation, packageOrCve);
    const impacted = blast.impactedServices.filter((s) => s.onFocusPath);
    const focusNode = blast.transitiveNodes.find((n) => n.id === blast.focusPackageId);

    return {
      execution: {
        ok: true,
        tool,
        summary: `Traced ${focusNode ? `${focusNode.name}@${focusNode.version}` : snapshot.serviceName} across ${blast.summary.impactedServiceCount} dependent microservices and ${blast.summary.impactedSquadCount} owning Jira squads.`,
        reasoningTrace: [
          `1. Resolved root application ${snapshot.serviceName}@${snapshot.serviceVersion} (${snapshot.serviceGraphNodeId}).`,
          `2. Computed shortest lockfile path: ${blast.summary.highlightedPathLabels.join(' -> ') || snapshot.serviceName}.`,
          `3. Traversed Atlassian Teamwork Graph service-to-squad ownership edges for ${blast.focusCveId ?? blast.focusPackageId ?? 'SBOM findings'}.`,
          `4. Identified ${blast.summary.impactedSquadCount} owning Jira squads (${impacted.map((i) => i.squadName).join(', ') || 'None'}) covering ${blast.summary.openJiraIssueCount} open tickets.`,
          `5. Bound trace output to verified SHA-256 ledger head ${verification.latestHash.slice(0, 12)}...`
        ],
        citations: {
          jiraKeys: Array.from(
            new Set([snapshot.jiraIssueKey, ...impacted.flatMap((s) => s.jiraIssueKeys)])
          ),
          confluenceIds: Array.from(
            new Set([snapshot.confluenceAdrId, ...impacted.map((s) => s.confluenceRunbookId)])
          ),
          teamworkGraphNodes: Array.from(
            new Set([
              snapshot.serviceGraphNodeId,
              ...impacted.flatMap((s) => [s.serviceGraphNodeId, s.squadGraphNodeId])
            ])
          ),
          purls: focusNode ? [focusNode.purl] : [],
          ledgerHash: verification.latestHash
        },
        data: {
          blastRadius: blast,
          impactedSquads: impacted
        }
      }
    };
  }

  // issue_cve_waiver
  const waiverResult = issueCveWaiver(snapshot, ledger, {
    serviceOrIssueKey: serviceKey,
    cveId: String(args.cveId ?? ''),
    packageName: String(args.packageName ?? ''),
    durationDays: Number(args.durationDays ?? 7),
    securityApproverId: String(args.securityApproverId ?? ''),
    securityApproverName: String(args.securityApproverName ?? args.securityApproverId ?? ''),
    engApproverId: String(args.engApproverId ?? ''),
    engApproverName: String(args.engApproverName ?? args.engApproverId ?? ''),
    compensatingControl: String(args.compensatingControl ?? '')
  });

  if (!waiverResult.ok) {
    return {
      execution: {
        ok: false,
        tool: 'issue_cve_waiver',
        summary: `Waiver rejected by DepGuard policy engine: ${waiverResult.error}`,
        reasoningTrace: [
          `1. Loaded target snapshot ${snapshot.serviceName}@${snapshot.serviceVersion} (${snapshot.jiraIssueKey}).`,
          `2. Checked waiver TTL <= 14 days, dual-quorum distinct approvers, and author separation-of-duties.`,
          `3. Policy rejection triggered: ${waiverResult.error}`,
          `4. Preserved existing SHA-256 audit ledger unchanged (${verification.entryCount} entries).`,
          `5. Maintained gate verdict ${waiverResult.evaluation.verdict} (${waiverResult.evaluation.readinessScore}/100).`
        ],
        citations: {
          jiraKeys: [snapshot.jiraIssueKey],
          confluenceIds: [snapshot.confluenceAdrId],
          teamworkGraphNodes: [snapshot.serviceGraphNodeId, snapshot.author.graphNodeId],
          purls: [],
          ledgerHash: verification.latestHash
        },
        data: {
          error: waiverResult.error,
          evaluation: waiverResult.evaluation
        }
      }
    };
  }

  const latestEntry = waiverResult.ledger[waiverResult.ledger.length - 1];
  return {
    updatedSnapshot: waiverResult.snapshot,
    updatedLedger: waiverResult.ledger,
    execution: {
      ok: true,
      tool: 'issue_cve_waiver',
      summary: `Sealed dual-quorum ${waiverResult.waiver!.durationDays}-day waiver ${waiverResult.waiver!.waiverId} for ${waiverResult.waiver!.cveId}; gate verdict is now ${waiverResult.evaluation.verdict} (${waiverResult.evaluation.readinessScore}/100).`,
      reasoningTrace: [
        `1. Verified ${waiverResult.waiver!.cveId} on ${waiverResult.waiver!.packageName} inside ${snapshot.serviceName}@${snapshot.serviceVersion}.`,
        `2. Enforced dual-quorum separation of duties: ${waiverResult.waiver!.securitySignature!.displayName} (Security Lead) + ${waiverResult.waiver!.engSignature!.displayName} (Eng Lead), distinct from author ${snapshot.author.displayName}.`,
        `3. Bound auto-expiring TTL to ${waiverResult.waiver!.durationDays} days (expires ${waiverResult.waiver!.expiresAt}).`,
        `4. Appended SHA-256 ledger receipt #${latestEntry.seq} (${latestEntry.hash.slice(0, 16)}...) and verified chain integrity.`,
        `5. Re-evaluated all 6 policy gates -> ${waiverResult.evaluation.verdict} (${waiverResult.evaluation.readinessScore}/100).`
      ],
      citations: {
        jiraKeys: [snapshot.jiraIssueKey],
        confluenceIds: [snapshot.confluenceAdrId],
        teamworkGraphNodes: [
          snapshot.serviceGraphNodeId,
          waiverResult.waiver!.securitySignature!.graphNodeId,
          waiverResult.waiver!.engSignature!.graphNodeId
        ],
        purls: [
          snapshot.packages.find((p) => p.id === waiverResult.waiver!.packageId)?.purl ?? ''
        ].filter(Boolean),
        ledgerHash: waiverResult.verification.latestHash
      },
      data: {
        waiver: waiverResult.waiver,
        evaluation: waiverResult.evaluation,
        receipt: latestEntry,
        verification: waiverResult.verification
      }
    }
  };
}

export function handleMcpJsonRpcRequest(
  rawBody: string | JsonRpcRequest,
  store: McpRuntimeStore
): {
  response: JsonRpcResponse;
  updatedSnapshot?: SbomServiceSnapshot;
  updatedLedger?: AuditLedgerEntry[];
} {
  let req: JsonRpcRequest;
  if (typeof rawBody === 'string') {
    try {
      req = JSON.parse(rawBody) as JsonRpcRequest;
    } catch {
      return {
        response: {
          jsonrpc: '2.0',
          id: null,
          error: {
            code: -32700,
            message: 'Parse error: request body is not valid JSON'
          }
        }
      };
    }
  } else {
    req = rawBody;
  }

  const id = req?.id ?? null;
  if (!req || req.jsonrpc !== '2.0' || typeof req.method !== 'string') {
    return {
      response: {
        jsonrpc: '2.0',
        id,
        error: {
          code: -32600,
          message: 'Invalid Request: expected jsonrpc="2.0" and method string'
        }
      }
    };
  }

  if (req.method === 'initialize') {
    return {
      response: {
        jsonrpc: '2.0',
        id,
        result: {
          protocolVersion: MCP_PROTOCOL_VERSION,
          capabilities: {
            tools: { listChanged: false }
          },
          serverInfo: {
            name: 'depguard-rovo-mcp',
            version: '1.0.0'
          }
        }
      }
    };
  }

  if (req.method === 'tools/list') {
    return {
      response: {
        jsonrpc: '2.0',
        id,
        result: {
          tools: MCP_TOOL_DEFINITIONS
        }
      }
    };
  }

  if (req.method === 'tools/call') {
    const params = req.params ?? {};
    const toolName = typeof params.name === 'string' ? params.name : '';
    const normalized = normalizeToolName(toolName);
    if (!normalized) {
      return {
        response: {
          jsonrpc: '2.0',
          id,
          error: {
            code: -32602,
            message: `Unknown MCP tool "${toolName}". Available tools: evaluate_sbom_gate, trace_cve_blast_radius, issue_cve_waiver.`
          }
        }
      };
    }

    const toolArgs =
      params.arguments && typeof params.arguments === 'object'
        ? (params.arguments as Record<string, unknown>)
        : {};

    const outcome = executeMcpTool(normalized, toolArgs, store);
    return {
      updatedSnapshot: outcome.updatedSnapshot,
      updatedLedger: outcome.updatedLedger,
      response: {
        jsonrpc: '2.0',
        id,
        result: {
          isError: !outcome.execution.ok,
          content: [
            {
              type: 'text',
              text: outcome.execution.summary
            }
          ],
          structuredContent: outcome.execution
        }
      }
    };
  }

  return {
    response: {
      jsonrpc: '2.0',
      id,
      error: {
        code: -32601,
        message: `Method not found: ${req.method}`
      }
    }
  };
}

// Type guard extension for optional helper count
declare module './engine/types' {
  interface SbomServiceSnapshot {
    totalPackages?: number;
  }
}
