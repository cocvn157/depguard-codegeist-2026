import type { ApproverProfile, SbomServiceSnapshot } from './types';

export const DEFAULT_EVAL_TIME = '2026-12-04T09:00:00Z';

export const APPROVER_DIRECTORY: ApproverProfile[] = [
  {
    accountId: 'acc-sec-maya',
    displayName: 'Maya Lin',
    role: 'SECURITY_LEAD',
    teamName: 'Product AppSec',
    graphNodeId: 'tg:user:maya.lin'
  },
  {
    accountId: 'acc-sec-tariq',
    displayName: 'Tariq Hassan',
    role: 'SECURITY_LEAD',
    teamName: 'Supply-Chain Security',
    graphNodeId: 'tg:user:tariq.hassan'
  },
  {
    accountId: 'acc-eng-devon',
    displayName: 'Devon Brooks',
    role: 'ENG_LEAD',
    teamName: 'Core Payments Squad',
    graphNodeId: 'tg:user:devon.brooks'
  },
  {
    accountId: 'acc-eng-claire',
    displayName: 'Claire Novak',
    role: 'ENG_LEAD',
    teamName: 'Identity Platform Squad',
    graphNodeId: 'tg:user:claire.novak'
  },
  {
    accountId: 'acc-eng-kenji',
    displayName: 'Kenji Sato',
    role: 'ENG_LEAD',
    teamName: 'Data Platform Squad',
    graphNodeId: 'tg:user:kenji.sato'
  }
];

const INITIAL_SNAPSHOTS: SbomServiceSnapshot[] = [
  {
    serviceId: 'payments-checkout-api',
    serviceName: 'payments-checkout-api',
    serviceVersion: '4.18.0',
    serviceGraphNodeId: 'tg:service:payments-checkout-api',
    jiraIssueKey: 'PAY-142',
    projectKey: 'PAY',
    repositoryUrl: 'https://bitbucket.org/acme-fin/payments-checkout-api',
    lockfileSource: 'package-lock.json + cyclonedx-1.5.json',
    proprietaryService: true,
    evaluatedAt: DEFAULT_EVAL_TIME,
    author: {
      accountId: 'acc-author-alex',
      displayName: 'Alex Rivera',
      graphNodeId: 'tg:user:alex.rivera'
    },
    confluenceAdrId: 'CONF-ADR-882',
    packages: [
      {
        id: 'pkg:oauth-bridge',
        name: 'oauth-bridge',
        version: '3.2.1',
        purl: 'pkg:npm/oauth-bridge@3.2.1',
        ecosystem: 'npm',
        direct: true,
        spdxLicense: 'Apache-2.0',
        provenanceStatus: 'VERIFIED',
        signedAttestationRef: 'sigstore:rekor:91840211',
        vulnerabilities: []
      },
      {
        id: 'pkg:invoice-kit',
        name: 'invoice-kit',
        version: '1.9.4',
        purl: 'pkg:npm/invoice-kit@1.9.4',
        ecosystem: 'npm',
        direct: true,
        spdxLicense: 'MIT',
        provenanceStatus: 'VERIFIED',
        signedAttestationRef: 'sigstore:rekor:91840219',
        vulnerabilities: []
      },
      {
        id: 'pkg:telemetry-sdk',
        name: 'telemetry-sdk',
        version: '2.6.0',
        purl: 'pkg:npm/telemetry-sdk@2.6.0',
        ecosystem: 'npm',
        direct: true,
        spdxLicense: 'Apache-2.0',
        provenanceStatus: 'VERIFIED',
        signedAttestationRef: 'sigstore:rekor:91840225',
        vulnerabilities: []
      },
      {
        id: 'pkg:jose-jwt-utils',
        name: 'jose-jwt-utils',
        version: '2.1.4',
        purl: 'pkg:npm/jose-jwt-utils@2.1.4',
        ecosystem: 'npm',
        direct: false,
        spdxLicense: 'MIT',
        provenanceStatus: 'VERIFIED',
        signedAttestationRef: 'sigstore:rekor:91840233',
        vulnerabilities: [
          {
            cveId: 'CVE-2026-21891',
            cvssScore: 9.1,
            epssScore: 0.87,
            kev: true,
            reachableCallGraph: true,
            entrySymbol: 'verifyJwsHeader() -> parseCritHeader()',
            fixedVersion: '2.2.0',
            summary: 'JWS signature bypass via malformed critical header enables forged payment settlement tokens.'
          }
        ],
        remediationHint: {
          actionLabel: 'Upgrade to 2.2.0',
          targetPackage: 'jose-jwt-utils',
          targetVersion: '2.2.0',
          targetLicense: 'MIT'
        }
      },
      {
        id: 'pkg:pdf-renderer-core',
        name: 'pdf-renderer-core',
        version: '3.4.0',
        purl: 'pkg:npm/pdf-renderer-core@3.4.0',
        ecosystem: 'npm',
        direct: false,
        spdxLicense: 'AGPL-3.0-only',
        provenanceStatus: 'VERIFIED',
        signedAttestationRef: 'sigstore:rekor:91840240',
        vulnerabilities: [],
        remediationHint: {
          actionLabel: 'Swap to pdf-lib-canvas (Apache-2.0)',
          targetPackage: 'pdf-lib-canvas',
          targetVersion: '2.4.1',
          targetLicense: 'Apache-2.0'
        }
      },
      {
        id: 'pkg:lodash-es-fast',
        name: 'lodash-es-fast',
        version: '1.0.2',
        purl: 'pkg:npm/lodash-es-fast@1.0.2',
        ecosystem: 'npm',
        direct: false,
        spdxLicense: 'MIT',
        provenanceStatus: 'TYPOSQUAT_SUSPECT',
        typosquatTarget: 'lodash-es',
        maintainerChangedDaysAgo: 2,
        vulnerabilities: [],
        remediationHint: {
          actionLabel: 'Pin verified lodash-es@4.17.21',
          targetPackage: 'lodash-es',
          targetVersion: '4.17.21',
          targetLicense: 'MIT'
        }
      },
      {
        id: 'pkg:pino-http-core',
        name: 'pino-http-core',
        version: '8.3.0',
        purl: 'pkg:npm/pino-http-core@8.3.0',
        ecosystem: 'npm',
        direct: false,
        spdxLicense: 'MIT',
        provenanceStatus: 'VERIFIED',
        signedAttestationRef: 'sigstore:rekor:91840255',
        vulnerabilities: []
      }
    ],
    edges: [
      { from: 'payments-checkout-api', to: 'pkg:oauth-bridge' },
      { from: 'payments-checkout-api', to: 'pkg:invoice-kit' },
      { from: 'payments-checkout-api', to: 'pkg:telemetry-sdk' },
      { from: 'pkg:oauth-bridge', to: 'pkg:jose-jwt-utils' },
      { from: 'pkg:invoice-kit', to: 'pkg:pdf-renderer-core' },
      { from: 'pkg:invoice-kit', to: 'pkg:lodash-es-fast' },
      { from: 'pkg:telemetry-sdk', to: 'pkg:pino-http-core' }
    ],
    squadImpacts: [
      {
        squadId: 'squad-core-payments',
        squadName: 'Core Payments Squad',
        graphNodeId: 'tg:team:core-payments',
        leadName: 'Devon Brooks',
        leadGraphNodeId: 'tg:user:devon.brooks',
        serviceId: 'svc-card-settlement',
        serviceName: 'card-settlement-worker',
        serviceGraphNodeId: 'tg:service:card-settlement-worker',
        tier: 'Tier-0',
        jiraIssueKeys: ['PAY-142', 'PAY-149'],
        confluenceRunbookId: 'CONF-RB-204',
        exposedPackageIds: ['pkg:jose-jwt-utils', 'pkg:lodash-es-fast']
      },
      {
        squadId: 'squad-billing-ledger',
        squadName: 'Billing Ledger Squad',
        graphNodeId: 'tg:team:billing-ledger',
        leadName: 'Priya Nair',
        leadGraphNodeId: 'tg:user:priya.nair',
        serviceId: 'svc-receipt-exporter',
        serviceName: 'receipt-exporter-svc',
        serviceGraphNodeId: 'tg:service:receipt-exporter-svc',
        tier: 'Tier-1',
        jiraIssueKeys: ['BILL-88'],
        confluenceRunbookId: 'CONF-RB-319',
        exposedPackageIds: ['pkg:pdf-renderer-core', 'pkg:jose-jwt-utils']
      },
      {
        squadId: 'squad-merchant-risk',
        squadName: 'Merchant Risk Squad',
        graphNodeId: 'tg:team:merchant-risk',
        leadName: 'Marcus Vance',
        leadGraphNodeId: 'tg:user:marcus.vance',
        serviceId: 'svc-payout-guard',
        serviceName: 'payout-guard-api',
        serviceGraphNodeId: 'tg:service:payout-guard-api',
        tier: 'Tier-0',
        jiraIssueKeys: ['RISK-512'],
        confluenceRunbookId: 'CONF-RB-411',
        exposedPackageIds: ['pkg:jose-jwt-utils']
      }
    ],
    waivers: []
  },
  {
    serviceId: 'identity-session-gateway',
    serviceName: 'identity-session-gateway',
    serviceVersion: '2.9.1',
    serviceGraphNodeId: 'tg:service:identity-session-gateway',
    jiraIssueKey: 'AUTH-209',
    projectKey: 'AUTH',
    repositoryUrl: 'https://bitbucket.org/acme-fin/identity-session-gateway',
    lockfileSource: 'pnpm-lock.yaml + cyclonedx-1.5.json',
    proprietaryService: true,
    evaluatedAt: DEFAULT_EVAL_TIME,
    author: {
      accountId: 'acc-author-sam',
      displayName: 'Sam Patel',
      graphNodeId: 'tg:user:sam.patel'
    },
    confluenceAdrId: 'CONF-ADR-614',
    packages: [
      {
        id: 'pkg:saml-federation-kit',
        name: 'saml-federation-kit',
        version: '4.0.3',
        purl: 'pkg:npm/saml-federation-kit@4.0.3',
        ecosystem: 'npm',
        direct: true,
        spdxLicense: 'Apache-2.0',
        provenanceStatus: 'VERIFIED',
        signedAttestationRef: 'sigstore:rekor:91811011',
        vulnerabilities: []
      },
      {
        id: 'pkg:redis-session-pool',
        name: 'redis-session-pool',
        version: '5.1.0',
        purl: 'pkg:npm/redis-session-pool@5.1.0',
        ecosystem: 'npm',
        direct: true,
        spdxLicense: 'MIT',
        provenanceStatus: 'VERIFIED',
        signedAttestationRef: 'sigstore:rekor:91811015',
        vulnerabilities: []
      },
      {
        id: 'pkg:xml-dsig-parser',
        name: 'xml-dsig-parser',
        version: '1.8.2',
        purl: 'pkg:npm/xml-dsig-parser@1.8.2',
        ecosystem: 'npm',
        direct: false,
        spdxLicense: 'MIT',
        provenanceStatus: 'VERIFIED',
        signedAttestationRef: 'sigstore:rekor:91811022',
        vulnerabilities: [
          {
            cveId: 'CVE-2026-19402',
            cvssScore: 8.2,
            epssScore: 0.64,
            kev: false,
            reachableCallGraph: true,
            entrySymbol: 'validateAssertion() -> parseXPathRef()',
            fixedVersion: '1.9.0',
            summary: 'XML signature wrapping via duplicate Reference node bypasses SAML assertion subject binding.'
          }
        ],
        remediationHint: {
          actionLabel: 'Upgrade to 1.9.0',
          targetPackage: 'xml-dsig-parser',
          targetVersion: '1.9.0',
          targetLicense: 'MIT'
        }
      },
      {
        id: 'pkg:ioredis-wire',
        name: 'ioredis-wire',
        version: '3.4.2',
        purl: 'pkg:npm/ioredis-wire@3.4.2',
        ecosystem: 'npm',
        direct: false,
        spdxLicense: 'ISC',
        provenanceStatus: 'VERIFIED',
        signedAttestationRef: 'sigstore:rekor:91811030',
        vulnerabilities: []
      }
    ],
    edges: [
      { from: 'identity-session-gateway', to: 'pkg:saml-federation-kit' },
      { from: 'identity-session-gateway', to: 'pkg:redis-session-pool' },
      { from: 'pkg:saml-federation-kit', to: 'pkg:xml-dsig-parser' },
      { from: 'pkg:redis-session-pool', to: 'pkg:ioredis-wire' }
    ],
    squadImpacts: [
      {
        squadId: 'squad-identity-platform',
        squadName: 'Identity Platform Squad',
        graphNodeId: 'tg:team:identity-platform',
        leadName: 'Claire Novak',
        leadGraphNodeId: 'tg:user:claire.novak',
        serviceId: 'svc-sso-broker',
        serviceName: 'enterprise-sso-broker',
        serviceGraphNodeId: 'tg:service:enterprise-sso-broker',
        tier: 'Tier-0',
        jiraIssueKeys: ['AUTH-209', 'AUTH-214'],
        confluenceRunbookId: 'CONF-RB-102',
        exposedPackageIds: ['pkg:xml-dsig-parser']
      },
      {
        squadId: 'squad-partner-api',
        squadName: 'Partner API Squad',
        graphNodeId: 'tg:team:partner-api',
        leadName: 'Elena Cruz',
        leadGraphNodeId: 'tg:user:elena.cruz',
        serviceId: 'svc-token-exchange',
        serviceName: 'b2b-token-exchange',
        serviceGraphNodeId: 'tg:service:b2b-token-exchange',
        tier: 'Tier-1',
        jiraIssueKeys: ['PART-77'],
        confluenceRunbookId: 'CONF-RB-118',
        exposedPackageIds: ['pkg:xml-dsig-parser']
      }
    ],
    waivers: [
      {
        waiverId: 'WVR-AUTH-001',
        serviceId: 'identity-session-gateway',
        cveId: 'CVE-2026-19402',
        packageId: 'pkg:xml-dsig-parser',
        packageName: 'xml-dsig-parser',
        durationDays: 14,
        issuedAt: '2026-11-18T09:00:00Z',
        expiresAt: '2026-12-02T09:00:00Z',
        compensatingControl: 'Strict XSD pre-filter rejecting duplicate Assertion elements at edge WAF.',
        securitySignature: {
          accountId: 'acc-sec-maya',
          displayName: 'Maya Lin',
          role: 'SECURITY_LEAD',
          graphNodeId: 'tg:user:maya.lin',
          signedAt: '2026-11-18T09:00:00Z'
        },
        engSignature: null,
        status: 'EXPIRED'
      }
    ]
  },
  {
    serviceId: 'analytics-ingest-worker',
    serviceName: 'analytics-ingest-worker',
    serviceVersion: '5.2.0',
    serviceGraphNodeId: 'tg:service:analytics-ingest-worker',
    jiraIssueKey: 'DATA-315',
    projectKey: 'DATA',
    repositoryUrl: 'https://bitbucket.org/acme-fin/analytics-ingest-worker',
    lockfileSource: 'package-lock.json + cyclonedx-1.5.json',
    proprietaryService: true,
    evaluatedAt: DEFAULT_EVAL_TIME,
    author: {
      accountId: 'acc-author-nina',
      displayName: 'Nina Kowalski',
      graphNodeId: 'tg:user:nina.kowalski'
    },
    confluenceAdrId: 'CONF-ADR-705',
    packages: [
      {
        id: 'pkg:arrow-batch-io',
        name: 'arrow-batch-io',
        version: '6.1.0',
        purl: 'pkg:npm/arrow-batch-io@6.1.0',
        ecosystem: 'npm',
        direct: true,
        spdxLicense: 'Apache-2.0',
        provenanceStatus: 'VERIFIED',
        signedAttestationRef: 'sigstore:rekor:91822101',
        vulnerabilities: []
      },
      {
        id: 'pkg:parquet-zstd-wasm',
        name: 'parquet-zstd-wasm',
        version: '0.9.8',
        purl: 'pkg:npm/parquet-zstd-wasm@0.9.8',
        ecosystem: 'npm',
        direct: false,
        spdxLicense: 'BSD-3-Clause',
        provenanceStatus: 'VERIFIED',
        signedAttestationRef: 'sigstore:rekor:91822109',
        vulnerabilities: [
          {
            cveId: 'CVE-2026-17740',
            cvssScore: 7.4,
            epssScore: 0.19,
            kev: false,
            reachableCallGraph: true,
            entrySymbol: 'decodePageFrame() -> inflateDict()',
            fixedVersion: '0.9.9',
            summary: 'Out-of-bounds read on crafted dictionary frame when ingesting untrusted Parquet payloads.'
          }
        ],
        remediationHint: {
          actionLabel: 'Upgrade to 0.9.9',
          targetPackage: 'parquet-zstd-wasm',
          targetVersion: '0.9.9',
          targetLicense: 'BSD-3-Clause'
        }
      }
    ],
    edges: [
      { from: 'analytics-ingest-worker', to: 'pkg:arrow-batch-io' },
      { from: 'pkg:arrow-batch-io', to: 'pkg:parquet-zstd-wasm' }
    ],
    squadImpacts: [
      {
        squadId: 'squad-data-platform',
        squadName: 'Data Platform Squad',
        graphNodeId: 'tg:team:data-platform',
        leadName: 'Kenji Sato',
        leadGraphNodeId: 'tg:user:kenji.sato',
        serviceId: 'svc-lakehouse-compactor',
        serviceName: 'lakehouse-compactor',
        serviceGraphNodeId: 'tg:service:lakehouse-compactor',
        tier: 'Tier-2',
        jiraIssueKeys: ['DATA-315'],
        confluenceRunbookId: 'CONF-RB-501',
        exposedPackageIds: ['pkg:parquet-zstd-wasm']
      }
    ],
    waivers: [
      {
        waiverId: 'WVR-DATA-019',
        serviceId: 'analytics-ingest-worker',
        cveId: 'CVE-2026-17740',
        packageId: 'pkg:parquet-zstd-wasm',
        packageName: 'parquet-zstd-wasm',
        durationDays: 10,
        issuedAt: '2026-12-01T10:00:00Z',
        expiresAt: '2026-12-11T10:00:00Z',
        compensatingControl: 'Worker isolated in internal VPC; accepts only signed first-party Kafka streams until 0.9.9 rollout.',
        securitySignature: {
          accountId: 'acc-sec-maya',
          displayName: 'Maya Lin',
          role: 'SECURITY_LEAD',
          graphNodeId: 'tg:user:maya.lin',
          signedAt: '2026-12-01T10:00:00Z'
        },
        engSignature: {
          accountId: 'acc-eng-kenji',
          displayName: 'Kenji Sato',
          role: 'ENG_LEAD',
          graphNodeId: 'tg:user:kenji.sato',
          signedAt: '2026-12-01T10:05:00Z'
        },
        status: 'ACTIVE'
      }
    ]
  },
  {
    serviceId: 'notification-dispatch-svc',
    serviceName: 'notification-dispatch-svc',
    serviceVersion: '3.11.4',
    serviceGraphNodeId: 'tg:service:notification-dispatch-svc',
    jiraIssueKey: 'CORE-401',
    projectKey: 'CORE',
    repositoryUrl: 'https://bitbucket.org/acme-fin/notification-dispatch-svc',
    lockfileSource: 'package-lock.json + cyclonedx-1.5.json',
    proprietaryService: true,
    evaluatedAt: DEFAULT_EVAL_TIME,
    author: {
      accountId: 'acc-author-liam',
      displayName: 'Liam Chen',
      graphNodeId: 'tg:user:liam.chen'
    },
    confluenceAdrId: 'CONF-ADR-409',
    packages: [
      {
        id: 'pkg:smtp-pool-client',
        name: 'smtp-pool-client',
        version: '4.4.0',
        purl: 'pkg:npm/smtp-pool-client@4.4.0',
        ecosystem: 'npm',
        direct: true,
        spdxLicense: 'MIT',
        provenanceStatus: 'VERIFIED',
        signedAttestationRef: 'sigstore:rekor:91830011',
        vulnerabilities: []
      },
      {
        id: 'pkg:handlebars-safe',
        name: 'handlebars-safe',
        version: '5.0.2',
        purl: 'pkg:npm/handlebars-safe@5.0.2',
        ecosystem: 'npm',
        direct: true,
        spdxLicense: 'Apache-2.0',
        provenanceStatus: 'VERIFIED',
        signedAttestationRef: 'sigstore:rekor:91830018',
        vulnerabilities: []
      },
      {
        id: 'pkg:tls-cert-pin',
        name: 'tls-cert-pin',
        version: '2.1.0',
        purl: 'pkg:npm/tls-cert-pin@2.1.0',
        ecosystem: 'npm',
        direct: false,
        spdxLicense: 'ISC',
        provenanceStatus: 'VERIFIED',
        signedAttestationRef: 'sigstore:rekor:91830025',
        vulnerabilities: []
      }
    ],
    edges: [
      { from: 'notification-dispatch-svc', to: 'pkg:smtp-pool-client' },
      { from: 'notification-dispatch-svc', to: 'pkg:handlebars-safe' },
      { from: 'pkg:smtp-pool-client', to: 'pkg:tls-cert-pin' }
    ],
    squadImpacts: [
      {
        squadId: 'squad-core-comms',
        squadName: 'Core Messaging Squad',
        graphNodeId: 'tg:team:core-messaging',
        leadName: 'Hannah Park',
        leadGraphNodeId: 'tg:user:hannah.park',
        serviceId: 'svc-webhook-relay',
        serviceName: 'webhook-relay-edge',
        serviceGraphNodeId: 'tg:service:webhook-relay-edge',
        tier: 'Tier-1',
        jiraIssueKeys: ['CORE-401'],
        confluenceRunbookId: 'CONF-RB-609',
        exposedPackageIds: []
      }
    ],
    waivers: []
  }
];

export function cloneSnapshots(): SbomServiceSnapshot[] {
  return JSON.parse(JSON.stringify(INITIAL_SNAPSHOTS)) as SbomServiceSnapshot[];
}

export function findSnapshotByKeyOrId(
  snapshots: SbomServiceSnapshot[],
  keyOrId?: string | null
): SbomServiceSnapshot {
  if (!keyOrId) return snapshots[0];
  const normalized = keyOrId.trim().toLowerCase();
  const matched = snapshots.find(
    (s) =>
      s.serviceId.toLowerCase() === normalized ||
      s.serviceName.toLowerCase() === normalized ||
      s.jiraIssueKey.toLowerCase() === normalized ||
      s.projectKey.toLowerCase() === normalized
  );
  return matched ?? snapshots[0];
}
