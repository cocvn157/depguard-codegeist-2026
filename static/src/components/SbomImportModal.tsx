import React, { useState } from 'react';
import { FileCode2, Upload, X } from 'lucide-react';

interface SbomImportModalProps {
  open: boolean;
  onClose: () => void;
  onImport: (rawJson: string) => { ok: boolean; error?: string };
}

const SAMPLE_CYCLONEDX = JSON.stringify(
  {
    bomFormat: 'CycloneDX',
    specVersion: '1.5',
    metadata: {
      timestamp: '2026-12-04T09:00:00Z',
      component: { name: 'ledger-settlement-edge', version: '1.4.0' }
    },
    components: [
      {
        'bom-ref': 'pkg:http-router',
        name: 'http-router',
        version: '2.1.0',
        purl: 'pkg:npm/http-router@2.1.0',
        licenses: [{ license: { id: 'MIT' } }]
      },
      {
        'bom-ref': 'pkg:fast-crypto-asn1',
        name: 'fast-crypto-asn1',
        version: '0.7.3',
        purl: 'pkg:npm/fast-crypto-asn1@0.7.3',
        licenses: [{ license: { id: 'GPL-3.0-only' } }]
      },
      {
        'bom-ref': 'pkg:express-fast',
        name: 'express-fast',
        version: '1.0.1',
        purl: 'pkg:npm/express-fast@1.0.1',
        licenses: [{ license: { id: 'MIT' } }]
      }
    ],
    dependencies: [
      { ref: 'ledger-settlement-edge', dependsOn: ['pkg:http-router'] },
      { ref: 'pkg:http-router', dependsOn: ['pkg:fast-crypto-asn1', 'pkg:express-fast'] }
    ],
    vulnerabilities: [
      {
        id: 'CVE-2026-30411',
        ratings: [{ score: 8.8 }],
        description: 'ASN.1 DER integer parsing bypass allows forged client certs.',
        affects: [{ ref: 'pkg:fast-crypto-asn1' }],
        properties: [
          { name: 'depguard:kev', value: 'true' },
          { name: 'depguard:epss', value: '0.79' },
          { name: 'depguard:reachable', value: 'true' },
          { name: 'depguard:entrySymbol', value: 'verifyDerCert() -> decodeInt()' }
        ]
      }
    ]
  },
  null,
  2
);

export const SbomImportModal: React.FC<SbomImportModalProps> = ({ open, onClose, onImport }) => {
  const [rawJson, setRawJson] = useState(SAMPLE_CYCLONEDX);
  const [error, setError] = useState<string | null>(null);

  if (!open) return null;

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const res = onImport(rawJson);
    if (!res.ok) {
      setError(res.error ?? 'Failed to parse SBOM JSON.');
      return;
    }
    setError(null);
    onClose();
  };

  return (
    <div className="modal-backdrop" role="dialog" aria-modal="true" aria-label="Import CycloneDX SBOM or package-lock.json">
      <form className="modal-sheet" onSubmit={handleSubmit}>
        <div className="drawer-header">
          <div className="drawer-title-group">
            <FileCode2 size={18} strokeWidth={1.5} className="cobalt-icon" />
            <div>
              <h2 className="drawer-title">Evaluate custom CycloneDX SBOM or lockfile</h2>
              <p className="drawer-sub">
                Paste CycloneDX 1.5 JSON or package-lock.json to run all 6 policy gates locally
              </p>
            </div>
          </div>
          <button type="button" className="icon-btn" aria-label="Close SBOM import dialog" onClick={onClose}>
            <X size={18} strokeWidth={1.5} />
          </button>
        </div>

        <div className="drawer-body">
          <textarea
            className="code-textarea"
            rows={13}
            value={rawJson}
            onChange={(e) => setRawJson(e.target.value)}
            aria-label="CycloneDX SBOM JSON"
          />
          {error && <div className="form-alert-error">{error}</div>}
          <div className="modal-actions">
            <button type="button" className="btn-secondary" onClick={() => setRawJson(SAMPLE_CYCLONEDX)}>
              Load sample CycloneDX
            </button>
            <button type="submit" className="btn-primary">
              <Upload size={16} strokeWidth={1.5} />
              Evaluate SBOM
            </button>
          </div>
        </div>
      </form>
    </div>
  );
};
