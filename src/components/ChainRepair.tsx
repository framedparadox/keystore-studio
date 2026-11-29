import React, { useState } from "react";
import { Download, Link2, Save } from "lucide-react";
import type { CertificateInfo, ChainRepair } from "../types/crypto";
import { api, errorMessage } from "../lib/api";
import { safeFileStem } from "../lib/files";
import { claimsSelfSigned, cnOf } from "../lib/keystore";
import { issuerAddresses } from "../lib/inspect";
import { Alert, Badge, Button, Checkbox, Spinner } from "./ui";
import { useSaveText } from "./EntryDialogs";

const TONE = { added: "success", rejected: "warning", blocked: "warning", failed: "danger" } as const;

export const ChainRepairResult: React.FC<{ result: ChainRepair; onSave: () => void }> = ({ result, onSave }) => (
  <div className="space-y-3" data-testid="aia-result">
    {result.complete && result.problems.length === 0 ? (
      <Alert tone="success" title={result.downloaded.length ? "Chain repaired" : "Nothing is missing"}>
        The chain leads to a root this computer trusts{result.anchor ? ` (${cnOf(result.anchor)})` : ""}.
        {result.downloaded.length === 0 ? " Nothing had to be downloaded." : ""}
      </Alert>
    ) : (
      <Alert tone="warning" title={result.complete ? "Complete, but not valid on this computer" : "The chain is still incomplete"}>
        <ul className="list-disc pl-4">
          {result.problems.map((p) => (
            <li key={p}>{p}</li>
          ))}
        </ul>
      </Alert>
    )}
    {result.fetches.length > 0 && (
      <ul className="space-y-1.5">
        {result.fetches.map((f) => (
          <li key={f.url} className="flex items-start gap-2 text-[12px]">
            <Badge tone={TONE[f.status]} className="shrink-0">{f.status}</Badge>
            <span className="min-w-0">
              <span className="text-ink-2">{f.detail}</span>
              <span className="block font-mono text-[11px] text-faint break-all">{f.url}</span>
            </span>
          </li>
        ))}
      </ul>
    )}
    <ol className="rounded-control border border-line divide-y divide-line text-[12.5px]" aria-label="Repaired chain">
      {result.chain.map((c) => (
        <li key={c.sha256_fingerprint} className="flex items-center gap-2 px-3 py-1.5">
          <span className="truncate text-ink" title={c.subject}>{cnOf(c.subject)}</span>
          <span className="text-faint">until {c.valid_to}</span>
          {result.downloaded.includes(c.sha256_fingerprint) && <Badge tone="brand">Downloaded</Badge>}
        </li>
      ))}
    </ol>
    {result.chain.length > 1 && (
      <Button size="sm" icon={Save} onClick={onSave} data-testid="aia-save">
        Save chain
      </Button>
    )}
  </div>
);

/**
 * Offers to download missing intermediates for a chain (leaf first). Opt-in in two steps: opening
 * the panel shows the addresses, and only Fetch goes online.
 */
export const ChainRepairPanel: React.FC<{ certs: CertificateInfo[] }> = ({ certs }) => {
  const saveText = useSaveText();
  const [open, setOpen] = useState(false);
  const [allowPrivate, setAllowPrivate] = useState(false);
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<ChainRepair | null>(null);
  const [error, setError] = useState<string | null>(null);
  const leaf = certs[0];
  const addresses = issuerAddresses(certs);
  if (!leaf || claimsSelfSigned(leaf) || !addresses.length) return null;
  if (!open) {
    return (
      <Button icon={Link2} onClick={() => setOpen(true)} data-testid="aia-open">
        Check for missing intermediates…
      </Button>
    );
  }
  const run = async () => {
    setBusy(true);
    setError(null);
    setResult(null);
    try {
      setResult(await api.aiaRepair(leaf.pem, certs.slice(1).map((c) => c.pem).join(""), allowPrivate));
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };
  return (
    <div className="rounded-card border border-line p-4 space-y-3" data-testid="aia-panel">
      <div className="text-[13px] font-semibold text-ink">Missing intermediates</div>
      <p className="text-[12.5px] text-muted">
        If a certificate in the chain is missing, Fetch downloads it from these addresses, written in the certificates, and from those of the certificates it downloads. The
        server behind them learns that your computer asked.
      </p>
      <ul className="font-mono text-[11px] text-faint break-all">
        {addresses.map((u) => (
          <li key={u}>{u}</li>
        ))}
      </ul>
      <Checkbox checked={allowPrivate} onChange={setAllowPrivate} label="Allow private network addresses (an internal CA)" hint="Off, addresses on this computer or a private network are refused." testId="aia-private" />
      <Button variant="primary" icon={Download} onClick={() => void run()} disabled={busy} data-testid="aia-fetch">
        {busy && <Spinner />} {busy ? "Fetching…" : "Fetch"}
      </Button>
      {error && <Alert tone="danger">{error}</Alert>}
      {result && <ChainRepairResult result={result} onSave={() => void saveText(`${safeFileStem(cnOf(leaf.subject))}-chain.pem`, result.chain.map((c) => c.pem).join(""), "Certificate chain")} />}
    </div>
  );
};
