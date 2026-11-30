import React, { useState } from "react";
import { CheckCircle2, Plus, Trash2, XCircle } from "lucide-react";
import type { MatchItem, MatchResult } from "../../types/crypto";
import { api, errorMessage } from "../../lib/api";
import { FILTERS, baseName } from "../../lib/files";
import { groupLetter } from "../../lib/toolbox";
import { Alert, Badge, Button, CopyButton, IconButton, PasswordInput, Spinner, useToast } from "../../components/ui";
import { FileOrPaste, ResultPane } from "../../components/FileInput";

interface Slot {
  key: number;
  path: string | null;
  text: string;
  password: string;
}

const MAX_SLOTS = 6;
let slotSeq = 0;
const emptySlot = (): Slot => ({ key: ++slotSeq, path: null, text: "", password: "" });
const filled = (s: Slot) => !!s.path || !!s.text.trim();

const MatchRow: React.FC<{ item: MatchItem }> = ({ item }) => (
  <li className="rounded-control border border-line bg-surface p-3" data-testid="match-item">
    <div className="flex items-center gap-2 min-w-0">
      {item.group ? <Badge tone="brand">Key {groupLetter(item.group)}</Badge> : <Badge tone="danger">Not read</Badge>}
      <span className="font-semibold text-[13px] text-ink truncate" title={item.name}>{item.name}</span>
    </div>
    {item.error ? (
      <p className="text-[12.5px] text-danger mt-1.5">{item.error}</p>
    ) : (
      <div className="mt-1.5 space-y-1 text-[12.5px] text-muted">
        <p>
          {item.algorithm} {item.curve || (item.key_size ? `${item.key_size}-bit` : "")}, from {item.source}
          {item.subject ? ` (${item.subject})` : ""}
        </p>
        <div className="flex items-start gap-1">
          <span className="font-mono text-[11px] break-all flex-1">{item.spki_sha256}</span>
          <CopyButton value={item.spki_sha256 ?? ""} label="Copy public key SHA-256" />
        </div>
      </div>
    )}
  </li>
);

export const MatchTool: React.FC = () => {
  const toast = useToast();
  const [slots, setSlots] = useState<Slot[]>(() => [emptySlot(), emptySlot()]);
  const [result, setResult] = useState<MatchResult | null>(null);
  const [busy, setBusy] = useState(false);
  // Any change to the inputs makes the shown verdict stale, so it goes.
  const update = (key: number, patch: Partial<Slot>) => {
    setResult(null);
    setSlots((all) => all.map((s) => (s.key === key ? { ...s, ...patch } : s)));
  };
  const compare = async () => {
    setBusy(true);
    try {
      setResult(
        await api.matchKeys(
          slots.filter(filled).map((s, i) => ({
            name: s.path ? baseName(s.path) : `Pasted text ${i + 1}`,
            data: s.path ? { path: s.path } : { text: s.text },
            password: s.password || null,
          }))
        )
      );
    } catch (err) {
      setResult(null);
      toast.error(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };
  return (
    <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
      <div className="lg:col-span-5 space-y-4">
        {slots.map((s, i) => (
          <div key={s.key} className="space-y-2">
            <FileOrPaste
              label={`Item ${i + 1}`}
              path={s.path}
              setPath={(path) => update(s.key, { path })}
              text={s.text}
              setText={(text) => update(s.key, { text })}
              placeholder="Private key, public key, certificate or CSR (PEM, base64, JWK, OpenSSH)"
              filters={[FILTERS.keys, FILTERS.certificates, FILTERS.csr]}
              rows={3}
              testId={`match-input-${i}`}
            />
            <div className="flex items-center gap-2">
              <div className="flex-1">
                <PasswordInput
                  aria-label={`Password for item ${i + 1}`}
                  placeholder="Password, if this key is encrypted"
                  value={s.password}
                  onChange={(password) => update(s.key, { password })}
                  data-testid={`match-password-${i}`}
                />
              </div>
              {slots.length > 2 && (
                <IconButton
                  icon={Trash2}
                  label={`Remove item ${i + 1}`}
                  tone="danger"
                  onClick={() => {
                    setResult(null);
                    setSlots((all) => all.filter((x) => x.key !== s.key));
                  }}
                  data-testid={`match-remove-${i}`}
                />
              )}
            </div>
          </div>
        ))}
        <div className="flex gap-2">
          <Button icon={Plus} onClick={() => setSlots((all) => [...all, emptySlot()])} disabled={slots.length >= MAX_SLOTS} data-testid="match-add">
            Add item
          </Button>
          <Button variant="primary" className="flex-1" onClick={compare} disabled={busy || slots.filter(filled).length < 2} data-testid="match-run">
            {busy && <Spinner />} Compare public keys
          </Button>
        </div>
      </div>
      <ResultPane empty="Give two or more of a private key, certificate, CSR or public key. Their public keys are compared; private key material is not shown.">
        {result && (
          <div className="space-y-3">
            <Alert tone={result.all_match ? "success" : "danger"} testId="match-verdict">
              {result.message}
            </Alert>
            <ul className="space-y-2">
              {result.items.map((item, i) => (
                <MatchRow key={i} item={item} />
              ))}
            </ul>
            {result.items.length > 2 && result.pairs.length > 0 && (
              <ul className="text-[12.5px] space-y-1" data-testid="match-pairs">
                {result.pairs.map((p) => (
                  <li key={`${p.a}-${p.b}`} className="flex items-center gap-2">
                    {p.matches ? <CheckCircle2 className="w-4 h-4 text-success shrink-0" aria-hidden /> : <XCircle className="w-4 h-4 text-danger shrink-0" aria-hidden />}
                    <span>
                      {result.items[p.a].name} and {result.items[p.b].name}: {p.matches ? "same key" : "different keys"}
                    </span>
                  </li>
                ))}
              </ul>
            )}
          </div>
        )}
      </ResultPane>
    </div>
  );
};
