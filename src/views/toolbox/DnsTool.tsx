import React, { useState } from "react";
import { Plus, Trash2 } from "lucide-react";
import type { CaaEntry, DnsRecord, TlsaInput } from "../../types/crypto";
import { api, errorMessage } from "../../lib/api";
import { FILTERS } from "../../lib/files";
import { shellWord } from "../../lib/inspect";
import { Alert, Button, Checkbox, CodeBlock, IconButton, Select, TextInput } from "../../components/ui";
import { FileOrPaste } from "../../components/FileInput";
import { TerminalHint } from "../../components/Terminal";

const Records: React.FC<{ records: DnsRecord[]; testId: string }> = ({ records, testId }) => (
  <div className="space-y-3" data-testid={testId}>
    {records.map((r, i) => (
      <div key={i} className="space-y-1">
        <p className="text-[12px] text-faint break-words">{r.note}</p>
        <CodeBlock value={r.zone} wrap maxHeight={120} />
        <details>
          <summary className="cursor-pointer text-[12px] font-medium text-brand">Generic form (RFC 3597)</summary>
          <div className="mt-1">
            <CodeBlock value={r.generic} wrap maxHeight={120} />
          </div>
        </details>
      </div>
    ))}
  </div>
);

const TlsaForm: React.FC = () => {
  const [path, setPathState] = useState<string | null>(null);
  const [text, setTextState] = useState("");
  const [input, setInput] = useState<TlsaInput>({ host: "", port: 443, protocol: "tcp", usage: 3, selector: 1, matching: 1 });
  const [records, setRecords] = useState<DnsRecord[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  // Any change makes the shown records stale, so they go.
  const reset = () => {
    setRecords(null);
    setError(null);
  };
  const set = (patch: Partial<TlsaInput>) => {
    reset();
    setInput((i) => ({ ...i, ...patch }));
  };
  const run = async () => {
    reset();
    try {
      setRecords(await api.dnsTlsa(path ? { path } : { text }, input));
    } catch (err) {
      setError(errorMessage(err));
    }
  };
  const name = `_${input.port}._${input.protocol}.${input.host.trim() || "www.example.com"}`;
  return (
    <section className="space-y-3">
      <h3 className="text-[14px] font-semibold text-ink">TLSA (DANE)</h3>
      <FileOrPaste label="Certificate" path={path} setPath={(p) => { reset(); setPathState(p); }} text={text} setText={(t) => { reset(); setTextState(t); }} placeholder="-----BEGIN CERTIFICATE-----" filters={[FILTERS.certificates]} rows={5} testId="dns-tlsa-input" />
      <div className="flex flex-wrap gap-3">
        <TextInput label="Host name" value={input.host} onChange={(e) => set({ host: e.target.value })} placeholder="www.example.com" className="min-w-[220px]" data-testid="dns-tlsa-host" />
        <TextInput label="Port" type="number" min={1} max={65535} value={input.port} onChange={(e) => set({ port: Number(e.target.value) })} className="!w-24" data-testid="dns-tlsa-port" />
        <Select label="Transport" value={input.protocol} onChange={(e) => set({ protocol: e.target.value as TlsaInput["protocol"] })} data-testid="dns-tlsa-protocol">
          <option value="tcp">tcp</option>
          <option value="udp">udp</option>
          <option value="sctp">sctp</option>
        </Select>
      </div>
      <Select label="Usage" value={input.usage} onChange={(e) => set({ usage: Number(e.target.value) })} data-testid="dns-tlsa-usage">
        <option value={3}>3 · DANE-EE: this server certificate, no CA check</option>
        <option value={2}>2 · DANE-TA: chains to this CA</option>
        <option value={1}>1 · PKIX-EE: this server certificate, also publicly valid</option>
        <option value={0}>0 · PKIX-TA: publicly valid and through this CA</option>
      </Select>
      <div className="flex flex-wrap gap-3">
        <Select label="Selector" value={input.selector} onChange={(e) => set({ selector: Number(e.target.value) })} data-testid="dns-tlsa-selector">
          <option value={1}>1 · Public key</option>
          <option value={0}>0 · Whole certificate</option>
        </Select>
        <Select label="Matching type" value={input.matching} onChange={(e) => set({ matching: Number(e.target.value) })} data-testid="dns-tlsa-matching">
          <option value={1}>1 · SHA-256</option>
          <option value={2}>2 · SHA-512</option>
          <option value={0}>0 · Full data</option>
        </Select>
      </div>
      <Button variant="primary" onClick={() => void run()} disabled={(!path && !text.trim()) || !input.host.trim()} data-testid="dns-tlsa-run">
        Make TLSA records
      </Button>
      {error && <Alert tone="danger">{error}</Alert>}
      {records && <Records records={records} testId="dns-tlsa-result" />}
      <TerminalHint command={`dig TLSA ${shellWord(name)} +dnssec +short`} label="Look it up" />
    </section>
  );
};

const CaaForm: React.FC = () => {
  const [domain, setDomain] = useState("");
  const [entries, setEntries] = useState<CaaEntry[]>([{ critical: false, tag: "issue", value: "" }]);
  const [records, setRecords] = useState<DnsRecord[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const change = (next: CaaEntry[]) => {
    setEntries(next);
    setRecords(null);
    setError(null);
  };
  const patch = (i: number, p: Partial<CaaEntry>) => change(entries.map((e, j) => (j === i ? { ...e, ...p } : e)));
  const run = async () => {
    setRecords(null);
    setError(null);
    try {
      setRecords(await api.dnsCaa(domain, entries));
    } catch (err) {
      setError(errorMessage(err));
    }
  };
  return (
    <section className="space-y-3">
      <h3 className="text-[14px] font-semibold text-ink">CAA</h3>
      <TextInput label="Domain" value={domain} onChange={(e) => { setDomain(e.target.value); setRecords(null); }} placeholder="example.com" data-testid="dns-caa-domain" />
      {entries.map((entry, i) => (
        <div key={i} className="rounded-control border border-line bg-surface-2 p-3 space-y-2">
          <div className="flex flex-wrap items-end gap-2">
            <Select label="Tag" value={entry.tag} onChange={(e) => patch(i, { tag: e.target.value as CaaEntry["tag"] })} data-testid={`dns-caa-tag-${i}`}>
              <option value="issue">issue</option>
              <option value="issuewild">issuewild</option>
              <option value="iodef">iodef</option>
            </Select>
            <div className="flex-1 min-w-[200px]">
              <TextInput label={entry.tag === "iodef" ? "Report address" : "CA domain (empty: no CA may issue)"} value={entry.value} onChange={(e) => patch(i, { value: e.target.value })} placeholder={entry.tag === "iodef" ? "mailto:security@example.com" : "ca.example.net"} data-testid={`dns-caa-value-${i}`} />
            </div>
            {entries.length > 1 && <IconButton icon={Trash2} label={`Remove record ${i + 1}`} onClick={() => change(entries.filter((_, j) => j !== i))} data-testid={`dns-caa-remove-${i}`} />}
          </div>
          <Checkbox checked={entry.critical} onChange={(v) => patch(i, { critical: v })} label="Critical" testId={`dns-caa-critical-${i}`} />
        </div>
      ))}
      <div className="flex gap-2">
        <Button variant="primary" onClick={() => void run()} disabled={!domain.trim()} data-testid="dns-caa-run">
          Make CAA records
        </Button>
        <Button icon={Plus} onClick={() => change([...entries, { critical: false, tag: "issue", value: "" }])} disabled={entries.length >= 50} data-testid="dns-caa-add">
          Add record
        </Button>
      </div>
      {error && <Alert tone="danger">{error}</Alert>}
      {records && <Records records={records} testId="dns-caa-result" />}
      <TerminalHint command={`dig CAA ${shellWord(domain.trim() || "example.com")} +short`} label="Look it up" />
    </section>
  );
};

export const DnsTool: React.FC = () => (
  <div className="grid grid-cols-1 lg:grid-cols-2 gap-8 select-text">
    <TlsaForm />
    <CaaForm />
  </div>
);
