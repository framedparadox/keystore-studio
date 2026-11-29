import React, { useState } from "react";
import { Download, ExternalLink, ScrollText, Search } from "lucide-react";
import { openUrl } from "@tauri-apps/plugin-opener";
import type { CtEntry, CtSearch } from "../../types/crypto";
import { api, errorMessage } from "../../lib/api";
import { safeFileStem } from "../../lib/files";
import { cnOf } from "../../lib/keystore";
import { ctCsv, shellWord } from "../../lib/inspect";
import { useStore } from "../../state/store";
import { Alert, Badge, Button, Checkbox, Column, DataTable, EmptyState, IconButton, Spinner, TextInput } from "../../components/ui";
import { TerminalHint } from "../../components/Terminal";
import { useSaveText } from "../../components/EntryDialogs";

/** Rows drawn at once; the CSV holds them all. */
const PAGE = 200;

const open = (url: string) => void openUrl(url).catch(() => window.open(url, "_blank", "noopener"));

export const CtPanel: React.FC = () => {
  const saveText = useSaveText();
  const { settings, updateSettings } = useStore();
  const [domain, setDomain] = useState("");
  const [expired, setExpired] = useState(false);
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<CtSearch | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [shown, setShown] = useState(PAGE);
  const allowed = settings.ctSearchAllowed;
  const typed = domain.trim() || "example.com";

  const search = async (e?: React.FormEvent) => {
    e?.preventDefault();
    if (!allowed || !domain.trim() || busy) return;
    setBusy(true);
    setError(null);
    setResult(null);
    setShown(PAGE);
    try {
      setResult(await api.ctSearch(domain.trim(), expired));
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };
  const columns: Column<CtEntry>[] = [
    {
      id: "names",
      header: "Names",
      sortValue: (e) => e.names[0] ?? e.common_name,
      cell: (e) => (
        <div className="max-w-[360px]">
          <div className="text-ink truncate" title={e.names.join("\n")}>{e.names[0] ?? e.common_name}</div>
          <div className="text-[11.5px] text-faint truncate" title={e.names.join("\n")}>
            {e.names.length > 1 ? e.names.slice(1).join(", ") : e.common_name}
          </div>
        </div>
      ),
    },
    { id: "issuer", header: "Issuer", sortValue: (e) => cnOf(e.issuer), hideBelow: "lg", cell: (e) => <span className="block max-w-[240px] truncate" title={e.issuer}>{cnOf(e.issuer)}</span> },
    { id: "from", header: "Valid from", sortValue: (e) => e.not_before, hideBelow: "md", cell: (e) => e.not_before.slice(0, 10) },
    {
      id: "until",
      header: "Valid until",
      sortValue: (e) => e.not_after,
      cell: (e) => (
        <span className="inline-flex items-center gap-2">
          {e.not_after.slice(0, 10)} {e.expired && <Badge tone="danger">Expired</Badge>}
        </span>
      ),
    },
    { id: "open", header: "", align: "right", cell: (e) => <IconButton icon={ExternalLink} label={`Open ${e.id} on crt.sh`} onClick={() => open(`https://crt.sh/?id=${e.id}`)} /> },
  ];
  return (
    <div className="space-y-4" data-testid="ct-panel">
      <Alert tone="warning" title="This sends the domain to a third party">
        Searches go to crt.sh, a public Certificate Transparency search run by Sectigo. It receives the domain you type and your IP address. Do not search names that must stay private.
      </Alert>
      <Checkbox checked={allowed} onChange={(v) => updateSettings({ ctSearchAllowed: v })} label="Allow searches at crt.sh" testId="ct-allow" />
      <form onSubmit={search} className="flex flex-wrap items-end gap-3">
        <TextInput label="Domain" value={domain} onChange={(e) => setDomain(e.target.value)} placeholder="example.com" className="min-w-[300px]" data-testid="ct-domain" />
        <Button variant="primary" type="submit" icon={Search} disabled={!allowed || !domain.trim() || busy} data-testid="ct-run">
          {busy && <Spinner />} {busy ? "Searching… (can take a minute)" : "Search crt.sh"}
        </Button>
        <Checkbox checked={expired} onChange={setExpired} label="Include expired certificates" testId="ct-expired" />
      </form>
      <TerminalHint command={`curl ${shellWord(`https://crt.sh/?q=${typed}&output=json`)}`} label="The same request with curl" />
      {error && <Alert tone="danger" title="Search failed">{error}</Alert>}
      {result && (
        <div className="space-y-3" data-testid="ct-result">
          <div className="flex flex-wrap items-center gap-3">
            <span className="text-[13px] text-muted" data-testid="ct-summary">
              {result.entries.length} certificate{result.entries.length === 1 ? "" : "s"} for {result.domain}, as reported by crt.sh {result.searched_at}
              {result.truncated ? " (the newest only; the list was cut)" : ""}.
            </span>
            {result.entries.length > 0 && (
              <Button size="sm" icon={Download} onClick={() => void saveText(`${safeFileStem(result.domain)}-certificates.csv`, ctCsv(result.entries), "Search results")} data-testid="ct-csv">
                Export CSV…
              </Button>
            )}
          </div>
          <div className="rounded-card border border-line overflow-hidden">
            <DataTable<CtEntry>
              label="Logged certificates"
              columns={columns}
              rows={result.entries.slice(0, shown)}
              rowKey={(e) => String(e.id)}
              empty={<EmptyState icon={ScrollText} title="Nothing logged" description="crt.sh lists no certificate for this name. Certificates of private CAs are never logged." />}
            />
          </div>
          {result.entries.length > shown && (
            <Button size="sm" onClick={() => setShown((n) => n + PAGE)} data-testid="ct-more">
              Show more
            </Button>
          )}
        </div>
      )}
    </div>
  );
};
