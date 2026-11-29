import React, { useRef, useState } from "react";
import { CalendarClock, Download, Globe, Plus, RefreshCw, Square, Trash2 } from "lucide-react";
import type { EndpointCheck, MonitoredEndpoint } from "../../types/crypto";
import { api, errorMessage } from "../../lib/api";
import { FILTERS } from "../../lib/files";
import { cnOf } from "../../lib/keystore";
import { connectTarget } from "../../lib/net";
import { MAX_ENDPOINTS, STARTTLS, daysToFirstExpiry, endpointCsv, expiryTone, parseEndpointLines } from "../../lib/inspect";
import { useStore } from "../../state/store";
import { Alert, Badge, Button, Column, DataTable, EmptyState, IconButton, Spinner, TextArea, useToast } from "../../components/ui";
import { FileOrPaste } from "../../components/FileInput";
import { useSaveText } from "../../components/EntryDialogs";
import { readAnchors, type TlsSeed } from "./TlsPanel";

/** Endpoints asked for in one engine call, so results arrive as the run goes and Stop works. */
const BATCH = 6;

export const EndpointsPanel: React.FC<{ onInspect: (seed: TlsSeed) => void }> = ({ onInspect }) => {
  const toast = useToast();
  const saveText = useSaveText();
  const { endpoints, endpointChecks, addEndpoints, removeEndpoint, recordEndpointChecks, settings } = useStore();
  const [text, setText] = useState("");
  const [problems, setProblems] = useState<string[]>([]);
  const [anchorPath, setAnchorPath] = useState<string | null>(null);
  const [anchorText, setAnchorText] = useState("");
  const [showAnchors, setShowAnchors] = useState(false);
  const [progress, setProgress] = useState<{ done: number; total: number } | null>(null);
  const stop = useRef(false);

  const add = () => {
    const parsed = parseEndpointLines(text);
    const added = addEndpoints(parsed.endpoints);
    setProblems(parsed.problems);
    if (!parsed.problems.length) setText("");
    if (added) toast.success(`${added} endpoint${added === 1 ? "" : "s"} added.`);
    else if (parsed.endpoints.length) toast.info(`Nothing added: already listed, or the list holds ${MAX_ENDPOINTS}.`);
  };
  const check = async (list: MonitoredEndpoint[]) => {
    stop.current = false;
    setProgress({ done: 0, total: list.length });
    try {
      const anchors = anchorPath || anchorText.trim() ? await readAnchors(anchorPath, anchorText) : null;
      for (let i = 0; i < list.length && !stop.current; i += BATCH) {
        recordEndpointChecks(await api.checkEndpoints(list.slice(i, i + BATCH), anchors));
        setProgress({ done: Math.min(i + BATCH, list.length), total: list.length });
      }
    } catch (err) {
      toast.error(errorMessage(err));
    } finally {
      setProgress(null);
    }
  };

  const checked = endpoints.map((e) => endpointChecks[e.id]).filter(Boolean) as EndpointCheck[];
  const soon = checked.filter((c) => !c.error && expiryTone(daysToFirstExpiry(c), settings.criticalDays, settings.warningDays) !== "success").length;
  const failed = checked.filter((c) => c.error).length;
  const columns: Column<MonitoredEndpoint>[] = [
    {
      id: "endpoint",
      header: "Endpoint",
      sortValue: (e) => e.host,
      cell: (e) => {
        const c = endpointChecks[e.id];
        return (
          <div className="min-w-0 max-w-[320px]" data-testid="endpoint-name">
            <div className="font-medium text-ink truncate">{connectTarget(e)}</div>
            <div className="text-[11.5px] text-faint truncate" title={c?.subject ?? undefined}>
              {e.starttls ? `STARTTLS ${STARTTLS.find((s) => s.id === e.starttls)?.label}` : "TLS"}
              {c?.subject ? ` · ${cnOf(c.subject)}` : ""}
            </div>
          </div>
        );
      },
    },
    {
      id: "expiry",
      header: "Expires",
      sortValue: (e) => (endpointChecks[e.id] ? daysToFirstExpiry(endpointChecks[e.id]) : null),
      cell: (e) => {
        const c = endpointChecks[e.id];
        if (!c) return <span className="text-faint">Not checked</span>;
        if (c.error) return <span className="text-danger whitespace-normal block max-w-[360px] text-[12px]" data-testid="endpoint-error">{c.error}</span>;
        const days = daysToFirstExpiry(c);
        return (
          <div data-testid="endpoint-expiry">
            <div className="flex items-center gap-2">
              <span>{c.not_after}</span>
              <Badge tone={expiryTone(days, settings.criticalDays, settings.warningDays)}>{(c.days_remaining ?? 0) < 0 ? "Expired" : `${c.days_remaining} day${c.days_remaining === 1 ? "" : "s"}`}</Badge>
            </div>
            {c.chain_first_expiry && (
              <div className="text-[11.5px] text-warning" title={c.chain_first_expiry_subject ?? undefined}>
                {cnOf(c.chain_first_expiry_subject ?? "")} in the chain expires first: {c.chain_first_expiry}
              </div>
            )}
          </div>
        );
      },
    },
    {
      id: "trust",
      header: "Trust",
      cell: (e) => {
        const c = endpointChecks[e.id];
        if (!c || c.error) return "—";
        return (
          <div className="flex flex-wrap gap-1" data-testid="endpoint-trust">
            <span title={c.verification_error ?? undefined}>
              <Badge tone={c.trusted ? "success" : "danger"}>{c.trusted ? "Trusted" : "Not trusted"}</Badge>
            </span>
            <Badge tone={c.hostname_matches ? "success" : "danger"}>{c.hostname_matches ? "Name matches" : "Wrong name"}</Badge>
          </div>
        );
      },
    },
    {
      id: "actions",
      header: "",
      align: "right",
      cell: (e) => (
        <div className="flex justify-end gap-1">
          <IconButton icon={RefreshCw} label={`Check ${connectTarget(e)}`} onClick={() => void check([e])} disabled={!!progress} data-testid="endpoint-check" />
          <IconButton icon={Globe} label={`Inspect ${connectTarget(e)}`} onClick={() => onInspect(e)} data-testid="endpoint-inspect" />
          <IconButton icon={Trash2} label={`Remove ${connectTarget(e)}`} tone="danger" onClick={() => removeEndpoint(e.id)} disabled={!!progress} data-testid="endpoint-remove" />
        </div>
      ),
    },
  ];

  return (
    <div className="space-y-4" data-testid="endpoints-panel">
      <div className="flex flex-wrap items-start gap-3">
        <div className="flex-1 min-w-[300px]">
          <TextArea mono rows={3} label="Add endpoints, one per line" value={text} onChange={(e) => setText(e.target.value)} placeholder={"example.com\nintranet.example.com:8443\nmail.example.com:587 smtp"} data-testid="endpoint-input" />
        </div>
        <div className="pt-6">
          <Button icon={Plus} onClick={add} disabled={!text.trim()} data-testid="endpoint-add">
            Add
          </Button>
        </div>
      </div>
      {problems.length > 0 && (
        <Alert tone="warning" title="Some lines were not added">
          <ul className="list-disc pl-4" data-testid="endpoint-problems">
            {problems.map((p, i) => (
              <li key={i}>{p}</li>
            ))}
          </ul>
        </Alert>
      )}
      <div className="flex flex-wrap items-center gap-2">
        {progress ? (
          <Button icon={Square} onClick={() => (stop.current = true)} data-testid="endpoint-stop">
            Stop
          </Button>
        ) : (
          <Button variant="primary" icon={RefreshCw} onClick={() => void check(endpoints)} disabled={!endpoints.length} data-testid="endpoint-check-all">
            Check all
          </Button>
        )}
        <Button icon={Download} onClick={() => void saveText("endpoint-expiry.csv", endpointCsv(endpoints, endpointChecks), "Endpoint report")} disabled={!endpoints.length} data-testid="endpoint-csv">
          Export CSV…
        </Button>
        <Button onClick={() => setShowAnchors((v) => !v)} aria-expanded={showAnchors} data-testid="endpoint-anchors-toggle">
          Private roots{anchorPath || anchorText.trim() ? " (set)" : ""}
        </Button>
        <span className="text-[12.5px] text-faint ml-auto" aria-live="polite" data-testid="endpoint-summary">
          {progress ? (
            <span className="inline-flex items-center gap-1.5">
              <Spinner /> Checked {progress.done} of {progress.total}
            </span>
          ) : checked.length ? (
            `${checked.length} checked · ${soon} expiring soon or expired · ${failed} unreachable`
          ) : (
            `${endpoints.length} saved`
          )}
        </span>
      </div>
      {showAnchors && (
        <FileOrPaste label="Extra trust anchors for this session" path={anchorPath} setPath={setAnchorPath} text={anchorText} setText={setAnchorText} placeholder="Private root certificates (PEM), trusted in addition to this computer's." filters={[FILTERS.certificates]} rows={4} testId="endpoint-anchors" />
      )}
      <div className="rounded-card border border-line overflow-hidden" data-testid="endpoint-table">
        <DataTable<MonitoredEndpoint>
          label="Saved endpoints"
          columns={columns}
          rows={endpoints}
          rowKey={(e) => e.id}
          empty={<EmptyState icon={CalendarClock} title="No endpoints saved" description="Add servers above, then check them whenever you like. Nothing is contacted until you do." />}
        />
      </div>
    </div>
  );
};
