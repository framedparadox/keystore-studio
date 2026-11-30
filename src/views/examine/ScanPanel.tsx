import React, { useRef, useState } from "react";
import { Download, Radar, Square } from "lucide-react";
import type { ScanAssessment, ScanVersionResult, StartTlsProtocol } from "../../types/crypto";
import { api, errorMessage } from "../../lib/api";
import { safeFileStem } from "../../lib/files";
import { connectTarget, parseTlsTarget } from "../../lib/net";
import { SCAN_VERSIONS, STARTTLS, gradeTone, portForProtocol, ratingTone, scanCsv, shellWord } from "../../lib/inspect";
import { Alert, Badge, Button, Checkbox, EmptyState, Select, Spinner, TextInput } from "../../components/ui";
import { TerminalHint } from "../../components/Terminal";
import { useSaveText } from "../../components/EntryDialogs";
import { findingTone } from "../../lib/toolbox";
import { nullInput } from "../../lib/platform";

const STATUS = { supported: "Accepted", "not-supported": "Refused", inconclusive: "Inconclusive" } as const;

export const VersionRow: React.FC<{ r: ScanVersionResult }> = ({ r }) => {
  const old = r.version !== "tls1.2" && r.version !== "tls1.3";
  const notes = [
    r.server_preference != null && (r.server_preference ? "server chooses the order" : "client's order is followed"),
    r.curve && `group ${r.curve}`,
    r.dh_bits && `Diffie-Hellman ${r.dh_bits} bits`,
    r.secure_renegotiation === false && "no secure renegotiation",
    r.compression && "compression accepted",
    !r.complete && "not finished",
  ].filter(Boolean) as string[];
  return (
    <li className="rounded-card border border-line bg-surface" data-testid={`scan-version-${r.version}`} data-status={r.status}>
      <details>
        <summary className="cursor-pointer px-4 py-3 flex flex-wrap items-center gap-2 text-[13px]">
          <span className="font-semibold text-ink w-20">{r.label}</span>
          <Badge tone={r.status === "supported" ? (old ? "warning" : "success") : r.status === "inconclusive" ? "warning" : "neutral"}>{STATUS[r.status]}</Badge>
          {r.suites.length > 0 && (
            <span className="text-muted">
              {r.suites.length} suite{r.suites.length === 1 ? "" : "s"}
            </span>
          )}
          <span className="text-faint text-[12px]">{notes.join(" · ") || r.detail}</span>
        </summary>
        <div className="px-4 pb-3 space-y-2">
          {r.detail && <p className="text-[12px] text-faint">{r.detail}</p>}
          {r.suites.length > 0 && (
            <ul className="divide-y divide-line rounded-control border border-line text-[12px]">
              {r.suites.map((s) => (
                <li key={s.code} className="flex flex-wrap items-center gap-2 px-3 py-1.5">
                  <span className="font-mono text-faint">{s.code}</span>
                  <span className="font-mono text-ink break-all">{s.name}</span>
                  <Badge tone={ratingTone(s.rating)}>{s.rating}</Badge>
                  <span className="text-faint">{s.problems.join(", ")}</span>
                </li>
              ))}
            </ul>
          )}
        </div>
      </details>
    </li>
  );
};

export const ScanPanel: React.FC = () => {
  const saveText = useSaveText();
  const [host, setHost] = useState("");
  const [port, setPort] = useState(443);
  const [starttls, setStarttls] = useState<StartTlsProtocol | "">("");
  const [serverName, setServerName] = useState("");
  const [delay, setDelay] = useState(200);
  const [allowed, setAllowed] = useState(false);
  const [running, setRunning] = useState<string | null>(null);
  const [target, setTarget] = useState("");
  const [results, setResults] = useState<ScanVersionResult[]>([]);
  const [assessment, setAssessment] = useState<ScanAssessment | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [stopped, setStopped] = useState(false);
  const scanId = useRef(0);
  const endpoint = host.trim() ? parseTlsTarget(host, Number(port) || 443) : null;
  const shown = endpoint ?? { host: "example.com", port: Number(port) || 443 };

  const start = async (e?: React.FormEvent) => {
    e?.preventDefault();
    if (!endpoint || !allowed || running) return;
    const id = Date.now();
    scanId.current = id;
    setResults([]);
    setAssessment(null);
    setError(null);
    setStopped(false);
    setTarget(connectTarget(endpoint));
    const done: ScanVersionResult[] = [];
    // Every version is asked of the address the first one reached.
    let address: string | null = null;
    try {
      for (const v of SCAN_VERSIONS) {
        if (scanId.current !== id) break;
        setRunning(v.label);
        const r: ScanVersionResult = await api.tlsScanVersion(host.trim(), Number(port), v.id, { server_name: serverName.trim() || null, starttls: starttls || null, delay_ms: delay, scan_id: id, address });
        address = r.address;
        done.push(r);
        setResults([...done]);
      }
      if (done.length) setAssessment(await api.tlsScanAssess(done));
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setRunning(null);
    }
  };
  const stop = () => {
    setStopped(true);
    void api.tlsScanCancel(scanId.current);
    scanId.current = 0;
  };

  return (
    <div className="space-y-4" data-testid="scan-panel">
      <form onSubmit={start} className="flex flex-wrap items-end gap-3">
        <TextInput label="Host" value={host} onChange={(e) => setHost(e.target.value)} placeholder="intranet.example.com" className="min-w-[280px]" disabled={!!running} data-testid="scan-host" />
        <TextInput label="Port" type="number" min={1} max={65535} value={port} onChange={(e) => setPort(Number(e.target.value))} className="!w-24" disabled={!!running} data-testid="scan-port" />
        <Select
          label="STARTTLS"
          value={starttls}
          disabled={!!running}
          onChange={(e) => {
            const next = e.target.value as StartTlsProtocol | "";
            setPort(portForProtocol(Number(port), starttls, next));
            setStarttls(next);
          }}
          data-testid="scan-starttls"
        >
          <option value="">None</option>
          {STARTTLS.map((s) => (
            <option key={s.id} value={s.id}>
              {s.label}
            </option>
          ))}
        </Select>
        <TextInput label="Server name (optional)" value={serverName} onChange={(e) => setServerName(e.target.value)} placeholder={shown.host} disabled={!!running} data-testid="scan-sni" />
        <Select label="Pause between connections" value={delay} onChange={(e) => setDelay(Number(e.target.value))} disabled={!!running} data-testid="scan-delay">
          <option value={100}>0.1 s</option>
          <option value={200}>0.2 s</option>
          <option value={500}>0.5 s</option>
          <option value={1000}>1 s</option>
        </Select>
      </form>
      <Checkbox
        checked={allowed}
        onChange={setAllowed}
        label="I am allowed to test this server"
        hint="A scan opens many connections to one server, one at a time. It reads only the server's replies and tries no exploits, but monitoring may report it."
        testId="scan-allowed"
      />
      <div className="flex flex-wrap items-center gap-2">
        {running ? (
          <Button icon={Square} onClick={stop} disabled={stopped} data-testid="scan-stop">
            Stop
          </Button>
        ) : (
          <Button variant="primary" icon={Radar} onClick={() => void start()} disabled={!endpoint || !allowed} data-testid="scan-run">
            Start scan
          </Button>
        )}
        {results.length > 0 && !running && (
          <Button icon={Download} onClick={() => void saveText(`${safeFileStem(target)}-tls-scan.csv`, scanCsv(target, results), "Scan report")} data-testid="scan-csv">
            Export CSV…
          </Button>
        )}
        <span className="text-[12.5px] text-faint" aria-live="polite" data-testid="scan-progress">
          {running ? (
            <span className="inline-flex items-center gap-1.5">
              <Spinner /> {stopped ? "Stopping…" : `Testing ${running} (${results.length + 1} of ${SCAN_VERSIONS.length})`}
            </span>
          ) : stopped ? (
            "Stopped."
          ) : null}
        </span>
      </div>
      <TerminalHint command={`openssl s_client -connect ${shellWord(connectTarget(shown))} -tls1_2 ${nullInput()}`} label="Check one version with OpenSSL" />
      {error && <Alert tone="danger" title="Scan failed">{error}</Alert>}
      {assessment && (
        <div className="rounded-card border border-line p-4 space-y-3" data-testid="scan-assessment">
          <div className="flex items-center gap-3">
            <span className="text-[13px] text-muted">Grade for {target}</span>
            <Badge tone={gradeTone(assessment.grade)}>
              <span data-testid="scan-grade">{assessment.grade === "?" ? "Not graded" : assessment.grade}</span>
            </Badge>
            <span className="text-[12px] text-faint">Keystore Studio's own rules for protocols and suites only; certificates are not part of it.</span>
          </div>
          {assessment.findings.length === 0 ? (
            <p className="text-[13px] text-muted">No findings from these checks.</p>
          ) : (
            <ul className="space-y-1.5">
              {assessment.findings.map((f) => (
                <li key={f.title} className="flex items-start gap-2 text-[13px]" data-testid="scan-finding">
                  <Badge tone={findingTone(f.severity)} className="shrink-0">{f.severity}</Badge>
                  <span className="min-w-0">
                    <span className="font-medium text-ink">{f.title}</span> <span className="text-muted break-words">{f.detail}</span>
                  </span>
                </li>
              ))}
            </ul>
          )}
        </div>
      )}
      {results.length > 0 ? (
        <ul className="space-y-2" data-testid="scan-results">
          {results.map((r) => (
            <VersionRow key={r.version} r={r} />
          ))}
        </ul>
      ) : (
        !running && !error && <EmptyState icon={Radar} title="No scan yet" description="Nothing is contacted until you start a scan. Not tested: SSL 2.0, pre-shared-key suites and software flaws." />
      )}
    </div>
  );
};
