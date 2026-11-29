import React, { useEffect, useState } from "react";
import { FileBadge, Plus, Save, Search, SlidersHorizontal, Unlock } from "lucide-react";
import type { CertificateInfo, StartTlsProtocol, TlsInspectionResult, TlsOptions } from "../../types/crypto";
import { api, errorMessage } from "../../lib/api";
import { FILTERS, safeFileStem } from "../../lib/files";
import { cnOf } from "../../lib/keystore";
import { parseTlsTarget } from "../../lib/net";
import { STARTTLS, parseAlpn, portForProtocol, sClientCommand } from "../../lib/inspect";
import { useStore } from "../../state/store";
import { Alert, Badge, Button, Checkbox, CodeBlock, Select, Spinner, TextInput, useToast } from "../../components/ui";
import { ChainView, TrustBanner } from "../../components/CertificateView";
import { TerminalHint } from "../../components/Terminal";
import { ChainRepairPanel } from "../../components/ChainRepair";
import { FileOrPaste } from "../../components/FileInput";
import { useSigners, usableKeyPair } from "../../components/SignerSelect";
import { useSaveText } from "../../components/EntryDialogs";
import { useAddCertificateToKeystore, useKeepCertificates } from "../../components/CertificateDialogs";

/** Trust anchors as PEM text; a chosen file may also be DER or a PKCS#7 bundle. */
export async function readAnchors(path: string | null, text: string): Promise<string> {
  if (!path) return text;
  const found = await api.examineData({ path });
  if (!found.certificates.length) throw new Error("The trust anchor file holds no certificate.");
  return found.certificates.map((c) => c.pem).join("");
}

/** A host and port handed to the TLS panel to inspect at once (from a connection test). */
export type TlsSeed = { host: string; port: number; starttls?: StartTlsProtocol | null };

/** "Add to keystore" for certificates found while examining: the active keystore, when it can be edited. */
export function useImportCert() {
  const { activeKeystore } = useStore();
  const { add } = useAddCertificateToKeystore();
  const target = activeKeystore && !activeKeystore.sealed ? activeKeystore : null;
  return { target, importCert: (cert: CertificateInfo) => (target ? add(cert, target.id) : Promise.resolve()) };
}

const Tile: React.FC<{ k: string; v: string }> = ({ k, v }) => (
  <div className="rounded-control border border-line bg-surface-2 px-3 py-2">
    <div className="text-[11.5px] text-faint">{k}</div>
    <div className="font-medium text-ink break-words">{v}</div>
  </div>
);

export const StapledOcsp: React.FC<{ stapled: TlsInspectionResult["stapled_ocsp"] }> = ({ stapled }) => {
  const info = stapled?.info;
  return (
    <div className="rounded-control border border-line px-3.5 py-2.5 text-[13px] space-y-1" data-testid="tls-ocsp">
      <div className="flex items-center gap-2">
        <span className="font-semibold text-ink">Stapled OCSP</span>
        {!stapled ? (
          <Badge>Not sent</Badge>
        ) : info ? (
          <Badge tone={info.status === "good" ? "success" : info.status === "revoked" ? "danger" : "warning"}>{info.status === "good" ? "Not revoked" : info.status === "revoked" ? "Revoked" : "Unknown"}</Badge>
        ) : (
          <Badge tone="warning">Not verified</Badge>
        )}
      </div>
      {!stapled && <p className="text-faint">The server did not staple a revocation answer to the handshake.</p>}
      {stapled?.error && <p className="text-muted">{stapled.error}</p>}
      {info && (
        <p className="text-muted">
          Produced {info.produced_at}, this update {info.this_update}
          {info.next_update ? `, next update ${info.next_update}` : ""}
          {info.revocation_time ? `. Revoked ${info.revocation_time}${info.revocation_reason ? ` (${info.revocation_reason})` : ""}` : ""}.
          {info.signature_warning ? ` ${info.signature_warning}.` : ""}
          {info.freshness_warning ? ` ${info.freshness_warning}.` : ""}
        </p>
      )}
    </div>
  );
};

export const ClientAuthPanel: React.FC<{ auth: TlsInspectionResult["client_auth"] }> = ({ auth }) => {
  if (!auth.requested && !auth.offered) return null;
  const headline = !auth.requested
    ? "The server did not ask for a client certificate, so none was sent."
    : auth.sent_subject
      ? `The server asked for a client certificate. Sent: ${auth.sent_subject}.`
      : auth.offered
        ? "The server asked for a client certificate, but the chosen one cannot answer its request (no signature algorithm in common), so none was sent."
        : "The server asked for a client certificate. None was sent.";
  return (
    <div className="rounded-control border border-line px-3.5 py-2.5 text-[13px] space-y-1" data-testid="tls-client-auth">
      <div className="font-semibold text-ink">Client certificate</div>
      <p className="text-muted">{headline}</p>
      {auth.rejected && <p className="text-danger">The server then refused the connection: {auth.rejected}</p>}
      {auth.acceptable_issuers.length > 0 && (
        <details>
          <summary className="cursor-pointer text-brand font-medium">CAs the server accepts ({auth.acceptable_issuers.length})</summary>
          <ul className="mt-1 space-y-0.5 font-mono text-[11.5px] text-muted break-all">
            {auth.acceptable_issuers.map((n, i) => (
              <li key={i}>{n}</li>
            ))}
          </ul>
        </details>
      )}
    </div>
  );
};

export const TlsPanel: React.FC<{ seed?: TlsSeed | null; onSeedUsed?: () => void }> = ({ seed, onSeedUsed }) => {
  const toast = useToast();
  const saveText = useSaveText();
  const keep = useKeepCertificates();
  const { target, importCert } = useImportCert();
  const { isKeyLocked, ensureKeyAccess } = useStore();
  const [host, setHost] = useState(seed?.host ?? "");
  const [port, setPort] = useState(seed?.port ?? 443);
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<TlsInspectionResult | null>(null);
  const [error, setError] = useState<string | null>(null);

  const [showOptions, setShowOptions] = useState(false);
  const [starttls, setStarttls] = useState<StartTlsProtocol | "">(seed?.starttls ?? "");
  const [serverName, setServerName] = useState("");
  const [noSni, setNoSni] = useState(false);
  const [version, setVersion] = useState<"" | "1.2" | "1.3">("");
  const [alpn, setAlpn] = useState("");
  const [noAlpn, setNoAlpn] = useState(false);
  const [address, setAddress] = useState("");
  const [addresses, setAddresses] = useState<string[]>([]);
  const [anchorPath, setAnchorPath] = useState<string | null>(null);
  const [anchorText, setAnchorText] = useState("");
  const [systemRoots, setSystemRoots] = useState(false);
  // The client certificate is a choice for one run: it goes back to none after each connection.
  const [clientId, setClientId] = useState("");
  const signers = useSigners((e) => usableKeyPair(e) || (e.entry_type === "KeyPair" && e.locked));
  const client = signers.find((s) => s.entry.id === clientId) ?? null;
  const clientLocked = !!client && isKeyLocked(client.entry);

  // What the engine will connect to: a URL or host:port typed into Host wins over the Port field.
  const endpoint = host.trim() ? parseTlsTarget(host, Number(port) || 443) : null;
  const shown = endpoint ?? { host: "example.com", port: Number(port) || 443 };
  const portFromHost = !!endpoint && endpoint.port !== (Number(port) || 443);
  const hasAnchors = !!anchorPath || !!anchorText.trim();
  const options: TlsOptions = {
    server_name: serverName.trim() || null,
    no_sni: noSni,
    address: address.trim() || null,
    include_system_roots: systemRoots,
    alpn: parseAlpn(alpn, noAlpn),
    version: version || null,
    starttls: starttls || null,
  };
  const command = sClientCommand(shown, { ...options, trust_anchors_pem: hasAnchors ? "anchors" : null }, !!client);
  const active = [
    starttls && `STARTTLS ${STARTTLS.find((s) => s.id === starttls)?.label}`,
    serverName.trim() && `name ${serverName.trim()}`,
    noSni && "no SNI",
    address.trim() && `address ${address.trim()}`,
    version && `TLS ${version} only`,
    (noAlpn || alpn.trim()) && "custom ALPN",
    hasAnchors && "chosen trust anchors",
    client && `client certificate ${client.entry.alias}`,
  ].filter(Boolean) as string[];

  const inspect = async (h: string, p: number) => {
    if (!h) return;
    if (clientLocked && client) {
      ensureKeyAccess(client.ks.id, [client.entry.id]);
      return;
    }
    setBusy(true);
    setError(null);
    setResult(null);
    try {
      const anchors = hasAnchors ? await readAnchors(anchorPath, anchorText) : null;
      setResult(await api.examineTls(h, p, { ...options, trust_anchors_pem: anchors }, client?.entry ?? null));
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setClientId("");
      setBusy(false);
    }
  };
  const run = (e?: React.FormEvent) => {
    e?.preventDefault();
    void inspect(host.trim(), Number(port));
  };
  const resolve = async () => {
    try {
      setAddresses(await api.resolveAddresses(host.trim(), Number(port)));
    } catch (err) {
      setAddresses([]);
      toast.error(errorMessage(err));
    }
  };
  // Handed over from a connection test: inspect it straight away, once.
  useEffect(() => {
    if (!seed) return;
    onSeedUsed?.();
    void inspect(seed.host, seed.port);
  }, []); // eslint-disable-line react-hooks/exhaustive-deps
  return (
    <div className="space-y-5">
      <form onSubmit={run} className="flex flex-wrap items-end gap-3">
        <TextInput label="Host" value={host} onChange={(e) => { setHost(e.target.value); setAddress(""); setAddresses([]); }} placeholder="example.com or https://example.com:8443" className="min-w-[320px]" autoFocus data-testid="tls-host" />
        <TextInput label="Port" type="number" min={1} max={65535} value={port} onChange={(e) => setPort(Number(e.target.value))} className="!w-24" data-testid="tls-port" />
        <Select
          label="STARTTLS"
          value={starttls}
          onChange={(e) => {
            const next = e.target.value as StartTlsProtocol | "";
            setPort(portForProtocol(Number(port), starttls, next));
            setStarttls(next);
          }}
          data-testid="tls-starttls"
        >
          <option value="">None (TLS from the start)</option>
          {STARTTLS.map((s) => (
            <option key={s.id} value={s.id}>
              {s.label}
            </option>
          ))}
        </Select>
        <Button variant="primary" type="submit" disabled={busy || !host.trim()} data-testid="tls-run">
          {busy && <Spinner />} {busy ? "Connecting…" : "Inspect"}
        </Button>
        <Button type="button" icon={SlidersHorizontal} onClick={() => setShowOptions((v) => !v)} aria-expanded={showOptions} data-testid="tls-options-toggle">
          Options{active.length ? ` (${active.length})` : ""}
        </Button>
      </form>
      {host.trim() && !endpoint && <p className="text-[12px] text-danger -mt-3">Enter a host name, an IP address, or a URL such as https://example.com:8443.</p>}
      {portFromHost && endpoint && <p className="text-[12px] text-faint -mt-3">Connecting to port {endpoint.port}, taken from the address.</p>}
      {!showOptions && active.length > 0 && (
        <p className="text-[12px] text-faint -mt-3" data-testid="tls-options-summary">
          Using: {active.join(", ")}.
        </p>
      )}
      {showOptions && (
        <div className="rounded-card border border-line bg-surface-2 p-4 grid grid-cols-1 md:grid-cols-2 gap-4" data-testid="tls-options">
          <div className="space-y-3">
            <TextInput label="Server name (SNI and name check)" value={serverName} onChange={(e) => setServerName(e.target.value)} placeholder={shown.host} data-testid="tls-sni" />
            <Checkbox checked={noSni} onChange={setNoSni} label="Send no server name (SNI)" testId="tls-no-sni" />
            <div className="flex items-end gap-2">
              <div className="flex-1">
                <TextInput label="Connect to address" value={address} onChange={(e) => setAddress(e.target.value)} placeholder="Any the name resolves to" data-testid="tls-address" />
              </div>
              <Button type="button" icon={Search} onClick={() => void resolve()} disabled={!host.trim()} data-testid="tls-resolve">
                Resolve
              </Button>
            </div>
            {addresses.length > 0 && (
              <Select label="Resolved addresses" value={addresses.includes(address) ? address : ""} onChange={(e) => setAddress(e.target.value)} data-testid="tls-address-select">
                <option value="">Try them in order</option>
                {addresses.map((a) => (
                  <option key={a} value={a}>
                    {a}
                  </option>
                ))}
              </Select>
            )}
            <Select label="TLS version" value={version} onChange={(e) => setVersion(e.target.value as "" | "1.2" | "1.3")} data-testid="tls-version">
              <option value="">1.3 or 1.2</option>
              <option value="1.3">1.3 only</option>
              <option value="1.2">1.2 only</option>
            </Select>
            <TextInput label="ALPN protocols" value={alpn} onChange={(e) => setAlpn(e.target.value)} disabled={noAlpn} placeholder={starttls ? "none" : "h2, http/1.1"} data-testid="tls-alpn" />
            <Checkbox checked={noAlpn} onChange={setNoAlpn} label="Offer no ALPN" testId="tls-no-alpn" />
          </div>
          <div className="space-y-3">
            <FileOrPaste label="Trust anchors" path={anchorPath} setPath={setAnchorPath} text={anchorText} setText={setAnchorText} placeholder="Empty: this computer's trust store. Or paste a private root (PEM)." filters={[FILTERS.certificates]} rows={4} testId="tls-anchors" />
            <Checkbox checked={systemRoots} onChange={setSystemRoots} disabled={!hasAnchors} label="Also trust this computer's roots" testId="tls-system-roots" />
            <Select label="Client certificate (this run only)" value={clientId} onChange={(e) => setClientId(e.target.value)} data-testid="tls-client-entry">
              <option value="">None: send no client certificate</option>
              {signers.map((s) => (
                <option key={s.entry.id} value={s.entry.id}>
                  {s.entry.alias} — {cnOf(s.entry.subject)} · {s.ks.name}
                  {isKeyLocked(s.entry) ? " · locked" : ""}
                </option>
              ))}
            </Select>
            {client && clientLocked && (
              <Alert tone="warning" title={`'${client.entry.alias}' is locked`} action={<Button size="sm" icon={Unlock} onClick={() => ensureKeyAccess(client.ks.id, [client.entry.id])} data-testid="tls-client-unlock">Unlock…</Button>}>
                Enter its key password to use it.
              </Alert>
            )}
            <p className="text-[12px] text-faint">
              {client
                ? "If the server asks, it receives this certificate and proof that you hold its key, which identifies you to it. The choice clears after the connection."
                : "Choose an open keystore's key pair to test mutual TLS. Nothing is sent unless you choose one."}
            </p>
          </div>
        </div>
      )}
      <TerminalHint command={command} label="Run with OpenSSL" />
      {error && <Alert tone="danger" title="Connection failed">{error}</Alert>}
      {result && (
        <div className="space-y-4" data-testid="tls-result">
          <div className="grid grid-cols-2 md:grid-cols-4 gap-3 text-[13px]">
            <Tile k="Endpoint" v={`${result.host}:${result.port}`} />
            <Tile k="Address" v={result.address} />
            <Tile k="Protocol" v={result.protocol} />
            <Tile k="Cipher suite" v={result.cipher_suite} />
            <Tile k="ALPN" v={result.alpn ?? "—"} />
            <Tile k="Server name sent" v={result.sni_sent ?? "none"} />
            <Tile k="STARTTLS" v={STARTTLS.find((s) => s.id === result.starttls)?.label ?? "—"} />
            <Tile k="Handshake" v={`${result.handshake_ms} ms`} />
            <Tile k="Chain length" v={String(result.certificates.length)} />
            <Tile k="Checked against" v={result.trust_source} />
            <Tile k="Name checked" v={result.server_name} />
            <Tile k="Inspected" v={result.inspected_at} />
          </div>
          <TrustBanner trusted={result.trusted} error={result.verification_error} />
          {/* Judged on its own: the trust error above is only the first problem found. */}
          {!result.trusted && (
            <p className={`text-[13px] ${result.hostname_matches ? "text-muted" : "text-danger font-medium"}`} data-testid="tls-hostname">
              {result.hostname_matches ? `The server certificate names ${result.server_name}.` : `The server certificate does not name ${result.server_name}.`}
            </p>
          )}
          <ClientAuthPanel auth={result.client_auth} />
          <StapledOcsp stapled={result.stapled_ocsp} />
          {result.starttls_transcript.length > 0 && (
            <details data-testid="tls-transcript">
              <summary className="cursor-pointer text-[13px] font-medium text-brand">STARTTLS exchange</summary>
              <div className="mt-2">
                <CodeBlock value={result.starttls_transcript.join("\n")} maxHeight={200} />
              </div>
            </details>
          )}
          <ChainView
            certs={result.certificates}
            actions={(c, i) => (
              <>
                <Button size="sm" icon={Save} onClick={() => saveText(`${safeFileStem(cnOf(c.subject))}.pem`, c.pem, "Certificate")}>
                  Save
                </Button>
                <Button size="sm" icon={FileBadge} onClick={() => void keep([c], `${result.host}:${result.port}`)} data-testid={`tls-keep-${i}`}>
                  Add to Certificates
                </Button>
                {target && (
                  <Button size="sm" icon={Plus} onClick={() => importCert(c)}>
                    Add to {target.name}
                  </Button>
                )}
              </>
            )}
          />
          <ChainRepairPanel key={result.certificates[0].sha256_fingerprint + result.inspected_at} certs={result.certificates} />
          {result.certificates.length > 1 && (
            <Button icon={Save} onClick={() => saveText(`${safeFileStem(result.host)}-chain.pem`, result.certificates.map((c) => c.pem).join(""), "Certificate chain")}>
              Save full chain
            </Button>
          )}
        </div>
      )}
    </div>
  );
};
