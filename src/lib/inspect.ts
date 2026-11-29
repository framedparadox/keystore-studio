/** Pure helpers for Examine's network tools: TLS options, commands to compare with, reports. */
import type { CtEntry, EndpointCheck, MonitoredEndpoint, ScanAssessment, ScanVersionResult, StartTlsProtocol, TlsOptions, TlsVersionId } from "../types/crypto";
import { csvRow } from "./csv";
import { nullInput } from "./platform";
import { connectTarget, parseTlsTarget } from "./net";

export type ExamineMode = "tls" | "endpoints" | "scan" | "connection" | "decode" | "compare" | "ct";

export const STARTTLS: { id: StartTlsProtocol; label: string; port: number }[] = [
  { id: "smtp", label: "SMTP", port: 25 },
  { id: "imap", label: "IMAP", port: 143 },
  { id: "pop3", label: "POP3", port: 110 },
  { id: "ftp", label: "FTP", port: 21 },
  { id: "ldap", label: "LDAP", port: 389 },
  { id: "postgres", label: "PostgreSQL", port: 5432 },
  { id: "mysql", label: "MySQL", port: 3306 },
  { id: "xmpp", label: "XMPP (client)", port: 5222 },
  { id: "xmpp-server", label: "XMPP (server)", port: 5269 },
];

/** The port to show after the protocol changes: a port the user typed stays. */
export function portForProtocol(current: number, previous: StartTlsProtocol | "", next: StartTlsProtocol | ""): number {
  const usual = (p: StartTlsProtocol | "") => STARTTLS.find((s) => s.id === p)?.port ?? 443;
  return current === usual(previous) ? usual(next) : current;
}

/** "h2, http/1.1" to a list; empty text means the engine's default. */
export function parseAlpn(text: string, none: boolean): string[] | null {
  if (none) return [];
  const list = text.split(",").map((p) => p.trim()).filter(Boolean);
  return list.length ? list : null;
}

const isIp = (host: string) => /^[\d.]+$/.test(host) || host.includes(":");

/** A shell word, quoted only when it needs to be. */
export const shellWord = (value: string) => (/^[A-Za-z0-9._:\/\[\]-]+$/.test(value) ? value : `'${value.replace(/'/g, "'\\''")}'`);

/** The `openssl s_client` command that makes the same connection. File names are placeholders. */
export function sClientCommand(endpoint: { host: string; port: number }, options: TlsOptions, clientCertificate: boolean): string {
  const args = ["openssl", "s_client", "-connect", shellWord(connectTarget({ host: options.address?.trim() || endpoint.host, port: endpoint.port }))];
  const name = options.server_name?.trim() || endpoint.host;
  // -servername takes a DNS name: an IP address is sent without SNI.
  if (options.no_sni) args.push("-noservername");
  else if (!isIp(name)) args.push("-servername", shellWord(name));
  if (options.starttls) {
    args.push("-starttls", options.starttls);
    if (options.starttls.startsWith("xmpp")) args.push("-xmpphost", shellWord(name));
  }
  if (options.alpn?.length) args.push("-alpn", shellWord(options.alpn.join(",")));
  if (options.version) args.push(options.version === "1.3" ? "-tls1_3" : "-tls1_2");
  if (options.trust_anchors_pem) args.push("-CAfile", "anchors.pem");
  if (clientCertificate) args.push("-cert", "client.pem", "-key", "client.key", "-cert_chain", "client-chain.pem");
  args.push("-status", "-showcerts", nullInput());
  return args.join(" ");
}

// ======================================================================= saved endpoints

export const MAX_ENDPOINTS = 200;

export const endpointKey = (e: { host: string; port: number; starttls?: string | null }) => `${e.host.toLowerCase()}|${e.port}|${e.starttls ?? ""}`;

const isProtocol = (value: unknown): value is StartTlsProtocol => STARTTLS.some((s) => s.id === value);

/**
 * One endpoint per line: "host", "host:port" or a URL, optionally followed by a STARTTLS protocol
 * ("mail.example.com:587 smtp"). Blank lines and lines starting with # are ignored.
 */
export function parseEndpointLines(text: string): { endpoints: Omit<MonitoredEndpoint, "id">[]; problems: string[] } {
  const endpoints: Omit<MonitoredEndpoint, "id">[] = [];
  const problems: string[] = [];
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith("#")) continue;
    const [target, protocol, ...rest] = line.split(/[\s,;]+/);
    const starttls = protocol?.toLowerCase();
    if (rest.length || (starttls && !isProtocol(starttls))) {
      problems.push(`"${line}": after the address only a STARTTLS protocol is understood (${STARTTLS.map((s) => s.id).join(", ")}).`);
      continue;
    }
    const usual = STARTTLS.find((s) => s.id === starttls)?.port ?? 443;
    const parsed = parseTlsTarget(target, usual);
    if (!parsed || /[\s'"<>]/.test(parsed.host)) {
      problems.push(`"${line}" is not a host, host:port or URL.`);
      continue;
    }
    endpoints.push({ ...parsed, starttls: (starttls as StartTlsProtocol | undefined) ?? null });
  }
  return { endpoints, problems };
}

/** `incoming` added to `existing` without duplicates, up to the limit. */
export function mergeEndpoints(existing: MonitoredEndpoint[], incoming: Omit<MonitoredEndpoint, "id">[], newId: () => string): MonitoredEndpoint[] {
  const out = [...existing];
  const seen = new Set(out.map(endpointKey));
  for (const e of incoming) {
    if (out.length >= MAX_ENDPOINTS) break;
    if (seen.has(endpointKey(e))) continue;
    seen.add(endpointKey(e));
    out.push({ ...e, id: newId() });
  }
  return out;
}

/** The saved list as read back from disk, keeping only well-formed entries. */
export function restoreEndpoints(raw: unknown, newId: () => string): MonitoredEndpoint[] {
  if (!Array.isArray(raw)) return [];
  const valid = raw.flatMap((e) => {
    if (!e || typeof e.host !== "string" || !e.host || !Number.isInteger(e.port) || e.port < 1 || e.port > 65535) return [];
    return [{ host: e.host as string, port: e.port as number, starttls: isProtocol(e.starttls) ? e.starttls : null }];
  });
  return mergeEndpoints([], valid, newId);
}

export type ExpiryTone = "danger" | "warning" | "success" | "neutral";

/** The soonest expiry in what a server presented, in days. */
export const daysToFirstExpiry = (c: EndpointCheck): number | null => {
  const days = [c.days_remaining, c.chain_first_expiry_days].filter((d): d is number => typeof d === "number");
  return days.length ? Math.min(...days) : null;
};

export function expiryTone(days: number | null, criticalDays: number, warningDays: number): ExpiryTone {
  if (days === null) return "neutral";
  return days <= criticalDays ? "danger" : days <= warningDays ? "warning" : "success";
}

export function endpointCsv(endpoints: MonitoredEndpoint[], checks: Record<string, EndpointCheck>): string {
  const header = ["Host", "Port", "STARTTLS", "Expires", "Days remaining", "Earliest chain expiry", "Trusted", "Name matches", "Subject", "Issuer", "SHA-256", "Problem", "Checked"];
  const yes = (v: boolean | null | undefined) => (v == null ? "" : v ? "yes" : "no");
  const rows = endpoints.map((e) => {
    const c = checks[e.id];
    return csvRow([
      e.host,
      String(e.port),
      e.starttls ?? "",
      c?.not_after ?? "",
      c?.days_remaining == null ? "" : String(c.days_remaining),
      c?.chain_first_expiry ?? "",
      yes(c?.trusted),
      yes(c?.hostname_matches),
      c?.subject ?? "",
      c?.issuer ?? "",
      c?.sha256 ?? "",
      c ? (c.error ?? c.verification_error ?? "") : "not checked",
      c?.checked_at ?? "",
    ]);
  });
  return [csvRow(header), ...rows].join("\r\n") + "\r\n";
}

// ================================================================= TLS configuration scan

export const SCAN_VERSIONS: { id: TlsVersionId; label: string }[] = [
  { id: "ssl3", label: "SSL 3.0" },
  { id: "tls1.0", label: "TLS 1.0" },
  { id: "tls1.1", label: "TLS 1.1" },
  { id: "tls1.2", label: "TLS 1.2" },
  { id: "tls1.3", label: "TLS 1.3" },
];

export const gradeTone = (grade: ScanAssessment["grade"]): ExpiryTone => (grade === "A" || grade === "B" ? "success" : grade === "C" ? "warning" : grade === "?" ? "neutral" : "danger");

export const ratingTone = (rating: string): ExpiryTone => (rating === "good" ? "success" : rating === "legacy" ? "neutral" : rating === "weak" ? "warning" : "danger");

/** One row per accepted suite, and one per version that accepted none. */
export function scanCsv(target: string, versions: ScanVersionResult[]): string {
  const rows = versions.flatMap((v) =>
    v.suites.length
      ? v.suites.map((s) => csvRow([target, v.address, v.label, v.status, s.code, s.name, s.rating, s.problems.join("; ")]))
      : [csvRow([target, v.address, v.label, v.status, "", "", "", v.detail])]
  );
  return [csvRow(["Server", "Address", "Protocol", "Status", "Code", "Cipher suite", "Rating", "Notes"]), ...rows].join("\r\n") + "\r\n";
}

// ========================================================================== chain repair

/** The "CA Issuers" web addresses a download could use: those of every certificate shown. */
export function issuerAddresses(certs: { ca_issuer_urls?: string[] }[]): string[] {
  return [...new Set(certs.flatMap((c) => c.ca_issuer_urls ?? []).filter((u) => /^https?:\/\//i.test(u)))];
}

// ============================================================ Certificate Transparency

export function ctCsv(entries: CtEntry[]): string {
  const rows = entries.map((e) => csvRow([String(e.id), e.common_name, e.names.join(" "), e.issuer, e.serial, e.not_before, e.not_after, e.expired ? "yes" : "no"]));
  return [csvRow(["crt.sh id", "Common name", "Names", "Issuer", "Serial", "Valid from (UTC)", "Valid until (UTC)", "Expired"]), ...rows].join("\r\n") + "\r\n";
}
