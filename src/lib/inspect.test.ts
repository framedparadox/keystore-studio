import { describe, expect, it } from "vitest";
import type { EndpointCheck, MonitoredEndpoint, TlsOptions } from "../types/crypto";
import {
  MAX_ENDPOINTS,
  STARTTLS,
  ctCsv,
  daysToFirstExpiry,
  endpointCsv,
  expiryTone,
  gradeTone,
  issuerAddresses,
  mergeEndpoints,
  parseAlpn,
  parseEndpointLines,
  portForProtocol,
  restoreEndpoints,
  sClientCommand,
  scanCsv,
  shellWord,
} from "./inspect";

let n = 0;
const id = () => `id-${++n}`;
const endpoint = { host: "mail.example.com", port: 25 };

describe("openssl command for an inspection", () => {
  const command = (options: TlsOptions, client = false) => sClientCommand(endpoint, options, client);
  it("sends the host as server name by default", () => {
    expect(command({})).toContain("openssl s_client -connect mail.example.com:25 -servername mail.example.com -status -showcerts");
  });
  it("carries every option", () => {
    const c = command({ server_name: "other.test", address: "10.0.0.9", starttls: "smtp", alpn: ["h2", "x"], version: "1.2", trust_anchors_pem: "pem" }, true);
    for (const part of ["-connect 10.0.0.9:25", "-servername other.test", "-starttls smtp", "-alpn 'h2,x'", "-tls1_2", "-CAfile anchors.pem", "-cert client.pem -key client.key"]) expect(c).toContain(part);
  });
  it("sends no SNI for an address or when switched off, and names the XMPP domain", () => {
    expect(sClientCommand({ host: "::1", port: 443 }, {}, false)).not.toContain("-servername");
    expect(command({ no_sni: true })).toContain("-noservername");
    expect(command({ starttls: "xmpp-server" })).toContain("-xmpphost mail.example.com");
  });
  it("quotes anything a shell would read", () => {
    expect(shellWord("example.com:443")).toBe("example.com:443");
    expect(shellWord("a;rm -rf $HOME")).toBe("'a;rm -rf $HOME'");
    expect(shellWord("it's")).toBe("'it'\\''s'");
    expect(command({ server_name: "x$(id).test" })).toContain("'x$(id).test'");
  });
});

describe("inspection options", () => {
  it("moves the port with the protocol but keeps a typed one", () => {
    expect(portForProtocol(443, "", "smtp")).toBe(25);
    expect(portForProtocol(25, "smtp", "postgres")).toBe(5432);
    expect(portForProtocol(587, "smtp", "imap")).toBe(587);
    expect(portForProtocol(143, "imap", "")).toBe(443);
    expect(STARTTLS.map((s) => s.id)).toHaveLength(9);
  });
  it("reads ALPN lists", () => {
    expect(parseAlpn(" h2, http/1.1 ,", false)).toEqual(["h2", "http/1.1"]);
    expect(parseAlpn("", false)).toBeNull();
    expect(parseAlpn("h2", true)).toEqual([]);
  });
});

describe("saved endpoints", () => {
  it("reads one endpoint per line with the protocol's usual port", () => {
    const { endpoints, problems } = parseEndpointLines("# servers\nexample.com\nhttps://example.com:8443/x\n[::1]:9443\nmail.example.com smtp\ndb.example.com:6432 postgres\n\n");
    expect(problems).toEqual([]);
    expect(endpoints.map((e) => [e.host, e.port, e.starttls])).toEqual([
      ["example.com", 443, null],
      ["example.com", 8443, null],
      ["::1", 9443, null],
      ["mail.example.com", 25, "smtp"],
      ["db.example.com", 6432, "postgres"],
    ]);
  });
  it("reports lines it cannot read", () => {
    const { endpoints, problems } = parseEndpointLines("a.test gopher\nb.test:99999\nc.test smtp extra\n<x>");
    expect(endpoints).toEqual([]);
    expect(problems).toHaveLength(4);
  });
  it("adds no duplicates and stops at the limit", () => {
    const once = mergeEndpoints([], [{ host: "a.test", port: 443 }, { host: "A.test", port: 443 }, { host: "a.test", port: 443, starttls: "smtp" }], id);
    expect(once).toHaveLength(2);
    const many = mergeEndpoints(once, Array.from({ length: 300 }, (_, i) => ({ host: `h${i}.test`, port: 443 })), id);
    expect(many).toHaveLength(MAX_ENDPOINTS);
  });
  it("drops damaged entries when restoring", () => {
    const restored = restoreEndpoints([{ host: "a.test", port: 443, starttls: "nonsense", extra: 1 }, { host: "", port: 1 }, { host: "b.test", port: 70000 }, null, "x"], id);
    expect(restored).toEqual([{ host: "a.test", port: 443, starttls: null, id: expect.any(String) }]);
    expect(restoreEndpoints({ not: "a list" }, id)).toEqual([]);
  });
  it("takes the soonest expiry in the chain and colours it by the settings", () => {
    const check = { days_remaining: 100, chain_first_expiry_days: 5 } as EndpointCheck;
    expect(daysToFirstExpiry(check)).toBe(5);
    expect(daysToFirstExpiry({} as EndpointCheck)).toBeNull();
    expect([5, 60, 200, null].map((d) => expiryTone(d, 30, 90))).toEqual(["danger", "warning", "success", "neutral"]);
  });
  it("writes a CSV that cannot start a formula, with unchecked rows marked", () => {
    const list: MonitoredEndpoint[] = [
      { id: "1", host: "a.test", port: 443 },
      { id: "2", host: "b.test", port: 25, starttls: "smtp" },
    ];
    const csv = endpointCsv(list, { "1": { id: "1", host: "a.test", port: 443, subject: "=cmd()", not_after: "2027-01-01", days_remaining: 3, trusted: false, hostname_matches: true, verification_error: "expired", checked_at: "now" } });
    const lines = csv.trim().split("\r\n");
    expect(lines).toHaveLength(3);
    expect(lines[1]).toContain(`"'=cmd()"`);
    expect(lines[1]).toContain(`"no","yes"`);
    expect(lines[2]).toContain(`"not checked"`);
  });
});

describe("reports", () => {
  it("lists every accepted suite and every empty version", () => {
    const base = { suites: [], complete: true, compression: false, connections: 1, address: "127.0.0.1", detail: "refused" };
    const csv = scanCsv("a.test:443", [
      { ...base, version: "ssl3", label: "SSL 3.0", status: "not-supported" },
      { ...base, version: "tls1.2", label: "TLS 1.2", status: "supported", suites: [{ code: "0x0035", name: "TLS_RSA_WITH_AES_256_CBC_SHA", rating: "legacy", problems: ["no forward secrecy"] }] },
    ]);
    expect(csv.trim().split("\r\n")).toHaveLength(3);
    expect(csv).toContain("TLS_RSA_WITH_AES_256_CBC_SHA");
    expect(csv).toContain("refused");
    expect(["A", "C", "F", "?"].map((g) => gradeTone(g as "A"))).toEqual(["success", "warning", "danger", "neutral"]);
  });
  it("offers only web addresses for chain repair, once each", () => {
    expect(issuerAddresses([{ ca_issuer_urls: ["http://a.test/c", "ldap://x"] }, { ca_issuer_urls: ["http://a.test/c", "HTTPS://b.test/d"] }, {}])).toEqual(["http://a.test/c", "HTTPS://b.test/d"]);
  });
  it("neutralises names from crt.sh in CSV", () => {
    const csv = ctCsv([{ id: 1, serial: "ab", common_name: "@evil", names: ["a.test", "b.test"], issuer: "CN=x", not_before: "2026-01-01 00:00:00", not_after: "2026-02-01 00:00:00", expired: true }]);
    expect(csv).toContain(`"'@evil"`);
    expect(csv).toContain(`"a.test b.test"`);
  });
});
