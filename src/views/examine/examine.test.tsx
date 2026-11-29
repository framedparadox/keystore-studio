import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import { ClientAuthPanel, StapledOcsp, TlsPanel } from "./TlsPanel";
import { EndpointsPanel } from "./EndpointsPanel";
import { ScanPanel, VersionRow } from "./ScanPanel";
import { CtPanel } from "./CtPanel";
import { ChainRepairPanel, ChainRepairResult } from "../../components/ChainRepair";
import { DnsTool } from "../toolbox/DnsTool";
import { ToastProvider } from "../../components/ui";
import type { CertificateInfo } from "../../types/crypto";
import { DEFAULT_SETTINGS } from "../../state/store";

const state = vi.hoisted(() => ({ ctAllowed: false }));

vi.mock("../../state/store", () => {
  const settings = { criticalDays: 30, warningDays: 90, ctSearchAllowed: false };
  return {
    uid: () => "id",
    DEFAULT_SETTINGS: { ctSearchAllowed: false },
    useStore: () => ({
      keystores: [],
      activeKeystore: null,
      settings: { ...settings, ctSearchAllowed: state.ctAllowed },
      endpoints: [{ id: "1", host: "a.test", port: 443 }],
      endpointChecks: {},
      isKeyLocked: () => false,
      ensureKeyAccess: vi.fn(),
      updateSettings: vi.fn(),
    }),
  };
});
vi.mock("../../components/EntryDialogs", () => ({ useSaveText: () => vi.fn() }));
vi.mock("../../components/CertificateDialogs", () => ({ useKeepCertificates: () => vi.fn(), useAddCertificateToKeystore: () => ({ add: vi.fn() }) }));
vi.mock("../../components/Terminal", () => ({ TerminalHint: ({ command }: { command: string }) => <code>{command}</code> }));
vi.mock("../../components/CertificateView", () => ({ ChainView: () => null, TrustBanner: () => null }));

const render = (node: React.ReactNode) => renderToStaticMarkup(<ToastProvider>{node}</ToastProvider>);
const disabled = (markup: string, testId: string) => new RegExp(`<button[^>]*disabled=""[^>]*data-testid="${testId}"|<button[^>]*data-testid="${testId}"[^>]*disabled=""`).test(markup);

describe("TLS server panel", () => {
  it("starts with plain TLS, no options and a matching openssl command", () => {
    const markup = render(<TlsPanel />);
    for (const id of ["tls-host", "tls-port", "tls-starttls", "tls-run", "tls-options-toggle"]) expect(markup).toContain(`data-testid="${id}"`);
    expect(markup).not.toContain('data-testid="tls-client-entry"');
    expect(markup).toContain("openssl s_client -connect example.com:443");
  });
  it("says whether a client certificate was asked for and sent", () => {
    const base = { requested: true, acceptable_issuers: ["CN=Root"], offered: false };
    expect(render(<ClientAuthPanel auth={base} />)).toContain("None was sent");
    expect(render(<ClientAuthPanel auth={{ ...base, offered: true, sent_subject: "CN=me", rejected: "alert" }} />)).toContain("Sent: CN=me");
    expect(render(<ClientAuthPanel auth={{ ...base, requested: false, offered: true }} />)).toContain("did not ask");
    expect(render(<ClientAuthPanel auth={{ ...base, requested: false }} />)).not.toContain("tls-client-auth");
  });
  it("never calls an unverified staple good", () => {
    expect(render(<StapledOcsp stapled={null} />)).toContain("Not sent");
    const markup = render(<StapledOcsp stapled={{ byte_length: 3, error: "no issuer" }} />);
    expect(markup).toContain("Not verified");
    expect(markup).not.toContain("Not revoked");
  });
});

describe("network tools wait to be asked", () => {
  it("lists saved endpoints as unchecked", () => {
    const markup = render(<EndpointsPanel onInspect={() => {}} />);
    expect(markup).toContain("Not checked");
    expect(markup).toContain('data-testid="endpoint-check-all"');
  });
  it("needs consent before a scan", () => {
    const markup = render(<ScanPanel />);
    expect(disabled(markup, "scan-run")).toBe(true);
    expect(markup).toContain("I am allowed to test this server");
  });
  it("keeps Certificate Transparency search off and says where the domain goes", () => {
    state.ctAllowed = false;
    const markup = render(<CtPanel />);
    expect(disabled(markup, "ct-run")).toBe(true);
    expect(markup).toContain("third party");
    expect(markup).toContain("crt.sh");
    expect(DEFAULT_SETTINGS.ctSearchAllowed).toBe(false);
  });
  it("offers chain repair only for certificates that name an issuer address, and fetches nothing on show", () => {
    const cert = { self_signed: false, ca_issuer_urls: ["http://ca.test/i"], pem: "p", subject: "CN=a", sha256_fingerprint: "f" } as unknown as CertificateInfo;
    const markup = render(<ChainRepairPanel certs={[cert]} />);
    expect(markup).toContain('data-testid="aia-open"');
    expect(markup).not.toContain("aia-fetch");
    expect(render(<ChainRepairPanel certs={[{ ...cert, ca_issuer_urls: [] }]} />)).not.toContain("aia-open");
  });
  it("does not call an untrusted repair repaired", () => {
    const markup = render(<ChainRepairResult result={{ chain: [], downloaded: [], fetches: [], complete: false, problems: ["no trusted root"] }} onSave={() => {}} />);
    expect(markup).toContain("still incomplete");
    expect(markup).not.toContain("Chain repaired");
  });
  it("explains a scan row", () => {
    const markup = render(<VersionRow r={{ version: "tls1.0", label: "TLS 1.0", status: "inconclusive", detail: "timed out", suites: [], complete: false, compression: false, connections: 1, address: "x" }} />);
    expect(markup).toContain("Inconclusive");
    expect(markup).toContain('data-status="inconclusive"');
  });
  it("offers both DNS record forms", () => {
    const markup = render(<DnsTool />);
    expect(markup).toContain('data-testid="dns-tlsa-run"');
    expect(markup).toContain('data-testid="dns-caa-run"');
    expect(markup).toContain("dig TLSA");
  });
});
