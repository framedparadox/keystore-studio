import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import { ToolboxView } from "./ToolboxView";
import { SctList } from "../components/CertificateView";
import { ContainerReportView } from "../components/ContainerReportView";
import { LintResult } from "../components/LintReport";
import { SshCertificateView } from "../components/SshCertificateView";
import { ToastProvider } from "../components/ui";
import { TOOLBOX_GROUPS, TOOLBOX_TOOLS, type ToolboxId } from "../lib/toolbox";

const state = vi.hoisted(() => ({ tool: "match" as string | null }));

vi.mock("../state/store", () => ({
  uid: () => "id",
  useStore: () => ({
    toolboxTool: state.tool,
    toolboxRequest: null,
    openToolbox: vi.fn(),
    keystores: [],
    templates: [],
    settings: { tsaTrustPem: "" },
    isKeyLocked: () => false,
    ensureKeyAccess: vi.fn(),
  }),
}));

const render = (node: React.ReactNode) => renderToStaticMarkup(<ToastProvider>{node}</ToastProvider>);

describe("toolbox page", () => {
  const first: Record<ToolboxId, string> = {
    match: "match-run",
    asn1: "asn1-run",
    container: "container-run",
    lint: "lint-run",
    jar: "jarverify-run",
    jwt: "jwtkey-token",
    files: "files-hash-run",
    dns: "dns-tlsa-run",
    stores: "stores-open",
    apps: "appsig-run",
  };

  it("opens on a dashboard listing every tool", () => {
    state.tool = null;
    const markup = render(<ToolboxView />);
    for (const t of TOOLBOX_TOOLS) expect(markup).toContain(`data-testid="toolbox-tile-${t.id}"`);
    for (const group of TOOLBOX_GROUPS) expect(markup).toContain(`aria-label="${group}"`);
    expect(markup).not.toContain('data-testid="toolbox-back"');
  });

  it.each(TOOLBOX_TOOLS.map((t) => t.id))("shows the %s tool with its action and the way back", (tool) => {
    state.tool = tool;
    const markup = render(<ToolboxView />);
    expect(markup).toContain(`data-testid="${first[tool]}"`);
    expect(markup).toContain('data-testid="toolbox-back"');
    expect(markup).not.toContain('data-testid="toolbox-dashboard"');
  });
});

describe("toolbox results", () => {
  it("never words a clean lint as compliance", () => {
    const markup = render(<LintResult report={{ profile: "web", subject: "CN=a", kind: "end-entity certificate", findings: [] }} />);
    expect(markup).toContain("Selected checks");
    expect(markup).toContain("not a statement that the certificate meets any standard");
    expect(markup.toLowerCase()).not.toContain("compliant");
  });

  it("shows decoded timestamps and says they are not verified", () => {
    const markup = render(<SctList scts={[{ version: 1, log_id: "AB:CD", log_id_base64: "q80=", timestamp: "2026-01-01 00:00:00.000 UTC", signature_algorithm: "ecdsa-with-SHA256", signature: "30", extensions: "" }]} />);
    expect(markup).toContain("2026-01-01 00:00:00.000 UTC");
    expect(markup).toContain("not verified");
  });

  it("lists container findings above the details", () => {
    const markup = render(<ContainerReportView report={{ format: "PKCS12", findings: [{ severity: "high", title: "RC2 encryption", detail: "d" }], sections: [{ title: "Integrity", rows: [{ label: "MAC", value: "HMAC" }] }], notes: [] }} />);
    expect(markup.indexOf("RC2 encryption")).toBeLessThan(markup.indexOf("Integrity"));
  });

  it("says when an SSH certificate fits any principal and its signature fails", () => {
    const markup = render(
      <SshCertificateView
        cert={{ key_type: "k", certificate_type: "user", public_key_fingerprint: "f", key_id: "", serial: "0", valid_after: "always", valid_before: "forever", validity: "current", principals: [], critical_options: [], extensions: [], ca_key_type: "ssh-ed25519", ca_fingerprint: "c", signature_algorithm: "ssh-ed25519", signature_valid: false, comment: "" }}
      />
    );
    expect(markup).toContain("valid for any principal");
    expect(markup).toContain("CA signature invalid");
  });
});
