// @vitest-environment jsdom
/* Security verdicts the certificate views may and may not show. The engine (lib/api) is mocked. */
import React, { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { CertificateInfo, KeystoreEntry, OcspInfo } from "../types/crypto";

const api = vi.hoisted(() => ({ checkOcsp: vi.fn(), issuerPath: vi.fn() }));

vi.mock("../lib/api", async (importOriginal) => {
  const real = await importOriginal<typeof import("../lib/api")>();
  return { ...real, api, isDesktop: () => true };
});

import { renderToStaticMarkup } from "react-dom/server";
import { OcspPanel, TrustBanner, VerifyCertificate } from "./CertificateView";
import { HealthBadge } from "./entry";
import { forgetRevocations, recordRevokedProblems } from "../lib/revoked";
import { ToastProvider } from "./ui";

const cert = (name: string, issuer: string, selfSigned = false) =>
  ({
    subject: `CN=${name}`, issuer: `CN=${issuer}`, sha256_fingerprint: name, pem: name, self_signed: selfSigned, is_ca: selfSigned, public_key_algorithm: "ECDSA", key_size: 256, valid_to: "2099-01-01", not_before: 0, not_after: 4102444800, days_remaining: 900, extensions: [], extended_key_usage: [], key_usage: [], sans: [], ocsp_urls: ["http://ocsp.test"], crl_distribution_points: [],
  }) as unknown as CertificateInfo;

let root: Root;
let container: HTMLDivElement;
beforeEach(() => {
  Object.values(api).forEach((f) => f.mockReset());
  (globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true;
  container = document.createElement("div");
  document.body.appendChild(container);
  root = createRoot(container);
});
afterEach(async () => {
  await act(async () => root.unmount());
  container.remove();
});
const show = async (node: React.ReactNode) => {
  await act(async () => root.render(<ToastProvider>{node}</ToastProvider>));
  await act(async () => {
    for (let i = 0; i < 5; i++) await Promise.resolve();
  });
};

describe("OCSP result", () => {
  it("never shows an unsigned answer as good", async () => {
    api.checkOcsp.mockResolvedValue({ status: "good", responder: "CN=x", produced_at: "", this_update: "", signature_valid: false, signature_warning: "not the issuer", url: "http://ocsp.test" } as OcspInfo);
    await show(<OcspPanel cert={cert("leaf", "ca")} issuer={cert("ca", "ca", true)} />);
    await act(async () => container.querySelector("button")!.click());
    const result = container.querySelector('[data-testid="ocsp-result"]')!.textContent!;
    expect(result).toContain("Unknown");
    expect(result).not.toContain("Good");
    expect(result).toContain("not the issuer");
  });
});

describe("chain completeness", () => {
  const leaf = cert("leaf", "ca");
  const ca = cert("ca", "ca", true);

  it("is claimed only when the signatures verify", async () => {
    api.issuerPath.mockResolvedValue([]);
    await show(<VerifyCertificate cert={leaf} issuers={[ca]} />);
    expect(api.issuerPath).toHaveBeenCalledWith("leaf", "ca");
    expect(container.textContent).toContain("Chain signatures do not verify");
    expect(container.textContent).not.toContain("Chain complete");
  });

  it("is shown when they do", async () => {
    api.issuerPath.mockResolvedValue(["ca"]);
    await show(<VerifyCertificate cert={leaf} issuers={[ca]} />);
    expect(container.textContent).toContain("Chain complete");
  });
});

describe("TrustBanner", () => {
  it("does not name this computer's trust store, which a TLS inspection may not have used", () => {
    const html = renderToStaticMarkup(<TrustBanner trusted />);
    expect(html).toContain("Chain is trusted and valid for the hostname.");
    expect(html).not.toContain("this computer");
  });
});

describe("revocation and the status badge", () => {
  const entry = { entry_type: "TrustedCertificate", certificate_chain: [cert("leaf", "ca")], weak_reasons: [], expiry_timestamp: 4102444800, locked: false } as unknown as KeystoreEntry;
  const answer = (status: OcspInfo["status"], signature_valid = true) => ({ status, responder: "CN=x", produced_at: "", this_update: "", signature_valid, url: "http://ocsp.test" }) as OcspInfo;
  const check = async (result: OcspInfo) => {
    api.checkOcsp.mockResolvedValue(result);
    await act(async () => container.querySelector("button")!.click());
  };
  const badge = () => container.querySelector('[data-testid="badge"]')!.textContent;
  afterEach(async () => act(async () => forgetRevocations()));

  it("says Revoked, not Healthy, once a signed answer says so", async () => {
    await show(
      <>
        <span data-testid="badge">
          <HealthBadge entry={entry} />
        </span>
        <OcspPanel cert={cert("leaf", "ca")} issuer={cert("ca", "ca", true)} />
      </>
    );
    expect(badge()).toBe("Healthy");
    await check(answer("revoked", false));
    expect(badge()).toBe("Healthy");
    await check(answer("revoked"));
    expect(badge()).toBe("Revoked");
    await check(answer("unknown"));
    expect(badge()).toBe("Revoked");
    await check(answer("good"));
    expect(badge()).toBe("Healthy");
  });

  it("reads the revoked certificate out of chain validation problems", async () => {
    await show(
      <span data-testid="badge">
        <HealthBadge entry={entry} />
      </span>
    );
    await act(async () => recordRevokedProblems([cert("leaf", "ca")], ["the revocation status of CN=leaf could not be checked: x"]));
    expect(badge()).toBe("Healthy");
    await act(async () => recordRevokedProblems([cert("leaf", "ca")], ["CN=leaf has been revoked on 2026-01-02, according to its CRL"]));
    expect(badge()).toBe("Revoked");
  });
});
