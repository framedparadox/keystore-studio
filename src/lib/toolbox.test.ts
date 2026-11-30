import { describe, expect, it } from "vitest";
import type { KeystoreFile } from "../types/crypto";
import { containerFindings } from "./metrics";
import { TOOLBOX_TOOLS, appVerdictView, filterStoreCertificates, findingTone, groupLetter, jarStatusView, matchingDigest, nodeHex, visibleNodes } from "./toolbox";

describe("toolbox", () => {
  it("lists every tool once", () => {
    expect(new Set(TOOLBOX_TOOLS.map((t) => t.id)).size).toBe(TOOLBOX_TOOLS.length);
  });

  it("letters key groups", () => {
    expect([1, 2, 3].map(groupLetter)).toEqual(["A", "B", "C"]);
  });

  it("hides the descendants of folded ASN.1 nodes only", () => {
    const nodes = [0, 1, 2, 3, 2, 1].map((depth) => ({ depth }));
    expect(visibleNodes(nodes, new Set())).toEqual([0, 1, 2, 3, 4, 5]);
    expect(visibleNodes(nodes, new Set([2]))).toEqual([0, 1, 2, 4, 5]);
    expect(visibleNodes(nodes, new Set([1, 2]))).toEqual([0, 1, 5]);
    expect(visibleNodes(nodes, new Set([0]))).toEqual([0]);
  });

  it("cuts a value's hex with or without its header", () => {
    const hex = "3003020105";
    const node = { offset: 2, header_len: 2, length: 1 };
    expect(nodeHex(hex, node, false)).toBe("05");
    expect(nodeHex(hex, node, true)).toBe("020105");
  });

  it("finds which digest a published checksum is", () => {
    const digests = { size: 3, md5: "aa11", sha1: "bb22", sha256: "cc33" };
    for (const expected of ["CC33", " cc:33 ", "sha256:cc33", "SHA-256:CC33", "cc33  release.tar.gz", "cc33 *release.tar.gz", "cc 33"]) {
      expect(matchingDigest(digests, expected), expected).toBe("sha256");
    }
    expect(matchingDigest(digests, "bb22")).toBe("sha1");
    for (const expected of ["", "cc3", "cc333", "3"]) expect(matchingDigest(digests, expected), expected).toBeNull();
  });

  it("never colours a JAR that is not fully verified as success", () => {
    expect((["verified", "incomplete", "unsigned", "failed"] as const).map((s) => jarStatusView(s).tone)).toEqual(["success", "warning", "warning", "danger"]);
  });

  it("takes file findings from keystores that carry a report", () => {
    const finding = { severity: "high" as const, title: "RC2 encryption", detail: "d" };
    const stores = [
      { id: "a", container: { format: "PKCS12", sections: [], notes: [], findings: [finding] } },
      { id: "b" },
    ] as unknown as KeystoreFile[];
    expect(containerFindings(stores)).toEqual([{ keystore: stores[0], finding }]);
    expect(["high", "medium", "low"].map(findingTone)).toEqual(["danger", "warning", "neutral"]);
  });
});

describe("filterStoreCertificates", () => {
  const one = { certificate: { subject: "CN=Example Root, O=Acme", issuer: "CN=Example Root", serial_number: "0A1B2C3D", sans: ["DNS:acme.test"], sha256_fingerprint: "AA:BB:CC:DD:EE:FF", sha1_fingerprint: "11:22:33:44" } };
  it("matches names, SANs, serials and fingerprints with or without colons", () => {
    for (const q of ["acme", "EXAMPLE root", "acme.test", "0a1b2c", "aabbccdd", "aa:bb:cc", ""]) expect(filterStoreCertificates([one], q)).toHaveLength(1);
    for (const q of ["nothing", "ffffff"]) expect(filterStoreCertificates([one], q)).toHaveLength(0);
  });
});

describe("appVerdictView", () => {
  it("never words a failed or unsigned app as verified", () => {
    expect(appVerdictView({ format: "apk", verified: true, schemes: [{ status: "verified" }] }).title).toBe("Verified");
    expect(appVerdictView({ format: "apk", verified: false, schemes: [{ status: "absent" }] }).title).toBe("Unsigned");
    expect(appVerdictView({ format: "apk", verified: false, schemes: [{ status: "verified" }, { status: "failed" }] }).tone).toBe("danger");
    expect((["verified", "expired", "failed", "unsigned"] as const).map((status) => appVerdictView({ format: "pe", status }).tone)).toEqual(["success", "warning", "danger", "warning"]);
  });
});
