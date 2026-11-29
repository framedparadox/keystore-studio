import React from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import type { KeystoreEntry } from "../types/crypto";
import { AlgorithmCell, ValidityCell } from "./entry";

const entry: KeystoreEntry = {
  id: "certificate",
  alias: "certificate",
  entry_type: "TrustedCertificate",
  algorithm: "RSA",
  key_size: 2048,
  creation_date: "2023-01-01",
  expiry_date: "2024-01-01",
  subject: "CN=certificate",
  issuer: "CN=certificate",
  serial_number: "01",
  sha256_fingerprint: "",
  sha1_fingerprint: "",
  chain_length: 0,
  certificate_chain: [],
  locked: false,
  labels: [],
  is_expired: true,
  is_weak: false,
  weak_reasons: [],
  is_post_quantum: false,
};

describe("ValidityCell", () => {
  it("says how long is left, or how long ago it expired, with an accessible description", () => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date("2025-01-01T00:00:00Z"));
    try {
      const expired = renderToStaticMarkup(<ValidityCell entry={entry} />);
      expect(expired).toContain('aria-label="Expired 1y ago"');
      expect(expired).toContain(">1y ago</span>");
      expect(renderToStaticMarkup(<ValidityCell entry={{ ...entry, expiry_date: "2026-01-01" }} />)).toContain(">1y left</span>");
    } finally {
      vi.useRealTimers();
    }
  });
});

describe("AlgorithmCell", () => {
  it("calls a stored password a password, not a cipher with a key size", () => {
    const html = renderToStaticMarkup(<AlgorithmCell entry={{ ...entry, entry_type: "SecretKey", algorithm: "PBEWithMD5AndDES", key_size: 136 }} />);
    expect(html).toContain(">Password</span>");
    expect(html).not.toContain("136");
    expect(html).not.toContain("MD5");
  });
});

describe("AlgorithmCell for post-quantum keys", () => {
  it("measures the public key in bytes", () => {
    const html = renderToStaticMarkup(<AlgorithmCell entry={{ ...entry, algorithm: "ML-DSA-65", key_size: 15616, is_post_quantum: true }} />);
    expect(html).toContain("1952-byte key");
    expect(html).not.toContain("15616");
  });
});
