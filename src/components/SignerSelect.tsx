import React, { useEffect, useMemo, useState } from "react";
import { Unlock } from "lucide-react";
import type { KeystoreEntry, OpenKeystore } from "../types/crypto";
import { cnOf } from "../lib/keystore";
import { useStore } from "../state/store";
import { Alert, Button, Select } from "./ui";

export interface Candidate {
  entry: KeystoreEntry;
  ks: OpenKeystore;
}

export function useSigners(filter: (e: KeystoreEntry) => boolean): Candidate[] {
  const { keystores } = useStore();
  return useMemo(() => keystores.flatMap((ks) => ks.entries.filter(filter).map((entry) => ({ entry, ks }))), [keystores]); // eslint-disable-line react-hooks/exhaustive-deps
}

export const usableKeyPair = (e: KeystoreEntry) => e.entry_type === "KeyPair" && !e.locked && !!e.private_key_pem && ["RSA", "ECDSA", "Ed25519", "DSA"].includes(e.algorithm);

/** Key picker. A locked key pair can be chosen; it must be unlocked before it signs anything. */
export const SignerSelect: React.FC<{ label: string; candidates: Candidate[]; value: string; onChange: (id: string) => void; emptyHint: string; testId?: string; publicOnly?: boolean }> = ({
  label,
  candidates,
  value,
  onChange,
  emptyHint,
  testId,
  publicOnly,
}) => {
  const { isKeyLocked, ensureKeyAccess } = useStore();
  if (candidates.length === 0) {
    return (
      <Alert tone="info" title={label}>
        {emptyHint}
      </Alert>
    );
  }
  const chosen = candidates.find((c) => c.entry.id === value);
  const locked = !publicOnly && !!chosen && isKeyLocked(chosen.entry);
  return (
    <div className="space-y-2">
      <Select label={label} value={value} onChange={(e) => onChange(e.target.value)} data-testid={testId}>
        {candidates.map((c) => (
          <option key={c.entry.id} value={c.entry.id}>
            {c.entry.alias} — {c.entry.entry_type === "SecretKey" ? c.entry.algorithm : `${cnOf(c.entry.subject)} (${c.entry.algorithm})`} · {c.ks.name}
            {!publicOnly && isKeyLocked(c.entry) ? " · locked" : ""}
          </option>
        ))}
      </Select>
      {locked && chosen && (
        <Alert
          tone="warning"
          title={`'${chosen.entry.alias}' is locked`}
          action={
            <Button size="sm" icon={Unlock} onClick={() => ensureKeyAccess(chosen.ks.id, [chosen.entry.id])} data-testid={testId ? `${testId}-unlock` : undefined}>
              Unlock…
            </Button>
          }
        >
          Enter its key password to sign with it.
        </Alert>
      )}
    </div>
  );
};

/** How an RSA key signs certificates, requests and CRLs. Shown only when the signing key is RSA. */
export const RsaSignatureSelect: React.FC<{ value: string; onChange: (v: string) => void; testId: string }> = ({ value, onChange, testId }) => (
  <Select label="Signature" value={value} onChange={(e) => onChange(e.target.value)} data-testid={testId} hint={value.endsWith("-PSS") ? "RSASSA-PSS. Some older software cannot verify it." : undefined}>
    {["SHA256", "SHA384", "SHA512"].map((h) => (
      <option key={h} value={h}>
        SHA-{h.slice(3)} with RSA (PKCS#1 v1.5)
      </option>
    ))}
    {["SHA256", "SHA384", "SHA512"].map((h) => (
      <option key={`${h}-PSS`} value={`${h}-PSS`}>
        SHA-{h.slice(3)} with RSA-PSS
      </option>
    ))}
  </Select>
);

/** The chosen candidate, or null while none is chosen or the chosen key is still locked. */
export const useSelected = (candidates: Candidate[]) => {
  const { isKeyLocked } = useStore();
  const [id, setId] = useState("");
  useEffect(() => {
    if (!candidates.some((c) => c.entry.id === id)) setId((candidates.find((c) => !isKeyLocked(c.entry)) ?? candidates[0])?.entry.id ?? "");
  }, [candidates, id]); // eslint-disable-line react-hooks/exhaustive-deps
  const chosen = candidates.find((c) => c.entry.id === id) ?? null;
  return [chosen && !isKeyLocked(chosen.entry) ? chosen : null, id, setId] as const;
};
