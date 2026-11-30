/* Certificates a revocation check has answered "revoked" for since the app started. A status badge
   must not keep saying "Healthy" about one of them. Kept in memory only: it is the answer to a
   check the user asked for, not a property of the file, and it is never saved. */
import { useSyncExternalStore } from "react";

let revoked: ReadonlySet<string> = new Set();
const listeners = new Set<() => void>();

/** Records one answer by SHA-256 fingerprint. An "unknown" answer says nothing: do not report it. */
export const recordRevocation = (fingerprint: string, isRevoked: boolean) => {
  if (revoked.has(fingerprint) === isRevoked) return;
  const next = new Set(revoked);
  if (isRevoked) next.add(fingerprint);
  else next.delete(fingerprint);
  revoked = next;
  listeners.forEach((l) => l());
};

/** The certificates of `chain` that chain validation reported as revoked, by the engine's wording. */
export const recordRevokedProblems = (chain: { subject: string; sha256_fingerprint: string }[], problems: string[]) => {
  for (const c of chain) if (problems.some((p) => p.startsWith(`${c.subject} has been revoked`))) recordRevocation(c.sha256_fingerprint, true);
};

export const forgetRevocations = () => {
  revoked = new Set();
  listeners.forEach((l) => l());
};

const subscribe = (listener: () => void) => {
  listeners.add(listener);
  return () => void listeners.delete(listener);
};

export const useRevoked = (): ReadonlySet<string> => useSyncExternalStore(subscribe, () => revoked, () => revoked);
