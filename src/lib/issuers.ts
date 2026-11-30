import { useEffect, useMemo, useState } from "react";
import type { CertificateInfo } from "../types/crypto";
import { api, isDesktop } from "./api";
import { candidateIssuers, issuerChain } from "./certificates";

/**
 * The issuers of `leaf` among `pool`, nearest first, each verified by signature in the engine.
 * `undefined` while that is being worked out. The browser preview has no engine and matches by
 * name and key identifier only.
 */
function useVerifiedPath(leaf: CertificateInfo | undefined, pool: CertificateInfo[]): CertificateInfo[] | undefined {
  const candidates = leaf ? candidateIssuers(leaf, pool) : [];
  const key = leaf ? [leaf, ...candidates].map((c) => c.sha256_fingerprint).join() : "";
  const [state, setState] = useState<{ key: string; path: CertificateInfo[] }>({ key: "", path: [] });
  const engine = isDesktop();
  useEffect(() => {
    if (!engine || !leaf || !candidates.length) return;
    let live = true;
    api
      .issuerPath(leaf.pem, candidates.map((c) => c.pem).join(""))
      .then((fingerprints) => fingerprints.flatMap((f) => candidates.find((c) => c.sha256_fingerprint === f) ?? []))
      .catch(() => [] as CertificateInfo[])
      .then((path) => live && setState({ key, path }));
    return () => {
      live = false;
    };
  }, [key, engine]); // eslint-disable-line react-hooks/exhaustive-deps
  return useMemo(() => {
    if (!leaf || !candidates.length) return [];
    if (!engine) return issuerChain(leaf, pool);
    return state.key === key ? state.path : undefined;
  }, [key, engine, state]); // eslint-disable-line react-hooks/exhaustive-deps
}

/** [`useVerifiedPath`], empty until it is known. */
export function useIssuerPath(leaf: CertificateInfo | undefined, pool: CertificateInfo[]): CertificateInfo[] {
  return useVerifiedPath(leaf, pool) ?? NONE;
}

const NONE: CertificateInfo[] = [];

/**
 * Whether `issuers`, nearest first, really are the chain above `leaf`: "linked" when each one
 * signed the certificate before it, "broken" when one did not.
 */
export function useChainLinks(leaf: CertificateInfo | undefined, issuers: CertificateInfo[]): "checking" | "linked" | "broken" {
  const path = useVerifiedPath(leaf, issuers);
  if (!leaf || !issuers.length) return "linked";
  if (!path) return "checking";
  return issuers.every((c, i) => path[i]?.sha256_fingerprint === c.sha256_fingerprint) ? "linked" : "broken";
}
