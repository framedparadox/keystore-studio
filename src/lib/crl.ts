import type { CrlInfo, RevokedCertEntry } from "../types/crypto";
import { cnOf } from "./keystore";

/**
 * What opening an existing CRL does when the next one is being prepared for `caName`. `crl` must
 * have been read with that CA's certificate. Another CA's list is refused: its serial numbers must
 * not end up in a CRL this CA signs. CRL numbers must increase, so the number never goes down.
 */
export function importCrl(crl: CrlInfo, caName: string, currentNumber: number): { error: string } | { revoked: RevokedCertEntry[]; next: number } {
  if (crl.signature_valid !== true) return { error: `That CRL is not signed by ${caName} (it names ${cnOf(crl.issuer)} as its issuer). Nothing was loaded.` };
  return { revoked: crl.revoked_entries, next: Math.max(currentNumber || 1, Number(crl.crl_number ?? 0) + 1) };
}
