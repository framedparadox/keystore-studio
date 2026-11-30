import React, { useState } from "react";
import { CheckCircle2, FolderOpen, Hash, PenLine, ShieldCheck } from "lucide-react";
import type { FileDigests, FileSignResult, FileVerifyResult } from "../../types/crypto";
import { api, errorMessage } from "../../lib/api";
import { FILTERS, baseName, pickFile, pickSavePath } from "../../lib/files";
import { matchingDigest } from "../../lib/toolbox";
import { Alert, Button, Checkbox, CodeBlock, CopyButton, PathText, Segmented, Select, Spinner, TextInput, useToast } from "../../components/ui";
import { FileOrPaste, ResultPane } from "../../components/FileInput";
import { SignerSelect, usableKeyPair, useSelected, useSigners } from "../../components/SignerSelect";
import { useStore } from "../../state/store";

type Mode = "hash" | "sign" | "verify";

const DIGESTS: [keyof FileDigests, string][] = [
  ["sha256", "SHA-256"],
  ["sha384", "SHA-384"],
  ["sha512", "SHA-512"],
  ["sha1", "SHA-1"],
  ["md5", "MD5"],
];

const HashChoice: React.FC<{ value: string; onChange: (v: string) => void; verify?: boolean }> = ({ value, onChange, verify }) => (
  <Select label="Hash" value={value} onChange={(e) => onChange(e.target.value)} hint="Not used by Ed25519 keys." data-testid="files-hash-alg">
    {["SHA-256", "SHA-384", "SHA-512", ...(verify ? ["SHA-1"] : [])].map((h) => (
      <option key={h}>{h}</option>
    ))}
  </Select>
);

export const FilesTool: React.FC = () => {
  const toast = useToast();
  const { keystores } = useStore();
  const signers = useSigners(usableKeyPair);
  const [signer, signerId, setSignerId] = useSelected(signers);
  const [mode, setMode] = useState<Mode>("hash");
  const [path, setPath] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [digests, setDigests] = useState<FileDigests | null>(null);
  const [expected, setExpected] = useState("");
  const [hash, setHash] = useState("SHA-256");
  const [pss, setPss] = useState(false);
  const [base64, setBase64] = useState(false);
  const [signed, setSigned] = useState<FileSignResult | null>(null);
  const [sigPath, setSigPath] = useState<string | null>(null);
  const [sigText, setSigText] = useState("");
  const [keyPath, setKeyPath] = useState<string | null>(null);
  const [keyText, setKeyText] = useState("");
  const [verified, setVerified] = useState<FileVerifyResult | null>(null);
  const clear = () => {
    setDigests(null);
    setSigned(null);
    setVerified(null);
  };
  const during = async (work: () => Promise<void>) => {
    setBusy(true);
    clear();
    try {
      await work();
    } catch (err) {
      toast.error(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };
  const runHash = () => during(async () => setDigests(await api.fileDigests(path!)));
  const runSign = () =>
    during(async () => {
      const outputPath = await pickSavePath("Save signature as", `${baseName(path!)}.sig`);
      if (!outputPath) return;
      setSigned(await api.fileSign({ inputPath: path!, outputPath, signerEntry: signer!.entry, hash, pss: pss && signer!.entry.algorithm === "RSA", base64 }));
    });
  const runVerify = () =>
    during(async () =>
      setVerified(await api.fileVerify({ inputPath: path!, signature: sigPath ? { path: sigPath } : { text: sigText }, key: keyPath ? { path: keyPath } : { text: keyText }, hash, pss }))
    );
  const match = digests ? matchingDigest(digests as unknown as Record<string, string | number>, expected) : null;
  const publicKeys = keystores.flatMap((k) => k.entries.filter((e) => e.public_key_pem).map((e) => ({ id: e.id, label: `${e.alias} · ${k.name}`, pem: e.public_key_pem! })));
  return (
    <div className="space-y-4">
      <Segmented
        label="File operation"
        value={mode}
        onChange={(m) => {
          setMode(m);
          clear();
        }}
        options={[
          { value: "hash", label: <><Hash className="w-3.5 h-3.5" /> Checksums</>, testId: "files-mode-hash" },
          { value: "sign", label: <><PenLine className="w-3.5 h-3.5" /> Sign</>, testId: "files-mode-sign" },
          { value: "verify", label: <><ShieldCheck className="w-3.5 h-3.5" /> Verify</>, testId: "files-mode-verify" },
        ]}
      />
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <div className="lg:col-span-5 space-y-4">
          <div>
            <span className="label">File</span>
            <Button
              icon={FolderOpen}
              data-testid="files-input"
              onClick={async () => {
                const p = await pickFile("Select a file", [FILTERS.any]).catch(() => null);
                if (p) {
                  setPath(p);
                  clear();
                }
              }}
            >
              Choose file…
            </Button>
            {path && <PathText path={path} copy={false} />}
          </div>
          {mode === "hash" && (
            <Button variant="primary" className="w-full" icon={Hash} onClick={runHash} disabled={busy || !path} data-testid="files-hash-run">
              {busy && <Spinner />} Compute checksums
            </Button>
          )}
          {mode === "sign" && (
            <>
              <SignerSelect label="Signing key" candidates={signers} value={signerId} onChange={setSignerId} emptyHint="Open a keystore with a key pair to sign files." testId="files-signer" />
              <HashChoice value={hash} onChange={setHash} />
              {signer?.entry.algorithm === "RSA" && <Checkbox checked={pss} onChange={setPss} label="Use RSA-PSS padding" hint="Otherwise PKCS#1 v1.5, openssl's default." testId="files-pss" />}
              <Checkbox checked={base64} onChange={setBase64} label="Write the signature as base64 text" testId="files-base64" />
              <Button variant="primary" className="w-full" icon={PenLine} onClick={runSign} disabled={busy || !path || !signer} data-testid="files-sign-run">
                {busy && <Spinner />} Sign file…
              </Button>
            </>
          )}
          {mode === "verify" && (
            <>
              <FileOrPaste label="Signature" path={sigPath} setPath={(p) => (setSigPath(p), clear())} text={sigText} setText={(t) => (setSigText(t), clear())} placeholder="Base64 signature, or choose the .sig file" filters={[FILTERS.cms]} rows={3} testId="files-signature" />
              {publicKeys.length > 0 && (
                <Select
                  label="Use the key of an open entry"
                  value=""
                  onChange={(e) => {
                    const chosen = publicKeys.find((k) => k.id === e.target.value);
                    if (chosen) {
                      setKeyPath(null);
                      setKeyText(chosen.pem);
                      clear();
                    }
                  }}
                  data-testid="files-key-entry"
                >
                  <option value="">Choose an entry to fill in its public key…</option>
                  {publicKeys.map((k) => (
                    <option key={k.id} value={k.id}>
                      {k.label}
                    </option>
                  ))}
                </Select>
              )}
              <FileOrPaste label="Public key or certificate" path={keyPath} setPath={(p) => (setKeyPath(p), clear())} text={keyText} setText={(t) => (setKeyText(t), clear())} placeholder="-----BEGIN PUBLIC KEY-----" filters={[FILTERS.keys, FILTERS.certificates]} rows={4} testId="files-key" />
              <HashChoice value={hash} onChange={setHash} verify />
              <Checkbox checked={pss} onChange={setPss} label="The signature uses RSA-PSS padding" testId="files-pss" />
              <Button variant="primary" className="w-full" icon={ShieldCheck} onClick={runVerify} disabled={busy || !path || (!sigPath && !sigText.trim()) || (!keyPath && !keyText.trim())} data-testid="files-verify-run">
                {busy && <Spinner />} Verify signature
              </Button>
            </>
          )}
        </div>
        <ResultPane
          empty={
            mode === "hash"
              ? "Choose a file to compute its checksums and compare them with a published one."
              : mode === "sign"
                ? "A detached signature that openssl dgst can check. Ed25519 signs the file itself, as openssl pkeyutl -rawin does."
                : "Check a detached signature made by openssl dgst, openssl pkeyutl -rawin or this app."
          }
        >
          {digests && (
            <div className="space-y-3" data-testid="files-digests">
              <p className="text-[12.5px] text-muted">{digests.size.toLocaleString()} bytes</p>
              <TextInput label="Expected checksum" value={expected} onChange={(e) => setExpected(e.target.value)} placeholder="Paste the published checksum to compare" data-testid="files-expected" />
              {expected.trim() && (
                <Alert tone={match ? "success" : "danger"} testId="files-compare">
                  {match ? `Matches the ${DIGESTS.find(([k]) => k === match)?.[1]} checksum.` : "Does not match any checksum of this file."}
                </Alert>
              )}
              <ul className="space-y-2">
                {DIGESTS.map(([key, label]) => (
                  <li key={key} className="rounded-control border border-line bg-surface px-3 py-2">
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-[12px] font-semibold text-faint flex items-center gap-1.5">
                        {label}
                        {match === key && <CheckCircle2 className="w-3.5 h-3.5 text-success" aria-label="matches" />}
                        {(key === "md5" || key === "sha1") && <span className="font-normal">(not safe against tampering)</span>}
                      </span>
                      <CopyButton value={String(digests[key])} label={`Copy ${label}`} />
                    </div>
                    <div className="font-mono text-[11.5px] break-all select-text" data-testid={`files-${key}`}>
                      {digests[key]}
                    </div>
                  </li>
                ))}
              </ul>
            </div>
          )}
          {signed && (
            <div className="space-y-3" data-testid="files-signed">
              <Alert tone="success" title="File signed">
                {signed.algorithm} · {signed.byte_length} bytes written to {signed.path}
              </Alert>
              <CodeBlock label="Check with openssl (public.pem is the signer's public key)" value={signed.openssl_check} wrap />
            </div>
          )}
          {verified && (
            <Alert tone={verified.valid ? "success" : "danger"} testId="files-verdict">
              {verified.message}
            </Alert>
          )}
        </ResultPane>
      </div>
    </div>
  );
};
