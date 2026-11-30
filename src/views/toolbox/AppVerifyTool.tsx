import React, { useState } from "react";
import { FolderOpen, ShieldCheck } from "lucide-react";
import type { AppSignatureReport, ApkScheme, PeSignature } from "../../types/crypto";
import { api, errorMessage } from "../../lib/api";
import { FILTERS, pickFile } from "../../lib/files";
import { appVerdictView } from "../../lib/toolbox";
import { Alert, Badge, Button, PathText, SectionLabel, Spinner, useToast } from "../../components/ui";
import { ResultPane } from "../../components/FileInput";
import { ChainView, WarningList } from "../../components/CertificateView";

const SchemeView: React.FC<{ scheme: ApkScheme }> = ({ scheme }) => (
  <section className="space-y-2" data-testid="appsig-scheme" data-scheme={scheme.scheme} data-status={scheme.status}>
    <p className="text-[13px] flex items-center gap-2">
      <span className="font-semibold text-ink">Signature scheme {scheme.scheme}</span>
      <Badge tone={scheme.status === "verified" ? "success" : scheme.status === "failed" ? "danger" : "neutral"}>{scheme.status === "absent" ? "Not present" : scheme.status === "failed" ? "Failed" : "Verified"}</Badge>
    </p>
    {scheme.problems.map((p) => (
      <p key={p} className="text-[12.5px] text-danger break-words">
        {p}
      </p>
    ))}
    {scheme.signers.map((s, i) => (
      <div key={i} className="space-y-1.5" data-testid="appsig-signer">
        <p className="text-[12px] text-faint">
          {s.algorithms.join(", ")}
          {s.min_sdk != null ? ` · Android API ${s.min_sdk} to ${s.max_sdk === 2147483647 ? "any" : s.max_sdk}` : ""}
        </p>
        {s.lineage.length > 0 && <p className="text-[12px] text-muted break-words">Signing key history: {s.lineage.join(" → ")}</p>}
        {s.certificates.length > 0 && <ChainView certs={s.certificates} defaultOpen={-1} />}
      </div>
    ))}
  </section>
);

const PeSignatureView: React.FC<{ signature: PeSignature }> = ({ signature: s }) => (
  <section className="space-y-2" data-testid="appsig-signer">
    <SectionLabel className="!mb-0">{s.nested ? "Nested signature" : "Signature"}</SectionLabel>
    <p className="text-[13px] flex flex-wrap items-center gap-2">
      <Badge tone={!s.verified ? "danger" : s.expired ? "warning" : "success"}>{!s.verified ? "Not valid" : s.expired ? "Certificate expired" : "Signature valid"}</Badge>
      <span className="text-muted break-all">{s.signer_subject}</span>
    </p>
    {s.problems.map((p) => (
      <p key={p} className="text-[12.5px] text-danger break-words">
        {p}
      </p>
    ))}
    <p className="text-[12px] text-faint break-all">
      {s.signature_algorithm} · {s.digest_algorithm} file digest <span className="font-mono">{s.file_digest}</span>
      {s.file_digest !== s.signed_digest && (
        <>
          {" "}
          (signed: <span className="font-mono">{s.signed_digest}</span>)
        </>
      )}
    </p>
    {s.timestamp && <p className="text-[12px] text-muted">{s.timestamp.valid ? `Timestamped ${s.timestamp.time} by ${s.timestamp.authority} (authority not verified as trusted)` : `Timestamp does not verify: ${s.timestamp.error ?? ""}`}</p>}
    <WarningList warnings={s.notes} />
    {s.certificates.length > 0 && <ChainView certs={s.certificates} defaultOpen={-1} />}
  </section>
);

export const AppVerifyTool: React.FC = () => {
  const toast = useToast();
  const [path, setPath] = useState<string | null>(null);
  const [result, setResult] = useState<AppSignatureReport | null>(null);
  const [busy, setBusy] = useState(false);
  const verify = async () => {
    if (!path) return;
    setBusy(true);
    setResult(null);
    try {
      setResult(await api.verifyAppSignature(path));
    } catch (err) {
      toast.error(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };
  const view = result && appVerdictView(result);
  return (
    <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
      <div className="lg:col-span-4 space-y-4">
        <div>
          <span className="label">App or Windows program</span>
          <Button
            icon={FolderOpen}
            data-testid="appsig-file"
            onClick={async () => {
              const p = await pickFile("Select an APK, EXE or DLL", [FILTERS.apps]).catch(() => null);
              if (p) {
                setPath(p);
                setResult(null);
              }
            }}
          >
            Choose file…
          </Button>
          {path && <PathText path={path} copy={false} />}
        </div>
        <Button variant="primary" className="w-full" icon={ShieldCheck} onClick={() => void verify()} disabled={busy || !path} data-testid="appsig-run">
          {busy && <Spinner />} Verify signature
        </Button>
        <p className="text-[12px] text-faint">Android APK (schemes v1, v2, v3, v3.1) and Windows Authenticode (.exe, .dll, .sys, .efi). Verification only: no trust or revocation decision is made.</p>
      </div>
      <div className="lg:col-span-8 grid">
        <ResultPane empty="Choose an APK or a Windows program to check its signature and see who signed it.">
          {result && view && (
            <div className="space-y-4" data-testid="appsig-result">
              <Alert tone={view.tone} title={view.title} testId="appsig-verdict">
                {result.message}
              </Alert>
              {result.format === "apk" ? (
                <>
                  <WarningList warnings={result.warnings} />
                  {result.schemes.map((s) => (
                    <SchemeView key={s.scheme} scheme={s} />
                  ))}
                </>
              ) : (
                <>
                  <p className="text-[12.5px] text-muted">{result.kind} file</p>
                  {result.signatures.map((s, i) => (
                    <PeSignatureView key={i} signature={s} />
                  ))}
                </>
              )}
            </div>
          )}
        </ResultPane>
      </div>
    </div>
  );
};
