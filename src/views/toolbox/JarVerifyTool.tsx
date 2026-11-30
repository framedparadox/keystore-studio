import React, { useCallback, useEffect, useState } from "react";
import { FolderOpen, ShieldCheck } from "lucide-react";
import type { JarVerification, NameList } from "../../types/crypto";
import { api, errorMessage } from "../../lib/api";
import { FILTERS, pickFile } from "../../lib/files";
import { jarStatusView } from "../../lib/toolbox";
import { plural } from "../../lib/metrics";
import { useStore } from "../../state/store";
import { Alert, Badge, Button, PathText, SectionLabel, Spinner, useToast } from "../../components/ui";
import { ResultPane } from "../../components/FileInput";
import { ChainValidation, ChainView, WarningList } from "../../components/CertificateView";

let handledNonce = 0;

const Names: React.FC<{ title: string; list: NameList; tone: "danger" | "warning"; testId: string }> = ({ title, list, tone, testId }) =>
  list.count === 0 ? null : (
    <details open className="rounded-control border border-line bg-surface" data-testid={testId}>
      <summary className="cursor-pointer px-3.5 py-2 text-[13px] font-semibold text-ink flex items-center gap-2">
        {title} <Badge tone={tone}>{list.count}</Badge>
      </summary>
      <ul className="px-3.5 pb-2.5 font-mono text-[11.5px] text-ink-2 space-y-0.5 max-h-48 overflow-auto select-text">
        {list.names.map((n, i) => (
          <li key={i} className="break-all">
            {n}
          </li>
        ))}
        {list.count > list.names.length && <li className="text-faint">and {list.count - list.names.length} more</li>}
      </ul>
    </details>
  );

export const JarVerifyTool: React.FC = () => {
  const toast = useToast();
  const { toolboxRequest, settings } = useStore();
  const [path, setPath] = useState<string | null>(null);
  const [result, setResult] = useState<JarVerification | null>(null);
  const [busy, setBusy] = useState(false);
  const verify = useCallback(
    async (file: string) => {
      setBusy(true);
      setResult(null);
      try {
        setResult(await api.jarVerify(file, settings.tsaTrustPem || null));
      } catch (err) {
        toast.error(errorMessage(err));
      } finally {
        setBusy(false);
      }
    },
    [settings.tsaTrustPem, toast]
  );
  useEffect(() => {
    if (!toolboxRequest || toolboxRequest.tool !== "jar" || toolboxRequest.nonce === handledNonce) return;
    handledNonce = toolboxRequest.nonce;
    setPath(toolboxRequest.path);
    void verify(toolboxRequest.path);
  }, [toolboxRequest, verify]);
  const view = result && jarStatusView(result.status);
  return (
    <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
      <div className="lg:col-span-4 space-y-4">
        <div>
          <span className="label">Archive</span>
          <Button
            icon={FolderOpen}
            data-testid="jarverify-file"
            onClick={async () => {
              const p = await pickFile("Select a JAR, WAR or ZIP", [FILTERS.jar]).catch(() => null);
              if (p) {
                setPath(p);
                setResult(null);
              }
            }}
          >
            Choose archive…
          </Button>
          {path && <PathText path={path} copy={false} />}
        </div>
        <Button variant="primary" className="w-full" icon={ShieldCheck} onClick={() => path && void verify(path)} disabled={busy || !path} data-testid="jarverify-run">
          {busy && <Spinner />} Verify signature
        </Button>
        <p className="text-[12px] text-faint">Whether a signer's certificate should be trusted is a separate question: validate its chain below the result.</p>
      </div>
      <div className="lg:col-span-8 grid">
        <ResultPane empty="Choose a signed archive to check every file against its signature and see who signed it.">
          {result && view && (
            <div className="space-y-4" data-testid="jarverify-result">
              <Alert tone={view.tone} title={view.title} testId="jarverify-verdict">
                {result.message}
              </Alert>
              <p className="text-[12.5px] text-muted" data-testid="jarverify-counts">
                {result.signed} of {plural(result.total_files, "file")} signed and unchanged
              </p>
              <Names title="Changed after signing" list={result.modified} tone="danger" testId="jarverify-modified" />
              <Names title="Ambiguous names" list={result.ambiguous} tone="danger" testId="jarverify-ambiguous" />
              <Names title="Not signed" list={result.unsigned} tone="warning" testId="jarverify-unsigned" />
              <Names title="Listed in the manifest but missing" list={result.missing} tone="warning" testId="jarverify-missing" />
              <WarningList warnings={result.warnings} />
              {result.signers.map((s) => (
                <section key={s.signature_file} className="space-y-2" data-testid="jarverify-signer">
                  <SectionLabel className="!mb-0">{s.signature_file}</SectionLabel>
                  <p className="text-[13px] flex flex-wrap items-center gap-2">
                    <Badge tone={s.valid ? "success" : "danger"}>{s.valid ? "Signature valid" : "Not valid"}</Badge>
                    <span className="text-muted">{s.message}</span>
                  </p>
                  {s.signature_algorithm && (
                    <p className="text-[12px] text-faint">
                      {s.signature_algorithm} · {s.digest_algorithm} · covers {plural(s.entries_covered, "file")}
                      {s.signing_time ? ` · signing time ${s.signing_time} (claimed by the signer)` : ""}
                    </p>
                  )}
                  {s.timestamp && (
                    <p className="text-[12px] text-muted">
                      {s.timestamp.valid ? `Timestamped ${s.timestamp.time} by ${s.timestamp.authority}` : `Timestamp does not verify: ${s.timestamp.error ?? ""}`}
                      {s.timestamp.valid && (s.timestamp.chain_trusted === true ? " (trusted authority)" : " (authority not verified as trusted)")}
                    </p>
                  )}
                  <WarningList warnings={s.warnings} />
                  {s.certificates.length > 0 && (
                    <>
                      <ChainView certs={s.certificates} defaultOpen={-1} />
                      <ChainValidation certs={s.certificates} />
                    </>
                  )}
                </section>
              ))}
            </div>
          )}
        </ResultPane>
      </div>
    </div>
  );
};
