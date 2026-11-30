import React, { useState } from "react";
import { FolderOpen, SearchCheck } from "lucide-react";
import type { ContainerReport } from "../../types/crypto";
import { api, errorMessage } from "../../lib/api";
import { FILTERS, pickFile } from "../../lib/files";
import { Button, PasswordInput, PathText, Spinner, useToast } from "../../components/ui";
import { ResultPane } from "../../components/FileInput";
import { ContainerReportView } from "../../components/ContainerReportView";

export const ContainerTool: React.FC = () => {
  const toast = useToast();
  const [path, setPath] = useState<string | null>(null);
  const [password, setPassword] = useState("");
  const [report, setReport] = useState<ContainerReport | null>(null);
  const [busy, setBusy] = useState(false);
  const run = async () => {
    if (!path) return;
    setBusy(true);
    try {
      setReport(await api.containerReport({ path }, password || null));
    } catch (err) {
      setReport(null);
      toast.error(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };
  return (
    <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
      <div className="lg:col-span-5 space-y-4">
        <div>
          <span className="label">Keystore file</span>
          <Button
            icon={FolderOpen}
            data-testid="container-file"
            onClick={async () => {
              const p = await pickFile("Select a keystore", [FILTERS.keystores]).catch(() => null);
              if (p) {
                setPath(p);
                setReport(null);
              }
            }}
          >
            Choose keystore…
          </Button>
          {path && <PathText path={path} copy={false} />}
        </div>
        <PasswordInput
          label="Password (optional)"
          hint="Without it the report shows what the file reveals in the clear. With it, the integrity check is verified and encrypted parts are listed."
          value={password}
          onChange={(p) => {
            setPassword(p);
            setReport(null);
          }}
          data-testid="container-password"
        />
        <Button variant="primary" className="w-full" icon={SearchCheck} onClick={run} disabled={busy || !path} data-testid="container-run">
          {busy && <Spinner />} Report protection
        </Button>
      </div>
      <ResultPane empty="Choose a PKCS#12, JKS, JCEKS or BCFKS file to see its integrity check, encryption, key derivation and iteration counts. No keys or secrets are shown.">
        {report && <ContainerReportView report={report} />}
      </ResultPane>
    </div>
  );
};
