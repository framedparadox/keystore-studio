import React, { useState } from "react";
import { ListChecks } from "lucide-react";
import type { LintProfile, LintReport } from "../../types/crypto";
import { api, errorMessage } from "../../lib/api";
import { FILTERS } from "../../lib/files";
import { Button, Select, Spinner, useToast } from "../../components/ui";
import { FileOrPaste, ResultPane } from "../../components/FileInput";
import { LINT_PROFILES, LintResult } from "../../components/LintReport";

export const LintTool: React.FC = () => {
  const toast = useToast();
  const [path, setPath] = useState<string | null>(null);
  const [text, setText] = useState("");
  const [profile, setProfile] = useState<LintProfile>("auto");
  const [reports, setReports] = useState<LintReport[] | null>(null);
  const [busy, setBusy] = useState(false);
  const run = async () => {
    setBusy(true);
    try {
      setReports(await api.lintCertificates(path ? { path } : { text }, profile));
    } catch (err) {
      setReports(null);
      toast.error(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };
  return (
    <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
      <div className="lg:col-span-5 space-y-4">
        <FileOrPaste
          label="Certificates"
          path={path}
          setPath={(p) => {
            setPath(p);
            setReports(null);
          }}
          text={text}
          setText={(t) => {
            setText(t);
            setReports(null);
          }}
          placeholder="-----BEGIN CERTIFICATE-----"
          filters={[FILTERS.certificates]}
          testId="lint-input"
        />
        <Select
          label="Profile"
          value={profile}
          onChange={(e) => {
            setProfile(e.target.value as LintProfile);
            setReports(null);
          }}
          hint="Automatic uses the public profile only for certificates with Certificate Transparency timestamps."
          data-testid="lint-profile"
        >
          {LINT_PROFILES.map((p) => (
            <option key={p.value} value={p.value}>
              {p.label}
            </option>
          ))}
        </Select>
        <Button variant="primary" className="w-full" icon={ListChecks} onClick={run} disabled={busy || (!path && !text.trim())} data-testid="lint-run">
          {busy && <Spinner />} Run selected checks
        </Button>
      </div>
      <ResultPane empty="Selected checks on each certificate: names, key usage, identifiers, key and signature strength, lifetime. This is not a compliance test.">
        {reports && (
          <div className="space-y-5">
            {reports.map((r, i) => (
              <LintResult key={i} report={r} showSubject />
            ))}
          </div>
        )}
      </ResultPane>
    </div>
  );
};
