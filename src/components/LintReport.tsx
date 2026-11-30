import React, { useState } from "react";
import { ListChecks } from "lucide-react";
import type { LintProfile, LintReport } from "../types/crypto";
import { api, errorMessage } from "../lib/api";
import { cnOf } from "../lib/keystore";
import { Alert, Badge, Button, Select, Spinner } from "./ui";

export const LINT_PROFILES: { value: LintProfile; label: string }[] = [
  { value: "auto", label: "Automatic" },
  { value: "private", label: "Private PKI" },
  { value: "web", label: "Public Web PKI (TLS)" },
];

const TONE = { error: "danger", warning: "warning", notice: "neutral" } as const;

/** What the selected checks found in one certificate. Never worded as compliance. */
export const LintResult: React.FC<{ report: LintReport; showSubject?: boolean }> = ({ report, showSubject }) => (
  <div className="space-y-2" data-testid="lint-report">
    <p className="text-[12.5px] text-muted">
      {showSubject && <span className="font-semibold text-ink">{cnOf(report.subject) || "(empty subject)"} · </span>}
      Selected checks, {report.profile === "web" ? "public Web PKI" : "private PKI"} profile, {report.kind}
    </p>
    {report.findings.length === 0 ? (
      <Alert tone="success">No findings in these selected checks. That is not a statement that the certificate meets any standard.</Alert>
    ) : (
      <ul className="rounded-card border border-line bg-surface divide-y divide-line">
        {report.findings.map((f, i) => (
          <li key={i} className="px-3.5 py-2.5 flex items-start gap-2.5 text-[13px]" data-testid="lint-finding" data-rule={f.id}>
            <Badge tone={TONE[f.severity]} className="mt-0.5 capitalize">
              {f.severity}
            </Badge>
            <div className="min-w-0">
              <span className="font-semibold text-ink">{f.title}</span>
              <p className="text-muted break-words">{f.detail}</p>
              <p className="text-[11.5px] text-faint">{f.reference}</p>
            </div>
          </li>
        ))}
      </ul>
    )}
  </div>
);

/** The checks on demand, inside a certificate's details. */
export const LintSection: React.FC<{ pem: string }> = ({ pem }) => {
  const [profile, setProfile] = useState<LintProfile>("auto");
  const [report, setReport] = useState<LintReport | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const run = async (next: LintProfile) => {
    setBusy(true);
    setError(null);
    try {
      setReport((await api.lintCertificates({ text: pem }, next))[0] ?? null);
    } catch (err) {
      setReport(null);
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };
  return (
    <div className="space-y-2.5">
      <div className="flex flex-wrap items-center gap-2">
        <Button icon={ListChecks} onClick={() => void run(profile)} disabled={busy} data-testid="cert-lint-run">
          {busy && <Spinner />} Run checks
        </Button>
        <div className="w-52">
          <Select
            aria-label="Check profile"
            value={profile}
            onChange={(e) => {
              const next = e.target.value as LintProfile;
              setProfile(next);
              if (report) void run(next);
            }}
            data-testid="cert-lint-profile"
          >
            {LINT_PROFILES.map((p) => (
              <option key={p.value} value={p.value}>
                {p.label}
              </option>
            ))}
          </Select>
        </div>
      </div>
      {error && <Alert tone="danger">{error}</Alert>}
      {report && <LintResult report={report} />}
    </div>
  );
};
