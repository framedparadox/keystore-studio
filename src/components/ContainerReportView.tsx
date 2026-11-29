import React from "react";
import type { ContainerReport } from "../types/crypto";
import { findingTone } from "../lib/toolbox";
import { Alert, Badge, KeyValueTable, SectionLabel } from "./ui";

/** How a keystore file protects its contents: what is weak, then the details by part of the file. */
export const ContainerReportView: React.FC<{ report: ContainerReport }> = ({ report }) => (
  <div className="space-y-4" data-testid="container-report">
    {report.findings.length === 0 ? (
      <Alert tone="success">Nothing weak among the protections that could be read. This covers only the checks Keystore Studio makes.</Alert>
    ) : (
      <ul className="space-y-2" data-testid="container-findings">
        {report.findings.map((f) => (
          <li key={f.title} className="flex items-start gap-2.5 text-[13px]">
            <Badge tone={findingTone(f.severity)} className="mt-0.5 capitalize">
              {f.severity}
            </Badge>
            <div>
              <span className="font-semibold text-ink">{f.title}</span>
              <p className="text-muted">{f.detail}</p>
            </div>
          </li>
        ))}
      </ul>
    )}
    {report.sections.map((s) => (
      <section key={s.title}>
        <SectionLabel className="mb-1.5">{s.title}</SectionLabel>
        {s.rows.length ? (
          <KeyValueTable items={s.rows.map((r, i) => ({ label: s.rows.findIndex((x) => x.label === r.label) === i ? r.label : `${r.label} (${i + 1})`, value: r.value }))} />
        ) : (
          <p className="text-[12.5px] text-faint">Empty.</p>
        )}
      </section>
    ))}
    {report.notes.map((n) => (
      <p key={n} className="text-[12px] text-faint">
        {n}
      </p>
    ))}
  </div>
);
