import React from "react";
import type { SshCertificate } from "../types/crypto";
import { Badge, KeyValueTable } from "./ui";

const list = (items: string[], none: string) =>
  items.length ? (
    <ul className="space-y-0.5">
      {items.map((i, n) => (
        <li key={n} className="break-all">
          {i}
        </li>
      ))}
    </ul>
  ) : (
    <span className="text-faint">{none}</span>
  );

const option = (o: { name: string; value: string }) => (o.value ? `${o.name} = ${o.value}` : o.name);

/** The fields of an OpenSSH certificate, in the order `ssh-keygen -L` prints them. */
export const SshCertificateView: React.FC<{ cert: SshCertificate }> = ({ cert }) => (
  <div className="space-y-3" data-testid="ssh-certificate">
    <div className="flex flex-wrap items-center gap-2">
      <Badge tone="brand" className="capitalize">
        {cert.certificate_type} certificate
      </Badge>
      <Badge tone={cert.validity === "current" ? "success" : "danger"}>{cert.validity === "current" ? "In its validity period" : cert.validity === "expired" ? "Expired" : "Not yet valid"}</Badge>
      <Badge tone={cert.signature_valid ? "success" : cert.signature_valid === false ? "danger" : "warning"}>
        {cert.signature_valid ? "CA signature verifies" : cert.signature_valid === false ? "CA signature invalid" : "CA signature not checked"}
      </Badge>
    </div>
    <KeyValueTable
      items={[
        { label: "Type", value: cert.key_type, mono: true },
        { label: "Certified key", value: cert.public_key_fingerprint, mono: true },
        { label: "Signing CA", value: `${cert.ca_key_type} ${cert.ca_fingerprint} (using ${cert.signature_algorithm})`, mono: true },
        { label: "Key ID", value: cert.key_id || "(empty)", mono: true },
        { label: "Serial", value: cert.serial, mono: true },
        { label: "Valid", value: `from ${cert.valid_after} to ${cert.valid_before}` },
        { label: "Principals", value: list(cert.principals, "None: valid for any principal"), mono: true },
        { label: "Critical options", value: list(cert.critical_options.map(option), "None"), mono: true },
        { label: "Extensions", value: list(cert.extensions.map(option), "None"), mono: true },
        ...(cert.comment ? [{ label: "Comment", value: cert.comment }] : []),
      ]}
    />
    <p className="text-[12px] text-faint">The signature check shows the certificate is unaltered and which CA key signed it, not that you should trust that CA.</p>
  </div>
);
