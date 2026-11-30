import React, { useState } from "react";
import { Repeat, Save } from "lucide-react";
import type { SignedCertificateResult } from "../../types/crypto";
import { api, errorMessage } from "../../lib/api";
import { FILTERS, safeFileStem } from "../../lib/files";
import { cnOf, isCaEntry, splitList } from "../../lib/keystore";
import { Alert, Button, Checkbox, CodeBlock, Spinner, TextInput, useToast } from "../../components/ui";
import { FileOrPaste, ResultPane } from "../../components/FileInput";
import { RsaSignatureSelect, SignerSelect, useSelected, useSigners } from "../../components/SignerSelect";
import { CertificateDetails } from "../../components/CertificateView";
import { useSaveText } from "../../components/EntryDialogs";
import { TerminalHint } from "../../components/Terminal";

export const ReissueTool: React.FC = () => {
  const toast = useToast();
  const saveText = useSaveText();
  const cas = useSigners(isCaEntry);
  const [ca, caId, setCaId] = useSelected(cas);
  const [path, setPath] = useState<string | null>(null);
  const [text, setText] = useState("");
  const [keepDates, setKeepDates] = useState(true);
  const [days, setDays] = useState(365);
  const [pathLen, setPathLen] = useState("");
  const [signature, setSignature] = useState("SHA256");
  const [crlUrl, setCrlUrl] = useState("");
  const [ocspUrl, setOcspUrl] = useState("");
  const [issuerUrl, setIssuerUrl] = useState("");
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<SignedCertificateResult | null>(null);
  const sign = async () => {
    if (!ca) return;
    setBusy(true);
    setResult(null);
    try {
      const pem = path ? await api.readTextFile(path) : text;
      setResult(
        await api.crossSign(
          {
            certificate_pem: pem,
            validity_days: keepDates ? null : Number(days),
            path_len: pathLen.trim() === "" ? null : Number(pathLen),
            signature_hash: ca.entry.algorithm === "RSA" ? signature : null,
            crl_distribution_points: splitList(crlUrl),
            ocsp_urls: splitList(ocspUrl),
            ca_issuer_urls: splitList(issuerUrl),
          },
          ca.entry
        )
      );
    } catch (err) {
      toast.error(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };
  const stem = result ? safeFileStem(cnOf(result.certificate.subject)) : "certificate";
  return (
    <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
      <div className="lg:col-span-5 space-y-4">
        <SignerSelect label="New issuing CA" candidates={cas} value={caId} onChange={setCaId} emptyHint="Open a keystore that contains a CA key pair." testId="reissue-ca" />
        <FileOrPaste label="Certificate to re-issue" path={path} setPath={(p) => (setPath(p), setResult(null))} text={text} setText={(t) => (setText(t), setResult(null))} placeholder="-----BEGIN CERTIFICATE-----" filters={[FILTERS.certificates]} testId="reissue-input" />
        <Checkbox checked={keepDates} onChange={setKeepDates} label="Keep the certificate's validity dates" hint="They end no later than the CA's own." testId="reissue-keep-dates" />
        <div className="grid grid-cols-2 gap-3">
          {!keepDates && <TextInput label="Validity (days)" type="number" min={1} value={days} onChange={(e) => setDays(Number(e.target.value))} data-testid="reissue-days" />}
          <TextInput label="Path length (CA certificates)" type="number" min={0} value={pathLen} onChange={(e) => setPathLen(e.target.value)} placeholder="Unchanged" data-testid="reissue-pathlen" />
          <TextInput label="CRL URL" value={crlUrl} onChange={(e) => setCrlUrl(e.target.value)} placeholder="http://ca.example/crl.pem" />
          <TextInput label="OCSP URL (AIA)" value={ocspUrl} onChange={(e) => setOcspUrl(e.target.value)} placeholder="http://ocsp.example" />
          <TextInput label="CA Issuers URL (AIA)" value={issuerUrl} onChange={(e) => setIssuerUrl(e.target.value)} placeholder="http://ca.example/ca.crt" />
        </div>
        {ca?.entry.algorithm === "RSA" && <RsaSignatureSelect value={signature} onChange={setSignature} testId="reissue-signature" />}
        <Alert tone="info">The subject, public key and extensions are copied. The old issuer's CRL and authority information addresses are replaced by the ones above. No proof that the requester holds the key is asked for, so re-issue only certificates you trust.</Alert>
        <Button variant="primary" className="w-full" icon={Repeat} onClick={sign} disabled={busy || !ca || (!path && !text.trim())} data-testid="reissue-submit">
          {busy && <Spinner />} Sign with {ca?.entry.alias ?? "CA"}
        </Button>
        <TerminalHint command="openssl verify -CAfile ca.pem -untrusted cross.pem leaf.pem" label="Verify" />
      </div>
      <ResultPane empty="Give an existing certificate and choose a CA to issue it again, for example to cross-sign a CA under a new root.">
        {result && (
          <div className="space-y-4" data-testid="reissue-result">
            {result.validity_note && <Alert tone="warning">{result.validity_note}</Alert>}
            <CertificateDetails cert={result.certificate} />
            <CodeBlock
              label="Certificate chain (PEM)"
              value={result.chain_pem}
              testId="reissue-chain"
              actions={
                <>
                  <Button size="sm" icon={Save} onClick={() => saveText(`${stem}.pem`, result.certificate.pem, "Certificate")} data-testid="reissue-save">
                    Certificate
                  </Button>
                  <Button size="sm" icon={Save} onClick={() => saveText(`${stem}-chain.pem`, result.chain_pem, "Certificate chain")}>
                    Chain
                  </Button>
                </>
              }
            />
          </div>
        )}
      </ResultPane>
    </div>
  );
};
