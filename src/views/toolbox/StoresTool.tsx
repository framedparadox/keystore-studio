import React, { useEffect, useMemo, useState } from "react";
import { KeyRound, RefreshCw, Save } from "lucide-react";
import type { OsStore, OsStoreContents } from "../../types/crypto";
import { api, errorMessage } from "../../lib/api";
import { safeFileStem } from "../../lib/files";
import { cnOf } from "../../lib/keystore";
import { filterStoreCertificates } from "../../lib/toolbox";
import { Alert, Badge, Button, Select, Spinner, TextInput, useToast } from "../../components/ui";
import { ResultPane } from "../../components/FileInput";
import { CertificateDetails } from "../../components/CertificateView";
import { useSaveText } from "../../components/EntryDialogs";

/** Rows drawn at once: a root store holds a few hundred certificates. */
const PAGE = 200;

export const StoresTool: React.FC = () => {
  const toast = useToast();
  const saveText = useSaveText();
  const [stores, setStores] = useState<OsStore[] | null>(null);
  const [id, setId] = useState("");
  const [contents, setContents] = useState<OsStoreContents | null>(null);
  const [filter, setFilter] = useState("");
  const [selected, setSelected] = useState<string | null>(null);
  const [limit, setLimit] = useState(PAGE);
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    api
      .osCertStores()
      .then((list) => {
        setStores(list);
        setId(list[0]?.id ?? "");
      })
      .catch((err) => {
        setStores([]);
        toast.error(errorMessage(err));
      });
  }, []); // eslint-disable-line react-hooks/exhaustive-deps
  const open = async () => {
    setBusy(true);
    setSelected(null);
    setLimit(PAGE);
    try {
      setContents(await api.osCertStore(id));
    } catch (err) {
      setContents(null);
      toast.error(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };
  const shown = useMemo(() => filterStoreCertificates(contents?.certificates ?? [], filter), [contents, filter]);
  const chosen = shown.find((c) => c.certificate.sha256_fingerprint === selected) ?? null;
  return (
    <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
      <div className="lg:col-span-5 space-y-3">
        {stores && !stores.length && <Alert tone="info">No certificate store was found on this system.</Alert>}
        <Select label="Store" value={id} onChange={(e) => (setId(e.target.value), setContents(null), setSelected(null))} data-testid="stores-select" hint={stores?.find((s) => s.id === id)?.description}>
          {(stores ?? []).map((s) => (
            <option key={s.id} value={s.id}>
              {s.name}
            </option>
          ))}
        </Select>
        <Button variant="primary" className="w-full" icon={RefreshCw} onClick={open} disabled={busy || !id} data-testid="stores-open">
          {busy && <Spinner />} List certificates
        </Button>
        {contents && (
          <>
            <TextInput label="Search" value={filter} onChange={(e) => (setFilter(e.target.value), setLimit(PAGE))} placeholder="Name, issuer, serial or fingerprint" data-testid="stores-filter" />
            <div className="flex items-center justify-between gap-2">
              <span className="text-[12.5px] text-muted" data-testid="stores-count">
                {shown.length} of {contents.certificates.length} certificates{contents.unreadable ? `, ${contents.unreadable} not readable` : ""}
              </span>
              <Button size="sm" icon={Save} disabled={!shown.length} onClick={() => saveText(`${safeFileStem(contents.store.name)}.pem`, shown.map((c) => c.certificate.pem).join(""), "Certificates")} data-testid="stores-save-all">
                Save listed as PEM
              </Button>
            </div>
            <ul className="space-y-1.5 max-h-[460px] overflow-y-auto" data-testid="stores-list">
              {shown.slice(0, limit).map((c) => (
                <li key={c.certificate.sha256_fingerprint}>
                  <button
                    type="button"
                    onClick={() => setSelected(c.certificate.sha256_fingerprint)}
                    aria-pressed={selected === c.certificate.sha256_fingerprint}
                    className={`w-full text-left rounded-control border px-3 py-2 cursor-pointer ${selected === c.certificate.sha256_fingerprint ? "border-brand bg-brand-tint" : "border-line bg-surface"}`}
                    data-testid="stores-row"
                  >
                    <span className="flex items-center gap-2">
                      <span className="text-[13px] font-medium text-ink truncate flex-1">{cnOf(c.certificate.subject)}</span>
                      {c.has_private_key && (
                        <Badge tone="brand" icon={KeyRound}>
                          Has key
                        </Badge>
                      )}
                      {c.certificate.days_remaining < 0 && <Badge tone="danger">Expired</Badge>}
                    </span>
                    <span className="block text-[11.5px] text-faint truncate">
                      {cnOf(c.certificate.issuer)} · until {c.certificate.valid_to}
                    </span>
                  </button>
                </li>
              ))}
            </ul>
            {shown.length > limit && (
              <Button size="sm" className="w-full" onClick={() => setLimit(limit + PAGE)} data-testid="stores-more">
                Show more
              </Button>
            )}
          </>
        )}
      </div>
      <ResultPane empty="Choose a store and list its certificates. Nothing is changed, and private keys are never read.">
        {chosen && (
          <div className="space-y-3" data-testid="stores-detail">
            <Button size="sm" icon={Save} onClick={() => saveText(`${safeFileStem(cnOf(chosen.certificate.subject))}.pem`, chosen.certificate.pem, "Certificate")} data-testid="stores-save-one">
              Save certificate…
            </Button>
            <CertificateDetails cert={chosen.certificate} showPem />
          </div>
        )}
      </ResultPane>
    </div>
  );
};
