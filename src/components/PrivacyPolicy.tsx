import React from "react";
import { ExternalLink } from "lucide-react";
import { openUrl } from "@tauri-apps/plugin-opener";

/**
 * The privacy policy, shown under Settings → About. It describes what the code does: keep it in
 * step with any change that stores data, reads files or makes a network request. The network
 * requests today are, all in src-tauri/src: TLS inspection, STARTTLS and address lookup (tls.rs,
 * starttls.rs), saved endpoint checks (monitor.rs), the TLS configuration scan (tlsscan.rs), the
 * connection test (netcheck.rs), missing-intermediate downloads (aia.rs), Certificate
 * Transparency search at crt.sh (ct.rs), revocation checks against a CA's OCSP responder or CRL
 * server (ocsp.rs, revocation.rs) and RFC 3161 timestamps (tsa.rs). There is no telemetry, update
 * check or crash reporting.
 */
export const PRIVACY_UPDATED = "28 November 2026";
export const ISSUES_URL = "https://github.com/framedparadox/keystore-studio/issues";

const Section: React.FC<{ title: string; children: React.ReactNode }> = ({ title, children }) => (
  <section className="space-y-1.5">
    <h4 className="text-[13px] font-semibold text-ink">{title}</h4>
    {children}
  </section>
);

const Bullets: React.FC<{ items: React.ReactNode[] }> = ({ items }) => (
  <ul className="list-disc pl-5 space-y-1 marker:text-subtle">
    {items.map((item, i) => (
      <li key={i}>{item}</li>
    ))}
  </ul>
);

export const PrivacyPolicy: React.FC<{ dataDir?: string }> = ({ dataDir }) => {
  const folder = dataDir ? <code className="font-mono text-[12px] text-ink break-all select-text">{dataDir}</code> : "the app data folder (see Settings → Data)";
  return (
    <div className="space-y-4 text-[13px] text-muted leading-relaxed" data-testid="privacy-policy">
      <p className="text-ink-2">
        <strong className="font-semibold text-ink">Keystore Studio collects no personal data.</strong> It has no accounts, no analytics, no advertising, no crash reporting and no
        automatic update checks. Your keystores, keys and passwords never leave your computer.
      </p>

      <Section title="What stays on your computer">
        <p>Keystore Studio reads and writes only the files you open, save or export. It keeps its own state in {folder}:</p>
        <Bullets
          items={[
            "Settings, workspaces, labels, the paths of recent and open files, the certificates listed under Certificates (public certificates only), your issuance templates (certificate settings, which can include names such as domains and URLs, but no keys or passwords), and the list of servers you save for expiry checks (host, port and STARTTLS protocol; results are not saved).",
            "The vault, if you set one up: keystore passwords encrypted with AES-256-GCM under a key derived from your master key with Argon2id. The master key is never stored.",
            "A record of the certificates you issue as a CA (serial number, subject, key identifiers and expiry date) and the last CRL number of each CA, so later CRLs can revoke them.",
          ]}
        />
        <p>Keystore passwords you do not save in the vault are held in memory only while the app runs.</p>
        <p>
          A folder workspace reads the files in the folder you add and its subfolders to find keystores and certificates, and saves the folder's path. It changes nothing in
          the folder.
        </p>
        <p>
          Toolbox → Operating system certificate stores reads a store's certificates when you open it, and notes whether the system holds a private key for
          them. It never reads or exports a private key, changes nothing, and keeps nothing.
        </p>
      </Section>

      <Section title="What leaves your computer, and only when you ask">
        <Bullets
          items={[
            <>
              <strong className="font-medium text-ink-2">Inspecting a TLS server or testing a connection</strong> (Examine) connects to the host and port, or address, you enter,
              the same way a browser or openssl would. With STARTTLS it first sends the few protocol commands that start TLS, never a user name or password. A client certificate
              is sent only when you choose one for that connection and the server asks for it; it identifies you to that server.
            </>,
            <>
              <strong className="font-medium text-ink-2">Checking saved endpoints</strong> happens when you press Check all or check one: each server on your list is contacted
              as an inspection would, without any client certificate. Nothing is checked on a schedule or in the background.
            </>,
            <>
              <strong className="font-medium text-ink-2">Scanning a TLS configuration</strong> happens when you press Start scan: many connections, one at a time, to the single
              server you entered, each sending a TLS hello (with the server name) and reading the reply. Nothing about you or your keys is sent, and results are not saved.
            </>,
            <>
              <strong className="font-medium text-ink-2">Fetching missing intermediate certificates</strong> happens when you press Fetch under Check for missing
              intermediates: it downloads from the addresses written in the certificates (usually the CA's web server), which shows that CA that someone at your address is
              looking at them. The app name and version are sent as the user agent.
            </>,
            <>
              <strong className="font-medium text-ink-2">Certificate Transparency search</strong> is off until you allow it on the CT search page. Each search then sends the
              domain you type, with the app name and version as the user agent, to crt.sh, a third-party service run by Sectigo, which also sees your IP address. Opening a
              result on crt.sh happens in your browser. Results are not saved.
            </>,
            <>
              <strong className="font-medium text-ink-2">Checking revocation</strong> happens when you press Check revocation (OCSP), tick the revocation option when validating a
              chain, or press Check or Check all in a certificate's Verify panel. Validating asks the OCSP responder named in the certificate, or downloads its CRL; Check and
              Check all contact every OCSP responder and download every CRL each certificate names. An OCSP request carries the certificate's serial number and hashes of its
              issuer's name and key, and a CRL download shows that someone at your address is checking certificates of that CA. Keys and passwords are not sent.
            </>,
            <>
              <strong className="font-medium text-ink-2">Trusted timestamps</strong>, when you turn them on under Settings → Signing, send a hash of what you signed to the
              timestamp authority you chose, with the app name and version as the user agent. The content itself and your keys are not sent.
            </>,
            <>
              <strong className="font-medium text-ink-2">Terminal commands</strong> run on your computer with your permissions; anything they send over the network is up to the
              command you run.
            </>,
          ]}
        />
        <p>Those services handle the request under their own privacy policies. Keystore Studio makes no other network requests.</p>
        <p>
          On Windows, setup installs Microsoft WebView2 if it is missing, either from a copy it carries or by downloading it from Microsoft. The command line tool kstudio,
          which is built separately from the source, contacts a server only when you give it one to check.
        </p>
      </Section>

      <Section title="Clipboard">
        <p>
          Keystore Studio writes to the clipboard only when you copy something. Copy diagnostics includes the app version, platform, data folder, and the names and aliases of open
          keystores, never passwords or key material.
        </p>
      </Section>

      <Section title="Your control">
        <p>
          Settings → Data → Reset app data clears settings, workspaces, labels, recent files, the Certificates list, issuance templates and the saved endpoints. Records of issued certificates are deleted one by one in
          CA &amp; Signing, and resetting the vault on the Vault page deletes the remembered passwords. Deleting the data folder removes everything Keystore Studio keeps.
        </p>
      </Section>

      <Section title="Changes and contact">
        <p>
          A change to this policy ships with the app version that makes it and is shown here. Questions:{" "}
          <button
            type="button"
            className="inline-flex items-center gap-1 text-brand font-medium hover:underline cursor-pointer"
            onClick={() => void openUrl(ISSUES_URL).catch(() => window.open(ISSUES_URL, "_blank", "noopener"))}
          >
            open an issue on GitHub <ExternalLink className="w-3 h-3" aria-hidden />
          </button>
          .
        </p>
      </Section>

      <p className="text-[12px] text-faint">Last updated {PRIVACY_UPDATED}.</p>
    </div>
  );
};
