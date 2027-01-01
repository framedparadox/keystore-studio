<div align="center">

<img src="public/icon.png" alt="" width="96" height="96">

# Keystore Studio

**Keystores, without the guesswork.**

A native desktop workbench for Java keystores, PKCS#12 files, X.509 certificates and TLS servers.<br>
Open, convert, sign, audit and inspect, with the cryptography running locally in a Rust engine.

Free and open source, MIT licensed

[Website](https://keystore-studio.app/) · [Download](#download-and-install) · [Microsoft Store](https://apps.microsoft.com/detail/XP89301NM9DQF7) · [Screenshots](docs/screenshots/README.md) · [Changelog](https://keystore-studio.app/changelog/) · [Privacy](https://keystore-studio.app/privacy/) · [Feedback](https://keystore-studio.app/feedback/)

</div>

![Keystore Studio dashboard: health score, expiry horizon, key ages and algorithms across open keystores](docs/screenshots/dashboard.png)

| 6 | 4 | 3 | 0 |
| :---: | :---: | :---: | :---: |
| keystore formats, all read and written | reference tools in the interop tests (`keytool`, `jarsigner`, `openssl`, `ssh-keygen`) | desktop platforms | accounts, trackers, crash reports or update checks |

---

## Contents

**Using the app**

- [Why Keystore Studio](#why-keystore-studio)
- [Download and install](#download-and-install)
- [A tour of the app](#a-tour-of-the-app)
- [Feature reference](#feature-reference)
- [Formats and algorithms](#formats-and-algorithms)
- [Command line tool](#command-line-tool)
- [Keyboard shortcuts](#keyboard-shortcuts)
- [System requirements](#system-requirements)
- [Privacy and security](#privacy-and-security)
- [Limitations](#limitations)
- [FAQ](#faq)

**Working on the project**

- [Build from source](#build-from-source)
- [Development](#development)
- [Testing](#testing)
- [Architecture](#architecture)
- [Releases and website](#releases-and-website)

**More**

- [Roadmap](#roadmap)
- [Feedback and support](#feedback-and-support)
- [More apps from the developer](#more-apps-from-the-developer)
- [License](#license)

## Why Keystore Studio

Keystore Studio puts day-to-day keystore and certificate work in one window: browse and edit
keystores, convert between formats, track expiry, inspect TLS servers, sign certificates and remember
passwords in an encrypted vault.

Prefer the command line? Keep it. Every converter prints the command it is equivalent to, and a
built-in terminal sits one shortcut away.

The design principles:

- **One place for every format.** Keystores, certificates, keys, CSRs, CRLs, CMS and JWTs.
- **Checked against other tools.** The tests compare the app's output and verdicts with `keytool`,
  `jarsigner`, `openssl` and `ssh-keygen`.
- **Local first.** No accounts, no telemetry. [Network requests](#network-requests) happen only when
  you start them.
- **Careful with your files.** Atomic saves, undo and redo, and a guard on unsaved changes.

## Download and install

Installers are on [GitHub Releases](https://github.com/framedparadox/keystore-studio/releases/latest),
and the [downloads page](https://keystore-studio.app/downloads/) lists every file with its install
command:

| Platform | Installers | Signing |
| --- | --- | --- |
| **Windows** 10 and 11, x64 and x86 | [Microsoft Store](https://apps.microsoft.com/detail/XP89301NM9DQF7), setup `.exe`, `.msi` | **Not** code-signed |
| **macOS** 11 or later, Apple silicon and Intel | `.dmg`, `.pkg`, zipped `.app` | Ad hoc only: **not** signed with an Apple Developer ID, **not** notarized |
| **Linux** x86_64 and ARM64 | `.deb`, `.rpm`, Arch package, AppImage, Flatpak, Snap, `.tar.gz` | Not signed |

- **Windows:** compare the file's SHA-256 (`Get-FileHash <file>` in PowerShell) with the one shown on
  the release page. If **Windows protected your PC** appears, choose **More info**, then **Run
  anyway**. Setup downloads Microsoft WebView2 if it is missing. The `.msix` files on the release are
  unsigned, so Windows won't install them as they are.
- **macOS:** take `aarch64` for Apple silicon or `x64` for Intel. Gatekeeper blocks the app and may
  report it as damaged. After copying it to Applications, clear the quarantine flag:

  ```bash
  xattr -dr com.apple.quarantine "/Applications/Keystore Studio.app"
  ```

  If the `.pkg` is blocked, allow it in **System Settings → Privacy & Security**.
- **Linux:** for example `sudo apt install ./<file>.deb` or `sudo dnf install ./<file>.rpm`. The
  Flatpak and Snap versions run in a sandbox, so the built-in terminal does not see the tools
  installed on your system.
- **Windows on ARM64:** [build from source](#build-from-source).

### Uninstall

On Windows, open **Settings → Apps**, find Keystore Studio and choose **Uninstall**. On macOS, move
the app to the Trash. On Linux, remove it with the tool that installed it. On Windows and macOS the
[data folder](#what-is-stored-and-where) is left in place so a reinstall picks up where you left off.
Delete it to remove everything.

## A tour of the app

The screenshots show the production UI and Rust engine with invented demo data.
The [gallery](docs/screenshots/README.md) has all of them.

### Keystores

Open any number of keystores side by side. The navigator groups each keystore's entries into key
pairs, secret keys and trusted certificates. The entry table shows expiry and health at a glance,
and entries can be cut, copied and pasted between stores. The entry inspector shows the subject,
validity, chain, every extension and the keys, and exports, verifies or renames the entry.

![Keystores page: a PKCS#12 keystore with key pairs, trusted certificates, secret keys and a stored password](docs/screenshots/keystores.png)

![Entry inspector showing a key pair's chain from leaf through issuing CA to root](docs/screenshots/entry-chain.png)

### Certificates

Certificate files opened on their own get their own page. Bundles show as one row that opens into a
tree of leaf, intermediates and root. The Verify tab validates the chain and asks each OCSP
responder and CRL.

![Certificates page with a bundle opened into its chain: root, issuing CA and leaf](docs/screenshots/certificates-tree.png)

![Chain validated for a host name, with OCSP and CRL answers for each certificate](docs/screenshots/certificate-verify.png)

### Examine

Point it at a server and read the handshake, check a list of endpoints for expiry, or scan which
protocol versions and cipher suites one server accepts. The same page tests whether a port is
reachable, searches Certificate Transparency logs, decodes anything you paste and compares two
certificates.

![TLS inspection of a local server: trust verdict, protocol, cipher and certificate chain](docs/screenshots/examine-tls.png)

![Expiry check of saved endpoints: valid, expiring, expired and unreachable servers](docs/screenshots/examine-endpoints.png)

![TLS configuration scan of a local legacy server with grade and findings](docs/screenshots/examine-tls-scan.png)

### CA & Signing

Use any CA key pair in an open keystore as a certificate authority. Sign CSRs, cross-sign, issue
CRLs, sign and verify CMS and JWTs, encrypt and decrypt CMS, sign JARs, add RFC 3161 timestamps and
generate DH parameters.

![CA & Signing: a certificate signing request verified and signed by an issuing CA](docs/screenshots/ca-signing.png)

![CMS encryption to an elliptic-curve and an RSA recipient](docs/screenshots/ca-encrypt.png)

### Toolbox

The Toolbox opens on a dashboard of every tool, grouped by purpose.

![Match keys: a certificate, private key and request compared](docs/screenshots/toolbox-match.png)

![ASN.1/DER viewer with offsets, tags and object identifiers](docs/screenshots/toolbox-asn1.png)

![Container report of a PKCS#12: MAC, encryption schemes and iteration counts](docs/screenshots/toolbox-container.png)

### Convert

Every format conversion in one place. Converters show the equivalent `openssl`, `ssh-keygen` or
`keytool` command where there is one.

![Converting a keystore between the six formats, with what the target cannot hold spelled out](docs/screenshots/convert-keystore.png)

### Security audit, workspaces and vault

![Security audit: health score, expired, expiring and weak keys with rotate and renew actions](docs/screenshots/security-audit.png)

![A workspace across several keystores with its health at a glance](docs/screenshots/workspaces.png)

![Vault page with saved keystore passwords](docs/screenshots/vault.png)

### Terminal and command palette

![Built-in terminal running keytool and openssl next to the keystore](docs/screenshots/terminal.png)

![Command palette reaching every action, page, keystore and entry](docs/screenshots/command-palette.png)

### Dark theme

Light, dark (true black) or follow the system, under **Settings → General → Appearance**.

| Keystores | Dashboard |
| --- | --- |
| ![Keystores page in the dark theme](docs/screenshots/keystores-dark.png) | ![Dashboard in the dark theme](docs/screenshots/dashboard-dark.png) |

## Feature reference

### Keystores

- Open, create, edit and save **PKCS#12**, **JKS**, **JCEKS** and Bouncy Castle **BKS**, **UBER** and
  **BCFKS** files, side by side. The tests check the output with `keytool` and OpenSSL, and compare
  the Bouncy Castle writers with files Bouncy Castle made.
- Convert between all six formats and change passwords with **Save as…**. What the target format
  cannot hold is listed first.
- Write PKCS#12 in a compatibility profile (3DES, SHA-1 MAC) for Java 8 and Windows 7.
- Open stores that have no password.
- **Locked key pairs:** key pairs open locked and need their key password before they can be
  inspected, exported, copied or used for signing. Settings can turn this off. Per-key passwords in
  JKS and JCEKS are preserved.
- Undo and redo (up to 30 steps), cut, copy and paste between keystores, rename, clone, labels, bulk
  actions, compare with another keystore or the file on disk, and a CSV inventory export.
- Unsaved changes are tracked and guarded when you close a keystore or quit. A file changed by
  another program is not overwritten without asking.
- **Container details**: the file's integrity check, encryption and iteration counts.

### Entries

- **Generate** key pairs, self-signed or issued by any open CA: RSA 2048, 3072 or 4096, ECDSA P-256,
  P-384 and P-521, Ed25519, and secp256k1, DSA 2048 or 3072 and X25519. RSA signatures use
  PKCS#1 v1.5 or RSA-PSS.
- **Generate** AES, HMAC and 3DES secret keys, or store a password as `keytool -importpass` does
  (PKCS#12 and JCEKS).
- **Import** trusted certificates and bundles, and key pairs from PEM or DER, OpenSSH, JWK, PuTTY,
  PVK or another keystore.
- **Request** certificates: create CSRs and install the CA reply into its key pair.
- **Export** certificates, chains, public keys, private keys, single-entry PKCS#12 files and secret
  keys (see [Formats](#formats-and-algorithms)).
- **Inspect** the chain as a tree, every extension decoded, and verify from the same window.

**Build a PKCS#12** bundles an existing certificate or chain and its private key into a
passphrase-protected `.p12` or `.pfx` without opening a keystore first.

### Certificates page

- Lists certificate files opened on their own, with type, algorithm, expiry and status. The list
  survives restarts, and removing a certificate never changes its file.
- Inspect, export, copy, paste PEM, or add to an open keystore or a workspace.
- Root, intermediate and end-entity roles, bundles that open into their chain, **Convert
  format** from the inspector, and weak-key warnings (ROCA, close primes, small factor).
- **Verify:** path validation against the operating system's trust store or the chain's own
  root, optionally for a host name and with revocation; OCSP and CRL answers per certificate;
  download of missing intermediates. A certificate found revoked is badged **Revoked** until the app
  closes.

### Chain validation

Checks signatures, validity periods, CA and key usage constraints and path length. It also
searches every candidate path (so cross-signed roots work), applies DNS, email, URI, IP and
directory-name constraints to each certificate below the CA, rejects critical extensions it does not
check, and reports MD2, MD5 and SHA-1 signatures. Certificate policies are not evaluated.

A wildcard such as `*.example.com` is rejected on purpose when a CA's name constraints exclude a host
it would cover, such as `db.example.com`. RFC 5280 does not define wildcard matching, and accepting
the certificate would let it serve the excluded host.

### Examine

- **TLS inspection:** protocol, cipher, ALPN, handshake time, full chain, and a trust and host name
  verdict against the OS trust store.
- **TLS options:** server name (SNI) or none, chosen address, TLS 1.2 or 1.3 only, ALPN, your
  own trust anchors, a client certificate from an open keystore (sent only if you choose it and the
  server asks, for that one connection), and the stapled OCSP answer.
- **STARTTLS:** SMTP, IMAP, POP3, FTP, LDAP, PostgreSQL, MySQL and XMPP.
- **Endpoints:** a saved list of up to 200 servers, checked when you ask; expiry, trust and
  host name, CSV export.
- **TLS scan:** which protocol versions (SSL 3.0 to TLS 1.3) and cipher suites one server
  accepts, server preference, secure renegotiation, compression and Diffie-Hellman size, graded by
  the app's own rules. Hellos only; no exploit probes.
- **CT search:** certificates logged for a domain, from crt.sh. Off until you allow it.
- **Connection test:** whether a server port can be reached, with every resolved address, source
  address, connect time and why it failed.
- **Decode:** certificates, chains, CSRs, CRLs, keys, PKCS#7, JWTs, OpenSSH keys and keystores, plus
  OpenSSH certificates, `.ppk` and SPKAC.
- **Compare** two certificates side by side.

### CA & Signing

- Sign CSRs after the request is verified and its names and usages are shown, with one-click
  installation into the matching key pair.
- Issue v2 CRLs. The app records the certificates you issue so later CRLs can revoke them.
- Sign and verify CMS/PKCS#7 (attached or detached) and JWTs (RS, PS, ES, EdDSA and HS).
- Sign JARs that `jarsigner` verifies, and generate DH parameters (RFC 7919 groups or new safe
  primes).
- Add **RFC 3161 timestamps** to CMS and JAR signatures. Set trust anchors under **Settings →
  Signing** to have the authority's chain checked.
- **More extensions** when issuing: name constraints, certificate policies with a CPS
  address, must-staple, UPN, directory-name and otherName SANs, and any extension by OID and DER.
- **Issuance templates**, saved from a form or from an existing certificate, with JSON import
  and export.
- **Re-issue or cross-sign** an existing certificate.
- **Encrypt and decrypt** CMS: RSA (OAEP or PKCS#1 v1.5) and ECDH recipients; PEM, DER or
  S/MIME.

### Toolbox

| Tool | What it does |
| --- | --- |
| Match key, certificate and request | Whether up to six private keys, certificates, CSRs and public keys hold the same key |
| ASN.1 / DER viewer | Offsets, lengths, tags and OIDs of a DER or BER file up to 2 MB; private values hidden until revealed |
| Keystore container report | MAC, encryption, key derivation and iteration counts of PKCS#12, JKS, JCEKS and BCFKS files |
| Certificate checks | A short list of lint rules, public Web PKI or private PKI profile. Not a compliance test |
| Verify a JAR signature | Signature, signature file, manifest and every file's digest; changed, unsigned and missing files |
| Verify an APK or Authenticode signature | Android v1, v2, v3 and v3.1 signatures; Windows Authenticode. Verification only |
| JWT encoder and decoder | Live decoding with explained claims and verification (PEM, certificate, JWK or JWK set, shared secret, keystore entry); live signing of a header and payload; example tokens for every algorithm |
| Hash, sign and verify files | SHA-256/384/512, SHA-1 and MD5; detached signatures with RSA (v1.5 or PSS), ECDSA, DSA or Ed25519 |
| Operating system certificate stores | macOS keychains, Windows stores or Linux trust bundles, read only; save certificates as PEM |
| TLSA and CAA records | TLSA (DANE) and CAA records to copy into a zone. Nothing is looked up |

### Security audit

- A health score across every open keystore, with findings for expired and expiring certificates,
  weak keys and digests, deprecated ciphers, incomplete chains and self-signed servers. The
  Dashboard summarises them.
- **Rotate key** keeps subject, names and usages (all extensions) and is re-issued by the
  original CA when it is open. **Renew** re-issues the certificate with the same key.
- Findings about the container file's protection, and lifetime findings that follow the
  public TLS limits by issue date.
- CSV report.

### Workspaces

Group keystore entries and certificates by project or audit scope. Add a whole keystore at
once, or **Add folder** to turn a folder into a workspace: keystores and certificate files in it and
its subfolders are recognised by content, a keystore's entries join when you open it, and
**Rescan** picks up new certificate files. Hidden files, symbolic links, `node_modules`, `target`
and files over 8 MB are skipped.

### Vault

- One master key of at least 12 characters, derived with **Argon2id**. Each secret is sealed on its
  own with **AES-256-GCM**.
- Auto-lock after inactivity.
- Changing the master key re-encrypts every secret. A forgotten key can only be reset.
- Keystores from the last session reopen once the vault is unlocked.

### Productivity and tools

- Command palette, keyboard shortcuts, window-wide drag and drop, recent files and session restore.
- Built-in terminal with ready-made `keytool` and `openssl` commands.
- `Test-NetConnection` built into the terminal on every platform (`-ComputerName`, `-Port`,
  `-CommonTCPPort`, `-InformationLevel Detailed|Quiet`).
- **Settings → Tools** lists `java`, `keytool`, `jarsigner`, the Bouncy Castle provider jar, OpenSSL,
  `ssh-keygen` and PuTTYgen: found or not, version, path, what uses each, and how to install missing
  ones. Custom locations and detection outside `PATH`. The engine needs none of them.
- Searchable help under **Settings → Help**. Light, dark (true black) or system theme.

## Formats and algorithms

### Keystore formats

| Format | Extensions | Support | Notes |
| --- | --- | --- | --- |
| **PKCS#12** | `.p12` `.pfx` | Read and write | Java's default since version 9. Classic MAC by default; PBMAC1 (RFC 9579) is read and can be written. Optional 3DES / SHA-1 MAC profile |
| **JKS** | `.jks` | Read and write | Legacy Java format, no secret keys. Per-key passwords preserved |
| **JCEKS** | `.jceks` | Read and write | Java's store for secret keys. Per-key passwords preserved |
| **BKS** | `.bks` | Read v1 and v2, write v2 | Bouncy Castle keystore |
| **UBER** | `.uber` | Read and write | Bouncy Castle's encrypted keystore. Store version 0 is not read |
| **BCFKS** | `.bcfks` | Read and write | Bouncy Castle FIPS keystore. No stored-password entries. See [Limitations](#limitations) |

### Import and export

| Object | Opens and imports | Exports and converts to |
| --- | --- | --- |
| Certificates | PEM, DER, chains, PKCS#7 bundles, PkiPath, Netscape certificate sequence | PEM, DER, full chain, PKCS#7 (PEM or DER), PkiPath, single-entry PKCS#12; Base-64 `.cer`, SPC and text description |
| Private keys | PKCS#8 (including scrypt and PBES1), PKCS#1, SEC1, DSA, OpenSSL `Proc-Type` encrypted PEM, OpenSSH, JWK; PuTTY `.ppk` and PVK | PKCS#8 plain or encrypted (AES or legacy 3DES), PKCS#1/SEC1, OpenSSH, JWK; PuTTY v2/v3 and PVK |
| Public keys | From a certificate, CSR or key; SSH2 | PEM, DER, PKCS#1, OpenSSH, SSH2 (RFC 4716), JWK |
| Secret keys | Generate AES, HMAC, 3DES or enter hex | Hex, JWK |
| Keystores | All six formats | All six formats, PEM bundle, truststore from certificates |
| Other | CSRs, CRLs, CMS, JWTs, OpenSSH certificates and SPKAC decode in Examine | Any object PEM ↔ DER |

The Netscape certificate sequence format is read only.

### Algorithms

| Algorithm | Generate | Sign | Verify | Notes |
| --- | :---: | :---: | :---: | --- |
| RSA (PKCS#1 v1.5) | 2048–4096 | yes | yes | SHA-256, SHA-384, SHA-512 |
| RSA-PSS | | yes | yes | Certificates, CSRs, CRLs and file signatures. Not offered for CMS signing |
| ECDSA P-256, P-384, P-521 | yes | yes | yes | |
| ECDSA secp256k1 | yes | yes | yes | No OpenSSH, PuTTY, TLS client or JWT use |
| Ed25519 | yes | yes | yes | |
| DSA | 2048, 3072 | yes | yes | For old systems; signs with SHA-256 or stronger |
| X25519 | yes | no | | Key agreement only; a CA signs its certificate |
| Ed448, brainpool | no | no | no | Keys are kept unchanged |
| ML-DSA, SLH-DSA (experimental) | no | no | yes | Unaudited libraries |
| ML-KEM | no | | | Identified only |

JWT: RS, PS, ES, EdDSA and HS. CMS encryption: AES-CBC and AES-GCM content
with RSA or ECDH (P-256, P-384, P-521) recipients. DH parameters: RFC 7919 groups or generated safe
primes.

## Command line tool

`kstudio` runs the same engine from a script. It is **not part of the installers**; build it with:

```bash
pnpm build:cli          # src-tauri/target/release/kstudio
```

```bash
kstudio inspect server.p12 --password-env P12_PASSWORD --json
kstudio convert key.pem --to openssh --out id_key
kstudio check-expiry certs/*.pem --days 30
kstudio check-expiry --tls mail.example.com:25 --starttls smtp
kstudio help
```

| Exit code | Meaning |
| --- | --- |
| 0 | Success, nothing found |
| 1 | Something expires within `--days` (default 30) |
| 2 | Expired or not yet valid |
| 3 | Usage error |
| 4 | Failure: unreadable input, wrong password, unreachable server |

Passwords come only from an environment variable, a file or standard input, never from the command
line. `check-expiry` looks at dates, not trust or host names, and per-entry key passwords cannot be
supplied.

## Keyboard shortcuts

Shortcuts use `Ctrl` on Windows and Linux and `⌘` on macOS (`Ctrl` works there too).

| Action | Shortcut | Page | Shortcut |
| --- | --- | --- | --- |
| Open | `Ctrl+O` | Dashboard | `Ctrl+1` |
| New keystore | `Ctrl+N` | Keystores | `Ctrl+2` |
| Save | `Ctrl+S` | Workspaces | `Ctrl+3` |
| Save as | `Ctrl+Shift+S` | Examine | `Ctrl+4` |
| Undo | `Ctrl+Z` | CA & Signing | `Ctrl+5` |
| Redo | `Ctrl+Shift+Z` or `Ctrl+Y` | Security audit | `Ctrl+6` |
| Command palette | `Ctrl+K` | Vault | `Ctrl+7` |
| Terminal | `` Ctrl+` `` | Settings | `Ctrl+8` |
| | | Convert | `Ctrl+9` |
| | | Certificates | `Ctrl+0` |

The Toolbox has no number shortcut; use the command palette.

## System requirements

| | Windows | macOS | Linux |
| --- | --- | --- | --- |
| Versions | 10 and 11 | 11 Big Sur or later | Ubuntu 22.04+, Debian 12+, Fedora 38+ or similar |
| Architecture | x64, x86 (ARM64 from source) | Apple silicon, Intel (universal from source) | x86_64, ARM64 |
| Web engine | WebView2 | WKWebView with Safari 16.4 or later | WebKitGTK 4.1, version 2.40 or later |
| Built-in terminal | `cmd.exe` | `/bin/sh` | `/bin/sh` |

- **Window:** at least 1024 × 680; opens at 1320 × 860.
- **Java and OpenSSL are not needed.** The Rust engine does the cryptography. `keytool`, `openssl`
  and friends are optional, for the built-in terminal and the suggested commands.
- The interface needs a Safari 16.4-class web engine (it uses `color-mix()`, `@property` and cascade
  layers), which sets the macOS and WebKitGTK minimums.
- An AppImage needs FUSE 2 (`sudo apt install libfuse2` on Ubuntu 22.04+).

## Privacy and security

Keystore Studio has no accounts, no analytics, no advertising, no crash reporting and no automatic
update checks. It collects no personal data. The full statement is on the
[privacy page](https://keystore-studio.app/privacy/) and in the app under **Settings → About**.

### What stays in memory

Keystore passwords you do not store in the vault are held in memory only and are forgotten when the
app quits. Keystore contents reach disk only in the files you save or export. Saves are written
atomically, then read back to verify them before they replace the original. Key material also passes
through the interface's memory, which cannot be reliably wiped.

### What is stored, and where

The app data folder holds the following. No keys or passwords are stored there outside the encrypted
vault.

- Settings, workspaces (including the folder path of a folder workspace), labels, and the paths of
  recent and open files.
- The certificates listed on the Certificates page (public certificates only).
- Issuance templates (certificate settings, which can include domain names and URLs), the
  saved endpoint list (host, port and STARTTLS protocol, not results), and whether crt.sh search is
  allowed.
- The vault, if you set one up: remembered keystore passwords, encrypted.
- A record of the certificates you issue as a CA (serial number, subject, key identifiers and expiry
  date) and the last CRL number of each CA.

| OS | Data folder |
| --- | --- |
| Windows | `%APPDATA%\keystore-studio` |
| macOS | `~/Library/Application Support/keystore-studio` |
| Linux | `~/.local/share/keystore-studio` |

Set `KEYSTORE_STUDIO_DATA_DIR` to use another folder.

### The vault

| Step | What happens |
| --- | --- |
| Master key | You type it. It is never stored |
| Derivation | Argon2id produces the vault key at each unlock |
| Sealing | Each password is sealed on its own with AES-256-GCM, with its ID bound as associated data, so one sealed secret cannot be swapped for another |
| On disk | Only ciphertext, in the app data folder |

### Network requests

The app contacts the network only when you start one of these actions.

| Where | Action | What is contacted and sent |
| --- | --- | --- |
| Examine | Inspect a TLS server, or resolve its name | The host and port or address you enter, through your DNS resolver, with a TLS handshake. With STARTTLS, the commands that start TLS, never a user name or password. A client certificate only if you choose one and the server asks |
| Examine | Test a connection | A TCP connection to the host and port you enter |
| Examine | Check saved endpoints | Each server on your list, as an inspection without a client certificate |
| Examine | TLS configuration scan | Many connections, one at a time, to the one server you entered, each sending a TLS hello with the server name |
| Examine, certificate Verify tab | Fetch missing intermediates | The `caIssuers` HTTP addresses named in the certificates (shown before you confirm), with the app name and version as the user agent. Private addresses are refused unless you allow them |
| Examine | CT search, after you allow it | The domain you type, with the app name and version, to crt.sh (run by Sectigo), which sees your IP address. Opening a result uses your browser |
| Certificate chain and Verify | Check revocation | The OCSP responder named in a certificate or its CRL server. **Check** and **Check all** contact every responder and download every CRL named. This tells the CA what is being checked. Keys are not sent |
| CA & Signing | RFC 3161 timestamp, when turned on | A hash of what you signed, to the timestamp authority you chose, with the app name and version. Content and keys are not sent |

Commands you run in the built-in terminal run with your permissions; what they send is up to the
command. Links in the app open in your browser. A Windows setup built with this repository's
configuration downloads WebView2 from Microsoft if it is missing. `kstudio check-expiry --tls`
connects to the hosts you name.

### Clipboard

The app writes to the clipboard only when you copy something. **Copy diagnostics** includes the app
version, platform, data folder, and the names and aliases of open keystores, never passwords or key
material.

### Your control

- **Settings → Data → Reset app data** clears settings, workspaces, labels, recent files, the
  Certificates list, issuance templates and saved endpoints.
- Records of issued certificates are deleted one by one in CA & Signing.
- Resetting the vault on the Vault page deletes the remembered passwords.
- Deleting the data folder removes everything the app keeps. Uninstalling leaves it in place.

### Hardening

- **Strict Content Security Policy.** The webview loads only the app's own scripts and styles and
  talks only to the Rust engine over Tauri's IPC channel:

  ```text
  default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:;
  font-src 'self' data:; connect-src ipc: http://ipc.localhost; object-src 'none';
  base-uri 'self'; form-action 'none'; frame-ancestors 'none'
  ```

- **Hostile input.** Tests feed the parsers truncations, bit flips, forged length headers and deep
  nesting, and expect an error rather than a crash. Coverage-guided fuzz targets exist for some
  parsers and are run by hand, not in CI.
- **Dependency checks.** CI runs `cargo deny` for advisories, licences, sources and bans. Accepted
  advisories, including two timing side channels in RustCrypto crates, are listed with reasons in
  [`src-tauri/deny.toml`](src-tauri/deny.toml).
- **Test hooks stay out of release builds**: the end-to-end bridge exists only with the
  `e2e` cargo feature.

To report a security vulnerability, see [Feedback and support](#feedback-and-support).

## Limitations

Not available:

- **PKCS#11 hardware tokens, HSMs and smart cards.**
- **ACME** (Let's Encrypt), SCEP, EST and CMP enrolment, and running a CA or OCSP responder.
- **Installing or removing certificates in operating system trust stores.** The stores can only be
  read.
- **APK signing** and Authenticode signing. Only verification exists.
- **Post-quantum generation and signing.** HashML-DSA, HashSLH-DSA and composite signatures are not
  verified.
- **DNS lookups.** TLSA and CAA records are generated, not queried.
- **OpenPGP.**

Partial support:

- **Bouncy Castle:** BCFKS stores protected with HMAC-SHA3-512 are refused, PBE-key entries are
  listed as not shown, a signature-protected BCFKS store is verified against the certificate inside
  it (no trust decision) and saved with a password MAC. UBER store version 0 is not read.
- **Algorithms:** no Ed448 or brainpool generation, signing or Ed448 verification, and no X448. A
  self-signed Ed448 certificate is labelled as such with its signature marked unverified.
- **Chain validation:** certificate policies are not evaluated; name constraints on other name types
  are reported as uncheckable. The Certificates page groups chains by name for display; the Verify tab
  checks signatures.
- **Revocation and AIA:** HTTP and HTTPS only (no LDAP), no delta or indirect CRLs, no proxy support
  for intermediate downloads.
- **CMS:** signing creates one signer, without countersignatures or a PSS option. Encryption has no
  password or key-encryption-key recipients, no X25519 recipients, no 3DES key wrap, no AES-192-GCM,
  and content is limited to 64 MB.
- **TLS inspection:** TLS 1.2 and 1.3 only, no proxy, client keys RSA, P-256, P-384 or Ed25519.
  STARTTLS is tested against local stubs, not production mail or database servers.
- **TLS scan:** no SSL 2.0, PSK, SRP or GOST suites, no TLS 1.3 group enumeration, no checks for
  implementation flaws. A server that rate-limits can look as if it refused.
- **Endpoint checks** run only when you ask: no schedule, no notifications.
- **CT and SCTs:** crt.sh results and embedded timestamps are shown, not verified.
- **Certificate checks** are a short list of rules, not a compliance test.
- **Signature verification of JAR, APK and Authenticode** says nothing about trust or revocation. APK
  scheme v4 and source stamps, and catalogue, MSI, CAB and script signatures, are not checked.
- **Issuing:** CSR creation does not take the extra extensions; otherName or directory-name SANs in a
  received CSR are refused, not copied. Templates hold no names or keys.
- **Keys and files:** no `.ppk` version 1 or Ed448 `.ppk`; PVK is RSA only; OpenSSH certificates are
  read, not issued; weak-key checks use no blocklist.
- **System stores** have been run on macOS only. The Windows and Linux code compiles for its target
  but has not been run there.
- **`kstudio`** is not in the installers.
- **Accessibility:** the app has not had a manual screen reader review.

## FAQ

<details>
<summary><strong>Is Keystore Studio free?</strong></summary>

Yes. It is open source under the MIT licence, for personal and commercial use. There are no accounts,
no paid tier and nothing to sign up for.
</details>

<details>
<summary><strong>Do I need Java, keytool or OpenSSL installed?</strong></summary>

No. You only need them to run those commands yourself in the terminal. **Settings → Tools** shows
which are installed and how to install the missing ones.
</details>

<details>
<summary><strong>Does it send my keys or passwords anywhere?</strong></summary>

No private key or password is sent. A client certificate and a proof that you hold its key are sent
only when you choose one for a TLS inspection. See [Network requests](#network-requests).
</details>

<details>
<summary><strong>Will the files it writes work with older Java?</strong></summary>

PKCS#12 files are written with the classic MAC by default, and the optional 3DES / SHA-1 MAC profile
targets Java 8 and Windows 7. PBMAC1 (RFC 9579) is written only when you ask.
</details>

<details>
<summary><strong>What if I forget my vault master key?</strong></summary>

It is never stored, so it cannot be recovered. Reset the vault on the Vault page: the remembered
passwords are deleted, and your keystore files are not touched.
</details>

## Build from source

Tauri builds each installer on its own operating system, so build on the platform you want to run.

### 1. Prerequisites

- **Node 22**
- **pnpm 9** ([`package.json`](package.json) pins the exact version)
- **Rust stable** (edition 2024), via [rustup](https://rustup.rs)
- The [Tauri v2 system dependencies](https://v2.tauri.app/start/prerequisites/) below

<details>
<summary><strong>Windows</strong></summary>

Install [Visual Studio Build Tools](https://visualstudio.microsoft.com/visual-cpp-build-tools/) with
the **Desktop development with C++** workload, then use the MSVC toolchain:

```powershell
rustup default stable-msvc
```

WebView2 is already on current Windows 10 and 11. MSI builds use WiX v3, which needs the VBSCRIPT
optional feature on Windows 11 24H2 and later (**Settings → System → Optional features**).
</details>

<details>
<summary><strong>macOS</strong></summary>

```bash
xcode-select --install
```
</details>

<details>
<summary><strong>Debian and Ubuntu</strong></summary>

```bash
sudo apt-get update
sudo apt-get install -y \
  build-essential curl wget file \
  libwebkit2gtk-4.1-dev libgtk-3-dev libsoup-3.0-dev libjavascriptcoregtk-4.1-dev \
  librsvg2-dev libayatana-appindicator3-dev libssl-dev libxdo-dev
```
</details>

<details>
<summary><strong>Fedora</strong></summary>

```bash
sudo dnf install -y \
  gcc gcc-c++ make curl wget file \
  webkit2gtk4.1-devel gtk3-devel libsoup3-devel javascriptcoregtk4.1-devel \
  librsvg2-devel libappindicator-gtk3-devel openssl-devel libxdo-devel
```
</details>

### 2. Clone and build

```bash
git clone https://github.com/framedparadox/keystore-studio.git
cd keystore-studio
pnpm install --frozen-lockfile
pnpm tauri build        # writes installers to src-tauri/target/release/bundle/
```

`pnpm tauri build` runs the TypeScript check and the Vite bundle first, then compiles the Rust app in
release mode, and produces every format your system supports.

### 3. Pick up your installer

| Platform | Only one format | Output, under `src-tauri/target/release/bundle/` |
| --- | --- | --- |
| macOS | `--bundles dmg` | `dmg/Keystore Studio_<version>_aarch64.dmg` or `_x64.dmg`, `macos/Keystore Studio.app` |
| Windows | `--bundles nsis` or `msi` | `nsis/Keystore Studio_<version>_x64-setup.exe`, `msi/Keystore Studio_<version>_x64_en-US.msi` |
| Linux | `--bundles deb`, `rpm` or `appimage` | `deb/Keystore Studio_<version>_amd64.deb`, `rpm/Keystore Studio-<version>-1.x86_64.rpm`, `appimage/Keystore Studio_<version>_amd64.AppImage` |

### Platform variants

**Universal macOS build** (Apple silicon and Intel in one `.dmg`, written under
`src-tauri/target/universal-apple-darwin/release/bundle/`):

```bash
rustup target add aarch64-apple-darwin x86_64-apple-darwin
pnpm tauri build --target universal-apple-darwin --bundles dmg
```

**Windows on ARM64** (needs the MSVC ARM64 build tools; WiX cannot build ARM64 MSIs, so use NSIS):

```powershell
rustup target add aarch64-pc-windows-msvc
pnpm tauri build --target aarch64-pc-windows-msvc --bundles nsis
```

**Detailed Windows build and signing guide:** [docs/WINDOWS-BUILD-SIGNING.md](docs/WINDOWS-BUILD-SIGNING.md).
To build and sign NSIS, MSI, and MSIX for both x64 and x86 on Windows:

```powershell
pnpm build:windows:all:signed
```

**Linux:** build on the oldest distribution you want to support, because the binary links against that
system's glibc and WebKitGTK. For ARM64, build on an ARM64 machine with the same commands.
[`scripts/installers/`](scripts/installers/) holds scripts that build several package formats at once.

### Unsigned macOS builds

A build you make yourself runs on the Mac that built it; elsewhere Gatekeeper blocks it or reports it
as damaged. To test on another Mac, clear the quarantine flag as shown under
[Download and install](#download-and-install).

## Development

**Stack:** a Rust engine (edition 2024), a Tauri v2 app shell with commands run off the UI thread,
and a React and TypeScript interface styled with Tailwind CSS in the system webview.

```bash
pnpm install
pnpm tauri dev          # desktop app with hot reload
pnpm tauri build        # release bundles
pnpm build:cli          # the kstudio command line tool
```

`pnpm dev` serves a browser preview. On its Certificates page you can open or paste PEM, DER and
PKCS#7 certificates; those preview certificates are kept in that browser's local storage. Keystore
editing, verification, export and other engine features require the desktop app.

| Cargo feature | Purpose |
| --- | --- |
| `tauri-app` (default) | The desktop app. `--no-default-features` builds the engine alone, as the fuzz targets do |
| `custom-protocol` | Serves the embedded frontend; `tauri build` enables it |
| `cli` | The `kstudio` binary |
| `e2e` | The end-to-end test bridge. Test builds only, never a release |

### Regenerating the screenshots

```bash
pnpm screenshots        # pnpm build && node e2e/readme-screenshots.mjs
```

This makes demo data, drives the real UI in headless Chrome against the real engine, and writes the
PNGs to `docs/screenshots/`. Network screens use servers on `127.0.0.1`; the CT search shows a
recorded reply. It needs OpenSSL 3.5 or newer, a JDK (`keytool`, `jar`, `jarsigner`) and
`ssh-keygen`, takes about ten minutes, and uses Chrome for Testing beta unless `XKS_CHROME` says
otherwise. The system stores picture is taken on macOS only. `XKS_SCREENSHOTS=<dir>` writes
elsewhere. Update [the gallery](docs/screenshots/README.md) when pictures are added or removed, then
run `python3 scripts/website.py sync` to copy those the website uses.

## Testing

```bash
pnpm typecheck          # TypeScript
pnpm test               # frontend unit tests (Vitest)
pnpm test:rust          # Rust unit, interop and feature tests
pnpm lint               # clippy, warnings as errors
pnpm test:all           # the four above
XKS_CHROME=beta pnpm test:e2e:headless   # real UI in headless Chrome against the real engine
pnpm test:e2e           # Linux: builds with the e2e feature and drives the app via tauri-driver
pnpm test:e2e:mac       # macOS: the real window, driven over the e2e bridge
pnpm fuzz               # coverage-guided fuzz targets (needs nightly Rust and cargo-fuzz)

cargo fmt --manifest-path src-tauri/Cargo.toml --check
cargo deny --manifest-path src-tauri/Cargo.toml check
```

| Suite | Where | What it covers |
| --- | --- | --- |
| **Interop and features** | `src-tauri/tests/` | Compares keystores, certificates, signatures and verdicts with `keytool`, `jarsigner`, `openssl` and `ssh-keygen`, and network features with local `openssl s_server` instances and stubs. Many tests skip when their tool, or a new enough version of it, is missing; read the output |
| **Robustness** | `src-tauri/tests/robustness.rs` | Malformed input to the parsers must produce an error. `XKS_MUTATION_POINTS=2000` runs a deeper sweep |
| **Fuzzing** | `src-tauri/fuzz/` | See [src-tauri/fuzz/README.md](src-tauri/fuzz/README.md) |
| **End-to-end (browser)** | `e2e/headless-ui.mjs` | Needs no Tauri build: `src-tauri/examples/ui_bridge.rs` stands in for the Tauri commands. `XKS_CHROME=system` uses the installed Chrome; other values pick a Chrome for Testing channel. Chrome stable 158 dropped headless sessions here, so use `beta` |
| **End-to-end (Linux)** | `e2e/app.e2e.mjs` | Needs `tauri-driver` and WebKitWebDriver; use `xvfb-run -a` without a display |
| **End-to-end (macOS)** | `e2e/eval-drive.mjs` | Needs no display permissions |

### Continuous integration

[`ci.yml`](.github/workflows/ci.yml) runs two Ubuntu 24.04 jobs on pushes to `main` and on pull
requests: `cargo deny`, and `cargo fmt --check`, the frontend tests and build (with the type check),
clippy and `cargo test`. It does **not** run on macOS or Windows, and runs no end-to-end, fuzz or
installer jobs.

## Architecture

```text
┌──────────────────────────────┐   Tauri IPC   ┌──────────────────────────────┐
│ React + TypeScript UI        │ ────────────▶ │ Rust engine                  │
│ system webview, strict CSP   │ ◀──────────── │ keystores, X.509, signing,   │
│ src/                         │               │ TLS, vault  (src-tauri/src/) │
└──────────────────────────────┘               └──────────────────────────────┘
```

```text
src/                        React UI
  state/store.tsx           app state: open keystores, undo/redo, workspaces, settings, persistence
  lib/api.ts                typed wrappers for every Tauri command
  views/                    one file per page (examine/, signing/, toolbox/ hold their tools)
  components/               shared UI, dialogs, terminal, command palette
src-tauri/src/              Rust engine (crate keystore_studio_lib)
  keys.rs  x509.rs          keys, signing and verification, certificates, CSRs, CRLs, chain validation
  keystore.rs               the keystore model shared by the codecs
  pkcs12.rs  jks.rs         codecs (javaser.rs: JCEKS sealed keys; pbe.rs: PBE schemes)
  bks.rs  bcfks.rs          Bouncy Castle formats (modes.rs: AES-CCM, AES-KWP, RC4)
  openssh.rs  ppk.rs  pvk.rs  spkac.rs  sshcert.rs      other key and certificate formats
  ops.rs  entry.rs  convert.rs  export.rs  certtext.rs  entry operations, conversion, export
  detect.rs  folder.rs      file type detection, folder workspaces
  cms.rs  cmsenc.rs  jwt.rs  jar.rs  jarverify.rs  apk.rs  authenticode.rs  filesign.rs
  tsa.rs  dh.rs  ffdhe.rs   timestamps, DH parameters
  tls.rs  starttls.rs  monitor.rs  tlsscan*.rs  netcheck.rs     TLS inspection and scanning
  aia.rs  ct.rs  ocsp.rs  revocation.rs  dnsrec.rs              other network features and DNS records
  asn1.rs  container.rs  lint.rs  matcher.rs  weakkey.rs  pqc.rs  osstore.rs    inspection tools
  issueext.rs  templates.rs                                     issuance extensions and templates
  vault.rs  terminal.rs  tools.rs                               vault, shell, tool detection
  cli.rs  bin/kstudio.rs    the command line tool
  commands.rs               Tauri commands
  e2e_bridge.rs             test bridge (e2e feature only)
src-tauri/examples/ui_bridge.rs   HTTP sidecar for the headless tests and screenshots
src-tauri/tests/            interop, robustness and feature tests
src-tauri/fuzz/             fuzz targets
e2e/                        end-to-end suites and the screenshot script
website/                    keystore-studio.app (static site)
```

## Releases and website

### Release builds

Pushing a `v*` tag runs [`release-download.yml`](.github/workflows/release-download.yml), which
builds every installer with [`build-installers.yml`](.github/workflows/build-installers.yml) and
attaches the 26 files to the GitHub release:

| Platform | Architectures | Files |
| --- | --- | --- |
| Windows | x64, x86 | setup `.exe`, `.msi`, `.msix` |
| macOS | Apple silicon, Intel | `.dmg`, `.pkg`, `.app.zip` |
| Linux | x86_64, ARM64 | `.deb`, `.rpm`, `.AppImage`, `.tar.gz`, Arch package, Flatpak, Snap |

The run fails if any of them is missing. Running the workflow by hand with a tag name publishes to
that tag; without one it only builds.

Signing:

- **Windows:** Azure Artifact Signing signs all three formats when the repository variable
  `ARTIFACT_SIGNING_ACCOUNT` and the settings listed at the top of `build-installers.yml` are
  configured. Without it the `.exe` and `.msi` are unsigned, and the `.msix` is signed only when the
  secrets `MSIX_CERTIFICATE_BASE64` and `MSIX_CERTIFICATE_PASSWORD` are set.
- **macOS:** the app is signed ad hoc and not notarized.
- **Linux:** the packages are not signed.

The version lives in [`package.json`](package.json),
[`src-tauri/tauri.conf.json`](src-tauri/tauri.conf.json) (the one installers use) and
[`src-tauri/Cargo.toml`](src-tauri/Cargo.toml). Keep all three the same. After publishing a release,
update the website.

### Website

[keystore-studio.app](https://keystore-studio.app/) lives in [`website/`](website/): plain HTML, CSS
and JavaScript with no build step, no CDNs, no web fonts, no cookies and no analytics.

```bash
cd website
python3 -m http.server 8000     # http://localhost:8000/
```

It is deployed as a Cloudflare Worker with static assets, with `npx wrangler deploy` from
`website/` or by a workflow that runs on pushes to the `website` branch. For a new release, follow
[website/UPDATING.md](website/UPDATING.md); `python3 scripts/website.py check` reports anything
stale. See also [website/README.md](website/README.md).

## Roadmap

No dates yet.

- [ ] A signed and notarized macOS app
- [ ] Signed Windows installers

## Feedback and support

- **Support page:** [keystore-studio.app/support](https://keystore-studio.app/support/) for common problems and how to report them.
- **Bugs and feature requests:** [open a GitHub issue](https://github.com/framedparadox/keystore-studio/issues)
  or use the [feedback form](https://keystore-studio.app/feedback/).
- **Email:** `dev@framedparadox.com`
- **Security vulnerabilities:** email the same address with **Security** in the subject, and keep the
  details out of public issues.

> [!WARNING]
> Never send private keys, passwords or real keystores.

A useful bug report includes:

1. The output of **Settings → Data → Copy diagnostics**.
2. What you did, what you expected and what happened, with the exact error text.
3. The keystore or file type (PKCS#12, JKS, BCFKS, PEM…) and the tool that made it, if known.
4. A throwaway test file made with `keytool` or `openssl`, and how you made it.
5. Confirmation that [Limitations](#limitations) and existing issues do not already cover it.

## More apps from the developer

The same idea applied elsewhere: local-first, no accounts, no telemetry, free and open source.
Details are on the [More apps page](https://keystore-studio.app/apps/).

| Project | Type | What it does |
| --- | --- | --- |
| [Certificate Utility](https://github.com/framedparadox/cert-util-vscode) | VS Code extension | Inspect, validate and convert certificates and scan for expiring ones in the editor; a companion to Keystore Studio |
| [Anchor](https://github.com/framedparadox/anchor-dock) | Windows app | A floating dock for pinned apps, files, folders and links |
| [SwiftX](https://github.com/framedparadox/SwiftX) | Windows app | A quick-access orbit opened by shortcut, screen corner or tray |
| [DockDev](https://github.com/framedparadox/dockdev) | Windows app | A floating developer toolbox: JSON, JWTs, file hashes, data masking |
| [VsGit](https://github.com/framedparadox/vsgit-vscode) | VS Code extension | A Git client with a commit graph that drives the real `git` binary |
| [MuleSoft AES](https://github.com/framedparadox/mulesoft-aes-vscode) | VS Code extension | Encrypt and decrypt MuleSoft secure configuration properties |
| [Developer Utility](https://github.com/framedparadox/developer-util-vscode) | VS Code extension | Format data, manage certificates, encode and decode |
| [mcp-secure-remote](https://github.com/framedparadox/mcp-secure-remote) | MCP proxy | Remote MCP proxy with mutual-TLS client certificates |
| [pr-comments](https://github.com/framedparadox/pr-comments) | CLI | Export pull request comments to CSV and a local review dashboard |

## License

[MIT](LICENSE). Free for personal and commercial use.

Java is a trademark of Oracle. OpenSSL is a trademark of the OpenSSL Software Foundation. Keystore
Studio is not affiliated with either.
