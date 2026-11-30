/**
 * Help topics shown under Settings → Help. Plain data so the page can search it and tests can
 * check it. Answers describe what the app does today; keep them in step with the code.
 */
import type { TabType } from "../types/crypto";

/** Where a topic's button goes: a page, or a Settings section. */
export type HelpLink = { label: string; tab: TabType } | { label: string; settings: "general" | "security" | "signing" | "terminal" | "shortcuts" | "data" | "about" };

export interface HelpTopic {
  id: string;
  question: string;
  answer: string[];
  link?: HelpLink;
}

export interface HelpGroup {
  id: string;
  title: string;
  topics: HelpTopic[];
}

export const HELP_GROUPS: HelpGroup[] = [
  {
    id: "start",
    title: "Getting started",
    topics: [
      {
        id: "formats",
        question: "Which files can Keystore Studio open?",
        answer: [
          "Keystores: PKCS#12 (.p12, .pfx), JKS and JCEKS, and Bouncy Castle's BKS (versions 1 and 2), UBER and BCFKS. All six open, edit and save, and Save as converts between them. Java needs the Bouncy Castle provider to read the last three.",
          "Certificates (PEM, DER, PKCS#7, PkiPath, Netscape sequences), private keys (PKCS#8 including scrypt and legacy PBE, PKCS#1, SEC1, DSA, OpenSSL-encrypted PEM, OpenSSH, PuTTY .ppk, JWK), public keys (PEM, DER, OpenSSH, SSH2, JWK), CSRs, CRLs and JWTs open in Examine or under Certificates. JAR files open for signing.",
          "Open a file with Ctrl+O, by dropping it anywhere on the window, or from Recent files on the Dashboard.",
        ],
      },
      {
        id: "new",
        question: "How do I create a keystore?",
        answer: [
          "Use New keystore (Ctrl+N). Pick a format, a name and a password, and optionally generate a first key pair with a self-signed certificate.",
          "The keystore exists only in memory until you save it with Ctrl+S, which asks where to put the file.",
        ],
      },
      {
        id: "save",
        question: "What happens when I save?",
        answer: [
          "Save writes the keystore back to its file in the same format. If the file was changed by another program since you opened it, Keystore Studio asks before replacing it.",
          "Save as (Ctrl+Shift+S) can write another format. JKS cannot hold secret keys, and a key that is still locked by its own key password can only be saved back to its original format, so Keystore Studio lists anything that would be lost before writing.",
        ],
      },
      {
        id: "undo",
        question: "Can I undo a change?",
        answer: [
          "Yes. Ctrl+Z undoes and Ctrl+Shift+Z redoes edits to open keystores, up to 30 steps. Labels and workspaces are Keystore Studio's own notes, not edits to the file, so they are not part of undo.",
        ],
      },
      {
        id: "folder-workspace",
        question: "Can a folder be a workspace?",
        answer: [
          "Yes. On the Workspaces page, choose Add folder. Keystores and certificate files in the folder and its subfolders are listed; hidden files, symbolic links, node_modules, target and files over 8 MB are skipped.",
          "Certificates join the workspace straight away. A keystore's entries join when you open it, and an entry you remove from the workspace stays removed. Rescan picks up new certificate files. Nothing in the folder is changed.",
        ],
      },
    ],
  },
  {
    id: "passwords",
    title: "Passwords, keys and the vault",
    topics: [
      {
        id: "locked-after-restart",
        question: "Why are my keystores locked after a restart?",
        answer: [
          "Keystore Studio reopens the keystores from your last session by file path but never keeps their passwords in plain form. Each one stays locked until you enter its password on the Keystores page.",
          "If you saved the password in the vault, unlock the vault instead: every locked keystore with a remembered password opens at once.",
        ],
        link: { label: "Open the vault", tab: "vault" },
      },
      {
        id: "key-password",
        question: "What is the difference between the keystore password and a key password?",
        answer: [
          "The keystore password opens the file. Each private key can also have a key password of its own; usually it is the same as the keystore password.",
          "By default a key pair opens locked and asks for its key password the first time you inspect, export, copy or sign with it, then stays unlocked for the session. You can turn that off under Settings → Security.",
        ],
        link: { label: "Key access settings", settings: "security" },
      },
      {
        id: "vault",
        question: "What does the vault do?",
        answer: [
          "The vault remembers keystore passwords so you do not have to type them again. They are encrypted with AES-256-GCM under a key derived from your master key with Argon2id. The master key itself is never written to disk.",
          "The vault, and any key pairs unlocked this session, lock themselves after a period of inactivity, which you can change under Settings → Security.",
        ],
        link: { label: "Open the vault", tab: "vault" },
      },
      {
        id: "forgot-master",
        question: "I forgot my master key.",
        answer: [
          "It cannot be recovered. On the Vault page, choose “Forgot the master key? Reset the vault…”. That deletes the remembered passwords only; your keystore files are not touched. You can then set up a new master key.",
        ],
        link: { label: "Open the vault", tab: "vault" },
      },
    ],
  },
  {
    id: "toolbox",
    title: "Toolbox",
    topics: [
      {
        id: "toolbox-match",
        question: "Does this private key belong to this certificate or request?",
        answer: [
          "Toolbox → Match key, certificate and request compares the public keys of any mix of private keys, certificates, certificate requests and public keys, up to six at a time. Each is marked with a letter, and items with the same letter hold the same key.",
          "An encrypted private key needs its password; an OpenSSH private key carries its public key in the clear and needs none. Of a file holding several items, the first one is used. Open a keystore to export an entry first.",
        ],
        link: { label: "Open the Toolbox", tab: "toolbox" },
      },
      {
        id: "toolbox-container",
        question: "Why does older Java or Windows reject this PKCS#12? How is my keystore protected?",
        answer: [
          "Toolbox → Keystore container report shows a PKCS#12, JKS, JCEKS or BCFKS file's integrity check, the encryption of its contents and of each key, the key derivation and the iteration counts, with findings for what is weak. A password is optional: without it you see what the file reveals in the clear.",
          "For an open keystore, More → Container details shows the same for the file on disk, and the Security audit lists the findings. If older software cannot read a file, save it with the legacy PKCS#12 profile, which uses Triple DES and SHA-1.",
        ],
        link: { label: "Open the Toolbox", tab: "toolbox" },
      },
      {
        id: "toolbox-lint",
        question: "Is something wrong with this certificate before I deploy it?",
        answer: [
          "Toolbox → Certificate checks, or Run checks in any certificate's details, runs selected rules: names and subject alternative names, key usage against the key type and purpose, serial number, key identifiers, critical flags, weak keys and signatures, and lifetime.",
          "Choose Public Web PKI for a certificate from a public CA, or Private PKI for your own. Automatic picks public only when the certificate carries Certificate Transparency timestamps. This is a short list of checks, not a compliance test: no findings does not mean a certificate meets any standard.",
        ],
        link: { label: "Open the Toolbox", tab: "toolbox" },
      },
      {
        id: "toolbox-jar",
        question: "Who signed this JAR, and has it been changed?",
        answer: [
          "Toolbox → Verify a JAR signature checks the whole chain of digests the way jarsigner -verify does: the signature over the signature file, the signature file over the manifest, and the manifest over every file. It lists changed, unsigned and missing files, duplicate names, and each signer's certificates.",
          "A verified signature says the archive is unchanged since it was signed, not that the signer should be trusted: validate the certificate chain for that. Android APK signature schemes v2 and later are not checked.",
        ],
        link: { label: "Open the Toolbox", tab: "toolbox" },
      },
      {
        id: "toolbox-apps",
        question: "Can I check the signature of an APK or a Windows program?",
        answer: [
          "Toolbox → Verify an APK or Authenticode signature checks an Android app's JAR signature (v1) and APK Signing Block schemes v2, v3 and v3.1, including the signing key history and protection against a removed scheme. The verdict is strict: every scheme present must verify. Scheme v4 (.idsig) and source stamps are not checked.",
          "For .exe, .dll, .sys and .efi files it checks the Authenticode signature: the file digest, the signature, nested signatures and RFC 3161 timestamps. Catalogue (.cat), MSI, CAB and script signatures are not handled.",
          "Neither decides whether the signer should be trusted or has been revoked, and nothing is signed.",
        ],
        link: { label: "Open the Toolbox", tab: "toolbox" },
      },
      {
        id: "toolbox-jwt",
        question: "How do I decode, verify or create a JWT?",
        answer: [
          "Toolbox → JWT encoder and decoder has two tabs. The Decoder reads a token as you paste it (a leading \"Bearer\" is ignored), shows its header and payload as JSON or as a table of explained claims with times in UTC, and verifies the signature as soon as you add a key. Decoding alone checks nothing.",
          "Verify with the issuer's public key as PEM, a certificate, a JWK or a JWK set (paste the JSON from the issuer's JWKS address; nothing is downloaded), a shared secret, or a keystore entry. The signature is checked, and expiry and not-before.",
          "The Encoder signs the header and payload exactly as written, with a shared secret, a private key (PEM, DER or JWK) or a keystore entry. A typed secret or pasted key signs as you type; a keystore key signs when you press Sign. Unsigned (alg \"none\") tokens are never created.",
          "Generate example makes a new random key for the chosen algorithm and a token signed with it. Use it for trying things out, not as a production key.",
          "The key decides which algorithms are accepted: a public key or certificate can never verify an HS token, an ES256 token needs a P-256 key, and a JWK's own alg and use are honoured. HS tokens verify only with a shared secret, a symmetric (oct) JWK or a secret key entry.",
        ],
        link: { label: "Open the Toolbox", tab: "toolbox" },
      },
      {
        id: "toolbox-files",
        question: "Can I checksum or sign any file?",
        answer: [
          "Toolbox → Hash, sign and verify files computes SHA-256, SHA-384, SHA-512, SHA-1 and MD5 of a file and compares them with a published checksum.",
          "Sign writes a detached signature with a key from an open keystore: RSA (PKCS#1 v1.5 or PSS) and ECDSA over a SHA-2 digest, or Ed25519, the same bytes openssl dgst and openssl pkeyutl -rawin read. Verify checks such a signature with a public key or certificate. Ed25519 files are limited to 512 MB.",
        ],
        link: { label: "Open the Toolbox", tab: "toolbox" },
      },
      {
        id: "algorithms",
        question: "Which key and signature algorithms can I generate and sign with?",
        answer: [
          "Key pairs: RSA 2048 to 4096, ECDSA on P-256, P-384, P-521 and secp256k1, Ed25519, DSA 2048 and 3072 (for old systems only), and X25519. An X25519 key can only agree keys, so a CA has to sign its certificate. Ed448 and brainpool keys are kept and shown but not generated or used for signing.",
          "An RSA key signs certificates, certificate requests and CRLs with PKCS#1 v1.5 or RSA-PSS: choose it under Signature in the Generate key pair, Sign CSR, CRL and CSR forms. Renewing or rotating keeps the old certificate's choice. DSA keys sign with SHA-256.",
        ],
        link: { label: "Open Keystores", tab: "keystores" },
      },
      {
        id: "cms-encrypt",
        question: "How do I encrypt a file for someone (CMS, S/MIME)?",
        answer: [
          "CA & Signing → Encrypt takes text or a file and the recipients' certificates, from your open keystores or from files, and writes a CMS message as PEM, DER (.p7m) or S/MIME. RSA recipients get the content key with OAEP or PKCS#1 v1.5, ECDSA P-256, P-384 and P-521 recipients by ECDH. openssl cms -decrypt reads the result.",
          "Decrypt shows who a message is for without any key, and opens it with a matching key pair. AES-GCM messages detect any change; CBC messages do not, so rely on a signature for that. Password recipients, 3DES key wrap and signed-and-encrypted nesting in one step are not handled. Content up to 64 MB.",
        ],
        link: { label: "Open CA & Signing", tab: "ca_signing" },
      },
      {
        id: "weak-keys",
        question: "Which weak keys are detected?",
        answer: [
          "Every RSA public key is checked on this computer for three known generator failures: the ROCA fingerprint (CVE-2017-15361, some TPMs, smart cards and tokens), primes close enough for Fermat's method, and a small prime factor. A hit is shown in the certificate's details and in Examine, marks the entry in the Security audit, and is an error in Certificate checks.",
          "Passing does not prove a key is good. There is no blocklist of known keys (such as the 2008 Debian keys) and nothing is looked up online.",
        ],
        link: { label: "Open the Security audit", tab: "scanner" },
      },
      {
        id: "cross-sign",
        question: "How do I re-issue or cross-sign a certificate?",
        answer: [
          "CA & Signing → Re-issue takes an existing certificate and signs its subject, public key and extensions with another CA, with a new serial number. Keep its dates or give a new validity period; the subject key identifier stays, so existing chains still match. The old CRL and authority information addresses are dropped in favour of the ones you enter.",
          "A cross-signed intermediate lets the same certificates validate to two roots. No proof of possession is involved.",
        ],
        link: { label: "Open CA & Signing", tab: "ca_signing" },
      },
      {
        id: "legacy-formats",
        question: "What about PVK, SPKAC, stored passwords and a text dump?",
        answer: [
          "Microsoft PVK files (RSA) open like any key and can be written under Convert → Private key or an entry's Export. Their encryption is weak, so use them only where a tool demands it.",
          "Netscape SPKAC (an SPKAC= line, its base64 or DER) decodes in Examine with its public key, challenge and signature check.",
          "Add entry → Secret key → Password stores a password the way keytool -importpass does, in PKCS#12 or JCEKS; reveal the entry to read it back.",
          "Export a certificate as Text description, or convert one to Text, for a listing in the layout of openssl x509 -text. Extensions beyond the common ones are worded as Keystore Studio decodes them.",
        ],
        link: { label: "Open Convert", tab: "convert" },
      },
      {
        id: "cli",
        question: "Is there a command line tool?",
        answer: [
          "The source builds kstudio, which inspects files, converts certificates, keys and keystores, and checks expiry of files, keystores and TLS servers with exit codes for scripts (0 fine, 1 expiring, 2 expired, 3 usage, 4 failure). Build it with pnpm build:cli; it is not part of the installers. Run kstudio help for the commands.",
          "It takes passwords only from an environment variable, a file or standard input, never from the command line.",
        ],
      },
      {
        id: "post-quantum",
        question: "What works with post-quantum keys?",
        answer: [
          "Experimental: ML-DSA (FIPS 204) and all twelve SLH-DSA (FIPS 205) signatures are verified in certificates and chains, certificate requests, CRLs, CMS signatures and detached file signatures (Toolbox → Hash, sign and verify files). ML-KEM (FIPS 203), ML-DSA and SLH-DSA keys and certificates are identified, and keystores carry them unchanged.",
          "Nothing is generated or signed with them, and they cannot receive encrypted messages. Composite and pre-hash (HashML-DSA, HashSLH-DSA) signatures are not verified. The libraries used have not been independently audited.",
        ],
        link: { label: "Open Examine", tab: "examine" },
      },
      {
        id: "ppk",
        question: "Can I use PuTTY .ppk keys?",
        answer: [
          "Yes, versions 2 and 3 with RSA, DSA, ECDSA (P-256, P-384, P-521) and Ed25519 keys. Open one in Examine, import it as a key pair with its certificate, or convert it under Convert → Private key. The public key and comment are readable without the passphrase.",
          "To write one, choose PuTTY under Convert → Private key or in an entry's Export dialog. Version 3 (PuTTY 0.75 and later) protects the passphrase with Argon2id; version 2 uses one round of SHA-1 and is only for old tools. Ed448 .ppk keys and version 1 files are not supported.",
        ],
        link: { label: "Open Convert", tab: "convert" },
      },
      {
        id: "ssh-certificates",
        question: "Can I read an OpenSSH certificate?",
        answer: [
          "Open or paste the *-cert.pub file in Examine (decode). It shows what ssh-keygen -L shows: user or host, key ID, serial, principals, validity in UTC, critical options, extensions and the signing CA's fingerprint, and checks the CA's signature.",
          "Keystore Studio reads these certificates; it does not issue them.",
        ],
        link: { label: "Open Examine", tab: "examine" },
      },
      {
        id: "scts",
        question: "What are the signed certificate timestamps in a certificate?",
        answer: [
          "A certificate's Extensions tab decodes each Certificate Transparency timestamp: version, log ID, time and signature algorithm. Compare a log ID with a published CT log list to see which log it is.",
          "The timestamps are read, not verified: verifying them needs each log's current key, and Keystore Studio does not bundle or download a log list.",
        ],
      },
      {
        id: "issue-extensions",
        question: "Can I constrain a sub-CA, or issue smart card and device certificates?",
        answer: [
          "Under More extensions, in Generate key pair and in Sign CSR, add name constraints (DNS, IP, email, URI and directory names, on a CA), certificate policies with a CPS address, must-staple, user principal names (upn:), directory names, other otherName values, and any extension by its OID and DER value.",
          "A directory name or otherName goes in the one-per-line box, because it may contain commas. Renewing a certificate keeps the old certificate's extensions.",
        ],
        link: { label: "Open CA & Signing", tab: "ca_signing" },
      },
      {
        id: "issue-templates",
        question: "Can I reuse the same certificate settings?",
        answer: [
          "In Generate key pair and Sign CSR, Save as template keeps the form's settings (lifetime, CA flag, usages, addresses and extensions, never names or keys); choosing a template fills the form. Manage lists, deletes, imports and exports templates as JSON.",
          "Save as issuance template, in any certificate's details, copies the settings of an existing certificate. Templates are kept on this computer and removed by Reset app data.",
        ],
        link: { label: "Open CA & Signing", tab: "ca_signing" },
      },
      {
        id: "toolbox-dns",
        question: "How do I make TLSA (DANE) or CAA records?",
        answer: [
          "Toolbox → TLSA and CAA records makes TLSA records from a certificate (choose usage, selector and matching type; one record per certificate given) and CAA records that say which CAs may issue for a domain. Copy the zone file line, or the generic TYPE52 or TYPE257 form for older DNS servers.",
          "Nothing is looked up or published: add the records at your DNS provider and check them with dig. TLSA records protect only zones signed with DNSSEC.",
        ],
        link: { label: "Open the Toolbox", tab: "toolbox" },
      },
      {
        id: "toolbox-stores",
        question: "Can I see the certificates my operating system holds?",
        answer: [
          "Toolbox → Operating system certificate stores lists the macOS login, System and System Roots keychains, the Windows Personal, Root, CA and Trusted Publisher stores, or the Linux trust bundle files. Search, open a certificate's details, and save one or all as PEM.",
          "It is read only: nothing is added, removed or trusted, and private keys are never read or exported. On macOS a badge marks certificates whose private key is in the keychain. A listed root is present in the store, which on macOS and Windows does not by itself say it is trusted for every purpose.",
        ],
        link: { label: "Open the Toolbox", tab: "toolbox" },
      },
      {
        id: "toolbox-asn1",
        question: "Why does another program reject this file? Can I see inside it?",
        answer: [
          "Toolbox → ASN.1 / DER viewer shows every value of a DER or BER file (PEM, base64 and hex are decoded first): its offset, header and content length, tag, object identifiers with their names, and the structures nested inside OCTET STRING and BIT STRING values. Select a row to copy its bytes as hex.",
          "It does not check the meaning of a file, only its encoding. Values inside an unencrypted private key are hidden until you choose to show them. Files up to 2 MB and 20,000 values are shown.",
        ],
        link: { label: "Open the Toolbox", tab: "toolbox" },
      },
    ],
  },
  {
    id: "certs",
    title: "Certificates and signing",
    topics: [
      {
        id: "audit",
        question: "How do I find expiring or weak certificates?",
        answer: [
          "The Security audit lists expired, expiring and weak keys and certificates across every open keystore, with a fix for each. The Dashboard summarises the same findings.",
          "The critical and warning windows (30 and 90 days by default) are set under Settings → General.",
        ],
        link: { label: "Open the security audit", tab: "scanner" },
      },
      {
        id: "ca",
        question: "How do I sign a CSR or issue a certificate?",
        answer: [
          "Open a keystore that holds a CA key pair (a key pair whose certificate is a CA), then use CA & Signing. It signs CSRs, issues and renews certificates, and creates CRLs. The same page signs JAR files, CMS/PKCS#7 payloads and JWTs.",
        ],
        link: { label: "Open CA & Signing", tab: "ca_signing" },
      },
      {
        id: "timestamps",
        question: "Should I add a timestamp to signatures?",
        answer: [
          "A trusted timestamp records when you signed, so the signature keeps verifying after the signing certificate expires. Set a timestamp authority (TSA) URL under Settings → Signing. Only a hash of what you signed is sent to the TSA.",
        ],
        link: { label: "Signing settings", settings: "signing" },
      },
      {
        id: "convert",
        question: "How do I convert between formats?",
        answer: [
          "Convert handles PEM ↔ DER, PKCS#7 bundles, certificates into a truststore, PKCS#8, traditional, OpenSSH and PuTTY private keys, OpenSSH, SSH2 and JWK public keys, and keystores between all six formats. Each converter also shows the matching openssl, ssh-keygen or keytool command.",
        ],
        link: { label: "Open Convert", tab: "convert" },
      },
      {
        id: "examine",
        question: "How do I check a server's certificate?",
        answer: [
          "In Examine, enter a host and port. Keystore Studio connects, shows the chain the server sends, any stapled OCSP answer and whether the server asks for a client certificate, and checks the chain against your system's trusted roots. Test connection only checks that the port is reachable.",
        ],
        link: { label: "Open Examine", tab: "examine" },
      },
    ],
  },
  {
    id: "servers",
    title: "Servers and TLS",
    topics: [
      {
        id: "tls-options",
        question: "How do I test a private CA, another server name or mutual TLS?",
        answer: [
          "In Examine → TLS server, open Options. You can send another server name (SNI), connect to a chosen address, offer only TLS 1.2 or 1.3, change the ALPN list, and check the chain against your own trust anchors instead of, or as well as, this computer's.",
          "For mutual TLS, choose a key pair from an open keystore under Client certificate. It is sent only if the server asks, only for that one connection, and the choice clears afterwards. Nothing is sent unless you choose one.",
        ],
        link: { label: "Open Examine", tab: "examine" },
      },
      {
        id: "endpoints",
        question: "How do I keep an eye on expiry dates?",
        answer: [
          "In Examine → Endpoints, add the servers you care about, one per line (host, host:port or a URL, optionally followed by a STARTTLS protocol such as smtp). Check all connects to each one and shows the expiry date, days left, whether the chain is trusted and whether the certificate names the host. Export the table as CSV.",
          "Checks run only when you ask: there is no schedule and no notification. The list is saved on this computer; results are not. Reset app data clears the list.",
        ],
        link: { label: "Open Examine", tab: "examine" },
      },
      {
        id: "chain-repair",
        question: "A server or file is missing its intermediate certificate. Can it be fetched?",
        answer: [
          "Yes. Under an inspected chain, or in a certificate's Verify panel, Check for missing intermediates downloads them from the CA Issuers addresses written in the certificates. It lists the addresses first and contacts them only when you press Fetch.",
          "Only http and https addresses are used, with size and time limits. Private and local addresses are refused unless you allow them for an internal CA. A downloaded certificate is used only if it signed the one below it, and nothing is added to a trust store. Save the repaired chain to install it on the server.",
        ],
        link: { label: "Open Examine", tab: "examine" },
      },
      {
        id: "tls-scan",
        question: "What does the TLS scan test, and is it safe to run?",
        answer: [
          "Examine → TLS scan asks one server which protocol versions (SSL 3.0 to TLS 1.3) and cipher suites it accepts, including old and weak ones. It also notes the server's preference order, secure renegotiation, compression and the size of its Diffie-Hellman group, and grades the findings by this app's own rules.",
          "Each question is a separate connection that sends a hello and reads only the reply. No handshake is completed and no vulnerability is exploited. It still opens many connections that a monitoring system may notice, so scan only servers you are allowed to test. SSL 2.0, pre-shared-key suites and implementation flaws such as Heartbleed or ROBOT are not tested; the grade says nothing about certificates.",
        ],
        link: { label: "Open Examine", tab: "examine" },
      },
      {
        id: "ct-search",
        question: "How can I see which certificates were issued for my domain?",
        answer: [
          "Examine → CT search asks crt.sh, a public Certificate Transparency search run by Sectigo, for the certificates logged for a domain, and lists their names, issuers and dates. An unexpected issuer or name is worth looking into.",
          "This sends the domain to a third party, so it is off until you allow it. crt.sh is often slow or overloaded and accepts only a few requests per minute. Private CA certificates are not logged, and the list is what the service reports, not verified by Keystore Studio.",
        ],
        link: { label: "Open Examine", tab: "examine" },
      },
      {
        id: "starttls",
        question: "Can I inspect a mail, directory or database server?",
        answer: [
          "Yes. In Examine → TLS server, set STARTTLS to SMTP, IMAP, POP3, FTP, LDAP, PostgreSQL, MySQL or XMPP. The usual port is filled in.",
          "Keystore Studio sends only the commands needed to start TLS, never a user name, password or message. The exchange is shown with the result. Ports that speak TLS from the start (such as 465, 993 or 636) need no STARTTLS setting.",
        ],
        link: { label: "Open Examine", tab: "examine" },
      },
    ],
  },
  {
    id: "trouble",
    title: "Troubleshooting",
    topics: [
      {
        id: "wrong-password",
        question: "“That password does not open this keystore.”",
        answer: [
          "The password did not decrypt the file. Passwords are case-sensitive. For a PKCS#12 file made by another tool, the keystore password is the export password chosen when it was created.",
        ],
      },
      {
        id: "terminal-stopped",
        question: "A terminal command stopped or did nothing.",
        answer: [
          "The built-in terminal runs one command at a time without a keyboard attached, so tools that wait for input fail straight away. Pass passwords as arguments, for example keytool -storepass.",
          "Commands are stopped after 120 seconds by default; change that under Settings → Terminal.",
        ],
        link: { label: "Terminal settings", settings: "terminal" },
      },
      {
        id: "report",
        question: "How do I report a problem?",
        answer: [
          "Under Settings → Data, Copy diagnostics puts the app version, platform, data folder and the names of open keystores and their aliases on the clipboard. It never includes passwords or key material. Paste it into your report.",
        ],
        link: { label: "Data settings", settings: "data" },
      },
    ],
  },
];

/** Topics whose question or answer contains every word of the query (case-insensitive). */
export function searchHelp(query: string, groups: HelpGroup[] = HELP_GROUPS): HelpGroup[] {
  const words = query.toLowerCase().split(/\s+/).filter(Boolean);
  if (!words.length) return groups;
  return groups
    .map((g) => ({
      ...g,
      topics: g.topics.filter((t) => {
        const text = `${t.question} ${t.answer.join(" ")}`.toLowerCase();
        return words.every((w) => text.includes(w));
      }),
    }))
    .filter((g) => g.topics.length);
}
