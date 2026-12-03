# Keystore Studio Privacy Policy

**Last updated:** 30 November 2026

Keystore Studio is a desktop app for Java keystores, PKCS#12 files, and X.509 certificates, for Windows, macOS, and Linux. Ajay Kontham designs and builds it and publishes it as open source under Framed Paradox. This policy covers the app, the `kstudio` command-line tool built from the same source, and the [Keystore Studio website](https://keystore-studio.app/).

Keystore Studio collects no personal data. You do not sign in. The app has no analytics, no advertising, no crash reporting, and no automatic update check. Your keystores, private keys, and passwords stay on your computer. You can check these statements against the [source code](https://github.com/framedparadox/keystore-studio). A change to this policy ships with the app version that makes it, and the app shows the current text under **Settings, About**.

## Personal Data We Collect

The app does not ask for your name, email address, phone number, payment details, or an account. It does not collect demographic data, location, voice, biometrics, contacts, or advertising identifiers.

It reads and writes only the files you open, save, or export, and its own app data folder. Keystore passwords you do not save in the vault are held in memory only while the app runs. Keystore contents reach disk only in files you save or export. Saves are written so the new file is checked before it replaces the original.

The app data folder holds session state. No keys or passwords are stored there outside the encrypted vault. It holds:

- Settings, workspaces, labels, and the paths of recent and open files.
- A folder workspace includes the path of the folder you added.
- The certificates listed on the **Certificates** page.
- These are public certificates only.
- Issuance templates: certificate settings, which can include names such as domains and URLs, and no keys or passwords.
- The list of servers you save for expiry checks: host, port, and STARTTLS protocol.
- Results are not saved.
- The folder also records whether you allowed Certificate Transparency search.
- The vault, if you set one up: remembered keystore passwords, encrypted.
- A record of certificates you issue as a certificate authority: serial number, subject, key identifiers, and expiry date, plus the last CRL number of each CA, so a later CRL can revoke them.

The folder is:

- **Windows:** `%APPDATA%\keystore-studio`
- **macOS:** `~/Library/Application Support/keystore-studio`
- **Linux:** `~/.local/share/keystore-studio`

- The Flatpak package keeps its folder under `~/.var/app/io.keystorestudio.desktop/`.
- The Snap package keeps its folder under `~/snap/keystore-studio/`.
- Set `KEYSTORE_STUDIO_DATA_DIR` to use another folder.
- A folder left under the app's former name, `xkeystore`, moves to the new location on first start.

A folder workspace reads the folder you add, and its subfolders, to list keystores and certificate files, and it saves that folder's path. It does not change anything in the folder.

**Toolbox, Operating system certificate stores** reads a store's certificates when you open it and notes whether the system holds a private key for them. It does not read or export a private key, it changes nothing, and it keeps nothing.

The vault remembers keystore passwords under one master key, so keystores from your last session can reopen after you unlock it. It locks itself after a period of inactivity, which you can change under **Settings, Security**. The master key is never written to disk. Each time you unlock, the vault key is derived from the master key with Argon2id. Each remembered password is sealed on its own with AES-256-GCM, bound to its ID, and only the ciphertext is stored. Changing the master key re-encrypts every secret. If you forget the master key, it cannot be recovered. Resetting the vault deletes the remembered passwords and leaves your keystore files untouched.

## How We Use Data

Everything the app does with your files happens on your computer, in the bundled Rust engine, because you opened, edited, saved, converted, signed, or inspected something. Java and OpenSSL are not required for that work. The app mentions them only for the built-in terminal and for the equivalent commands it shows you.

The app does not use your files, keys, or passwords to train a model, to personalise ads, to build a profile, or to send you marketing. There is no account to personalise and no product activation server.

## When Data Leaves Your Computer

The app contacts the network only when you start one of the actions below. It makes no other network requests. Nothing is checked on a schedule or in the background.

- **Inspecting a TLS server:** In **Examine**, the app connects to the host and port, or address, you enter, the same way a browser or `openssl s_client` would. With STARTTLS it first sends the few protocol commands that start TLS, and never a user name or password. A client certificate is sent only when you choose one for that connection and the server asks for it. That certificate identifies you to that server.
- **Testing a connection:** A TCP test says whether a port on a host you name can be reached from your machine.
- **Checking saved endpoints:** When you press **Check all**, or check one server, each server on your list is contacted as an inspection would be, without a client certificate.
- **Scanning a TLS configuration:** When you press **Start scan**, the app opens many connections, one at a time, to the single server you entered. Each connection sends a TLS hello, including the server name, and reads the reply. Nothing about you or your keys is sent, and the results are not saved.
- **Fetching missing intermediate certificates:** When you press **Fetch**, the app downloads from the addresses written in the certificates, usually the CA's web server. That shows the CA that someone at your address is looking at those certificates. The app name and version are sent as the user agent.
- **Searching Certificate Transparency logs:** This stays off until you allow it. Each search then sends the domain you type, with the app name and version as the user agent, to [crt.sh](https://crt.sh), a third-party service run by Sectigo. Sectigo also sees your IP address. Opening a result on crt.sh happens in your browser. Results are not saved.
- **Checking revocation:** When you press **Check revocation (OCSP)**, tick revocation while validating a chain, or press **Check** or **Check all** in a certificate's **Verify** panel, the app asks the OCSP responder named in the certificate or downloads its CRL. **Check** and **Check all** contact every OCSP responder and download every CRL that each certificate names. An OCSP request carries the certificate's serial number and hashes of its issuer's name and key. A CRL download shows that someone at your address is checking certificates of that CA. Keys and passwords are not sent.
- **Requesting an RFC 3161 timestamp:** When you turn on trusted timestamps for CMS or JAR signatures, under **Settings, Signing**, the app sends a hash of what you signed to the timestamp authority you chose, with the app name and version as the user agent. The content itself and your keys are not sent.

The services you contact handle those requests under their own privacy policies.

Commands in the built-in terminal run on your computer with your permissions. Anything they send over the network is up to the command you run.

On Windows, if Microsoft WebView2 is missing, setup installs it from a copy it carries or downloads it from Microsoft. The separate command-line tool `kstudio` contacts a server only when you give it one to check.

The clipboard is written only when you copy something. **Copy diagnostics** includes the app version, platform, data folder, and the names and aliases of open keystores. It never includes passwords or key material. That text stays on your clipboard until you paste it somewhere yourself.

## Reasons We Disclose Data

Keystore Studio has no server of its own that receives your keystores, keys, or passwords, and it does not sell or share personal data. There is no advertising partner, no analytics vendor, and no crash-report service.

The only disclosures are the ones you start, listed above: a connection to a server you name, a download from an address written in a certificate, a search you allow at crt.sh, an OCSP or CRL check, or a timestamp request. A client certificate goes to a TLS server only when you choose it and the server asks for it.

If you email [dev@framedparadox.com](mailto:dev@framedparadox.com), or open a GitHub issue, you send whatever you choose to put in that message. Do not send private keys, passwords, or real keystores. For a security vulnerability, email [dev@framedparadox.com](mailto:dev@framedparadox.com) with **Security** in the subject, and keep the details out of a public issue.

GitHub, Sectigo (`crt.sh`), a certificate authority, a timestamp authority, and Microsoft (only for a WebView2 download) each apply their own privacy policy to data they receive.

## How Long Data Is Kept

On your computer, session state stays in the app data folder until you remove it. A document or keystore you save stays in the file you chose until you delete that file. Passwords you do not put in the vault leave memory when the app exits. Precise results of TLS scans, Certificate Transparency searches, and endpoint checks are not saved.

You control deletion:

- **Settings, Data, Reset app data** clears settings, workspaces, labels, recent files, the **Certificates** list, issuance templates, and saved endpoints.
- Records of issued certificates are deleted one by one in **CA & Signing**.
- Resetting the vault on the **Vault** page deletes the remembered passwords.
- Your keystore files stay where they are.
- Deleting the app data folder removes everything Keystore Studio keeps.
- Uninstalling the app leaves that folder in place.

There is no remote copy for Keystore Studio to erase, because the app does not upload your files.

## Cookies and the Website

The app does not use cookies.

The [website](https://keystore-studio.app/) is a set of static pages. It sets no cookies, runs no analytics, and loads no third-party fonts, CDNs, embeds, or trackers. Every file a page loads comes from the same site.

The site asks before it remembers anything. If you accept, and then choose a light or dark theme, the browser stores that choice in local storage under the key `ks-theme`. Choosing the automatic theme removes it. If you decline, the theme is not saved. Your answer is stored under `ks-consent` so the question is not repeated. Neither value leaves your browser. Clearing this site's data removes both.

The server that hosts the site may keep ordinary access logs, as web servers do. Links to GitHub and other sites take you to services with their own policies. The feedback form does not send the message itself. It opens your own mail app, and the message leaves only when you press **Send** there.

## Advertising

Keystore Studio does not show ads and does not use your files, searches, or certificates for advertising. There is no advertising ID and no personalised advertising.

## Children

Keystore Studio does not offer accounts, does not ask for a date of birth, and is not directed at children. It does not knowingly collect personal data from anyone, including children.

## Where Data Is Stored

Your keystores, keys, passwords, and app data stay on the computer where you installed Keystore Studio, in the files you choose and in the app data folder above. Keystore Studio does not transfer that data to the United States or to any other country, because it does not operate a cloud service for it.

A network action you start is processed by the server you contacted, in whatever country that server is in. That includes a TLS host you inspect, a CA's OCSP or CRL address, a timestamp authority you configure, and, if you allow Certificate Transparency search, crt.sh.

## Your Choices

You choose which files to open and where to save them. You choose whether to create a vault. You choose whether to allow Certificate Transparency search, whether to check revocation, and whether to request timestamps. Required use of the app does not depend on an account or on sending diagnostic data. There is no optional telemetry switch, because the app does not send telemetry.

The same rights you would expect over personal data are exercised on your own machine: you can see the app data folder, copy diagnostics, reset app data, reset the vault, and delete the folder. For a question about this policy, use the contact details below.

## Changes

When this policy changes, the new text ships in the app version that makes the change, the **Last updated** date changes, and the app shows the text under **Settings, About**. The website privacy page is updated to match.

## Contact

**Ajay Kontham**, publishing as **Framed Paradox**

- **Email:** [dev@framedparadox.com](mailto:dev@framedparadox.com)
- **Support:** [https://keystore-studio.app/support/](https://keystore-studio.app/support/)
- **Privacy page:** [https://keystore-studio.app/privacy/](https://keystore-studio.app/privacy/)
- **Issues:** [https://github.com/framedparadox/keystore-studio/issues](https://github.com/framedparadox/keystore-studio/issues)

For a security report, email [dev@framedparadox.com](mailto:dev@framedparadox.com) with **Security** in the subject. Do not include private keys, passwords, or real keystores.
