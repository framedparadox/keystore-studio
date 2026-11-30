# Screenshot gallery

All 141 screenshots of Keystore Studio **1.0.1, which is not yet released**; the 1.0.0 download does not have every screen shown. Back to the [README](../../README.md).

They show the production interface and the real Rust engine with invented demo data. Network screens talk to servers on `127.0.0.1`; the Certificate Transparency search shows a recorded reply for `example.com`. Regenerate them with `pnpm screenshots` (see the README).

[Start](#start) · [Dashboard](#dashboard) · [Keystores](#keystores) · [Entry inspector](#entry-inspector) · [Dialogs](#dialogs) · [Certificates](#certificates) · [Certificate inspector](#certificate-inspector) · [Examine](#examine) · [CA & Signing](#ca--signing) · [Toolbox](#toolbox) · [Convert](#convert) · [Security audit](#security-audit) · [Workspaces](#workspaces) · [Vault](#vault) · [Terminal](#terminal) · [Command palette](#command-palette) · [Settings](#settings) · [Dark theme](#dark-theme)

## Start

**First launch: create or open a keystore, build a PKCS#12, or convert files.**

![First launch: create or open a keystore, build a PKCS#12, or convert files](welcome.png)

## Dashboard

**Security posture, expiry horizon, key ages and algorithms across open keystores.**

![Security posture, expiry horizon, key ages and algorithms across open keystores](dashboard.png)

**Upcoming expirations, quick actions and open keystores.**

![Upcoming expirations, quick actions and open keystores](dashboard-expirations.png)

## Keystores

**New keystore dialog with all six formats: PKCS#12, JKS, JCEKS, BKS, UBER and BCFKS.**

![New keystore dialog with all six formats: PKCS#12, JKS, JCEKS, BKS, UBER and BCFKS](new-keystore.png)

**Opening a BCFKS keystore, with the option to remember its password in the vault.**

![Opening a BCFKS keystore, with the option to remember its password in the vault](open-keystore.png)

**Unlocking the private keys of a keystore with the key password.**

![Unlocking the private keys of a keystore with the key password](unlock-keys.png)

**A PKCS#12 keystore with key pairs, trusted certificates, secret keys and a stored password.**

![A PKCS#12 keystore with key pairs, trusted certificates, secret keys and a stored password](keystores.png)

**A JKS truststore of root, intermediate, partner, post-quantum and secp256k1 certificates.**

![A JKS truststore of root, intermediate, partner, post-quantum and secp256k1 certificates](keystores-jks.png)

**A JCEKS keystore with AES and HMAC secret keys, a password entry and a key pair.**

![A JCEKS keystore with AES and HMAC secret keys, a password entry and a key pair](keystores-jceks.png)

**A Bouncy Castle BKS keystore with key pairs, trusted certificates and secret keys.**

![A Bouncy Castle BKS keystore with key pairs, trusted certificates and secret keys](keystores-bks.png)

**A Bouncy Castle UBER keystore.**

![A Bouncy Castle UBER keystore](keystores-uber.png)

**A FIPS-style BCFKS keystore with RSA key pairs, a trust anchor and secret keys.**

![A FIPS-style BCFKS keystore with RSA key pairs, a trust anchor and secret keys](keystores-bcfks.png)

**A legacy JKS keystore with expired, expiring and weak entries flagged.**

![A legacy JKS keystore with expired, expiring and weak entries flagged](keystores-legacy.png)

**Add entry: generate key pairs, CAs and secret keys, or import certificates, keys and keystores.**

![Add entry: generate key pairs, CAs and secret keys, or import certificates, keys and keystores](add-entry-menu.png)

**Actions on one entry: export, CSR, CA reply, rename, labels, clone, copy and delete.**

![Actions on one entry: export, CSR, CA reply, rename, labels, clone, copy and delete](entry-menu.png)

**Keystore actions: save as, convert, container details, compare, export inventory and lock.**

![Keystore actions: save as, convert, container details, compare, export inventory and lock](keystore-menu.png)

## Entry inspector

**Key pair overview: subject, validity, key, names and fingerprints.**

![Key pair overview: subject, validity, key, names and fingerprints](entry-inspector.png)

**The key pair's chain: leaf, issuing CA and root.**

![The key pair's chain: leaf, issuing CA and root](entry-chain.png)

**Every X.509 extension of the certificate, decoded.**

![Every X.509 extension of the certificate, decoded](entry-extensions.png)

**Chain validated against its root for a host name.**

![Chain validated against its root for a host name](entry-verify.png)

**The public key in PEM, ready to copy or save.**

![The public key in PEM, ready to copy or save](entry-public-key.png)

**The private key stays hidden until you choose to reveal it.**

![The private key stays hidden until you choose to reveal it](entry-private-key.png)

**A password entry (keytool -importpass) revealed on request; demo value.**

![A password entry (keytool -importpass) revealed on request; demo value](entry-password.png)

**A secret key entry: algorithm and size, with the key material behind its own tab.**

![A secret key entry: algorithm and size, with the key material behind its own tab](entry-secret-key.png)

## Dialogs

**Generate a key pair signed by an open CA, with profile, names and revocation addresses.**

![Generate a key pair signed by an open CA, with profile, names and revocation addresses](generate-key-pair.png)

**A CA with RSA-PSS signature, name constraints, policies and a saved issuance template.**

![A CA with RSA-PSS signature, name constraints, policies and a saved issuance template](generate-ca.png)

**Issuance templates, including one made from an existing certificate.**

![Issuance templates, including one made from an existing certificate](templates.png)

**Storing a password as a secret key entry that Java reads back.**

![Storing a password as a secret key entry that Java reads back](secret-key.png)

**Importing trusted certificates from PEM, DER or a PKCS#7 bundle.**

![Importing trusted certificates from PEM, DER or a PKCS#7 bundle](import-certificate.png)

**Importing a private key with its certificate chain (throwaway demo key).**

![Importing a private key with its certificate chain (throwaway demo key)](import-key-pair.png)

**Create a PKCS#12 from a certificate and key (throwaway demo key).**

![Create a PKCS#12 from a certificate and key (throwaway demo key)](create-pkcs12.png)

**Certificate signing request generated from a key pair.**

![Certificate signing request generated from a key pair](csr-dialog.png)

**Installing the certificate chain a CA sent back.**

![Installing the certificate chain a CA sent back](ca-reply.png)

**Export an entry: certificate formats, with or without the chain.**

![Export an entry: certificate formats, with or without the chain](export-entry.png)

**Private key export formats, including PKCS#8, OpenSSH, PuTTY and PVK.**

![Private key export formats, including PKCS#8, OpenSSH, PuTTY and PVK](export-private-key.png)

**Save a keystore in another format with a new password.**

![Save a keystore in another format with a new password](save-keystore.png)

**How the file on disk is protected: MAC, encryption and iteration counts.**

![How the file on disk is protected: MAC, encryption and iteration counts](container-dialog.png)

**Verifying a chain against a root for a host name the certificate does not cover.**

![Verifying a chain against a root for a host name the certificate does not cover](verify-dialog.png)

**Pasting PEM certificates onto the Certificates page.**

![Pasting PEM certificates onto the Certificates page](paste-certificates.png)

**Comparing an edited keystore with the file on disk.**

![Comparing an edited keystore with the file on disk](compare-keystore.png)

## Certificates

**Opened certificates with type, algorithm, expiry and status; bundles collapse to their leaf.**

![Opened certificates with type, algorithm, expiry and status; bundles collapse to their leaf](certificates.png)

**A bundle opened into its chain: root, issuing CA and leaf.**

![A bundle opened into its chain: root, issuing CA and leaf](certificates-tree.png)

**Many kinds of keys side by side: RSA, RSA-PSS, DSA, ECDSA, EdDSA, X25519 and post-quantum.**

![Many kinds of keys side by side: RSA, RSA-PSS, DSA, ECDSA, EdDSA, X25519 and post-quantum](certificates-algorithms.png)

## Certificate inspector

**A server certificate with many subject alternative names.**

![A server certificate with many subject alternative names](certificate-inspector.png)

**Chain tab: the issuers found among the open certificates.**

![Chain tab: the issuers found among the open certificates](certificate-chain.png)

**Decoded extensions and signed certificate timestamps (demo log ids).**

![Decoded extensions and signed certificate timestamps (demo log ids)](certificate-scts.png)

**Chain validated for a host name, with live OCSP and CRL answers from a local CA.**

![Chain validated for a host name, with live OCSP and CRL answers from a local CA](certificate-verify.png)

**Public key tab.**

![Public key tab](certificate-public-key.png)

**The certificate as PEM text.**

![The certificate as PEM text](certificate-pem.png)

**An issuing CA with name constraints and a certificate policy.**

![An issuing CA with name constraints and a certificate policy](certificate-name-constraints.png)

**A revoked certificate reported by chain validation with revocation checks.**

![A revoked certificate reported by chain validation with revocation checks](certificate-revoked.png)

**A factorable RSA key is called out in the inspector.**

![A factorable RSA key is called out in the inspector](certificate-weak-key.png)

**A post-quantum ML-DSA-65 certificate (experimental support).**

![A post-quantum ML-DSA-65 certificate (experimental support)](certificate-post-quantum.png)

**An expired certificate.**

![An expired certificate](certificate-expired.png)

## Examine

**TLS inspection of a local server: trust verdict, protocol, cipher and certificate chain.**

![TLS inspection of a local server: trust verdict, protocol, cipher and certificate chain](examine-tls.png)

**Stapled OCSP answer, client certificate request and the served chain.**

![Stapled OCSP answer, client certificate request and the served chain](examine-tls-chain.png)

**TLS options: STARTTLS, server name, address, ALPN, trust anchors and a client certificate.**

![TLS options: STARTTLS, server name, address, ALPN, trust anchors and a client certificate](examine-tls-options.png)

**SMTP STARTTLS with a client certificate sent when the server asked for it.**

![SMTP STARTTLS with a client certificate sent when the server asked for it](examine-starttls.png)

**Expiry check of saved endpoints: valid, expiring, expired, STARTTLS and unreachable.**

![Expiry check of saved endpoints: valid, expiring, expired, STARTTLS and unreachable](examine-endpoints.png)

**TLS configuration scan of a local legacy server with grade and findings.**

![TLS configuration scan of a local legacy server with grade and findings](examine-tls-scan.png)

**Accepted protocol versions and cipher suites.**

![Accepted protocol versions and cipher suites](examine-tls-scan-suites.png)

**Connection test: name resolution and TCP connect.**

![Connection test: name resolution and TCP connect](examine-connection.png)

**Certificate Transparency search for example.com (a recorded crt.sh reply).**

![Certificate Transparency search for example.com (a recorded crt.sh reply)](examine-ct-search.png)

**Fetching the missing intermediates a server did not send, after confirming the addresses.**

![Fetching the missing intermediates a server did not send, after confirming the addresses](examine-chain-repair.png)

**Decoding a certificate signing request.**

![Decoding a certificate signing request](examine-decode-csr.png)

**Decoding a certificate revocation list with a revoked serial.**

![Decoding a certificate revocation list with a revoked serial](examine-decode-crl.png)

**Decoding a PKCS#7 certificate bundle.**

![Decoding a PKCS#7 certificate bundle](examine-decode-pkcs7.png)

**Decoding a JSON Web Token's header and claims.**

![Decoding a JSON Web Token's header and claims](examine-decode-jwt.png)

**An OpenSSH user certificate: principals, validity, options and CA signature.**

![An OpenSSH user certificate: principals, validity, options and CA signature](examine-ssh-certificate.png)

**An OpenSSH host certificate.**

![An OpenSSH host certificate](examine-ssh-host-certificate.png)

**Reading a PuTTY .ppk: the public key and comment without the passphrase.**

![Reading a PuTTY .ppk: the public key and comment without the passphrase](examine-decode-ppk.png)

**An SLH-DSA post-quantum certificate decoded (experimental).**

![An SLH-DSA post-quantum certificate decoded (experimental)](examine-post-quantum.png)

**A dropped or opened file is identified and decoded.**

![A dropped or opened file is identified and decoded](examine-decode-file.png)

**Comparing last year's certificate with its renewal, field by field.**

![Comparing last year's certificate with its renewal, field by field](examine-compare.png)

## CA & Signing

**Signing a certificate request with an issuing CA.**

![Signing a certificate request with an issuing CA](ca-signing.png)

**Cross-signing a partner root under your own CA.**

![Cross-signing a partner root under your own CA](ca-reissue.png)

**Issuing a CRL, with the ledger of certificates this CA has issued.**

![Issuing a CRL, with the ledger of certificates this CA has issued](ca-crl.png)

**A detached CMS signature over text or any file.**

![A detached CMS signature over text or any file](ca-cms-sign.png)

**Verifying a CMS signature and its signer.**

![Verifying a CMS signature and its signer](ca-cms-verify.png)

**CMS encryption to an elliptic-curve and an RSA recipient.**

![CMS encryption to an elliptic-curve and an RSA recipient](ca-encrypt.png)

**Decrypting a CMS message with a keystore key.**

![Decrypting a CMS message with a keystore key](ca-decrypt.png)

**Signing and verifying a JSON Web Token with a keystore key.**

![Signing and verifying a JSON Web Token with a keystore key](ca-jwt.png)

**Signing a JAR with a code-signing key.**

![Signing a JAR with a code-signing key](ca-sign-jar.png)

**Diffie-Hellman parameters from the RFC 7919 groups.**

![Diffie-Hellman parameters from the RFC 7919 groups](ca-dh.png)

## Toolbox

**Do these belong together? Certificate, private key and request compared.**

![Do these belong together? Certificate, private key and request compared](toolbox-match.png)

**ASN.1/DER viewer with offsets, tags and object identifiers.**

![ASN.1/DER viewer with offsets, tags and object identifiers](toolbox-asn1.png)

**Container report of a PKCS#12: MAC, encryption schemes and iteration counts.**

![Container report of a PKCS#12: MAC, encryption schemes and iteration counts](toolbox-container.png)

**Selected certificate checks on a weak legacy certificate.**

![Selected certificate checks on a weak legacy certificate](toolbox-lint.png)

**Verifying a JAR signature and its signer.**

![Verifying a JAR signature and its signer](toolbox-jar.png)

**Verifying an Android APK across signature schemes v1 to v3.1 (public test file).**

![Verifying an Android APK across signature schemes v1 to v3.1 (public test file)](toolbox-apk.png)

**Verifying a Windows Authenticode signature (public test file).**

![Verifying a Windows Authenticode signature (public test file)](toolbox-authenticode.png)

**The JWT decoder verifying a token with a pasted public key.**

![Verifying a JWT with a pasted public key](toolbox-jwt.png)

**Checksums of a file compared with an expected value.**

![Checksums of a file compared with an expected value](toolbox-files.png)

**Verifying a detached file signature with a certificate.**

![Verifying a detached file signature with a certificate](toolbox-files-verify.png)

**Browsing the operating system's public root certificates, read only.**

![Browsing the operating system's public root certificates, read only](toolbox-system-stores.png)

**TLSA (DANE) record from a certificate.**

![TLSA (DANE) record from a certificate](toolbox-dns.png)

**CAA records that name the issuers allowed for a domain.**

![CAA records that name the issuers allowed for a domain](toolbox-dns-caa.png)

## Convert

**All conversions: certificates, keys, keystores, truststores and encodings.**

![All conversions: certificates, keys, keystores, truststores and encodings](convert.png)

**A certificate with its found chain turned into a PKCS#7 bundle.**

![A certificate with its found chain turned into a PKCS#7 bundle](convert-certificate.png)

**Full text description of a certificate, in openssl x509 -text layout.**

![Full text description of a certificate, in openssl x509 -text layout](convert-certificate-text.png)

**A CA bundle written as a truststore in any keystore format.**

![A CA bundle written as a truststore in any keystore format](convert-truststore.png)

**A private key rewritten as PKCS#8, PKCS#1/SEC1, OpenSSH, PuTTY, PVK, DER or JWK (demo key).**

![A private key rewritten as PKCS#8, PKCS#1/SEC1, OpenSSH, PuTTY, PVK, DER or JWK (demo key)](convert-private-key.png)

**Writing a PuTTY .ppk file.**

![Writing a PuTTY .ppk file](convert-ppk.png)

**A public key as PEM, OpenSSH, SSH2, JWK or DER.**

![A public key as PEM, OpenSSH, SSH2, JWK or DER](convert-public-key.png)

**Converting a keystore between the six formats; what the target format cannot hold is spelled out.**

![Converting a keystore between the six formats; what the target format cannot hold is spelled out](convert-keystore.png)

**A JKS truststore converted to PKCS#12.**

![A JKS truststore converted to PKCS#12](convert-keystore-result.png)

**Building a PKCS#12 from a certificate and key (demo key).**

![Building a PKCS#12 from a certificate and key (demo key)](convert-pkcs12.png)

**Extracting certificates and keys from a keystore as one PEM file.**

![Extracting certificates and keys from a keystore as one PEM file](convert-extract.png)

**PEM to DER and back.**

![PEM to DER and back](convert-encoding.png)

## Security audit

**Health score, expired, expiring and weak keys, and chains that do not validate.**

![Health score, expired, expiring and weak keys, and chains that do not validate](security-audit.png)

**Weak container protection found in the open keystore files.**

![Weak container protection found in the open keystore files](security-audit-containers.png)

**Replacing a weak or expiring key, re-issued by its CA when it is open.**

![Replacing a weak or expiring key, re-issued by its CA when it is open](rotate-key.png)

## Workspaces

**Creating a workspace for a project, environment or audit scope.**

![Creating a workspace for a project, environment or audit scope](workspace-dialog.png)

**Adding keystore entries and certificates to a workspace.**

![Adding keystore entries and certificates to a workspace](workspace-assign.png)

**A workspace across several keystores with its health at a glance.**

![A workspace across several keystores with its health at a glance](workspaces.png)

**A workspace that follows a folder and lists its keystores and certificates.**

![A workspace that follows a folder and lists its keystores and certificates](workspace-folder.png)

## Vault

**Setting the master key of the encrypted password vault.**

![Setting the master key of the encrypted password vault](vault-setup.png)

**Saved keystore passwords, encrypted under your master key.**

![Saved keystore passwords, encrypted under your master key](vault.png)

**The locked vault.**

![The locked vault](vault-locked.png)

**Unlocking the vault from anywhere in the app.**

![Unlocking the vault from anywhere in the app](vault-unlock.png)

## Terminal

**The built-in terminal running keytool and openssl next to the keystore.**

![The built-in terminal running keytool and openssl next to the keystore](terminal.png)

## Command palette

**Every action, page, keystore and entry from one search box.**

![Every action, page, keystore and entry from one search box](command-palette.png)

**Searching entries and certificates in the command palette.**

![Searching entries and certificates in the command palette](command-palette-search.png)

## Settings

**Appearance, defaults for new keystores and expiry warnings.**

![Appearance, defaults for new keystores and expiry warnings](settings-general.png)

**Key locking and vault auto-lock.**

![Key locking and vault auto-lock](settings-security.png)

**Timestamp authority for signatures.**

![Timestamp authority for signatures](settings-signing.png)

**Terminal settings.**

![Terminal settings](settings-terminal.png)

**Detected command-line tools: Java, OpenSSL and SSH.**

![Detected command-line tools: Java, OpenSSL and SSH](settings-tools.png)

**OpenSSL and SSH tools, with install help for a missing one.**

![OpenSSL and SSH tools, with install help for a missing one](settings-tools-openssl.png)

**Keyboard shortcuts.**

![Keyboard shortcuts](settings-shortcuts.png)

**Where app data lives, and how to clear it.**

![Where app data lives, and how to clear it](settings-data.png)

**Built-in help with search and an icon legend.**

![Built-in help with search and an icon legend](settings-help.png)

**About Keystore Studio.**

![About Keystore Studio](settings-about.png)

**The privacy policy, readable inside the app.**

![The privacy policy, readable inside the app](privacy-policy.png)

## Dark theme

**Dashboard in dark theme.**

![Dashboard in dark theme](dashboard-dark.png)

**Keystores in dark theme.**

![Keystores in dark theme](keystores-dark.png)

**Entry inspector chain in dark theme.**

![Entry inspector chain in dark theme](entry-chain-dark.png)

**Certificates in dark theme.**

![Certificates in dark theme](certificates-dark.png)

**TLS inspection in dark theme.**

![TLS inspection in dark theme](examine-tls-dark.png)

**ASN.1 viewer in dark theme.**

![ASN.1 viewer in dark theme](toolbox-asn1-dark.png)

**Security audit in dark theme.**

![Security audit in dark theme](security-audit-dark.png)
