# 🦉 OFtpdX

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0c10?style=flat-square"/>
  <img src="https://img.shields.io/badge/Category-ONetwork-blue?style=flat-square"/>
  <img src="https://img.shields.io/badge/License-Source_by_2027-red?style=flat-square"/>
  <img src="https://img.shields.io/badge/Part%20of-OwlSec%20Toolkit-7b5ea7?style=flat-square"/>
  <img src="https://img.shields.io/badge/Version-1.0.0-cyan?style=flat-square"/>
</p>

> **OFtpdX** — FTP Server Configuration Hardening Auditor

---

> ⚠️ **AUTHORISED USE ONLY** — Use only on systems you own or have explicit written permission to test. Unauthorised use is illegal.

---

## 📌 Overview

OFtpdX — FTP Server Configuration Hardening Auditor. It provides vsftpd — vsftpd.conf, vsftpd.user_list, ftpusers, per-user user_config_dir overrides, anon root, chroot / allow_writeable_chroot, FTPS enforcement, SSLv3 / TLSv1 / ciphers, PORT / PASV promiscuous. Built-in demo/self-test paths and severity gates help validate detections without touching production when those flags are used.

---

## ✨ Features

- vsftpd — vsftpd.conf, vsftpd.user_list, ftpusers, per-user user_config_dir overrides, anon root, chroot / allow_writeable_chroot, FTPS enforcement, SSLv3 / TLSv1 / ciphers, PORT / PASV promiscuous
- ProFTPD — Include-aware parser (conf.d, tls.conf, sql.conf, modules.conf), <Anonymous> / <Limit> semantics, mod_copy, DefaultRoot, RootLogin, TLS*, SQL / LDAP credentials, mod_sftp algorithms
- Pure-FTPd — /etc/pure-ftpd/conf one-file-per-option and pure-ftpd.conf, TLS level, anon upload / mkdir, pureftpd.passwd permissions (hashes never read out)
- Cert / key permissions, dpkg version EOL, SFTP hint
- Secrets masked everywhere; --root discovery; CWE + MITRE
- Export TXT / Markdown / JSON / CSV / SARIF 2.1.0

---

## ⚙️ Requirements

- **Linux**
- **No Python installation needed** — runs as a standalone executable

---

## 🚀 Usage

```bash
./OFtpdX                                     # interactive menu
./OFtpdX --scan -r /path/to/root
./OFtpdX --demo
./OFtpdX --help
```

---

## 📦 Part of OwlSec Toolkit

This tool is part of the **OwlSec** suite — a collection of 275+ security and privacy tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Owlsec LLC. All rights reserved — source will be published by 1 January 2027.

*Tools are distributed as pre-built executables until their source is published, by 1 January 2027 at the latest.*

---

## 🔍 Verification & Transparency

This tool is a pre-built executable until its source is published. These files let you see exactly what is inside it,
without the source:

- [`SBOM.cdx.json`](SBOM.cdx.json) — CycloneDX inventory: SHA-256 of this
  binary, bundled CPython version, and every bundled library with its exact
  version and license. Feed it to Grype, Trivy or Dependency-Track to audit
  our dependencies for CVEs yourself.
- [`THIRD-PARTY-NOTICES.md`](THIRD-PARTY-NOTICES.md) — the full license text
  of every third-party component, extracted from this binary.

**No telemetry, no analytics, no licence check-in.** This tool does not phone
home. Verify that claim yourself:

```bash
sudo strace -f -e trace=network ./OFtpdX --help   # watch every network call
firejail --net=none ./OFtpdX --help               # deny the network entirely
```

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)
