<h1 align="center">🦉 OFtpdX</h1>

<p align="center"><b>FTP Server Configuration Hardening Auditor</b><br/>
vsftpd · ProFTPD (incl. mod_sftp) · Pure-FTPd — anonymous · chroot · FTPS · bounce · mod_copy · secrets</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000" alt="Platform Linux"/>
  <img src="https://img.shields.io/badge/Category-OScan-0a0a0a?style=flat-square&labelColor=b30000" alt="Category OScan"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000" alt="License GPL-3.0-only"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000" alt="Python 3.8+"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000" alt="OwlSec Toolkit"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000" alt="Version 1.0"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OFtpdX/releases/tag/v1.0"><b>⬇️ Download v1.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Audit FTP server configurations only on hosts you own or are permitted to assess. OFtpdX is read-only and never connects to a running server. Unauthorised use is illegal.

## 📌 Overview

> 🔓 Fully open source (GNU GPL-3.0) · pure Python standard library · no runtime dependencies.

OFtpdX audits FTP server configurations **off disk** across the three common
daemons — **vsftpd**, **ProFTPD** (including `mod_sftp`) and **Pure-FTPd**. It
parses each config into a directive model and runs a catalogue of hardening
checks: anonymous access, chroot / jail escape, FTPS / TLS enforcement, the
classic **FTP bounce** attack, ProFTPD **mod_copy** (CVE-2015-3306), exposed
secrets, and file permissions. Findings map to **CWE** and **MITRE ATT&CK**,
carry a score and an A–F grade, and come with hardened configuration templates.
It can discover which FTP servers are installed, and exports reports to TXT,
Markdown, JSON, CSV and SARIF.

## 💭 Why I built this

FTP refuses to die, and every daemon hides its danger in a different directive —
`anonymous_enable` here, `AllowChrootSymlinks` there, a stray `mod_copy` load
that hands out CVE-2015-3306. Auditing it by hand means remembering three
config languages and every footgun in each. I wanted one offline tool that reads
vsftpd, ProFTPD and Pure-FTPd the way the daemons do, knows the full hardening
checklist, maps each gap to CWE/ATT&CK, grades it, hands back a hardened
template, and emits SARIF for CI — without ever touching a live server.

## ✨ Features

- **Three daemons** — vsftpd, ProFTPD (incl. `mod_sftp`), Pure-FTPd
- **Checks** — anonymous access, chroot / jail escape, FTPS/TLS, FTP bounce, `mod_copy` (CVE-2015-3306), secrets, permissions
- **Discovery** — detect which FTP servers are installed
- **CWE + MITRE ATT&CK** mapping, score, A–F grade, hardened templates
- Export: **TXT · Markdown · JSON · CSV · SARIF**
- Interactive menu TUI and a full non-interactive CLI, `--demo` self-test

## ⚙️ Requirements

- **Linux**
- Prebuilt binary: nothing else needed
- From source: Python 3.8+, standard library only

## 📥 Install

```bash
git clone https://github.com/owlsecx/OFtpdX.git
cd OFtpdX
pip install .          # installs the `OFtpdX` command
# or: python3 -m oftpdx
```

## 🚀 Usage

```bash
OFtpdX                                          # interactive menu
OFtpdX --file /etc/vsftpd.conf --server vsftpd   # audit a config file
OFtpdX --file proftpd.conf --server proftpd --format sarif
OFtpdX --demo --format json                      # self-test on built-in samples
OFtpdX --list-rules                              # show the rule catalogue
```

## 🗂️ Project layout

A Python package (`oftpdx/`): `colour_design_system`, `banner`, `ui_primitives`,
`config`, `finding_model`, `rule_catalogue`, `knowledge_base`, `path_helpers`,
`parsers` (directive model + parsers), `shared_checks`, the per-daemon check
modules (`vsftpd_checks`, `proftpd_checks`, `pureftpd_checks`), `audit_helpers`,
`audit_scoring`, `discovery`, `rendering`, `exports`, `save_clipboard`,
`hardened_templates`, `demo_selftest`, `interactive_modules`, `main_menu`,
`cli_non_interactive_mode` and `entry_point`.

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OFtpdX/issues).

See [TRUST.md](https://github.com/owlsecx/owl-os/blob/main/TRUST.md) for release verification and licensing information.

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC — [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
