from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
import json
import os
import shutil
import tempfile

from .config import CONFIG
from .discovery import audit_targets, discover
from .exports import EXPORTERS
from .finding_model import PRODUCTS
from .hardened_templates import HARDENED_TEMPLATES
from .path_helpers import Ctx, mask_secret
from .rendering import render_result
from .rule_catalogue import RULES
from .ui_primitives import err, info, ok, print_header, section

# ═══════════════════════════════════════════════════════════════
# DEMO / SELF-TEST
# ═══════════════════════════════════════════════════════════════


_DEMO_SECRETS: List[str] = [
    "Sup3rS3cretSQLpass", "LdapBindPassw0rd!",
    "$6$DEMOsaltDONOTUSE$Zk3YqNw8Rr2vLx9TfP0aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789abcdefghijklmnopq",
]

_DEMO_PASSWD = """root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
ftp:x:107:65534::/srv/ftp:/usr/sbin/nologin
alice:x:1000:1000:Alice:/home/alice:/bin/bash
"""

_DEMO_VSFTPD_WEAK = """# OFtpdX demo — deliberately insecure vsftpd.conf
listen=YES
listen_ipv6=YES
anonymous_enable=YES
local_enable=YES
write_enable=YES
anon_upload_enable=YES
anon_mkdir_write_enable=YES
anon_other_write_enable=YES
anon_world_readable_only=NO
anon_umask=000
no_anon_password=YES
chown_uploads=YES
chown_username=root
chroot_local_user=NO
allow_writeable_chroot=YES
local_umask=000
guest_enable=YES
guest_username=root
ssl_enable=YES
force_local_logins_ssl=NO
force_local_data_ssl=NO
ssl_sslv3=YES
ssl_tlsv1=YES
ssl_ciphers=ALL:RC4-SHA:DES-CBC3-SHA
require_ssl_reuse=NO
debug_ssl=YES
rsa_cert_file=/etc/ssl/private/vsftpd.pem
pasv_promiscuous=YES
port_promiscuous=YES
pasv_address=203.0.113.10
userlist_enable=YES
userlist_deny=NO
userlist_file=/etc/vsftpd.user_list
max_login_fails=10
ls_recurse_enable=YES
xferlog_enable=NO
ftpd_banner=Welcome to vsFTPd 3.0.2 on Debian
idle_session_timeout=86400
user_config_dir=/etc/vsftpd/user_conf
seccomp_sandbox=NO
ssl_tlsv1_x=YES
"""

_DEMO_PROFTPD_WEAK = """# OFtpdX demo — deliberately insecure ProFTPD
Include /etc/proftpd/modules.conf
ServerName          "Demo FTP"
ServerType          standalone
ServerIdent         on "ProFTPD 1.3.5e Server ready"
DefaultTransferMode ascii
UseReverseDNS       on
IdentLookups        on
RootLogin           on
RequireValidShell   off
AllowOverwrite      on
AllowForeignAddress on
Umask               000 000
MaxLoginAttempts    10
TimeoutIdle         7200
DelayEngine         off
TransferLog         NONE
AuthUserFile        /etc/proftpd/ftpd.passwd
Include /etc/proftpd/tls.conf
Include /etc/proftpd/sql.conf
Include /etc/proftpd/ldap.conf
Include /etc/proftpd/conf.d/
Include /etc/proftpd/missing.conf
"""

_DEMO_PROFTPD_FILES: Dict[str, Tuple[str, int]] = {
    "modules.conf": ("LoadModule mod_copy.c\nLoadModule mod_tls.c\nLoadModule mod_sql.c\nLoadModule mod_sftp.c\n"
                     "LoadModule mod_exec.c\n", 0o666),
    "tls.conf": ("<IfModule mod_tls.c>\nTLSEngine on\nTLSRequired ctrl\nTLSProtocol SSLv3 TLSv1 TLSv1.1 TLSv1.2\n"
                 "TLSCipherSuite ALL:!ADH:RC4+RSA:+HIGH:+MEDIUM:+LOW:+SSLv2:+EXP\n"
                 "TLSOptions NoSessionReuseRequired\nTLSRSACertificateFile /etc/ssl/certs/proftpd.crt\n"
                 "TLSRSACertificateKeyFile /etc/ssl/private/proftpd.key\n</IfModule>\n", 0o644),
    "sql.conf": ("<IfModule mod_sql.c>\nSQLBackend mysql\nSQLEngine on\nSQLAuthenticate on\n"
                 "SQLAuthTypes Plaintext Crypt\nSQLConnectInfo proftpd@db.internal proftpd Sup3rS3cretSQLpass\n"
                 "SQLUserInfo ftpuser userid passwd uid gid homedir shell\n</IfModule>\n", 0o644),
    "ldap.conf": ("<IfModule mod_ldap.c>\nLDAPServer ldap://ldap.internal/??sub\n"
                  "LDAPBindDN \"cn=ftp,dc=example,dc=org\" \"LdapBindPassw0rd!\"\n</IfModule>\n", 0o644),
    "conf.d/anon.conf": ("<Anonymous ~ftp>\n  User ftp\n  Group nogroup\n  UserAlias anonymous ftp\n"
                         "  AllowStoreRestart on\n  AllowOverwrite on\n  <Directory incoming>\n"
                         "    <Limit STOR MKD>\n      AllowAll\n    </Limit>\n  </Directory>\n</Anonymous>\n", 0o644),
    "conf.d/sftp.conf": ("<IfModule mod_sftp.c>\n<VirtualHost 0.0.0.0>\n  SFTPEngine on\n  Port 2222\n"
                         "  SFTPHostKey /etc/ssh/ssh_host_rsa_key\n  SFTPCiphers aes128-cbc 3des-cbc aes256-ctr\n"
                         "  SFTPDigests hmac-md5 hmac-sha1-96 hmac-sha2-256\n"
                         "  SFTPKeyExchanges diffie-hellman-group1-sha1 curve25519-sha256\n"
                         "  SFTPAuthMethods password\n</VirtualHost>\n</IfModule>\n", 0o644),
}

_DEMO_PROFTPD_MIN = "ServerName \"legacy\"\nTLSEngine off\nDefaultRoot /\nMaxClientsPerHost 5\nServerIdent off\n"

_DEMO_PURE_WEAK: Dict[str, str] = {
    "NoAnonymous": "no", "AnonymousCantUpload": "no", "AnonymousCanCreateDirs": "yes", "AntiWarez": "no",
    "ChrootEveryone": "no", "TLS": "1", "TLSCipherSuite": "ALL:RC4-SHA", "PAMAuthentication": "yes",
    "UnixAuthentication": "yes", "AllowUserFXP": "yes", "AllowAnonymousFXP": "yes", "Umask": "000:000",
    "MinUID": "10", "SyslogFacility": "none", "DontResolve": "no", "ProhibitDotFilesWrite": "no",
    "BrokenClientsCompatibility": "yes", "PureDB": "/etc/pure-ftpd/pureftpd.pdb",
    "CertFile": "/etc/ssl/private/pure-ftpd.pem", "NoAnonymus": "yes",
}

_DEMO_PURE_SINGLE = "# OFtpdX demo — classic pure-ftpd.conf\nNoAnonymous yes\nAnonymousOnly yes\nTLS 0\n" \
                    "ChrootEveryone yes\nMaxClientsPerIP 3\nAnonymousCantUpload yes\n"

_DEMO_DPKG = "\n".join("Package: " + p + "\nStatus: install ok installed\nVersion: " + v + "\n"
                       for p, v in (("vsftpd", "3.0.2-17+deb8u1"), ("proftpd-core", "1.3.5e-1"),
                                    ("pure-ftpd", "1.0.47-3")))

def _x(spec: str) -> List[Tuple[str, str]]:
    """"RID why|RID why|…" → [(rid, why), …]"""
    return [(x.strip()[:7], x.strip()[8:]) for x in spec.split("|") if x.strip()]

_DEMO_EXPECT: Dict[str, List[Tuple[str, str]]] = {
    '/etc/vsftpd.conf': _x(
        'VSF-001 anonymous_enable=YES|VSF-002 anonymous upload|VSF-003 anonymous mkdir|'
        'VSF-004 anonymous delete/rename|VSF-005 anon_world_readable_only=NO|VSF-006 world-writable /srv/ftp|'
        'VSF-007 no_anon_password|VSF-008 anon_umask 000|VSF-009 chroot_local_user=NO|'
        'VSF-010 allow_writeable_chroot|VSF-013 force_local_logins_ssl=NO|VSF-014 force_local_data_ssl=NO|'
        'VSF-015 ssl_sslv3=YES|VSF-016 ssl_tlsv1=YES|VSF-017 weak ssl_ciphers|VSF-018 require_ssl_reuse=NO|'
        'VSF-019 pasv_promiscuous|VSF-020 port_promiscuous|VSF-022 allow-list contains root|'
        'VSF-023 ls_recurse_enable|VSF-024 xferlog off|VSF-025 banner version|VSF-026 local_umask 000|'
        'VSF-027 max_login_fails 10|VSF-028 no connection limits|VSF-029 idle timeout 86400|'
        'VSF-030 per-user local_root=/|VSF-031 user_config_dir 0777|VSF-032 seccomp off|'
        'VSF-033 listen + listen_ipv6|VSF-034 debug_ssl|VSF-035 chown_username=root|VSF-036 guest_username=root|'
        'VSF-038 hide_ids|FTP-001 vsftpd.pem 0644|FTP-003 ftpusers lacks root|FTP-004 sshd SFTP subsystem|'
        'FTP-005 vsftpd 3.0.2 EOL|FTP-093 typo ssl_tlsv1_x'),
    '/etc/proftpd/proftpd.conf': _x(
        'PRO-001 <Anonymous ~ftp>|PRO-002 no <Limit WRITE> DenyAll|PRO-003 incoming AllowAll|'
        'PRO-004 AllowStoreRestart|PRO-005 anon root 0777|PRO-006 anon AllowOverwrite|PRO-007 DefaultRoot missing|'
        'PRO-011 TLSRequired ctrl|PRO-012 SSLv3|PRO-013 TLSv1 / 1.1|PRO-014 weak TLSCipherSuite|'
        'PRO-015 NoSessionReuseRequired|PRO-016 mod_copy|PRO-017 AllowOverwrite on|PRO-018 RootLogin on|'
        'PRO-019 UseReverseDNS|PRO-020 MaxLoginAttempts 10|PRO-021 MaxClientsPerHost|PRO-022 ServerIdent version|'
        'PRO-024 SQL password world-readable|PRO-025 LDAP bind password|PRO-026 SQLAuthTypes Plaintext|'
        'PRO-027 AuthUserFile 0644|PRO-028 TransferLog NONE|PRO-029 SFTP CBC ciphers|PRO-030 SFTP hmac-md5|'
        'PRO-031 SFTP group1 KEX|PRO-032 SFTP password only|PRO-033 AllowForeignAddress|PRO-034 Umask 000|'
        'PRO-035 RequireValidShell off|PRO-036 IdentLookups|PRO-037 TimeoutIdle 7200|PRO-038 DelayEngine off|'
        'PRO-039 SITE CHMOD|PRO-040 mod_exec|FTP-001 proftpd.key 0644|FTP-002 modules.conf 0666|'
        'FTP-003 ftpusers lacks root|FTP-094 missing include'),
    '/etc/proftpd.conf': _x(
        'PRO-008 DefaultRoot /|PRO-009 TLSEngine off'),
    '/etc/pure-ftpd/': _x(
        'PUR-001 NoAnonymous no|PUR-002 AnonymousCantUpload no|PUR-003 AnonymousCanCreateDirs|'
        'PUR-004 ChrootEveryone no|PUR-006 TLS 1|PUR-008 weak TLSCipherSuite|PUR-009 PAM + Unix|'
        'PUR-010 pureftpd.passwd 0644|PUR-011 pureftpd.pdb 0666|PUR-012 FXP|PUR-013 MaxClientsPerIP|'
        'PUR-014 Umask 000|PUR-015 MinUID 10|PUR-016 syslog none|PUR-017 DontResolve no|PUR-018 AntiWarez no|'
        'PUR-020 dot-files write|PUR-021 BrokenClientsCompatibility|FTP-001 pure-ftpd.pem 0644|'
        'FTP-093 typo NoAnonymus'),
    '/etc/pure-ftpd.conf': _x(
        'PUR-005 TLS 0|PUR-019 AnonymousOnly'),
}

_DEMO_EXPECT_PASS: Dict[str, List[str]] = {
    "vsftpd": ["FTP-080", "FTP-081", "FTP-082"],
    "proftpd": ["FTP-080", "FTP-081", "FTP-082"],
    "pureftpd": ["FTP-080", "FTP-081", "FTP-082"],
}

def _demo_write(p: Path, text: str, mode: int) -> Path:
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")
    os.chmod(p, mode)
    return p

def _demo_check(rep: Optional[Dict[str, Any]], expect: List[Tuple[str, str]], missed: List[str]) -> None:
    if rep is None:
        err("report missing"); missed.append("report")
        return
    got = {f["rule"] for f in rep["findings"]}
    for rid, why in expect:
        if rid in got:
            ok(rid + "  detected — " + why)
        else:
            err(rid + "  MISSED   — " + why)
            missed.append(rid)

def _demo_common(r: Path, weak: bool) -> None:
    _demo_write(r / "etc/passwd", _DEMO_PASSWD, 0o644)
    (r / "srv/ftp").mkdir(parents=True, exist_ok=True)
    os.chmod(r / "srv/ftp", 0o777 if weak else 0o555)
    _demo_write(r / "etc/ftpusers", "daemon\nbin\n" if weak else "root\ndaemon\nbin\nsys\nnobody\n", 0o644)
    km = 0o644 if weak else 0o600
    for crt in ("etc/ssl/certs/proftpd.crt", "etc/ssl/certs/vsftpd.crt"):
        _demo_write(r / crt, "-----BEGIN CERTIFICATE-----\nDEMO\n-----END CERTIFICATE-----\n", 0o644)
    for key in ("etc/ssl/private/vsftpd.pem", "etc/ssl/private/vsftpd.key", "etc/ssl/private/proftpd.key",
                "etc/ssl/private/pure-ftpd.pem", "etc/ssh/ssh_host_rsa_key"):
        _demo_write(r / key, "DEMO PRIVATE KEY PLACEHOLDER\n", km)

def _demo_build(tmp: Path) -> Tuple[Path, Path]:
    w, h = tmp / "weak", tmp / "hard"
    _demo_common(w, True)
    _demo_write(w / "etc/vsftpd.conf", _DEMO_VSFTPD_WEAK, 0o644)
    _demo_write(w / "etc/vsftpd.user_list", "alice\nroot\n", 0o644)
    _demo_write(w / "etc/vsftpd/user_conf/alice", "local_root=/\nwrite_enable=YES\n", 0o644)
    os.chmod(w / "etc/vsftpd/user_conf", 0o777)
    _demo_write(w / "etc/proftpd/proftpd.conf", _DEMO_PROFTPD_WEAK, 0o644)
    for rel, (txt, mode) in _DEMO_PROFTPD_FILES.items():
        _demo_write(w / "etc/proftpd" / rel, txt, mode)
    _demo_write(w / "etc/proftpd/ftpd.passwd", "alice:" + _DEMO_SECRETS[2] + ":1000:1000::/home/alice:/bin/bash\n",
                0o644)
    _demo_write(w / "etc/proftpd.conf", _DEMO_PROFTPD_MIN, 0o644)
    for k, v in _DEMO_PURE_WEAK.items():
        _demo_write(w / "etc/pure-ftpd/conf" / k, v + "\n", 0o644)
    _demo_write(w / "etc/pure-ftpd/pureftpd.passwd", "alice:" + _DEMO_SECRETS[2] +
                ":1000:1000::/home/alice/./::::::::::::\n", 0o644)
    _demo_write(w / "etc/pure-ftpd/pureftpd.pdb", "PDB2DEMO\n", 0o666)
    _demo_write(w / "etc/pure-ftpd.conf", _DEMO_PURE_SINGLE, 0o644)
    _demo_write(w / "etc/ssh/sshd_config", "Port 22\nSubsystem sftp /usr/lib/openssh/sftp-server\n", 0o644)
    _demo_write(w / "var/lib/dpkg/status", _DEMO_DPKG, 0o644)
    # hardened — the shipped templates themselves
    _demo_common(h, False)
    _demo_write(h / "etc/vsftpd.conf", HARDENED_TEMPLATES["vsftpd"][1], 0o644)
    _demo_write(h / "etc/vsftpd.user_list", "root\ndaemon\nbin\n", 0o644)
    _demo_write(h / "etc/proftpd/proftpd.conf", HARDENED_TEMPLATES["proftpd"][1], 0o644)
    _demo_write(h / "etc/pure-ftpd/pure-ftpd.conf", HARDENED_TEMPLATES["pureftpd"][1], 0o644)
    _demo_write(h / "etc/pure-ftpd/pureftpd.passwd", "alice:" + _DEMO_SECRETS[2] + ":1000:1000::/home/alice/./::\n",
                0o600)
    _demo_write(h / "etc/pure-ftpd/pureftpd.pdb", "PDB2DEMO\n", 0o600)
    return w, h

def run_demo(verbose: bool = True) -> int:
    tmp = Path(tempfile.mkdtemp(prefix="oftpdx-demo-"))
    rc = 0
    try:
        os.chmod(tmp, 0o700)
        w, h = _demo_build(tmp)
        cw, ch = Ctx(str(w)), Ctx(str(h))
        res_w = audit_targets(discover(cw.root or w), cw)
        res_h = audit_targets(discover(ch.root or h), ch)
        if verbose:
            render_result(res_w, verbose=False)
            render_result(res_h, verbose=False)
        print_header("Self-test verdict")
        missed: List[str] = []
        by = {r["target"]: r for r in res_w["reports"]}
        for key, exp in _DEMO_EXPECT.items():
            section("weak " + key)
            _demo_check(by.get(key), exp, missed)
            r = by.get(key)
            if r and key in ("/etc/vsftpd.conf", "/etc/proftpd/proftpd.conf", "/etc/pure-ftpd/") and \
                    r["score"]["grade"] not in ("E", "F"):
                err(key + " graded " + r["score"]["grade"] + " (expected E/F)")
                missed.append("grade-" + key)
        r = by.get("/etc/vsftpd.conf")
        if r and any("pasv_address" in f["evidence"] for f in r["findings"]):
            missed.append("pasv_address-not-skipped")
        section("hardened set (vsftpd + ProFTPD + Pure-FTPd templates)")
        kinds = {r["kind"] for r in res_h["reports"]}
        for k in PRODUCTS:
            if k not in kinds:
                err("hardened " + k + " not discovered"); missed.append("hardened-missing-" + k)
        for r in res_h["reports"]:
            bad = [f for f in r["findings"] if f["severity"] in ("critical", "high", "medium")]
            if bad:
                for f in bad:
                    err("hardened false positive: " + f["rule"] + " " + f["title"] + " [" + f["evidence"] + "]")
                missed.append("hardened-fp-" + r["kind"])
            else:
                ok("hardened " + r["kind"].ljust(8) + " no medium/high/critical findings (grade " +
                   r["score"]["grade"] + ")")
            got = {f["rule"] for f in r["findings"]}
            for rid in _DEMO_EXPECT_PASS.get(r["kind"], []):
                if rid in got:
                    ok(rid + "  recognised — " + RULES[rid]["title"])
                else:
                    err(rid + "  not recognised — " + RULES[rid]["title"]); missed.append(rid + "-pass-" + r["kind"])
        section("exports & secret masking")
        for fmt, (fn, _ext) in EXPORTERS.items():
            for label, res in (("weak", res_w), ("hard", res_h)):
                try:
                    txt = fn(res)
                    if fmt in ("json", "sarif"):
                        json.loads(txt)
                    if not CONFIG.get("show_secrets"):
                        leaked = [s for s in _DEMO_SECRETS if s in txt]
                        if leaked:
                            raise ValueError("secret leaked into export: " + mask_secret(leaked[0]))
                    if "$6$" in txt:
                        raise ValueError("password hash material in export")
                except Exception as e:
                    err("export " + fmt + "/" + label + " failed: " + str(e))
                    missed.append("export-" + fmt + "-" + label)
                    break
            else:
                ok("export " + fmt.upper().ljust(5) + " valid, no secret / hash leakage")
        print()
        if missed:
            err("Self-test FAILED: " + ", ".join(missed))
            rc = 3
        else:
            total = sum(len(v) for v in _DEMO_EXPECT.values())
            ok("Self-test passed — " + str(total) + " expected detections present, hardened templates clean.")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
        info("Temporary demo files removed: " + str(tmp))
    return rc
