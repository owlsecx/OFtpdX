from __future__ import annotations

from typing import Dict, Optional, Tuple
import re
import textwrap

from .finding_model import CATEGORIES, PRODUCTS
from .rule_catalogue import RULES

# ═══════════════════════════════════════════════════════════════
# HARDENED TEMPLATES
# ═══════════════════════════════════════════════════════════════


HARDENED_TEMPLATES: Dict[str, Tuple[str, str]] = {
    "vsftpd": ("vsftpd-hardened.conf", """# ── OFtpdX hardened baseline — vsftpd 3.0.3+ (/etc/vsftpd.conf, 0644 root:root) ──
listen=NO
listen_ipv6=YES
anonymous_enable=NO
anon_upload_enable=NO
anon_mkdir_write_enable=NO
anon_other_write_enable=NO
local_enable=YES
write_enable=YES
local_umask=027
chroot_local_user=YES
chroot_list_enable=NO
allow_writeable_chroot=NO
pam_service_name=vsftpd
userlist_enable=YES
userlist_deny=YES
userlist_file=/etc/vsftpd.user_list
max_login_fails=3
ssl_enable=YES
force_local_logins_ssl=YES
force_local_data_ssl=YES
ssl_sslv2=NO
ssl_sslv3=NO
ssl_tlsv1=NO
ssl_tlsv1_1=NO
ssl_tlsv1_2=YES
ssl_ciphers=HIGH:!aNULL:!MD5:!RC4:!3DES:!SHA1
require_ssl_reuse=YES
rsa_cert_file=/etc/ssl/certs/vsftpd.crt
rsa_private_key_file=/etc/ssl/private/vsftpd.key
pasv_promiscuous=NO
port_promiscuous=NO
pasv_min_port=50000
pasv_max_port=50100
max_per_ip=5
max_clients=50
idle_session_timeout=300
data_connection_timeout=120
ls_recurse_enable=NO
seccomp_sandbox=YES
xferlog_enable=YES
xferlog_std_format=NO
dual_log_enable=YES
ftpd_banner=Authorised access only.
hide_ids=YES
"""),
    "proftpd": ("proftpd-hardened.conf", """# ── OFtpdX hardened baseline — ProFTPD 1.3.8+ (/etc/proftpd/proftpd.conf) ──
# Do NOT load mod_copy, mod_exec or mod_site_misc.
ServerName              "FTP"
ServerType              standalone
DefaultServer           on
ServerIdent             on "FTP server ready."
UseIPv6                 on
UseReverseDNS           off
IdentLookups            off
RootLogin               off
RequireValidShell       on
DefaultRoot             ~
AllowOverwrite          off
Umask                   027 027
DelayEngine             on
MaxInstances            50
MaxClientsPerHost       5
MaxLoginAttempts        3
TimeoutLogin            60
TimeoutIdle             300
TimeoutNoTransfer       600
PassivePorts            50000 50100
TransferLog             /var/log/proftpd/xferlog
SystemLog               /var/log/proftpd/proftpd.log
<Limit SITE_CHMOD>
  DenyAll
</Limit>
<IfModule mod_tls.c>
  TLSEngine                on
  TLSLog                   /var/log/proftpd/tls.log
  TLSProtocol              TLSv1.2 TLSv1.3
  TLSCipherSuite           HIGH:!aNULL:!MD5:!RC4:!3DES:!SHA1
  TLSServerCipherPreference on
  TLSRequired              on
  TLSRSACertificateFile    /etc/ssl/certs/proftpd.crt
  TLSRSACertificateKeyFile /etc/ssl/private/proftpd.key
  TLSRenegotiate           none
</IfModule>
# SQL users: SQLConnectInfo in a separate 0600 sql.conf, SQLAuthTypes Crypt. No <Anonymous> section.
"""),
    "pureftpd": ("pure-ftpd-hardened.conf", """# ── OFtpdX hardened baseline — Pure-FTPd 1.0.49+ ──
# Debian wrapper: one file per option in /etc/pure-ftpd/conf/ (file name = option, content = value)
# e.g.  echo yes > /etc/pure-ftpd/conf/NoAnonymous
NoAnonymous                yes
AnonymousCantUpload        yes
AnonymousCanCreateDirs     no
AntiWarez                  yes
ChrootEveryone             yes
MinUID                     1000
PureDB                     /etc/pure-ftpd/pureftpd.pdb
PAMAuthentication          no
UnixAuthentication         no
TLS                        3
TLSCipherSuite             HIGH:!aNULL:!MD5:!RC4:!3DES:!SHA1
CertFile                   /etc/ssl/private/pure-ftpd.pem
AllowUserFXP               no
AllowAnonymousFXP          no
MaxClientsNumber           50
MaxClientsPerIP            5
MaxIdleTime                5
Umask                      133:022
ProhibitDotFilesWrite      yes
DontResolve                yes
SyslogFacility             ftp
AltLog                     clf:/var/log/pure-ftpd/transfer.log
BrokenClientsCompatibility no
"""),
}

def template_text(which: str) -> str:
    if which in HARDENED_TEMPLATES:
        return HARDENED_TEMPLATES[which][1]
    return "\n".join(HARDENED_TEMPLATES[k][1] for k in PRODUCTS)

def explain_rule(rid: str) -> Optional[str]:
    rid = rid.strip().upper()
    m = re.fullmatch(r"([A-Z]{3})-?(\d+)", rid)
    if m:
        rid = m.group(1) + "-" + m.group(2).zfill(3)
    r = RULES.get(rid)
    if not r:
        return None
    L = [r["id"] + " — " + r["title"],
         "  severity    : " + r["severity"],
         "  category    : " + CATEGORIES.get(r["category"], r["category"]),
         "  product     : " + {"all": "vsftpd / ProFTPD / Pure-FTPd"}.get(r["product"], PRODUCTS.get(r["product"], r["product"])),
         "  CWE         : " + (r["cwe"] or "-"),
         "  ATT&CK      : " + (r["mitre"] or "-"), ""]
    L += ["  " + x for x in textwrap.wrap("Why: " + r["description"], 90)]
    L.append("")
    L += ["  " + x for x in textwrap.wrap("Fix: " + r["remediation"], 90)]
    return "\n".join(L)
