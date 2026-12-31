from __future__ import annotations

from typing import Any, Dict, Optional, Tuple

from .finding_model import _SEV_PENALTY

# ═══════════════════════════════════════════════════════════════
# RULE CATALOGUE  (id → metadata; CWE + MITRE ATT&CK mapping)
# ═══════════════════════════════════════════════════════════════


def _rule(rid: str, cat: str, sev: str, title: str, cwe: str, mitre: str,
          desc: str, fix: str, prod: str = "all") -> Tuple[str, Dict[str, str]]:
    return rid, {"id": rid, "category": cat, "severity": sev, "title": title,
                 "cwe": cwe, "mitre": mitre, "description": desc, "remediation": fix,
                 "product": prod}

RULES: Dict[str, Dict[str, str]] = dict([
    # ── vsftpd ──────────────────────────────────────────────────────────────
    _rule('VSF-001', 'anon', 'high', 'vsftpd anonymous login enabled', 'CWE-284', 'T1078.001',
          'anonymous_enable=YES (or absent — the compiled-in default is YES) lets anyone log in as "anonymous" /'
          ' "ftp" with any password and browse the anonymous root. Anonymous FTP is routinely abused for warez'
          ' drops, malware staging and data exfiltration and is almost never required on internal servers.',
          'Set anonymous_enable=NO explicitly. If public downloads are required, serve them over HTTPS'
          ' instead.', 'vsftpd'),
    _rule('VSF-002', 'anon', 'critical', 'vsftpd anonymous upload enabled', 'CWE-434', 'T1105',
          'anon_upload_enable=YES together with write_enable=YES allows unauthenticated clients to upload arbitrary'
          ' files. Open anonymous upload areas are found and abused within hours for illegal content and malware'
          ' distribution, and can fill the disk.',
          'Set anon_upload_enable=NO. Provide authenticated, chrooted accounts for uploads instead.', 'vsftpd'),
    _rule('VSF-003', 'anon', 'high', 'vsftpd anonymous mkdir enabled', 'CWE-434', 'T1105',
          'anon_mkdir_write_enable=YES lets anonymous users create directories — the classic first step in building'
          ' hidden warez trees ("/incoming/ /..").', 'Set anon_mkdir_write_enable=NO.', 'vsftpd'),
    _rule('VSF-004', 'anon', 'critical', 'vsftpd anonymous delete / rename enabled', 'CWE-284', 'T1565.001',
          'anon_other_write_enable=YES grants anonymous users DELE, RNFR/RNTO and RMD. Anyone can delete or replace'
          ' published files (e.g. swap a download for a trojanised copy).',
          'Set anon_other_write_enable=NO.', 'vsftpd'),
    _rule('VSF-005', 'anon', 'medium', 'vsftpd anonymous may read non world-readable files', 'CWE-200', 'T1083',
          'anon_world_readable_only=NO allows anonymous users to download files that are readable by the ftp user'
          ' but not by everyone, widening what an unauthenticated user can fetch.',
          'Keep anon_world_readable_only=YES (default).', 'vsftpd'),
    _rule('VSF-006', 'anon', 'critical', 'Anonymous root directory is world-writable', 'CWE-732', 'T1105',
          'The anonymous FTP root (anon_root / home of ftp_username) is world-writable. vsftpd refuses writable'
          ' roots for chroot, but any local process (or a second service) can plant content that is then served to'
          ' anonymous clients.',
          'chown root:root the anonymous root and chmod 0555 (or 0755). Use a dedicated sub-directory if'
          ' uploads are truly needed.', 'vsftpd'),
    _rule('VSF-007', 'anon', 'low', 'vsftpd anonymous login without password prompt', 'CWE-287', 'T1078.001',
          'no_anon_password=YES skips the password prompt for anonymous users; the (weak) e-mail address audit trail'
          ' in the transfer log is lost.', 'Set no_anon_password=NO, or better disable anonymous access.', 'vsftpd'),
    _rule('VSF-008', 'anon', 'medium', 'vsftpd anon_umask makes uploads world-writable', 'CWE-276', 'T1222',
          'anon_umask does not mask the "other write" bit, so files uploaded anonymously become world-writable and'
          ' may be replaced or executed by other local users / services.',
          'Use anon_umask=077 (default) or at least 022.', 'vsftpd'),
    _rule('VSF-009', 'chroot', 'high', 'vsftpd local users are not chrooted', 'CWE-552', 'T1083',
          'chroot_local_user is NO/absent: every local user can CWD / and browse /etc, other home directories and'
          ' application trees, harvesting configuration files and credentials over FTP.',
          'Set chroot_local_user=YES (with a non-writable home or local_root) and keep'
          ' allow_writeable_chroot=NO.', 'vsftpd'),
    _rule('VSF-010', 'chroot', 'medium', 'vsftpd allow_writeable_chroot=YES', 'CWE-732', 'T1068',
          'Allowing a writable chroot root re-enables the "roaring beast" class of attacks: a user who can write to'
          ' the jail root can create etc/ and lib/ to influence libc/NSS lookups performed inside the chroot.',
          'Set allow_writeable_chroot=NO; make the chroot root owned by root and non-writable, put'
          ' uploads in a writable sub-directory (local_root=/srv/ftp/%u with an "upload" child).', 'vsftpd'),
    _rule('VSF-011', 'chroot', 'medium', 'vsftpd chroot exception list in use', 'CWE-552', 'T1083',
          'chroot_list_enable=YES inverts or punches holes in the jail: with chroot_local_user=YES the listed users'
          ' escape the chroot; with chroot_local_user=NO only the listed users are jailed.',
          'Prefer chroot_local_user=YES with chroot_list_enable=NO. Audit chroot_list_file if exceptions'
          ' remain.', 'vsftpd'),
    _rule('VSF-012', 'tls', 'high', 'vsftpd FTPS disabled', 'CWE-319', 'T1040', 'ssl_enable=NO/absent: user names,'
          ' passwords and file contents cross the network in cleartext and can be sniffed or modified by anyone on'
          ' path.',
          'Set ssl_enable=YES with rsa_cert_file / rsa_private_key_file, force_local_logins_ssl=YES and'
          ' force_local_data_ssl=YES — or migrate to SFTP.', 'vsftpd'),
    _rule('VSF-013', 'tls', 'high', 'vsftpd logins not forced over TLS', 'CWE-319', 'T1040',
          'force_local_logins_ssl=NO lets clients authenticate with USER/PASS on the plain control channel even'
          ' though TLS is offered — passwords remain sniffable and downgrade is trivial.',
          'Set force_local_logins_ssl=YES.', 'vsftpd'),
    _rule('VSF-014', 'tls', 'medium', 'vsftpd data channel not forced over TLS', 'CWE-319', 'T1040',
          'force_local_data_ssl=NO allows PROT C (clear) data connections, exposing transferred files and directory'
          ' listings.', 'Set force_local_data_ssl=YES.', 'vsftpd'),
    _rule('VSF-015', 'tls', 'high', 'vsftpd SSLv2 / SSLv3 enabled', 'CWE-327', 'T1557', 'ssl_sslv2=YES or'
          ' ssl_sslv3=YES enables broken protocols (DROWN, POODLE).', 'Set ssl_sslv2=NO and ssl_sslv3=NO.', 'vsftpd'),
    _rule('VSF-016', 'tls', 'medium', 'vsftpd TLS 1.0 / 1.1 enabled', 'CWE-327', 'T1557', 'ssl_tlsv1=YES (the'
          ' compiled default) or ssl_tlsv1_1=YES keeps deprecated protocol versions (RFC 8996) with CBC / SHA-1'
          ' weaknesses enabled.',
          'Set ssl_tlsv1=NO, ssl_tlsv1_1=NO and ssl_tlsv1_2=YES (vsftpd ≥ 3.0.3 / distro patches).', 'vsftpd'),
    _rule('VSF-017', 'tls', 'medium', 'vsftpd weak or default cipher list', 'CWE-326', 'T1557',
          'ssl_ciphers enables NULL / EXPORT / RC4 / DES / 3DES / MD5 / anonymous suites, or is unset — vsftpd ≤'
          ' 3.0.2 then defaults to DES-CBC3-SHA only (SWEET32).',
          'ssl_ciphers=HIGH:!aNULL:!MD5:!RC4:!3DES:!SHA1 (or an ECDHE+AESGCM list).', 'vsftpd'),
    _rule('VSF-018', 'tls', 'info', 'vsftpd TLS session reuse not required', 'CWE-300', 'T1557',
          'require_ssl_reuse=NO no longer requires the data connection to resume the control TLS session, which'
          ' weakens data-connection hijack protection. It is often disabled for client compatibility.',
          'Keep require_ssl_reuse=YES unless a specific client requires otherwise.', 'vsftpd'),
    _rule('VSF-019', 'bounce', 'medium', 'vsftpd pasv_promiscuous=YES', 'CWE-441', 'T1090', 'Disables the check that'
          ' the PASV data connection comes from the same IP as the control connection, allowing data-channel theft'
          ' ("PASV hijacking") by third parties.', 'Set pasv_promiscuous=NO (default).', 'vsftpd'),
    _rule('VSF-020', 'bounce', 'high', 'vsftpd port_promiscuous=YES — FTP bounce', 'CWE-441', 'T1046',
          'Disables the PORT security check, so a client can instruct the server to connect to arbitrary hosts /'
          ' ports (FTP bounce): internal port scanning and proxying through the FTP server.',
          'Set port_promiscuous=NO (default).', 'vsftpd'),
    _rule('VSF-021', 'auth', 'medium', 'vsftpd userlist misconfigured', 'CWE-863', 'T1078', 'userlist_deny /'
          ' userlist_file is set while userlist_enable=NO (silently ignored), or the deny/allow list file is'
          ' missing, so the intended account restriction is not enforced.',
          'Set userlist_enable=YES and ensure userlist_file exists; prefer userlist_deny=NO (allow-list)'
          ' for dedicated FTP accounts.', 'vsftpd'),
    _rule('VSF-022', 'auth', 'high', 'vsftpd user_list allows root / system accounts', 'CWE-269', 'T1078.003',
          'userlist_deny=NO turns user_list into an allow-list, and it contains root or a system account — those'
          ' accounts may log in over FTP. With userlist_deny=YES the deny-list lacks root.',
          'Remove root / system accounts from the allow-list (or add them to the deny-list).', 'vsftpd'),
    _rule('VSF-023', 'dos', 'info', 'vsftpd recursive listing enabled', 'CWE-400', 'T1499', 'ls_recurse_enable=YES'
          ' permits "ls -R" — a single command on a large tree can consume significant CPU and I/O.',
          'Set ls_recurse_enable=NO (default).', 'vsftpd'),
    _rule('VSF-024', 'logging', 'medium', 'vsftpd transfer logging disabled', 'CWE-778', 'T1562',
          'xferlog_enable=NO/absent: uploads and downloads are not logged, leaving no trail of data exfiltration or'
          ' malicious uploads.',
          'Set xferlog_enable=YES (and optionally dual_log_enable=YES / syslog_enable=YES).', 'vsftpd'),
    _rule('VSF-025', 'disclosure', 'low', 'vsftpd banner discloses software version', 'CWE-200', 'T1592.002',
          'ftpd_banner contains a product/version string, or is unset — the default greeting is "(vsFTPd 3.0.x)",'
          ' which tells attackers exactly which exploits to try.',
          'Set ftpd_banner to a neutral legal notice (e.g. "Authorised access only.").', 'vsftpd'),
    _rule('VSF-026', 'perms', 'medium', 'vsftpd local_umask creates world-writable files', 'CWE-276', 'T1222',
          'local_umask does not mask the "other write" bit; uploaded files become writable by every local user.',
          'Use local_umask=027 or 022.', 'vsftpd'),
    _rule('VSF-027', 'auth', 'low', 'vsftpd max_login_fails too high', 'CWE-307', 'T1110', 'max_login_fails above the'
          ' configured threshold gives online password guessing more attempts per connection.',
          'Set max_login_fails=3 and combine with fail2ban.', 'vsftpd'),
    _rule('VSF-028', 'dos', 'low', 'vsftpd connection limits not set', 'CWE-770', 'T1499', 'max_per_ip / max_clients'
          ' are 0 or unset (unlimited) in standalone mode, so one host can exhaust processes and file descriptors.',
          'Set max_per_ip=5 and max_clients=50 (tune to load).', 'vsftpd'),
    _rule('VSF-029', 'dos', 'low', 'vsftpd idle timeouts very long', 'CWE-400', 'T1499', 'idle_session_timeout /'
          ' data_connection_timeout exceed the configured maximum; idle sessions tie up slots and widen the window'
          ' for session abuse.', 'Use idle_session_timeout=300.', 'vsftpd'),
    _rule('VSF-030', 'chroot', 'high', 'vsftpd per-user override weakens policy', 'CWE-552', 'T1083',
          'A file in user_config_dir overrides a security setting for one account (e.g. local_root=/ or'
          ' write_enable=YES where the global policy is read-only).',
          'Review every per-user file; never set local_root to / or system paths.', 'vsftpd'),
    _rule('VSF-031', 'perms', 'high', 'vsftpd user_config_dir writable by others', 'CWE-732', 'T1222',
          'user_config_dir (or a file inside) is group/world-writable: any local user can create an override for'
          ' another account (local_root=/, write_enable=YES).',
          'chown -R root:root the directory, chmod 0755 directory / 0644 files.', 'vsftpd'),
    _rule('VSF-032', 'platform', 'low', 'vsftpd seccomp sandbox disabled', 'CWE-693', 'T1068',
          'seccomp_sandbox=NO removes the syscall filter that limits the impact of a memory-corruption bug.',
          'Keep seccomp_sandbox=YES unless a kernel incompatibility is proven.', 'vsftpd'),
    _rule('VSF-033', 'parser', 'info', 'vsftpd listen and listen_ipv6 both YES', '', '', 'vsftpd refuses to start'
          ' when both listen=YES and listen_ipv6=YES.',
          'Use listen_ipv6=YES alone (dual-stack) or listen=YES alone.', 'vsftpd'),
    _rule('VSF-034', 'logging', 'low', 'vsftpd TLS debug logging enabled', 'CWE-532', 'T1552',
          'debug_ssl=YES writes verbose OpenSSL diagnostics to the log, potentially including session details.',
          'Set debug_ssl=NO in production.', 'vsftpd'),
    _rule('VSF-035', 'anon', 'medium', 'vsftpd anonymous uploads chowned to a privileged user', 'CWE-269', 'T1068',
          'chown_uploads=YES with chown_username=root (or another system account) makes anonymous uploads owned by a'
          ' privileged user.', 'Use a dedicated unprivileged chown_username.', 'vsftpd'),
    _rule('VSF-036', 'auth', 'high', 'vsftpd guest users mapped to a privileged account', 'CWE-269', 'T1078.003',
          'guest_enable=YES maps every non-anonymous login to guest_username, which is root or a system account —'
          ' all virtual users inherit its file access.',
          'Use a dedicated unprivileged guest_username (e.g. "ftpvirt") with a chrooted home.', 'vsftpd'),
    _rule('VSF-037', 'anon', 'high', 'Anonymous root points at a sensitive directory', 'CWE-552', 'T1083',
          'The anonymous root resolves to /, /etc, /root, /home or similar — unauthenticated users can read system'
          ' files.', 'Set anon_root to a dedicated, empty, root-owned directory such as /srv/ftp.', 'vsftpd'),
    _rule('VSF-038', 'disclosure', 'low', 'vsftpd listings expose real owners', 'CWE-200', 'T1087',
          'With anonymous access on and hide_ids=NO, directory listings reveal local user and group names.',
          'Set hide_ids=YES.', 'vsftpd'),
    # ── ProFTPD ─────────────────────────────────────────────────────────────
    _rule('PRO-001', 'anon', 'high', 'ProFTPD <Anonymous> block configured', 'CWE-284', 'T1078.001',
          'An <Anonymous> section enables unauthenticated logins (UserAlias anonymous ftp). Anonymous FTP is a'
          ' frequent foothold for content dumping and reconnaissance.',
          'Remove or comment the <Anonymous> block unless anonymous download is a hard requirement.', 'proftpd'),
    _rule('PRO-002', 'anon', 'critical', 'ProFTPD anonymous writes not denied', 'CWE-434', 'T1105',
          'The <Anonymous> block has no <Limit WRITE> (or STOR) section containing DenyAll — anonymous users can'
          ' upload, overwrite, rename and delete wherever the filesystem permits.',
          'Add <Limit WRITE> DenyAll </Limit> inside <Anonymous>.', 'proftpd'),
    _rule('PRO-003', 'anon', 'high', 'ProFTPD explicit anonymous upload area', 'CWE-434', 'T1105',
          'A <Limit STOR/WRITE/MKD> inside <Anonymous> uses AllowAll — an "incoming" area open to the internet.',
          'Remove the anonymous upload area or require authentication.', 'proftpd'),
    _rule('PRO-004', 'anon', 'medium', 'ProFTPD AllowStoreRestart in anonymous context', 'CWE-434', 'T1105',
          'AllowStoreRestart on lets anonymous clients append (REST + STOR) to existing files, allowing partial'
          ' overwrite / corruption and disk filling.', 'Set AllowStoreRestart off inside <Anonymous>.', 'proftpd'),
    _rule('PRO-005', 'anon', 'critical', 'ProFTPD anonymous root is world-writable', 'CWE-732', 'T1105',
          'The directory named by <Anonymous …> is world-writable; combined with missing write limits it is an open'
          ' drop box.', 'chown root:root and chmod 0555 the anonymous root.', 'proftpd'),
    _rule('PRO-006', 'anon', 'high', 'ProFTPD AllowOverwrite on for anonymous users', 'CWE-284', 'T1565.001',
          'AllowOverwrite on within <Anonymous> allows replacing published files.',
          'Set AllowOverwrite off in the anonymous context.', 'proftpd'),
    _rule('PRO-007', 'chroot', 'high', 'ProFTPD DefaultRoot not configured', 'CWE-552', 'T1083',
          'No DefaultRoot directive: authenticated users are not jailed and can browse the whole filesystem.',
          'Add "DefaultRoot ~" (optionally "DefaultRoot ~ !adm" for administrators).', 'proftpd'),
    _rule('PRO-008', 'chroot', 'high', 'ProFTPD DefaultRoot does not jail to home', 'CWE-552', 'T1083',
          'DefaultRoot points to / or another broad directory, so the jail is ineffective.',
          'Use "DefaultRoot ~".', 'proftpd'),
    _rule('PRO-009', 'tls', 'high', 'ProFTPD TLS (mod_tls) disabled', 'CWE-319', 'T1040', 'TLSEngine is off or never'
          ' enabled (tls.conf not included): credentials and data are sent in cleartext.',
          'Include tls.conf with TLSEngine on, TLSRequired on and certificate / key paths, or move to'
          ' SFTP.', 'proftpd'),
    _rule('PRO-010', 'tls', 'high', 'ProFTPD TLS not required', 'CWE-319', 'T1040', 'TLSEngine is on but TLSRequired'
          ' is off/absent; clients may still log in in cleartext.',
          'Set TLSRequired on (control + data) or at least auth+data.', 'proftpd'),
    _rule('PRO-011', 'tls', 'medium', 'ProFTPD TLS required only for part of the session', 'CWE-319', 'T1040',
          'TLSRequired ctrl / auth leaves the data channel optional (or vice versa).',
          'Use TLSRequired on or auth+data.', 'proftpd'),
    _rule('PRO-012', 'tls', 'high', 'ProFTPD SSLv3 enabled', 'CWE-327', 'T1557', 'TLSProtocol includes SSLv3'
          ' (POODLE).', 'TLSProtocol TLSv1.2 TLSv1.3', 'proftpd'),
    _rule('PRO-013', 'tls', 'medium', 'ProFTPD TLS 1.0 / 1.1 enabled', 'CWE-327', 'T1557', 'TLSProtocol includes'
          ' TLSv1 / TLSv1.1, or uses SSLv23 / ALL without excluding them.', 'TLSProtocol TLSv1.2 TLSv1.3', 'proftpd'),
    _rule('PRO-014', 'tls', 'medium', 'ProFTPD weak TLSCipherSuite', 'CWE-326', 'T1557', 'TLSCipherSuite enables NULL'
          ' / EXPORT / RC4 / DES / 3DES / MD5 / anonymous suites.',
          'TLSCipherSuite HIGH:!aNULL:!MD5:!RC4:!3DES:!SHA1', 'proftpd'),
    _rule('PRO-015', 'tls', 'info', 'ProFTPD TLS session reuse not required', 'CWE-300', 'T1557',
          'TLSOptions NoSessionReuseRequired disables the requirement that data connections reuse the control TLS'
          ' session — weaker protection against data-connection stealing.',
          'Remove NoSessionReuseRequired unless a client depends on it.', 'proftpd'),
    _rule('PRO-016', 'modules', 'high', 'ProFTPD mod_copy loaded (SITE CPFR / CPTO)', 'CWE-284', 'T1190',
          'mod_copy provides SITE CPFR/CPTO. Before 1.3.5a it was usable unauthenticated (CVE-2015-3306) and before'
          ' 1.3.6b it ignored <Limit> rules (CVE-2019-12815): attackers copy files such as /etc/passwd or write PHP'
          ' shells into web roots.',
          'Remove "LoadModule mod_copy.c" or set "CopyEngine off"; upgrade ProFTPD.', 'proftpd'),
    _rule('PRO-017', 'perms', 'medium', 'ProFTPD AllowOverwrite on globally', 'CWE-284', 'T1565.001',
          'Server-wide AllowOverwrite on lets every user replace existing files, including shared content.',
          'Set AllowOverwrite off globally and enable it only in specific <Directory> blocks.', 'proftpd'),
    _rule('PRO-018', 'auth', 'critical', 'ProFTPD RootLogin on', 'CWE-250', 'T1078.003', 'RootLogin on permits the'
          ' root account to log in over FTP — the password travels in cleartext unless TLS is enforced, and brute'
          ' force targets the most powerful account.',
          'Set RootLogin off (default) and add root to /etc/ftpusers.', 'proftpd'),
    _rule('PRO-019', 'dos', 'info', 'ProFTPD UseReverseDNS on', 'CWE-350', 'T1499', 'Reverse lookups slow logins, can'
          ' be used to stall the server via slow DNS, and PTR names are attacker controlled when used in access'
          ' rules.', 'UseReverseDNS off', 'proftpd'),
    _rule('PRO-020', 'auth', 'low', 'ProFTPD MaxLoginAttempts high or unset', 'CWE-307', 'T1110',
          'MaxLoginAttempts is above the threshold (or unset, relying on the default) — more guesses per connection'
          ' for brute force.', 'MaxLoginAttempts 3 together with mod_ban / fail2ban.', 'proftpd'),
    _rule('PRO-021', 'dos', 'low', 'ProFTPD MaxClientsPerHost not set', 'CWE-770', 'T1499', 'Without'
          ' MaxClientsPerHost a single address can open unlimited sessions.',
          'MaxClientsPerHost 5 and MaxInstances 50.', 'proftpd'),
    _rule('PRO-022', 'disclosure', 'low', 'ProFTPD ServerIdent discloses version', 'CWE-200', 'T1592.002',
          'ServerIdent is on (default) — the greeting reveals "ProFTPD 1.3.x Server" — or a custom string contains a'
          ' version.', 'ServerIdent on "FTP server ready." or ServerIdent off', 'proftpd'),
    _rule('PRO-023', 'platform', 'info', 'ProFTPD runs from inetd', '', '', 'ServerType inetd: per-connection limits'
          ' (MaxInstances, MaxClientsPerHost) must be enforced by inetd/xinetd/systemd socket units.',
          'Prefer ServerType standalone or set limits in the super-server.', 'proftpd'),
    _rule('PRO-024', 'secrets', 'high', 'SQL password readable by all users', 'CWE-256', 'T1552.001',
          'SQLConnectInfo contains a plaintext database password and the file is world-readable — any local user can'
          ' read it and take over the FTP user database.',
          'chmod 0600 sql.conf (root:root); use a dedicated least-privilege database account.', 'proftpd'),
    _rule('PRO-025', 'secrets', 'high', 'LDAP bind password readable by all users', 'CWE-256', 'T1552.001',
          'LDAPBindDN carries a plaintext bind password in a world-readable file.',
          'chmod 0600 ldap.conf; use a read-only service account.', 'proftpd'),
    _rule('PRO-026', 'auth', 'high', 'ProFTPD SQL stores plaintext / empty passwords', 'CWE-256', 'T1003',
          'SQLAuthTypes includes Plaintext or Empty: passwords are stored unhashed (or accepted empty).',
          'SQLAuthTypes Crypt (SHA-512 crypt) or Argon2 via mod_sql_passwd; never Plaintext / Empty.', 'proftpd'),
    _rule('PRO-027', 'secrets', 'high', 'ProFTPD AuthUserFile readable by all users', 'CWE-732', 'T1003.008',
          'The AuthUserFile with password hashes is world-readable, enabling offline cracking.',
          'chmod 0600 / 0640 the AuthUserFile (owner root).', 'proftpd'),
    _rule('PRO-028', 'logging', 'medium', 'ProFTPD logging disabled', 'CWE-778', 'T1562', 'TransferLog NONE /'
          ' SystemLog NONE (or ExtendedLog NONE) disables the audit trail.',
          'TransferLog /var/log/proftpd/xferlog and SystemLog /var/log/proftpd/proftpd.log', 'proftpd'),
    _rule('PRO-029', 'sftp', 'medium', 'mod_sftp weak ciphers', 'CWE-327', 'T1557', 'SFTPCiphers enables CBC, 3DES,'
          ' Blowfish, CAST, RC4 (arcfour) or none.',
          'SFTPCiphers aes256-gcm@openssh.com aes128-gcm@openssh.com chacha20-poly1305@openssh.com'
          ' aes256-ctr', 'proftpd'),
    _rule('PRO-030', 'sftp', 'medium', 'mod_sftp weak MACs', 'CWE-328', 'T1557', 'SFTPDigests enables hmac-md5,'
          ' truncated -96 MACs, umac-64 or none.',
          'SFTPDigests hmac-sha2-512-etm@openssh.com hmac-sha2-256-etm@openssh.com', 'proftpd'),
    _rule('PRO-031', 'sftp', 'medium', 'mod_sftp weak key exchange', 'CWE-327', 'T1557', 'SFTPKeyExchanges enables'
          ' diffie-hellman-group1-sha1 / group14-sha1 / group-exchange-sha1.',
          'SFTPKeyExchanges curve25519-sha256 ecdh-sha2-nistp256 diffie-hellman-group16-sha512', 'proftpd'),
    _rule('PRO-032', 'sftp', 'low', 'mod_sftp password-only authentication', 'CWE-308', 'T1110',
          'SFTPAuthMethods allows only password / keyboard-interactive — no public-key authentication.',
          'SFTPAuthMethods publickey (or publickey+password).', 'proftpd'),
    _rule('PRO-033', 'bounce', 'high', 'ProFTPD AllowForeignAddress on — FTP bounce', 'CWE-441', 'T1046',
          'Permits PORT/EPRT/PASV data connections to/from addresses other than the client — FTP bounce scanning and'
          ' FXP abuse.', 'AllowForeignAddress off (default).', 'proftpd'),
    _rule('PRO-034', 'perms', 'medium', 'ProFTPD Umask creates world-writable files', 'CWE-276', 'T1222',
          'Umask does not mask "other write" (e.g. 000 / 002).', 'Umask 022 022 (or 027 027).', 'proftpd'),
    _rule('PRO-035', 'auth', 'low', 'ProFTPD RequireValidShell off', 'CWE-284', 'T1078', 'Accounts with /sbin/nologin'
          ' or /bin/false shells (service accounts) are allowed to log in.',
          'Keep RequireValidShell on outside <Anonymous>.', 'proftpd'),
    _rule('PRO-036', 'dos', 'info', 'ProFTPD IdentLookups on', 'CWE-400', 'T1499', 'RFC 1413 ident lookups add'
          ' latency and leak nothing useful.', 'IdentLookups off', 'proftpd'),
    _rule('PRO-037', 'dos', 'low', 'ProFTPD idle timeouts very long', 'CWE-400', 'T1499', 'TimeoutIdle /'
          ' TimeoutNoTransfer above the configured maximum keep idle sessions alive.',
          'TimeoutIdle 300, TimeoutNoTransfer 600', 'proftpd'),
    _rule('PRO-038', 'auth', 'low', 'ProFTPD DelayEngine off', 'CWE-208', 'T1087', 'mod_delay protects against user'
          ' enumeration via timing differences; DelayEngine off disables it.',
          'Remove "DelayEngine off".', 'proftpd'),
    _rule('PRO-039', 'modules', 'low', 'ProFTPD SITE CHMOD not restricted', 'CWE-732', 'T1222',
          'No <Limit SITE_CHMOD> DenyAll: users may make files world-writable or set execute bits remotely.',
          '<Limit SITE_CHMOD> DenyAll </Limit>', 'proftpd'),
    _rule('PRO-040', 'modules', 'medium', 'ProFTPD risky module loaded', 'CWE-78', 'T1059', 'mod_exec (runs commands'
          ' on FTP events) or mod_site_misc (SITE SYMLINK / UTIME / MKDIR / RMDIR) widens the attack surface; SITE'
          ' SYMLINK can break out of DefaultRoot.',
          'Do not load mod_exec / mod_site_misc unless required; restrict with <Limit SITE_*> DenyAll.', 'proftpd'),
    # ── Pure-FTPd ───────────────────────────────────────────────────────────
    _rule('PUR-001', 'anon', 'high', 'Pure-FTPd anonymous login enabled', 'CWE-284', 'T1078.001',
          'NoAnonymous is "no" or absent: if an "ftp" account exists, anyone can log in anonymously.',
          'echo yes > /etc/pure-ftpd/conf/NoAnonymous', 'pureftpd'),
    _rule('PUR-002', 'anon', 'critical', 'Pure-FTPd anonymous upload allowed', 'CWE-434', 'T1105',
          'AnonymousCantUpload is "no" (or absent — upload is allowed by default when the directory is writable)'
          ' while anonymous access is on.', 'echo yes > /etc/pure-ftpd/conf/AnonymousCantUpload', 'pureftpd'),
    _rule('PUR-003', 'anon', 'high', 'Pure-FTPd anonymous users can create directories', 'CWE-434', 'T1105',
          'AnonymousCanCreateDirs yes enables anonymous directory creation (warez trees).',
          'echo no > /etc/pure-ftpd/conf/AnonymousCanCreateDirs', 'pureftpd'),
    _rule('PUR-004', 'chroot', 'high', 'Pure-FTPd users not chrooted', 'CWE-552', 'T1083', 'ChrootEveryone is'
          ' "no"/absent: local users can browse the whole filesystem.',
          'echo yes > /etc/pure-ftpd/conf/ChrootEveryone', 'pureftpd'),
    _rule('PUR-005', 'tls', 'high', 'Pure-FTPd TLS disabled', 'CWE-319', 'T1040', 'TLS is 0 or absent: credentials'
          ' and data are cleartext.',
          'echo 2 > /etc/pure-ftpd/conf/TLS (or 3) with a certificate in'
          ' /etc/ssl/private/pure-ftpd.pem', 'pureftpd'),
    _rule('PUR-006', 'tls', 'medium', 'Pure-FTPd TLS optional', 'CWE-319', 'T1040', 'TLS 1 accepts both cleartext and'
          ' TLS sessions — clients can log in without encryption.',
          'Use TLS 2 (TLS required for control) or 3 (control + data).', 'pureftpd'),
    _rule('PUR-007', 'tls', 'low', 'Pure-FTPd data channel encryption not enforced', 'CWE-319', 'T1040',
          'TLS 2 enforces encryption of the control channel only; data may still be transferred in clear.',
          'Use TLS 3 where all clients support PROT P.', 'pureftpd'),
    _rule('PUR-008', 'tls', 'medium', 'Pure-FTPd weak TLSCipherSuite', 'CWE-326', 'T1557', 'TLSCipherSuite enables'
          ' weak or legacy suites / protocols.', 'TLSCipherSuite HIGH:!aNULL:!MD5:!RC4:!3DES:!SHA1', 'pureftpd'),
    _rule('PUR-009', 'auth', 'info', 'Pure-FTPd PAM and Unix authentication both enabled', '', 'T1078',
          'PAMAuthentication yes and UnixAuthentication yes create two parallel authentication paths; the PAM path'
          ' may bypass /etc/shadow based restrictions or vice versa.',
          'Enable exactly one system authentication backend (or PureDB only for virtual users).', 'pureftpd'),
    _rule('PUR-010', 'secrets', 'high', 'pureftpd.passwd / PureDB readable by all users', 'CWE-732', 'T1003.008',
          'The virtual-user database holds password hashes and is world-readable. (OFtpdX never reads or prints the'
          ' hashes — only the file mode is inspected.)',
          'chmod 0600 /etc/pure-ftpd/pureftpd.passwd /etc/pure-ftpd/pureftpd.pdb (root:root).', 'pureftpd'),
    _rule('PUR-011', 'perms', 'critical', 'pureftpd.passwd / PureDB writable by others', 'CWE-732', 'T1136',
          'Anyone who can write the virtual-user database can add an FTP account with any UID / home.',
          'chmod 0600 and chown root:root; rebuild with pure-pw mkdb.', 'pureftpd'),
    _rule('PUR-012', 'bounce', 'medium', 'Pure-FTPd FXP enabled', 'CWE-441', 'T1090', 'AllowUserFXP /'
          ' AllowAnonymousFXP yes permits site-to-site transfers to third-party hosts — FTP bounce.',
          'Set AllowUserFXP no and AllowAnonymousFXP no.', 'pureftpd'),
    _rule('PUR-013', 'dos', 'low', 'Pure-FTPd per-IP limit not set', 'CWE-770', 'T1499', 'MaxClientsPerIP is unset —'
          ' a single host can consume all MaxClientsNumber slots.',
          'echo 5 > /etc/pure-ftpd/conf/MaxClientsPerIP', 'pureftpd'),
    _rule('PUR-014', 'perms', 'medium', 'Pure-FTPd Umask creates world-writable files', 'CWE-276', 'T1222',
          'Umask does not mask "other write" for files or directories (e.g. 000:000).', 'Umask 133:022', 'pureftpd'),
    _rule('PUR-015', 'auth', 'medium', 'Pure-FTPd MinUID allows system accounts', 'CWE-269', 'T1078.003',
          'MinUID below 100 lets daemon and system accounts log in.',
          'echo 1000 > /etc/pure-ftpd/conf/MinUID', 'pureftpd'),
    _rule('PUR-016', 'logging', 'medium', 'Pure-FTPd syslog disabled', 'CWE-778', 'T1562', 'SyslogFacility none'
          ' disables the session log.',
          'SyslogFacility ftp and AltLog clf:/var/log/pure-ftpd/transfer.log', 'pureftpd'),
    _rule('PUR-017', 'dos', 'info', 'Pure-FTPd reverse DNS enabled', 'CWE-350', 'T1499', 'DontResolve no performs PTR'
          ' lookups for every client (slow, attacker-controlled names).',
          'echo yes > /etc/pure-ftpd/conf/DontResolve', 'pureftpd'),
    _rule('PUR-018', 'anon', 'low', 'Pure-FTPd AntiWarez disabled', 'CWE-434', 'T1105', 'AntiWarez no lets anonymous'
          ' users download files uploaded by other anonymous users immediately.', 'AntiWarez yes', 'pureftpd'),
    _rule('PUR-019', 'anon', 'medium', 'Pure-FTPd AnonymousOnly mode', 'CWE-284', 'T1078.001',
          'AnonymousOnly yes turns the server into a public anonymous FTP site.',
          'Disable unless a public mirror is intended (then also enforce AnonymousCantUpload).', 'pureftpd'),
    _rule('PUR-020', 'perms', 'low', 'Pure-FTPd allows writing dot-files', 'CWE-73', 'T1546.004',
          'ProhibitDotFilesWrite no lets users write .ssh/authorized_keys, .bashrc, .htaccess when the FTP root'
          ' overlaps their home.', 'ProhibitDotFilesWrite yes', 'pureftpd'),
    _rule('PUR-021', 'tls', 'low', 'Pure-FTPd BrokenClientsCompatibility enabled', 'CWE-693', 'T1557',
          'BrokenClientsCompatibility yes relaxes protocol checks (including some TLS / data channel checks) for'
          ' buggy clients.', 'BrokenClientsCompatibility no', 'pureftpd'),
    # ── shared ──────────────────────────────────────────────────────────────
    _rule('FTP-001', 'perms', 'high', 'TLS / host private key readable by all users', 'CWE-732', 'T1552.004',
          'A private key referenced by the FTP daemon (rsa_private_key_file, TLSRSACertificateKeyFile,'
          ' pure-ftpd.pem, SFTPHostKey) is world-readable — local users can impersonate the server and decrypt'
          ' recorded sessions without PFS.', 'chmod 0600 the key file, owner root.'),
    _rule('FTP-002', 'perms', 'high', 'FTP configuration writable by others', 'CWE-732', 'T1222',
          'A configuration file or directory read by the daemon is group/world-writable; a local user can enable'
          ' anonymous write, disable chroot or load modules on next restart.',
          'chown root:root and chmod 0644 (0600 when it contains secrets); directories 0755.'),
    _rule('FTP-003', 'auth', 'high', 'ftpusers does not deny root', 'CWE-269', 'T1078.003', '/etc/ftpusers (PAM'
          ' pam_listfile / ProFTPD UseFtpUsers) is missing or does not list root, so the super-user is not blocked'
          ' from FTP authentication by this control.',
          'Create /etc/ftpusers listing root, daemon, bin, sys, sync, games, man, lp, mail, news, uucp, nobody.'),
    _rule('FTP-004', 'platform', 'info', 'FTP served while SFTP is available', '', 'T1021', 'sshd already provides an'
          ' SFTP subsystem on this host. Plain / explicit FTPS has a larger attack surface (second port range,'
          ' cleartext fallbacks, bounce).',
          'Consider retiring FTP in favour of SFTP (chrooted with ChrootDirectory + internal-sftp).'),
    _rule('FTP-005', 'platform', 'info', 'FTP daemon version is end-of-life / outdated', 'CWE-1104', 'T1190',
          'The installed package (from the dpkg database) is older than the oldest maintained upstream release and'
          ' may lack security fixes.', 'Upgrade to a supported release.'),
    _rule('FTP-006', 'tls', 'low', 'Referenced certificate / key file missing', 'CWE-1188', '',
          'A TLS certificate or key path in the configuration does not exist; the daemon will fail to enable TLS'
          ' (some setups then fall back to cleartext or refuse to start).', 'Fix the path or deploy the file.'),
    _rule('FTP-080', 'tls', 'pass', 'TLS enforced for login and data', '', '', 'Encryption is mandatory for'
          ' authentication and data transfers.', '—'),
    _rule('FTP-081', 'chroot', 'pass', 'Users are jailed (chroot / DefaultRoot)', '', '', 'Authenticated users are'
          ' confined to their FTP root.', '—'),
    _rule('FTP-082', 'anon', 'pass', 'Anonymous access disabled', '', '', 'Anonymous logins are not accepted.', '—'),
    _rule('FTP-090', 'parser', 'info', 'Configuration summary', '', '', 'Parsed configuration overview.', '—'),
    _rule('FTP-091', 'parser', 'info', 'Internal check error', '', '', 'A check raised an unexpected exception.',
          'Report this to owlsec.org.'),
    _rule('FTP-092', 'parser', 'info', 'File could not be read', '', '', 'I/O error reading a configuration file.',
          'Check path and permissions.'),
    _rule('FTP-093', 'parser', 'info', 'Unknown or malformed directive', '', '', 'A line could not be parsed or names'
          ' an unknown option (possible typo — the setting is silently ignored or the daemon refuses to start).',
          'Fix the spelling / syntax.'),
    _rule('FTP-094', 'parser', 'info', 'Include target not found', '', '', 'An Include directive points to a path'
          ' that does not exist inside the audited tree.', 'Fix the Include path or deploy the file.'),
])

def finding(rule_id: str, detail: str = "", evidence: str = "", file: str = "",
            line: int = 0, severity: Optional[str] = None, title: Optional[str] = None
            ) -> Dict[str, Any]:
    r = RULES.get(rule_id, {"category": "parser", "severity": "info", "title": rule_id,
                            "cwe": "", "mitre": "", "remediation": "", "description": ""})
    sev = severity or r["severity"]
    if sev not in _SEV_PENALTY:
        sev = "info"
    return {
        "rule": rule_id, "category": r["category"], "severity": sev,
        "title": title or r["title"], "detail": detail or r["description"],
        "fix": r["remediation"], "cwe": r["cwe"], "mitre": r["mitre"],
        "evidence": evidence, "file": file, "line": int(line or 0),
    }
