from __future__ import annotations

from typing import Dict, Set, Tuple
import re

# ═══════════════════════════════════════════════════════════════
# KNOWLEDGE BASE
# ═══════════════════════════════════════════════════════════════


VSFTPD_KEYS: Set[str] = set("""
accept_timeout allow_anon_ssl allow_writeable_chroot anon_mkdir_write_enable anon_max_rate anon_other_write_enable
anon_root anon_umask anon_upload_enable anon_world_readable_only anonymous_enable ascii_download_enable
ascii_upload_enable async_abor_enable background banned_email_file banner_file ca_certs_file check_shell
chmod_enable chown_upload_mode chown_uploads chown_username chroot_list_enable chroot_list_file chroot_local_user
cmds_allowed cmds_denied connect_from_port_20 connect_timeout data_connection_timeout debug_ssl delay_failed_login
delay_successful_login delete_failed_uploads deny_email_enable deny_file dirlist_enable dirmessage_enable
download_enable dsa_cert_file dsa_private_key_file dual_log_enable email_password_file file_open_mode
force_anon_data_ssl force_anon_logins_ssl force_dot_files force_local_data_ssl force_local_logins_ssl ftp_data_port
ftp_enable ftp_username ftpd_banner guest_enable guest_username hide_file hide_ids http_enable idle_session_timeout
implicit_ssl isolate isolate_network listen listen_address listen_address6 listen_ipv6 listen_port local_enable
local_max_rate local_root local_umask lock_upload_files log_ftp_protocol ls_recurse_enable max_clients
max_login_fails max_per_ip message_file mdtm_write no_anon_password no_log_lock nopriv_user one_process_model
pam_service_name pasv_addr_resolve pasv_address pasv_enable pasv_max_port pasv_min_port pasv_promiscuous port_enable
port_promiscuous reverse_lookup_enable rsa_cert_file rsa_private_key_file run_as_launching_user secure_chroot_dir
secure_email_list_enable seccomp_sandbox session_support setproctitle_enable ssl_ciphers ssl_enable ssl_request_cert
ssl_sslv2 ssl_sslv3 ssl_tlsv1 ssl_tlsv1_1 ssl_tlsv1_2 ssl_tlsv1_3 strict_ssl_read_eof strict_ssl_write_shutdown
syslog_enable tcp_wrappers text_userdb_names tilde_user_enable trans_chunk_size use_localtime use_sendfile
user_config_dir user_sub_token userlist_deny userlist_enable userlist_file utf8_filesystem validate_cert
virtual_use_local_privs vsftpd_log_file write_enable xferlog_enable xferlog_file xferlog_std_format
allow_root_squashed_chroot ssl_ecdh_curve
""".split())

_VS_DEFAULTS: Dict[str, str] = {
    "anonymous_enable": "YES", "local_enable": "NO", "write_enable": "NO", "anon_upload_enable": "NO",
    "anon_mkdir_write_enable": "NO", "anon_other_write_enable": "NO", "anon_world_readable_only": "YES",
    "chroot_local_user": "NO", "chroot_list_enable": "NO", "allow_writeable_chroot": "NO", "ssl_enable": "NO",
    "force_local_logins_ssl": "YES", "force_local_data_ssl": "YES", "ssl_sslv2": "NO", "ssl_sslv3": "NO",
    "ssl_tlsv1": "YES", "require_ssl_reuse": "YES", "pasv_promiscuous": "NO", "port_promiscuous": "NO",
    "userlist_enable": "NO", "userlist_deny": "YES", "ls_recurse_enable": "NO", "xferlog_enable": "NO",
    "seccomp_sandbox": "YES", "anon_umask": "077", "local_umask": "077", "max_per_ip": "0", "max_clients": "0",
    "no_anon_password": "NO", "max_login_fails": "3", "idle_session_timeout": "300",
    "data_connection_timeout": "300", "listen": "NO", "listen_ipv6": "NO", "debug_ssl": "NO",
    "chown_uploads": "NO", "chown_username": "root", "guest_enable": "NO", "guest_username": "ftp",
    "hide_ids": "NO", "ftp_username": "ftp", "userlist_file": "/etc/vsftpd.user_list",
    "chroot_list_file": "/etc/vsftpd.chroot_list",
}

PROFTPD_KEYS: Set[str] = set(k.lower() for k in """
AccessDenyMsg AccessGrantMsg AllowAll AllowFilter AllowForeignAddress AllowGroup AllowOverride AllowOverwrite
AllowRetrieveRestart AllowStoreRestart AllowUser Allow AnonRequirePassword AnonymousGroup AuthAliasOnly
AuthGroupFile AuthOrder AuthPAM AuthPAMConfig AuthUserFile Bind CDPath Class Classes CommandBufferSize CopyEngine
CopyLog CreateHome DebugLevel DefaultAddress DefaultChdir DefaultRoot DefaultServer DefaultTransferMode DeferWelcome
DelayEngine DelayTable Deny DenyAll DenyFilter DenyGroup DenyUser DirFakeGroup DirFakeMode DirFakeUser DisplayChdir
DisplayConnect DisplayLogin DisplayQuit ExtendedLog FSCachePolicy Group GroupOwner HiddenStores HideFiles
HideNoAccess HideUser IdentLookups Include LDAPBindDN LDAPServer LDAPUsers LDAPAuthBinds ListOptions LoadModule
LogFormat MasqueradeAddress MaxClients MaxClientsPerHost MaxClientsPerUser MaxConnectionsPerHost MaxHostsPerUser
MaxInstances MaxLoginAttempts MaxRetrieveFileSize MaxStoreFileSize ModulePath MultilineRFC2228 PassivePorts
PathAllowFilter PathDenyFilter PidFile Port RequireValidShell RootLogin RootRevoke ScoreboardFile ServerAdmin
ServerIdent ServerName ServerType SFTPAuthMethods SFTPCiphers SFTPDigests SFTPEngine SFTPHostKey SFTPKeyExchanges
SFTPLog SFTPOptions SFTPAuthorizedUserKeys SFTPCompression SQLAuthenticate SQLAuthTypes SQLBackend SQLConnectInfo
SQLEngine SQLGroupInfo SQLLogFile SQLUserInfo SQLNamedQuery SQLLog SQLPasswordEngine ShowSymlinks SocketBindTight
SyslogFacility SyslogLevel SystemLog TimeoutIdle TimeoutLogin TimeoutNoTransfer TimeoutStalled TimeoutSession
TLSCACertificateFile TLSCertificateChainFile TLSCipherSuite TLSDHParamFile TLSECCertificateFile
TLSECCertificateKeyFile TLSEngine TLSLog TLSOptions TLSProtocol TLSRenegotiate TLSRequired TLSRSACertificateFile
TLSRSACertificateKeyFile TLSCertificateFile TLSCertificateKeyFile TLSVerifyClient TLSVerifyServer
TLSServerCipherPreference TLSSessionCache TransferLog TransferRate Umask UseFtpUsers UseIPv6 UseLastlog User
UserAlias UserOwner UseReverseDNS UseSendfile WtmpLog Order RLimitCPU RLimitMemory RLimitOpenFiles BanEngine BanLog
BanTable BanOnEvent ControlsEngine ControlsACLs ControlsMaxClients ControlsLog ControlsInterval ControlsSocket
AdminControlsEngine QuotaEngine QuotaShowQuotas RatioEngine DynMasqRefresh WrapAllowMsg WrapDenyMsg WrapEngine
WrapServiceName MaxCommandRate Trace TraceLog SetEnv UnsetEnv CapabilitiesEngine CapabilitiesSet DisplayFileTransfer
DisplayReadme LangEngine LangDefault UseUTF8 TimesGMT AllowChmod DirFakeGroup ExecEngine ExecLog ExecOnConnect
ExecOnCommand ExecTimeout
""".split())

PUREFTPD_KEYS: Set[str] = set(k.lower() for k in """
AllowAnonymousFXP AllowDotFiles AllowUserFXP AltLog AnonymousBandwidth AnonymousCanCreateDirs AnonymousCantUpload
AnonymousOnly AnonymousRatio AntiWarez AutoRename BrokenClientsCompatibility Bind CallUploadScript CertFile
CertFileAndKey ChrootEveryone ClientCharset CreateHomeDir CustomerProof Daemonize DisplayDotFiles DontResolve
ExtAuth FileSystemCharset FortunesFile ForcePassiveIP IPV4Only IPV6Only KeepAllFiles LDAPConfigFile LimitRecursion
LogPID MaxClientsNumber MaxClientsPerIP MaxDiskUsage MaxIdleTime MaxLoad MinUID MySQLConfigFile NATmode NoAnonymous
NoChmod NoRename NoTruncate PAMAuthentication PassivePortRange PerUserLimits PIDFile PGSQLConfigFile
ProhibitDotFilesRead ProhibitDotFilesWrite PureDB Quota SyslogFacility TLS TLSCipherSuite TrustedGID TrustedIP Umask
UnixAuthentication UserBandwidth UserRatio VerboseLog AllowUnencrypted
""".split())

_WEAK_CIPHER_TOKENS = re.compile(
    r"^(NULL|eNULL|aNULL|EXPORT\d*|EXP|EXP-.*|RC4.*|.*-RC4-.*|DES-CBC-.*|DES|3DES|DES-CBC3-.*|.*3DES.*|MD5|"
    r".*-MD5|ADH.*|AECDH.*|LOW|SSLv2|SSLv3|PSK|SEED|IDEA.*|RC2.*|ALL|COMPLEMENTOFALL)$", re.I)

_SSH_WEAK_CIPHERS = re.compile(r"(cbc|3des|blowfish|cast128|arcfour|rc4|^none$)", re.I)
_SSH_WEAK_MACS = re.compile(r"(md5|-96|umac-64@|^none$|ripemd)", re.I)
_SSH_WEAK_KEX = re.compile(r"(group1-sha1|group14-sha1|group-exchange-sha1|gss-.*sha1|rsa1024)", re.I)

_SYSTEM_ACCOUNTS: Set[str] = {"root", "daemon", "bin", "sys", "sync", "games", "man", "lp", "mail", "news",
                              "uucp", "proxy", "www-data", "backup", "list", "irc", "nobody", "operator",
                              "adm", "shutdown", "halt", "postgres", "mysql"}

_SENSITIVE_DIRS: Tuple[str, ...] = ("/", "/etc", "/root", "/home", "/var", "/usr", "/boot", "/proc", "/sys",
                                    "/dev", "/bin", "/sbin", "/lib", "/opt", "/var/www")

# Oldest maintained upstream release per product (package versions below are flagged).
_EOL_MIN: Dict[str, Tuple[Tuple[int, ...], str]] = {
    "vsftpd":   ((3, 0, 3), "vsftpd < 3.0.3 (no TLS 1.2-only option, DES-CBC3-SHA default)"),
    "proftpd":  ((1, 3, 8), "ProFTPD < 1.3.8 (1.3.5/1.3.6/1.3.7 branches are end-of-life)"),
    "pureftpd": ((1, 0, 49), "Pure-FTPd < 1.0.49"),
}
_PKG_NAMES: Dict[str, Tuple[str, ...]] = {
    "vsftpd":   ("vsftpd",),
    "proftpd":  ("proftpd-core", "proftpd-basic", "proftpd"),
    "pureftpd": ("pure-ftpd", "pure-ftpd-common", "pure-ftpd-mysql", "pure-ftpd-postgresql", "pure-ftpd-ldap"),
}

_MAX_BYTES = 2 * 1024 * 1024
