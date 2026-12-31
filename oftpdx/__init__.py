# OFtpdX — FTP Server Configuration Hardening Auditor
# Audits vsftpd, ProFTPD (incl. mod_sftp) and Pure-FTPd configurations
# off disk and read-only. Parsers build a directive model, then checks
# cover anonymous access, chroot / jail escape, FTPS / TLS enforcement,
# the FTP bounce attack, ProFTPD mod_copy (CVE-2015-3306), exposed
# secrets, and file permissions. Findings map to CWE and MITRE ATT&CK
# with a score, an A–F grade, discovery of installed servers, hardened
# templates and TXT / MD / JSON / CSV / SARIF export. Standard library
# only.

__version__ = "2.0.0"
__author__  = "khaled.s.haddad"
__website__ = "owlsec.org"
__license__ = "GPL-3.0"
