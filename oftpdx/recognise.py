from __future__ import annotations

import re
from pathlib import Path
from typing import Any, List, Tuple

from .presence import path_is_file

# ═══════════════════════════════════════════════════════════════
# IS IT A CONFIGURATION OF THIS PRODUCT AT ALL?
# ═══════════════════════════════════════════════════════════════

# One setting that only such a configuration has is enough. A file without any
# is not graded: no finding in it would look like a hardened system.
_KNOWN = re.compile(r"""^\s*(?:anonymous_enable|local_enable|write_enable|anon_\w+|chroot_\w+|listen(?:_ipv6|_port|_address)?|pasv_\w+|ssl_\w+|xferlog_\w+|userlist_\w+|pam_service_name|connect_from_port_20|dirmessage_enable|secure_chroot_dir|local_(?:umask|root|max_rate)|max_(?:clients|per_ip)|force_\w+_ssl|guest_enable|ftpd_banner|rsa_\w+)\s*= | ^\s*(?:ServerName|ServerType|ServerIdent|DefaultServer|DefaultRoot|TLSEngine|TLSRequired|SFTPEngine|LoadModule|MaxInstances|AllowOverwrite|RequireValidShell|AuthUserFile|MaxLoginAttempts|UseFtpUsers|<Anonymous\s|<Limit\s|<Global>|<VirtualHost\s) | ^\s*(?:ChrootEveryone|NoAnonymous|AnonymousOnly|MaxClientsNumber|MaxClientsPerIP|PAMAuthentication|UnixAuthentication|PureDB|MinUID|AnonymousCantUpload|ProhibitDotFiles\w+|BrokenClientsCompatibility)\s+\S""", re.I | re.M | re.X)
_LIMIT = 2_000_000
# some files hold only a value; their name says what they are
_NAMES = re.compile(r"^(?:NoAnonymous|PAMAuthentication|UnixAuthentication|MinUID|PureDB|TLS|ChrootEveryone|AltLog|FSCharset|AnonymousOnly|AnonymousCantUpload|MaxClientsNumber|MaxClientsPerIP|Umask)$", re.I)


def why_unknown(path: Path) -> str:
    """Reason why a file or directory cannot be graded, "" if it can."""
    try:
        files = [path] if path_is_file(path) else sorted(p for p in path.rglob("*") if path_is_file(p))[:2000]
    except OSError as e:
        return e.strerror or str(e)
    if not files:
        return "empty directory" if path.is_dir() else "cannot be read"
    denied = ""
    for p in files:
        try:
            with open(p, "rb") as fh:
                text = fh.read(_LIMIT).decode("utf-8", "replace")
        except OSError as e:
            denied = e.strerror or str(e)
            continue
        if _KNOWN.search(text) or _NAMES.search(p.name):
            return ""
    return denied or "no vsftpd / ProFTPD / Pure-FTPd setting in it"


def known_only(paths: Any, skipped: List[Tuple[Path, str]], leave: Tuple[str, ...] = ()) -> Any:
    """The same list (or dict of lists) without unknown files; those go to `skipped`."""
    if isinstance(paths, dict):
        return {k: v if k in leave else known_only(v, skipped) for k, v in paths.items()}
    out = []
    for p in paths:
        reason = why_unknown(p)
        if reason:
            skipped.append((p, reason))
        else:
            out.append(p)
    return out
