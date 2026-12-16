from __future__ import annotations

from typing import Any, Dict, Optional, Tuple
import re

from .audit_helpers import _safe_run
from .config import CONFIG
from .parsers import Dir, Doc, fnd
from .path_helpers import is_group_writable, is_world_readable, is_world_writable, mode_str, no, to_int, umask_other_write_open, weak_cipher_tokens, yes
from .rule_catalogue import finding
from .shared_checks import F, check_anon_root, check_key_file, resolve_home

# ═══════════════════════════════════════════════════════════════
# Pure-FTPd
# ═══════════════════════════════════════════════════════════════


def pu(doc: Doc, key: str) -> Tuple[str, Optional[Dir]]:
    d = doc.get(key)
    return (d.value.strip("\"'") if d else ""), d

def check_pure_anon(doc: Doc) -> F:
    out: F = []
    v, d = pu(doc, "NoAnonymous")
    ao, aod = pu(doc, "AnonymousOnly")
    anon = not yes(v) or yes(ao)
    if not anon:
        out.append(fnd(doc, "FTP-082", d))
        return out
    has_ftp = "ftp" in doc.ctx.passwd() if doc.ctx.passwd() else True
    sev = None if d else ("medium" if has_ftp else "low")
    out.append(fnd(doc, "PUR-001", d, evidence=(d.show() if d else "NoAnonymous absent") +
                   ("" if has_ftp else "  (no 'ftp' account found)"), severity=sev))
    if yes(ao):
        out.append(fnd(doc, "PUR-019", aod))
    cu, cud = pu(doc, "AnonymousCantUpload")
    if not yes(cu):
        out.append(fnd(doc, "PUR-002", cud, evidence=cud.show() if cud else "AnonymousCantUpload absent"
                       " (uploads allowed by default)", severity=None if cud else "high"))
    cd, cdd = pu(doc, "AnonymousCanCreateDirs")
    if yes(cd):
        out.append(fnd(doc, "PUR-003", cdd))
    if has_ftp:
        out.extend(check_anon_root(doc, "VSF-006", "VSF-037", resolve_home(doc.ctx, "ftp"), None))
    return out

def check_pure_core(doc: Doc) -> F:
    out: F = []
    v, d = pu(doc, "ChrootEveryone")
    if not yes(v):
        tg = doc.get("TrustedGID")
        out.append(fnd(doc, "PUR-004", d, evidence=(d.show() if d else "ChrootEveryone absent") +
                       (" (TrustedGID " + tg.value + " only jails others)" if tg else ""),
                       severity=None if d else "medium"))
    else:
        out.append(fnd(doc, "FTP-081", d))
    t, td = pu(doc, "TLS")
    lvl = to_int(t, 0) if t else 0
    if lvl <= 0:
        out.append(fnd(doc, "PUR-005", td, evidence=td.show() if td else "TLS absent (0)"))
    elif lvl == 1:
        out.append(fnd(doc, "PUR-006", td))
    elif lvl == 2:
        out.append(fnd(doc, "PUR-007", td))
    else:
        out.append(fnd(doc, "FTP-080", td))
    c, cd = pu(doc, "TLSCipherSuite")
    if cd and lvl > 0:
        bad = weak_cipher_tokens(c)
        if bad:
            out.append(fnd(doc, "PUR-008", cd, evidence="TLSCipherSuite enables " + ", ".join(bad[:6])))
    if lvl > 0:
        cf_, cfd = pu(doc, "CertFile")
        out.extend(check_key_file(doc, cfd, cf_ or "/etc/ssl/private/pure-ftpd.pem", True))
    pam, pd = pu(doc, "PAMAuthentication")
    unix, ud = pu(doc, "UnixAuthentication")
    if yes(pam) and yes(unix):
        out.append(fnd(doc, "PUR-009", pd, evidence="PAMAuthentication yes + UnixAuthentication yes"))
    return out

def check_pure_files(doc: Doc) -> F:
    out: F = []
    if not CONFIG.get("check_perms", True):
        return out
    for key in ("passwd", "puredb"):
        p = doc.companions.get(key)
        if p is None:
            continue
        if is_world_writable(p) or is_group_writable(p):
            out.append(finding("PUR-011", evidence=doc.disp(p) + " mode " + mode_str(p), file=doc.disp(p)))
        elif is_world_readable(p):
            out.append(finding("PUR-010", evidence=doc.disp(p) + " mode " + mode_str(p), file=doc.disp(p)))
    return out

def check_pure_misc(doc: Doc) -> F:
    out: F = []
    for key in ("AllowUserFXP", "AllowAnonymousFXP"):
        v, d = pu(doc, key)
        if yes(v):
            out.append(fnd(doc, "PUR-012", d, severity="high" if key == "AllowAnonymousFXP" else None))
    if not doc.get("MaxClientsPerIP"):
        out.append(finding("PUR-013", evidence="MaxClientsPerIP absent", file=doc.display))
    u, ud = pu(doc, "Umask")
    if ud:
        parts = re.split(r"[:\s]+", u)
        if any(umask_other_write_open(x) for x in parts if x):
            out.append(fnd(doc, "PUR-014", ud))
    m, md = pu(doc, "MinUID")
    if md and 0 <= to_int(m) < 100:
        out.append(fnd(doc, "PUR-015", md))
    for key, bad, rid in (("SyslogFacility", "none", "PUR-016"), ("DontResolve", "no", "PUR-017"),
                          ("ProhibitDotFilesWrite", "no", "PUR-020"), ("BrokenClientsCompatibility", "yes", "PUR-021"),
                          ("AntiWarez", "no", "PUR-018")):
        v, d = pu(doc, key)
        if d and (v.lower() == bad or (bad == "no" and no(v)) or (bad == "yes" and yes(v))):
            out.append(fnd(doc, rid, d))
    return out

def pureftpd_summary(doc: Doc) -> Dict[str, Any]:
    g = lambda k: pu(doc, k)[0] or "-"  # noqa: E731
    return {"role": "Pure-FTPd", "options": len(doc.dirs), "NoAnonymous": g("NoAnonymous"),
            "ChrootEveryone": g("ChrootEveryone"), "TLS": g("TLS"), "PureDB": g("PureDB"),
            "PAM/Unix": g("PAMAuthentication") + "/" + g("UnixAuthentication")}

def audit_pureftpd(doc: Doc) -> F:
    out: F = []
    for fn in (check_pure_anon, check_pure_core, check_pure_files, check_pure_misc):
        _safe_run(out, lambda fn=fn: fn(doc), doc.display)
    return out
