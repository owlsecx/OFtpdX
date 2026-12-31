from __future__ import annotations

from .presence import path_entries, path_is_file
from typing import Any, Dict, Optional, Tuple
import re

from .audit_helpers import _safe_run
from .config import CONFIG
from .knowledge_base import _SENSITIVE_DIRS, _SYSTEM_ACCOUNTS, _VS_DEFAULTS
from .parsers import Dir, Doc, fnd
from .path_helpers import _clip, is_group_writable, is_world_writable, mode_str, no, read_list_file, to_int, umask_other_write_open, weak_cipher_tokens, yes
from .rule_catalogue import finding
from .shared_checks import F, check_anon_root, check_ftpusers, check_key_file, resolve_home

# ═══════════════════════════════════════════════════════════════
# vsftpd
# ═══════════════════════════════════════════════════════════════


def vs(doc: Doc, key: str) -> Tuple[str, Optional[Dir]]:
    d = doc.get(key)
    return (d.value if d else _VS_DEFAULTS.get(key, "")), d

def vy(doc: Doc, key: str) -> Tuple[bool, Optional[Dir]]:
    v, d = vs(doc, key)
    return yes(v), d

def vev(key: str, d: Optional[Dir]) -> str:
    if d:
        return d.name + "=" + d.value
    return key + " absent (default " + _VS_DEFAULTS.get(key, "?") + ")"

def vs_anon_root(doc: Doc) -> Tuple[Optional[str], Optional[Dir]]:
    v, d = vs(doc, "anon_root")
    if d and v:
        return v, d
    return resolve_home(doc.ctx, vs(doc, "ftp_username")[0] or "ftp"), None

def check_vsftpd_anon(doc: Doc) -> F:
    out: F = []
    on, d = vy(doc, "anonymous_enable")
    if not on:
        out.append(fnd(doc, "FTP-082", d, evidence=vev("anonymous_enable", d)))
        return out
    out.append(fnd(doc, "VSF-001", d, evidence=vev("anonymous_enable", d), severity=None if d else "medium"))
    we, _wd = vy(doc, "write_enable")
    for key, rid in (("anon_upload_enable", "VSF-002"), ("anon_mkdir_write_enable", "VSF-003"),
                     ("anon_other_write_enable", "VSF-004")):
        y, dd = vy(doc, key)
        if y:
            out.append(fnd(doc, rid, dd, evidence=vev(key, dd) + ("" if we else "  (dormant: write_enable=NO)"),
                           severity=None if we else "low"))
    y, dd = vs(doc, "anon_world_readable_only")
    if no(y):
        out.append(fnd(doc, "VSF-005", dd, evidence=vev("anon_world_readable_only", dd)))
    out.extend(vs_flags(doc, (("no_anon_password", "VSF-007"),)))
    up = vy(doc, "anon_upload_enable")[0] and we
    um, dd = vs(doc, "anon_umask")
    if up and umask_other_write_open(um):
        out.append(fnd(doc, "VSF-008", dd, evidence=vev("anon_umask", dd)))
    if up and vy(doc, "chown_uploads")[0]:
        cu, dd = vs(doc, "chown_username")
        pw = doc.ctx.passwd()
        if cu in ("root", "0") or cu in _SYSTEM_ACCOUNTS or (cu in pw and pw[cu][0] < 100):
            out.append(fnd(doc, "VSF-035", dd, evidence="chown_uploads=YES chown_username=" + cu))
    hi, dd = vs(doc, "hide_ids")
    if not yes(hi):
        out.append(fnd(doc, "VSF-038", dd, evidence=vev("hide_ids", dd)))
    root, rd = vs_anon_root(doc)
    out.extend(check_anon_root(doc, "VSF-006", "VSF-037", root, rd))
    return out

def check_vsftpd_chroot(doc: Doc) -> F:
    out: F = []
    local, ld = vy(doc, "local_enable")
    we = vy(doc, "write_enable")[0]
    if local:
        ch, d = vy(doc, "chroot_local_user")
        lst, ldd = vy(doc, "chroot_list_enable")
        if not ch:
            if lst:
                out.append(fnd(doc, "VSF-011", ldd, evidence="chroot_local_user=NO + chroot_list_enable=YES"
                                                             " — only listed users are jailed"))
            else:
                out.append(fnd(doc, "VSF-009", d, evidence=vev("chroot_local_user", d)))
        else:
            if lst:
                out.append(fnd(doc, "VSF-011", ldd, evidence="chroot_list_enable=YES — listed users escape the"
                                                             " jail", severity="low"))
            else:
                out.append(fnd(doc, "FTP-081", d, evidence="chroot_local_user=YES"))
        awc, ad = vy(doc, "allow_writeable_chroot")
        if awc:
            out.append(fnd(doc, "VSF-010", ad, severity="medium" if (ch and we) else "info"))
        um, ud = vs(doc, "local_umask")
        if we and umask_other_write_open(um):
            out.append(fnd(doc, "VSF-026", ud, evidence=vev("local_umask", ud)))
    g, gd = vy(doc, "guest_enable")
    if g:
        gu = vs(doc, "guest_username")[0]
        pw = doc.ctx.passwd()
        if gu in ("root", "0") or gu in _SYSTEM_ACCOUNTS - {"nobody"} or (gu in pw and pw[gu][0] < 100 and
                                                                        gu not in ("ftp", "nobody")):
            out.append(fnd(doc, "VSF-036", gd, evidence="guest_enable=YES guest_username=" + gu))
    out.extend(check_vsftpd_user_cfgs(doc))
    return out

_VS_WEAKENING = {"write_enable": "YES", "anon_upload_enable": "YES", "anon_mkdir_write_enable": "YES",
                 "anon_other_write_enable": "YES", "chmod_enable": "YES", "ls_recurse_enable": "YES",
                 "dirlist_enable": None}

def check_vsftpd_user_cfgs(doc: Doc) -> F:
    out: F = []
    rp = doc.companions.get("user_config_dir")
    if rp is not None and CONFIG.get("check_perms", True):
        bad = [rp] if (is_world_writable(rp) or is_group_writable(rp)) else []
        try:
            bad += [f for f in path_entries(rp) if path_is_file(f) and (is_world_writable(f) or is_group_writable(f))]
        except OSError:
            pass
        for b in bad[:10]:
            out.append(finding("VSF-031", evidence=doc.disp(b) + " mode " + mode_str(b), file=doc.disp(b)))
    for user, dirs in doc.user_cfgs.items():
        for d in dirs:
            if d.key == "local_root":
                v = "/" + d.value.strip().strip("/")
                if v.rstrip("/") in [s.rstrip("/") for s in _SENSITIVE_DIRS] + [""]:
                    out.append(fnd(doc, "VSF-030", d, evidence="user " + user + ": local_root=" + d.value))
            elif d.key in _VS_WEAKENING and _VS_WEAKENING[d.key] and yes(d.value):
                gv = vs(doc, d.key)[0]
                if not yes(gv):
                    out.append(fnd(doc, "VSF-030", d, severity="low",
                                   evidence="user " + user + ": " + d.name + "=" + d.value + " (global " + gv + ")"))
    return out

def check_vsftpd_tls(doc: Doc) -> F:
    out: F = []
    local = vy(doc, "local_enable")[0]
    ssl, sd = vy(doc, "ssl_enable")
    if not ssl:
        out.append(fnd(doc, "VSF-012", sd, evidence=vev("ssl_enable", sd), severity=None if local else "low"))
        return out
    fl, fd = vy(doc, "force_local_logins_ssl")
    fdd, fdx = vy(doc, "force_local_data_ssl")
    if local and not fl:
        out.append(fnd(doc, "VSF-013", fd))
    if local and not fdd:
        out.append(fnd(doc, "VSF-014", fdx))
    if local and fl and fdd:
        out.append(fnd(doc, "FTP-080", sd, evidence="ssl_enable=YES, force_local_logins_ssl & force_local_data_ssl"))
    out.extend(vs_flags(doc, (("ssl_sslv2", "VSF-015"), ("ssl_sslv3", "VSF-015"))))
    for key in ("ssl_tlsv1", "ssl_tlsv1_1"):
        y, d = vy(doc, key)
        if y and (d or key == "ssl_tlsv1"):
            out.append(fnd(doc, "VSF-016", d, evidence=vev(key, d)))
    c, cd = vs(doc, "ssl_ciphers")
    if cd:
        bad = weak_cipher_tokens(c)
        if bad:
            out.append(fnd(doc, "VSF-017", cd, evidence="ssl_ciphers enables " + ", ".join(bad[:6])))
    else:
        out.append(fnd(doc, "VSF-017", None, severity="low",
                       evidence="ssl_ciphers absent (≤ 3.0.2 default DES-CBC3-SHA)"))
    out.extend(vs_flags(doc, (("require_ssl_reuse", "VSF-018"),), want_yes=False))
    out.extend(vs_flags(doc, (("debug_ssl", "VSF-034"),)))
    cert, cdd = vs(doc, "rsa_cert_file")
    key, kd = vs(doc, "rsa_private_key_file")
    if cert:
        out.extend(check_key_file(doc, cdd, cert, is_key=not key))
    if key:
        out.extend(check_key_file(doc, kd, key, True))
    dk, dkd = vs(doc, "dsa_private_key_file")
    if dk:
        out.extend(check_key_file(doc, dkd, dk, True))
    return out

def vs_flags(doc: Doc, table: Tuple[Tuple[str, str], ...], want_yes: bool = True) -> F:
    """Emit rid for every key whose effective value is YES (or NO when want_yes is False)."""
    out: F = []
    for key, rid in table:
        v, d = vs(doc, key)
        if (yes(v) if want_yes else no(v)):
            out.append(fnd(doc, rid, d, evidence=vev(key, d)))
    return out

def check_vsftpd_bounce(doc: Doc) -> F:
    return vs_flags(doc, (("pasv_promiscuous", "VSF-019"), ("port_promiscuous", "VSF-020")))

def check_vsftpd_accounts(doc: Doc) -> F:
    out: F = []
    if vy(doc, "local_enable")[0]:
        out.extend(check_ftpusers(doc, "medium", "high"))
    en, ed = vy(doc, "userlist_enable")
    deny, dd = vs(doc, "userlist_deny")
    ulf_d = doc.get("userlist_file")
    p = doc.companions.get("user_list")
    if not en:
        if dd or ulf_d:
            out.append(fnd(doc, "VSF-021", dd or ulf_d, severity="info",
                           evidence=(dd or ulf_d).show("=") + " ignored — userlist_enable=NO"))
    else:
        if p is None:
            out.append(fnd(doc, "VSF-021", ulf_d or ed, evidence="userlist_enable=YES but user_list file not found"))
        else:
            names = read_list_file(p)
            if no(deny):
                priv = sorted(set(names) & _SYSTEM_ACCOUNTS)
                if priv:
                    out.append(finding("VSF-022", evidence="allow-list " + doc.disp(p) + " contains " +
                                       ", ".join(priv[:5]), file=doc.disp(p)))
            elif "root" not in names:
                out.append(finding("VSF-022", evidence="deny-list " + doc.disp(p) + " lacks root",
                                   file=doc.disp(p), severity="low"))
    mlf, md = vs(doc, "max_login_fails")
    thr = int(CONFIG.get("max_login_attempts", 3))
    if md and to_int(mlf) > thr:
        out.append(fnd(doc, "VSF-027", md, evidence="max_login_fails=" + mlf + " (> " + str(thr) + ")"))
    return out

def check_vsftpd_dos(doc: Doc) -> F:
    out: F = []
    out.extend(vs_flags(doc, (("ls_recurse_enable", "VSF-023"),)))
    standalone = vy(doc, "listen")[0] or vy(doc, "listen_ipv6")[0]
    if standalone:
        mpi, md = vs(doc, "max_per_ip")
        mc, mcd = vs(doc, "max_clients")
        if to_int(mpi, 0) <= 0 or to_int(mc, 0) <= 0:
            out.append(fnd(doc, "VSF-028", md or mcd, evidence="max_per_ip=" + (mpi or "0") +
                           ", max_clients=" + (mc or "0")))
    mx = int(CONFIG.get("max_idle_seconds", 1800))
    for key in ("idle_session_timeout", "data_connection_timeout"):
        v, d = vs(doc, key)
        if d and to_int(v) > mx:
            out.append(fnd(doc, "VSF-029", d, evidence=key + "=" + v + " (> " + str(mx) + "s)"))
    if vy(doc, "listen")[0] and vy(doc, "listen_ipv6")[0]:
        out.append(fnd(doc, "VSF-033", doc.get("listen_ipv6"), evidence="listen=YES and listen_ipv6=YES"))
    return out

_VERSION_RE = re.compile(r"(\b\d+\.\d+(\.\d+)?[a-z]?\b|vsftpd|proftpd|pure-?ftpd|version|debian|ubuntu|centos)",
                         re.I)

def check_vsftpd_misc(doc: Doc) -> F:
    out: F = []
    x, d = vy(doc, "xferlog_enable")
    if not x:
        out.append(fnd(doc, "VSF-024", d, evidence=vev("xferlog_enable", d)))
    b = doc.get("ftpd_banner")
    bf = doc.get("banner_file")
    if b and _VERSION_RE.search(b.value):
        out.append(fnd(doc, "VSF-025", b, evidence="ftpd_banner=" + _clip(b.value, 60)))
    elif not b and not bf:
        out.append(fnd(doc, "VSF-025", None, evidence="no ftpd_banner — default greeting \"(vsFTPd x.y.z)\""))
    out.extend(vs_flags(doc, (("seccomp_sandbox", "VSF-032"),), want_yes=False))
    return out

def vsftpd_summary(doc: Doc) -> Dict[str, Any]:
    g = lambda k: vs(doc, k)[0]  # noqa: E731
    return {"role": "vsftpd", "anonymous": g("anonymous_enable"), "local": g("local_enable"),
            "write": g("write_enable"), "chroot": g("chroot_local_user"), "ssl": g("ssl_enable"),
            "force_ssl": g("force_local_logins_ssl") + "/" + g("force_local_data_ssl"),
            "xferlog": g("xferlog_enable"), "user_cfgs": len(doc.user_cfgs)}

def audit_vsftpd(doc: Doc) -> F:
    out: F = []
    for fn in (check_vsftpd_anon, check_vsftpd_chroot, check_vsftpd_tls, check_vsftpd_bounce,
               check_vsftpd_accounts, check_vsftpd_dos, check_vsftpd_misc):
        _safe_run(out, lambda fn=fn: fn(doc), doc.display)
    return out
