from __future__ import annotations

from .presence import path_is_file
from typing import Any, Dict, List, Optional, Set, Tuple

from .audit_helpers import _safe_run
from .config import CONFIG
from .knowledge_base import _SENSITIVE_DIRS, _SSH_WEAK_CIPHERS, _SSH_WEAK_KEX, _SSH_WEAK_MACS
from .parsers import Dir, Doc, fnd
from .path_helpers import _args, _clip, is_world_readable, mask_secret, mode_str, no, to_int, umask_other_write_open, ver_tuple, weak_cipher_tokens, yes
from .rule_catalogue import finding
from .shared_checks import F, check_anon_root, check_ftpusers, check_key_file, installed_version, resolve_home
from .vsftpd_checks import _VERSION_RE

# ═══════════════════════════════════════════════════════════════
# ProFTPD
# ═══════════════════════════════════════════════════════════════


def pf_blocks(doc: Doc, kind: str) -> List[Dict[str, Any]]:
    return [b for b in doc.blocks if b["kind"] == kind]

def pf_in(doc: Doc, bid: int) -> List[Dir]:
    return [d for d in doc.dirs if d.in_block(bid)]

def pf_modules(doc: Doc) -> List[Tuple[str, Dir]]:
    return [(d.first().lower(), d) for d in doc.all("LoadModule")]

def pf_resolve_anon(doc: Doc, arg: str) -> Optional[str]:
    a = (_args(arg) or [""])[0]
    if a.startswith("~"):
        user = a[1:].split("/", 1)[0] or "ftp"
        home = resolve_home(doc.ctx, user)
        rest = a[1:].split("/", 1)[1] if "/" in a[1:] else ""
        return (home.rstrip("/") + "/" + rest).rstrip("/") if home else None
    return a or None

def _limit_cmds(b: Dict[str, Any]) -> Set[str]:
    return {x.upper() for x in _args(b["arg"])}

_WRITE_CMDS = {"WRITE", "STOR", "STOU", "APPE", "MKD", "XMKD", "ALL", "DELE", "RNFR", "RNTO"}

def check_proftpd_anon(doc: Doc) -> F:
    out: F = []
    anons = pf_blocks(doc, "anonymous")
    if not anons:
        out.append(finding("FTP-082", evidence="no <Anonymous> block", file=doc.display))
        return out
    for a in anons:
        aid = a["bid"]
        out.append(finding("PRO-001", evidence="<Anonymous " + _clip(a["arg"], 40) + ">", file=a["file"],
                           line=a["line"]))
        inner = pf_in(doc, aid)
        limits = [b for b in doc.blocks if b["kind"] == "limit" and aid in b["parents"]]
        denied = False
        for lb in limits:
            cmds = _limit_cmds(lb)
            body = [d for d in doc.dirs if d.scope and d.scope[-1][2] == lb["bid"]]
            keys = {d.key for d in body}
            if cmds & {"WRITE", "STOR", "ALL"} and "denyall" in keys and "allowall" not in keys:
                # inside <Directory *> the limit covers everything, in another directory only a part
                if not [b for b in doc.blocks if b["kind"] == "directory" and b["bid"] in lb["parents"]
                        and aid in b["parents"] and b["arg"].strip("\"' ") not in ("*", "/*", "/", "~", "~/*")]:
                    denied = True
            if cmds & _WRITE_CMDS and "allowall" in keys:
                out.append(finding("PRO-003", evidence="<Limit " + lb["arg"] + "> AllowAll", file=lb["file"],
                                   line=lb["line"]))
        if not denied:
            out.append(finding("PRO-002", evidence="<Anonymous " + _clip(a["arg"], 40) +
                               "> has no <Limit WRITE> DenyAll", file=a["file"], line=a["line"]))
        for d in inner:
            if d.key == "allowstorerestart" and yes(d.first()):
                out.append(fnd(doc, "PRO-004", d))
            if d.key == "allowoverwrite" and yes(d.first()):
                out.append(fnd(doc, "PRO-006", d))
        path = pf_resolve_anon(doc, a["arg"])
        root_ff = check_anon_root(doc, "PRO-005", None, path, None)
        for f in root_ff:
            f["file"], f["line"] = a["file"], a["line"]
        out.extend(root_ff)
    return out

def check_proftpd_chroot(doc: Doc) -> F:
    out: F = []
    drs = doc.all("DefaultRoot", server_only=True)
    if not drs:
        out.append(finding("PRO-007", evidence="DefaultRoot absent", file=doc.display))
        return out
    good = False
    for d in drs:
        a = d.first()
        if a.startswith("~"):
            good = True
            if len(d.args()) > 1:
                out.append(fnd(doc, "PRO-008", d, severity="low",
                               evidence=d.show() + " — group expression exempts some users"))
        elif ("/" + a.strip("/")) in _SENSITIVE_DIRS or a in ("/", ""):
            out.append(fnd(doc, "PRO-008", d))
        else:
            good = True
    if good:
        out.append(fnd(doc, "FTP-081", drs[0]))
    return out

def check_proftpd_tls(doc: Doc) -> F:
    out: F = []
    engines = doc.all("TLSEngine")
    on = [d for d in engines if yes(d.first())]
    if not on:
        off = engines[0] if engines else None
        out.append(fnd(doc, "PRO-009", off, evidence=off.show() if off else "TLSEngine never enabled"))
        return out
    req = doc.get("TLSRequired", server_only=False)
    rv = req.first().lower() if req else ""
    if not req or no(rv):
        out.append(fnd(doc, "PRO-010", req or on[0], evidence=req.show() if req else "TLSRequired absent"))
    elif rv in ("ctrl", "auth", "data", "!data", "auth+!data", "ctrl+!data"):
        out.append(fnd(doc, "PRO-011", req))
    else:
        out.append(fnd(doc, "FTP-080", req))
    for d in doc.all("TLSProtocol"):
        toks = [t.lower() for t in d.args()]
        if "sslv3" in toks and "-sslv3" not in toks:
            out.append(fnd(doc, "PRO-012", d))
        legacy = [t for t in toks if t in ("tlsv1", "tlsv1.1", "tlsv1.0")]
        broad = [t for t in toks if t in ("sslv23", "all")]
        if legacy or (broad and not {"-tlsv1", "-tlsv1.1"} <= set(toks)):
            out.append(fnd(doc, "PRO-013", d))
    for d in doc.all("TLSCipherSuite"):
        bad = weak_cipher_tokens(d.value.strip("\"'"))
        if bad:
            out.append(fnd(doc, "PRO-014", d, evidence="TLSCipherSuite enables " + ", ".join(bad[:6])))
    for d in doc.all("TLSOptions"):
        if "nosessionreuserequired" in d.value.lower():
            out.append(fnd(doc, "PRO-015", d))
    for key in ("TLSRSACertificateKeyFile", "TLSECCertificateKeyFile", "TLSCertificateKeyFile"):
        for d in doc.all(key):
            out.extend(check_key_file(doc, d, d.first(), True))
    for key in ("TLSRSACertificateFile", "TLSECCertificateFile", "TLSCertificateFile"):
        for d in doc.all(key):
            out.extend(check_key_file(doc, d, d.first(), False))
    return out

def check_proftpd_modules(doc: Doc) -> F:
    out: F = []
    mods = pf_modules(doc)
    copy_off = any(no(d.first()) for d in doc.all("CopyEngine"))
    ver = installed_version(doc.ctx, "proftpd")
    for name, d in mods:
        if name == "mod_copy.c" and not copy_off:
            sev = None
            ev = d.show()
            if ver and ver_tuple(ver[1]) and ver_tuple(ver[1]) < (1, 3, 6):
                sev = "critical"
                ev += "  [" + ver[0] + " " + ver[1] + " — CVE-2015-3306 / CVE-2019-12815]"
            out.append(fnd(doc, "PRO-016", d, evidence=ev, severity=sev))
        elif name in ("mod_exec.c", "mod_site_misc.c"):
            out.append(fnd(doc, "PRO-040", d))
    if not any(d.key == "denyall" for b in doc.blocks if b["kind"] == "limit" and
               {"SITE_CHMOD", "SITE", "ALL"} & _limit_cmds(b) for d in pf_in(doc, b["bid"])):
        if not any(no(d.first()) for d in doc.all("AllowChmod")):
            out.append(finding("PRO-039", evidence="no <Limit SITE_CHMOD> DenyAll", file=doc.display))
    return out

_PF_FLAGS: Tuple[Tuple[str, bool, bool, str], ...] = (
    # directive, flag when on (True) / off (False), server scope only, rule
    ("RootLogin", True, True, "PRO-018"), ("RequireValidShell", False, True, "PRO-035"),
    ("DelayEngine", False, False, "PRO-038"), ("AllowOverwrite", True, True, "PRO-017"),
    ("UseReverseDNS", True, False, "PRO-019"), ("AllowForeignAddress", True, False, "PRO-033"),
    ("IdentLookups", True, False, "PRO-036"),
)

def check_proftpd_flags(doc: Doc) -> F:
    out: F = []
    for key, when_on, server, rid in _PF_FLAGS:
        for d in doc.all(key, server_only=server):
            if (yes(d.first()) if when_on else no(d.first())):
                out.append(fnd(doc, rid, d))
    return out

def check_proftpd_auth(doc: Doc) -> F:
    out: F = []
    uf = doc.get("UseFtpUsers")
    if not (uf and no(uf.first())):
        rl = any(yes(d.first()) for d in doc.all("RootLogin"))
        out.extend(check_ftpusers(doc, "high" if rl else "low", "high" if rl else "low"))
    thr = int(CONFIG.get("max_login_attempts", 3))
    m = doc.get("MaxLoginAttempts")
    if not m:
        out.append(finding("PRO-020", evidence="MaxLoginAttempts absent (default 3)", file=doc.display,
                           severity="info"))
    elif to_int(m.first()) > thr:
        out.append(fnd(doc, "PRO-020", m, evidence=m.show() + " (> " + str(thr) + ")"))
    for d in doc.all("SQLAuthTypes"):
        toks = {t.lower() for t in d.args()}
        if toks & {"plaintext", "empty"}:
            out.append(fnd(doc, "PRO-026", d))
    return out

def check_proftpd_secrets(doc: Doc) -> F:
    out: F = []
    for d in doc.all("SQLConnectInfo"):
        a = d.args()
        if len(a) >= 3 and a[2]:
            p = d.real
            ev = "SQLConnectInfo " + a[0] + " " + a[1] + " " + mask_secret(a[2])
            if p is not None and is_world_readable(p):
                out.append(fnd(doc, "PRO-024", d, evidence=ev + "  (" + doc.disp(p) + " mode " + mode_str(p) + ")"))
    for d in doc.all("LDAPBindDN"):
        a = d.args()
        if len(a) >= 2 and a[1]:
            p = d.real
            if p is not None and is_world_readable(p):
                out.append(fnd(doc, "PRO-025", d, evidence="LDAPBindDN " + _clip(a[0], 50) + " " +
                               mask_secret(a[1]) + "  (mode " + mode_str(p) + ")"))
    for d in doc.all("AuthUserFile"):
        p = doc.ctx.real(d.first(), doc.base)
        if path_is_file(p) and is_world_readable(p):
            out.append(fnd(doc, "PRO-027", d, evidence=doc.disp(p) + " mode " + mode_str(p)))
    return out

def check_proftpd_misc(doc: Doc) -> F:
    out: F = []
    st = doc.get("ServerType")
    standalone = not (st and st.first().lower() == "inetd")
    if st and not standalone:
        out.append(fnd(doc, "PRO-023", st))
    if standalone and not doc.all("MaxClientsPerHost") and not doc.all("MaxConnectionsPerHost"):
        out.append(finding("PRO-021", evidence="MaxClientsPerHost absent", file=doc.display))
    si = doc.get("ServerIdent")
    if not si:
        out.append(finding("PRO-022", evidence="ServerIdent absent — default \"ProFTPD x.y.z Server\"",
                           file=doc.display))
    elif yes(si.first()):
        a = si.args()
        if len(a) < 2 or _VERSION_RE.search(" ".join(a[1:])):
            out.append(fnd(doc, "PRO-022", si))
    for key in ("TransferLog", "SystemLog", "ExtendedLog"):
        for d in doc.all(key):
            if d.first().upper() == "NONE":
                out.append(fnd(doc, "PRO-028", d))
    for d in doc.all("Umask"):
        a = d.args()
        if a and (umask_other_write_open(a[0]) or (len(a) > 1 and umask_other_write_open(a[1]))):
            out.append(fnd(doc, "PRO-034", d))
    mx = int(CONFIG.get("max_idle_seconds", 1800))
    for key in ("TimeoutIdle", "TimeoutNoTransfer"):
        for d in doc.all(key):
            if to_int(d.first()) > mx or to_int(d.first(), -1) == 0:
                out.append(fnd(doc, "PRO-037", d, evidence=d.show() + " (> " + str(mx) + "s or unlimited)"))
    return out

def check_proftpd_sftp(doc: Doc) -> F:
    out: F = []
    if not any(yes(d.first()) for d in doc.all("SFTPEngine")):
        return out
    for key, rx, rid in (("SFTPCiphers", _SSH_WEAK_CIPHERS, "PRO-029"), ("SFTPDigests", _SSH_WEAK_MACS, "PRO-030"),
                         ("SFTPKeyExchanges", _SSH_WEAK_KEX, "PRO-031")):
        for d in doc.all(key):
            bad = [t for t in d.args() if rx.search(t)]
            if bad:
                out.append(fnd(doc, rid, d, evidence=d.name + " enables " + ", ".join(bad[:5])))
    for d in doc.all("SFTPAuthMethods"):
        toks = " ".join(d.args()).lower()
        if "publickey" not in toks:
            out.append(fnd(doc, "PRO-032", d))
    for d in doc.all("SFTPHostKey"):
        a = d.first()
        if a and not a.lower().startswith("agent:"):
            out.extend(check_key_file(doc, d, a, True))
    return out

def proftpd_summary(doc: Doc) -> Dict[str, Any]:
    tls = "on" if any(yes(d.first()) for d in doc.all("TLSEngine")) else "off"
    req = doc.get("TLSRequired", server_only=False)
    return {"role": "ProFTPD", "files": len(doc.files), "anonymous": len(pf_blocks(doc, "anonymous")),
            "DefaultRoot": (doc.get("DefaultRoot").value if doc.get("DefaultRoot") else "absent"),
            "TLSEngine": tls, "TLSRequired": req.value if req else "absent",
            "modules": ",".join(sorted(n.replace(".c", "") for n, _ in pf_modules(doc)))[:70] or "-",
            "SFTP": "on" if any(yes(d.first()) for d in doc.all("SFTPEngine")) else "off"}

def audit_proftpd(doc: Doc) -> F:
    out: F = []
    for fn in (check_proftpd_anon, check_proftpd_chroot, check_proftpd_tls, check_proftpd_modules,
               check_proftpd_auth, check_proftpd_flags, check_proftpd_secrets, check_proftpd_misc, check_proftpd_sftp):
        _safe_run(out, lambda fn=fn: fn(doc), doc.display)
    return out
