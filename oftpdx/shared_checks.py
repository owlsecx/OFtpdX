from __future__ import annotations

from .presence import path_exists, path_is_dir
from typing import Any, Dict, List, Optional, Set, Tuple
import re

from .config import CONFIG
from .knowledge_base import _EOL_MIN, _PKG_NAMES, _SENSITIVE_DIRS
from .parsers import Dir, Doc, fnd
from .path_helpers import Ctx, _clip, is_group_writable, is_world_readable, is_world_writable, mode_str, read_list_file, read_text, ver_tuple
from .rule_catalogue import finding

# ═══════════════════════════════════════════════════════════════
# SHARED CHECKS
# ═══════════════════════════════════════════════════════════════


F = List[Dict[str, Any]]

def check_key_file(doc: Doc, d: Optional[Dir], raw: str, is_key: bool = True) -> F:
    out: F = []
    if not raw or raw.lower() in ("none", "off"):
        return out
    p = doc.ctx.real(raw, doc.base)
    if not doc.ctx.system_view and not path_exists(p) and raw.startswith("/"):
        return out  # host path outside the audited tree — cannot judge
    if not path_exists(p):
        out.append(fnd(doc, "FTP-006", d, evidence=_clip(raw, 80) + " not found"))
        return out
    if is_key and CONFIG.get("check_perms", True) and is_world_readable(p):
        out.append(fnd(doc, "FTP-001", d, evidence=doc.disp(p) + " mode " + mode_str(p)))
    return out

def check_perms(doc: Doc) -> F:
    out: F = []
    if not CONFIG.get("check_perms", True):
        return out
    seen: Set[str] = set()
    for p in list(doc.files) + list(doc.dir_paths):
        k = str(p)
        if k in seen:
            continue
        seen.add(k)
        if is_world_writable(p) or is_group_writable(p):
            out.append(finding("FTP-002", evidence=doc.disp(p) + " mode " + mode_str(p), file=doc.disp(p)))
    return out

def check_ftpusers(doc: Doc, sev_missing: str, sev_noroot: str) -> F:
    p = doc.companions.get("ftpusers")
    if p is None:
        if not doc.ctx.system_view:
            return []
        return [finding("FTP-003", evidence="/etc/ftpusers not found", file=doc.display, severity=sev_missing)]
    names = read_list_file(p)
    if "root" not in names:
        return [finding("FTP-003", evidence=doc.disp(p) + " lacks root (" + str(len(names)) + " entries)",
                        file=doc.disp(p), severity=sev_noroot)]
    return []

def check_platform(doc: Doc) -> F:
    out: F = []
    ctx = doc.ctx
    if not CONFIG.get("check_platform", True) or not ctx.system_view:
        return out
    sshd = ctx.real("/etc/ssh/sshd_config")
    txt = read_text(sshd) or ""
    for ln in txt.splitlines():
        if re.match(r"^\s*Subsystem\s+sftp\s+\S+", ln, re.I):
            out.append(finding("FTP-004", evidence=ctx.display(sshd) + ": " + _clip(ln.strip(), 60),
                               file=ctx.display(sshd)))
            break
    v = installed_version(ctx, doc.product)
    if v:
        pkg, ver = v
        mn, why = _EOL_MIN[doc.product]
        if ver_tuple(ver) and ver_tuple(ver) < mn:
            out.append(finding("FTP-005", evidence=pkg + " " + ver + " — " + why, file="/var/lib/dpkg/status"))
    return out

def installed_version(ctx: Ctx, product: str) -> Optional[Tuple[str, str]]:
    pk = ctx.packages()
    for name in _PKG_NAMES.get(product, ()):
        if name in pk:
            return name, pk[name]
    return None

def resolve_home(ctx: Ctx, user: str, fallbacks: Tuple[str, ...] = ("/srv/ftp", "/var/ftp")) -> Optional[str]:
    pw = ctx.passwd()
    if user in pw and pw[user][1]:
        return pw[user][1]
    if not ctx.system_view:
        return None
    for f in fallbacks:
        if path_is_dir(ctx.real(f)):
            return f
    return None

def check_anon_root(doc: Doc, rid_writable: str, rid_sensitive: Optional[str], path: Optional[str],
                    d: Optional[Dir]) -> F:
    out: F = []
    if not path:
        return out
    norm = "/" + path.strip().strip("\"'").strip("/")
    if rid_sensitive and norm.rstrip("/") in [s.rstrip("/") for s in _SENSITIVE_DIRS] + [""]:
        out.append(fnd(doc, rid_sensitive, d, evidence="anonymous root = " + (norm or "/")))
    rp = doc.ctx.real(norm)
    if path_is_dir(rp) and (doc.ctx.system_view or doc.ctx.root) and is_world_writable(rp):
        out.append(fnd(doc, rid_writable, d, evidence=norm + " mode " + mode_str(rp)))
    return out
