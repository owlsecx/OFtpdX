from __future__ import annotations

from .presence import path_entries, path_is_dir, path_is_file
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple
import difflib
import glob
import os
import re

from .config import CONFIG
from .knowledge_base import PROFTPD_KEYS, PUREFTPD_KEYS, VSFTPD_KEYS
from .path_helpers import Ctx, _args, _clip, read_text, which_exists
from .rule_catalogue import finding

# ═══════════════════════════════════════════════════════════════
# DIRECTIVE MODEL & PARSERS
# ═══════════════════════════════════════════════════════════════


_SERVER_SCOPES: Set[str] = {"global", "ifmodule", "ifdefine", "ifversion", "virtualhost", "ifclass"}

class Dir:
    """One directive with its file / line and enclosing block stack."""
    __slots__ = ("name", "key", "value", "file", "line", "scope", "real")

    def __init__(self, name: str, value: str, file: str, line: int,
                 scope: Tuple[Tuple[str, str, int], ...] = (), real: Optional[Path] = None) -> None:
        self.name = name
        self.key = name.lower()
        self.value = (value or "").strip()
        self.file = file
        self.line = line
        self.scope = scope
        self.real = real

    def in_server(self) -> bool:
        return all(s[0] in _SERVER_SCOPES for s in self.scope)

    def in_block(self, bid: int) -> bool:
        return any(s[2] == bid for s in self.scope)

    def args(self) -> List[str]:
        return _args(self.value)

    def first(self) -> str:
        a = self.args()
        return a[0] if a else ""

    def show(self, sep: str = " ") -> str:
        return _clip(self.name + sep + self.value)

class Doc:
    """Parsed configuration of one daemon instance (main file + includes + companions)."""

    def __init__(self, product: str, paths: List[Path], ctx: Ctx, display: str) -> None:
        self.product = product
        self.paths = paths
        self.ctx = ctx
        self.display = display
        p0 = paths[0]
        self.base: Path = p0 if path_is_dir(p0) else p0.parent
        self.dirs: List[Dir] = []
        self.files: List[Path] = []
        self.dir_paths: List[Path] = []
        self.read_errors: List[Tuple[str, str]] = []
        self.issues: List[Tuple[str, str, int, str]] = []
        self.blocks: List[Dict[str, Any]] = []
        self.user_cfgs: Dict[str, List[Dir]] = {}
        self.companions: Dict[str, Optional[Path]] = {}
        self.first_wins = product == "proftpd"
        self.loaded = False

    def disp(self, p: Path) -> str:
        return self.ctx.display(p)

    def load(self) -> "Doc":
        if self.loaded:
            return self
        self.loaded = True
        _PARSERS[self.product](self)
        return self

    def text_of(self, p: Path) -> Optional[str]:
        t = read_text(p)
        if t is None:
            self.read_errors.append((self.disp(p), "cannot read file"))
            return None
        if p not in self.files:
            self.files.append(p)
        return t

    def all(self, key: str, server_only: bool = False) -> List[Dir]:
        k = key.lower()
        return [d for d in self.dirs if d.key == k and (not server_only or d.in_server())]

    def get(self, key: str, server_only: bool = True) -> Optional[Dir]:
        xs = self.all(key, server_only)
        if not xs:
            return None
        return xs[0] if self.first_wins else xs[-1]

    def val(self, key: str, default: str = "") -> str:
        d = self.get(key)
        return d.value.strip("\"'") if d else default

    def loc(self, d: Optional[Dir]) -> Tuple[str, int]:
        return (d.file, d.line) if d else (self.display, 0)

def fnd(doc: Doc, rid: str, d: Optional[Dir] = None, evidence: str = "", severity: Optional[str] = None,
        file: str = "", line: int = 0, title: Optional[str] = None) -> Dict[str, Any]:
    f, ln = doc.loc(d)
    return finding(rid, evidence=evidence or (d.show() if d else ""), file=file or f,
                   line=line or ln, severity=severity, title=title)

# ═══════════════════════════════════════════════════════════════
# PARSERS
# ═══════════════════════════════════════════════════════════════

_VS_LINE = re.compile(r"^([A-Za-z0-9_]+)(\s*)=(\s*)(.*?)\s*$")

def _suggest(name: str, known: Set[str]) -> str:
    m = difflib.get_close_matches(name.lower(), list(known), n=1, cutoff=0.8)
    return (" — did you mean " + m[0] + "?") if m else ""

def _parse_vsftpd_file(doc: Doc, p: Path) -> List[Dir]:
    out: List[Dir] = []
    text = doc.text_of(p)
    if text is None:
        return out
    disp = doc.disp(p)
    for i, raw in enumerate(text.splitlines(), 1):
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        m = _VS_LINE.match(s)
        if not m:
            doc.issues.append(("FTP-093", disp, i, "unparsable line: " + _clip(s, 60)))
            continue
        name, sp1, sp2, val = m.groups()
        if sp1 or sp2:
            doc.issues.append(("FTP-093", disp, i, "whitespace around '=' — vsftpd rejects '" + name + "'"))
        if name.lower() not in VSFTPD_KEYS and name.lower() != "require_ssl_reuse":
            doc.issues.append(("FTP-093", disp, i, "unknown option '" + name + "'" +
                               _suggest(name, VSFTPD_KEYS | {"require_ssl_reuse"})))
        out.append(Dir(name, val, disp, i, (), p))
    return out

def parse_vsftpd(doc: Doc) -> None:
    p0 = doc.paths[0]
    main = p0
    if path_is_dir(p0):
        main = which_exists([p0 / "vsftpd.conf"]) or next(iter(sorted(p0.glob("*.conf"))), p0 / "vsftpd.conf")
    doc.dirs = _parse_vsftpd_file(doc, main)
    base, ctx = main.parent, doc.ctx
    ucd = doc.val("user_config_dir")
    if ucd:
        rp = ctx.real(ucd, base)
        doc.companions["user_config_dir"] = rp if path_is_dir(rp) else None
        if path_is_dir(rp):
            doc.dir_paths.append(rp)
            try:
                for f in sorted(path_entries(rp))[: int(CONFIG.get("max_files", 400))]:
                    if path_is_file(f):
                        doc.user_cfgs[f.name] = _parse_vsftpd_file(doc, f)
            except OSError as e:
                doc.read_errors.append((doc.disp(rp), str(e)))
    ulf = doc.val("userlist_file")
    cands = ([ctx.real(ulf, base)] if ulf else []) + [base / "vsftpd.user_list", base / "user_list",
                                                       ctx.real("/etc/vsftpd.user_list"),
                                                       ctx.real("/etc/vsftpd/user_list")]
    doc.companions["user_list"] = which_exists(cands)
    doc.companions["ftpusers"] = which_exists([base / "ftpusers", ctx.real("/etc/ftpusers"),
                                               ctx.real("/etc/vsftpd/ftpusers"), ctx.real("/etc/vsftpd.ftpusers")])
    if doc.companions["ftpusers"] and doc.companions["ftpusers"] not in doc.files:
        doc.files.append(doc.companions["ftpusers"])
    if doc.companions["user_list"] and doc.companions["user_list"] not in doc.files:
        doc.files.append(doc.companions["user_list"])

_PF_OPEN = re.compile(r"^<\s*([A-Za-z]+)\s*(.*?)\s*>$")
_PF_CLOSE = re.compile(r"^<\s*/\s*([A-Za-z]+)\s*>$")
_PF_DIR = re.compile(r"^(\S+)\s*(.*)$")

def _logical_lines(text: str) -> List[Tuple[int, str]]:
    out: List[Tuple[int, str]] = []
    buf, start = "", 0
    for i, raw in enumerate(text.splitlines(), 1):
        s = raw.rstrip()
        if not buf:
            start = i
        if s.endswith("\\"):
            buf += s[:-1] + " "
            continue
        buf += s
        st = buf.strip()
        buf = ""
        if st and not st.startswith("#"):
            out.append((start, st))
    if buf.strip():
        out.append((start, buf.strip()))
    return out

def _expand_include(doc: Doc, arg: str, base: Path) -> Tuple[List[Path], Optional[str]]:
    a = _args(arg)
    raw = a[0] if a else ""
    if not raw:
        return [], None
    rp = doc.ctx.real(raw, base)
    s = str(rp)
    if any(c in s for c in "*?["):
        files = [Path(x) for x in sorted(glob.glob(s)) if path_is_file(Path(x))]
        return files, None if files or path_is_dir(Path(os.path.dirname(s))) else raw
    if path_is_dir(rp):
        doc.dir_paths.append(rp)
        try:
            return [f for f in sorted(path_entries(rp)) if path_is_file(f) and not f.name.startswith(".")
                    and not f.name.endswith(("~", ".dpkg-old", ".dpkg-dist", ".bak", ".orig", ".rpmsave"))], None
        except OSError:
            return [], raw
    if path_is_file(rp):
        return [rp], None
    return [], raw

def _parse_proftpd_file(doc: Doc, p: Path, stack: List[Tuple[str, str, int]], depth: int,
                        seen: Set[str]) -> None:
    try:
        key = str(p.resolve())
    except OSError:
        key = str(p)
    if depth > 10 or key in seen:
        return
    seen.add(key)
    text = doc.text_of(p)
    if text is None:
        return
    disp = doc.disp(p)
    base = doc.base
    for ln, s in _logical_lines(text):
        mc = _PF_CLOSE.match(s)
        if mc:
            kind = mc.group(1).lower()
            if stack and stack[-1][0] == kind:
                stack.pop()
            else:
                doc.issues.append(("FTP-093", disp, ln, "unbalanced </" + mc.group(1) + ">"))
            continue
        mo = _PF_OPEN.match(s)
        if mo:
            bid = len(doc.blocks) + 1
            kind = mo.group(1).lower()
            doc.blocks.append({"kind": kind, "arg": mo.group(2), "bid": bid, "file": disp, "line": ln,
                               "parents": [x[2] for x in stack]})
            stack.append((kind, mo.group(2), bid))
            continue
        md = _PF_DIR.match(s)
        if not md:
            continue
        name, val = md.group(1), md.group(2)
        if name.lower() == "include":
            files, missing = _expand_include(doc, val, base)
            if missing:
                doc.issues.append(("FTP-094", disp, ln, "Include " + _clip(missing, 70)))
            for f in files[: int(CONFIG.get("max_files", 400))]:
                _parse_proftpd_file(doc, f, stack, depth + 1, seen)
            continue
        if name.lower() not in PROFTPD_KEYS and not name.lower().startswith(("sql", "ldap", "tls", "sftp",
                                                                              "ban", "quota", "ratio")):
            doc.issues.append(("FTP-093", disp, ln, "unknown directive '" + name + "'" +
                               _suggest(name, PROFTPD_KEYS)))
        doc.dirs.append(Dir(name, val, disp, ln, tuple(stack), p))

def parse_proftpd(doc: Doc) -> None:
    p0 = doc.paths[0]
    mains: List[Path]
    if path_is_dir(p0):
        m = which_exists([p0 / "proftpd.conf"])
        mains = [m] if m else sorted(f for f in p0.glob("*.conf") if path_is_file(f))
    else:
        mains = [p0]
    seen: Set[str] = set()
    for m in mains:
        stack: List[Tuple[str, str, int]] = []
        _parse_proftpd_file(doc, m, stack, 0, seen)
        if stack:
            doc.issues.append(("FTP-093", doc.disp(m), 0, "unclosed <" + stack[-1][0] + "> block"))
    doc.companions["ftpusers"] = which_exists([doc.ctx.real("/etc/ftpusers"), doc.base / "ftpusers"])

def _pure_value(text: str) -> str:
    for ln in text.splitlines():
        s = ln.split("#", 1)[0].strip()
        if s:
            return s
    return ""

def parse_pureftpd(doc: Doc) -> None:
    p0 = doc.paths[0]
    ctx = doc.ctx
    if path_is_dir(p0):
        confdir = p0 / "conf" if path_is_dir(p0 / "conf") else p0
        single = which_exists([p0 / "pure-ftpd.conf"]) if confdir == p0 else None
        if single and not any(f.name.lower() in PUREFTPD_KEYS for f in path_entries(p0) if path_is_file(f)):
            _parse_pure_single(doc, single)
            doc.base = p0
        else:
            doc.dir_paths.append(confdir)
            for f in sorted(path_entries(confdir))[: int(CONFIG.get("max_files", 400))]:
                if not path_is_file(f) or f.name.startswith(".") or f.name.endswith(
                        ("~", ".dpkg-old", ".dpkg-dist", ".bak", ".orig")):
                    continue
                t = doc.text_of(f)
                if t is None:
                    continue
                if f.name.lower() not in PUREFTPD_KEYS:
                    doc.issues.append(("FTP-093", doc.disp(f), 0, "unknown option file '" + f.name + "'" +
                                       _suggest(f.name, PUREFTPD_KEYS)))
                doc.dirs.append(Dir(f.name, _pure_value(t), doc.disp(f), 1, (), f))
            doc.base = confdir.parent if confdir.name == "conf" else confdir
    else:
        _parse_pure_single(doc, p0)
    pdb = doc.val("PureDB")
    cands = [doc.base / "pureftpd.passwd", ctx.real("/etc/pure-ftpd/pureftpd.passwd"),
             ctx.real("/etc/pureftpd.passwd")]
    if pdb:
        cands.insert(0, ctx.real(pdb).with_name("pureftpd.passwd"))
    doc.companions["passwd"] = which_exists(cands)
    doc.companions["puredb"] = which_exists([ctx.real(pdb)] if pdb else
                                            [doc.base / "pureftpd.pdb", ctx.real("/etc/pure-ftpd/pureftpd.pdb"),
                                             ctx.real("/etc/pureftpd.pdb")])

def _parse_pure_single(doc: Doc, p: Path) -> None:
    text = doc.text_of(p)
    if text is None:
        return
    disp = doc.disp(p)
    for i, raw in enumerate(text.splitlines(), 1):
        s = raw.split("#", 1)[0].strip()
        if not s:
            continue
        parts = s.split(None, 1)
        name, val = parts[0], (parts[1] if len(parts) > 1 else "")
        if name.lower() not in PUREFTPD_KEYS:
            doc.issues.append(("FTP-093", disp, i, "unknown option '" + name + "'" + _suggest(name, PUREFTPD_KEYS)))
        doc.dirs.append(Dir(name, val, disp, i, (), p))

_PARSERS: Dict[str, Any] = {"vsftpd": parse_vsftpd, "proftpd": parse_proftpd, "pureftpd": parse_pureftpd}
