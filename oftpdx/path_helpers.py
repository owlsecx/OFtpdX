from __future__ import annotations

from .presence import path_is_file
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
import os
import re
import shlex
import stat

from .config import CONFIG
from .knowledge_base import _MAX_BYTES, _WEAK_CIPHER_TOKENS

# ═══════════════════════════════════════════════════════════════
# PATH HELPERS (--root aware)
# ═══════════════════════════════════════════════════════════════


class Ctx:
    """Audit context: an optional filesystem root for offline image / tree audits."""

    def __init__(self, root: Optional[str] = None, local: bool = False) -> None:
        self.root: Optional[Path] = Path(root).expanduser().resolve() if root else None
        self.local = local
        self._passwd: Optional[Dict[str, Tuple[int, str, str]]] = None
        self._pkgs: Optional[Dict[str, str]] = None

    @property
    def system_view(self) -> bool:
        """True when host-level files (/etc/passwd, dpkg, sshd) describe the audited system."""
        return bool(self.root) or self.local

    def real(self, p: str, base: Optional[Path] = None) -> Path:
        """Map a path as seen by the server to a path on this machine."""
        p = (p or "").strip().strip("\"'")
        if not p:
            return Path("")
        pp = Path(p)
        if pp.is_absolute():
            if self.root:
                return self.root / str(pp).lstrip("/")
            return pp
        if base is not None:
            return base / pp
        return Path.cwd() / pp

    def display(self, real_path: Path) -> str:
        """Present a real path in the target's own namespace."""
        if self.root:
            try:
                return "/" + str(Path(os.path.abspath(real_path)).relative_to(self.root))
            except (ValueError, OSError):
                return str(real_path)
        return str(real_path)

    def passwd(self) -> Dict[str, Tuple[int, str, str]]:
        if self._passwd is None:
            self._passwd = {}
            if self.system_view:
                txt = read_text(self.real("/etc/passwd"))
                for ln in (txt or "").splitlines():
                    parts = ln.split(":")
                    if len(parts) >= 7 and not ln.startswith("#"):
                        try:
                            self._passwd[parts[0]] = (int(parts[2]), parts[5], parts[6])
                        except ValueError:
                            continue
        return self._passwd

    def packages(self) -> Dict[str, str]:
        """Installed package → version from the dpkg status database (read-only)."""
        if self._pkgs is None:
            self._pkgs = {}
            if self.system_view:
                txt = read_text(self.real("/var/lib/dpkg/status"), limit=64 * 1024 * 1024) or ""
                for stanza in txt.split("\n\n"):
                    pkg = ver = st = ""
                    for ln in stanza.splitlines():
                        if ln.startswith("Package:"):
                            pkg = ln.split(":", 1)[1].strip()
                        elif ln.startswith("Version:"):
                            ver = ln.split(":", 1)[1].strip()
                        elif ln.startswith("Status:"):
                            st = ln.split(":", 1)[1].strip()
                    if pkg and ver and st.endswith("installed") and "not-installed" not in st:
                        self._pkgs[pkg] = ver
        return self._pkgs

def read_text(p: Path, limit: int = _MAX_BYTES) -> Optional[str]:
    try:
        with open(p, "rb") as f:
            b = f.read(limit + 1)
        return b[:limit].decode("utf-8", "replace")
    except (OSError, ValueError):
        return None

def file_mode(p: Path) -> Optional[int]:
    try:
        return stat.S_IMODE(p.stat().st_mode)
    except OSError:
        return None

def is_world_readable(p: Path) -> bool:
    m = file_mode(p)
    return m is not None and bool(m & stat.S_IROTH)

def is_world_writable(p: Path) -> bool:
    m = file_mode(p)
    return m is not None and bool(m & stat.S_IWOTH)

def is_group_writable(p: Path) -> bool:
    m = file_mode(p)
    return m is not None and bool(m & stat.S_IWGRP)

def mode_str(p: Path) -> str:
    m = file_mode(p)
    return "?" if m is None else oct(m)[2:].zfill(4)

def mask_secret(s: Any) -> str:
    s = "" if s is None else str(s)
    if CONFIG.get("show_secrets"):
        return s
    if not s:
        return "''"
    if "\n" in s or "BEGIN" in s:
        return "<" + str(len(s)) + " bytes, masked>"
    if len(s) <= 6:
        return "*" * len(s)
    return s[:2] + "*" * min(10, max(4, len(s) - 4)) + s[-2:]

def _clip(s: str, n: int = 90) -> str:
    s = " ".join(str(s).split())
    return s if len(s) <= n else s[:n - 1] + "…"

def _args(v: str) -> List[str]:
    try:
        return shlex.split(v, posix=True)
    except ValueError:
        return v.split()

def yes(v: Any) -> bool:
    return str(v).strip().strip("\"'").lower() in ("yes", "true", "1", "on")

def no(v: Any) -> bool:
    return str(v).strip().strip("\"'").lower() in ("no", "false", "0", "off")

def to_int(v: Any, default: int = -1) -> int:
    try:
        s = str(v).strip().strip("\"'")
        return int(s, 8) if re.fullmatch(r"0[0-7]+", s) else int(s)
    except (TypeError, ValueError):
        return default

def umask_other_write_open(v: str) -> bool:
    """True if the umask does NOT clear the other-write bit."""
    s = str(v).strip().strip("\"'")
    try:
        return not (int(s, 8) & 0o002)
    except ValueError:
        return False

def weak_cipher_tokens(spec: str) -> List[str]:
    """OpenSSL cipher string → enabled weak tokens (ignores !/- exclusions)."""
    bad: List[str] = []
    excluded = {t[1:].upper() for t in re.split(r"[:,\s]+", spec or "") if t[:1] in "!-"}
    for t in re.split(r"[:,\s]+", spec or ""):
        t = t.strip().strip("\"'")
        if not t or t[:1] in "!-+@":
            continue
        for sub in t.split("+"):
            if _WEAK_CIPHER_TOKENS.match(sub) and sub.upper() not in excluded:
                if sub.upper() == "ALL" and {"ANULL", "ENULL", "EXPORT", "RC4", "3DES"} & excluded:
                    continue
                bad.append(sub)
    return bad

def ver_tuple(v: str) -> Tuple[int, ...]:
    up = v.split(":", 1)[-1].split("-", 1)[0].split("+", 1)[0]
    return tuple(int(x) for x in re.findall(r"\d+", up)[:3])

def which_exists(cands: List[Path]) -> Optional[Path]:
    for c in cands:
        try:
            if c and str(c) and path_is_file(c):
                return c
        except OSError:
            continue
    return None

def read_list_file(p: Path) -> List[str]:
    out: List[str] = []
    for ln in (read_text(p) or "").splitlines():
        s = ln.split("#", 1)[0].strip()
        if s:
            out.append(s)
    return out
