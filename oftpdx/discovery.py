from __future__ import annotations

from .presence import path_entries, path_is_dir, path_is_file
from pathlib import Path
from typing import Any, Dict, List, Set, Tuple
import glob

from .identity_constants import __version__
from .audit_scoring import audit_doc, compute_score
from .finding_model import PRODUCTS, _SEV_RANK, sev_at_least
from .parsers import Doc
from .path_helpers import Ctx
from .ui_primitives import stamp

# ═══════════════════════════════════════════════════════════════
# DISCOVERY
# ═══════════════════════════════════════════════════════════════


_DISCOVER: Dict[str, Tuple[str, ...]] = {
    "vsftpd":   ("etc/vsftpd.conf", "etc/vsftpd/vsftpd.conf", "usr/local/etc/vsftpd.conf", "etc/vsftpd/*.conf"),
    "proftpd":  ("etc/proftpd/proftpd.conf", "etc/proftpd.conf", "usr/local/etc/proftpd.conf",
                 "opt/proftpd/etc/proftpd.conf"),
    "pureftpd": ("etc/pure-ftpd", "etc/pure-ftpd.conf", "usr/local/etc/pure-ftpd.conf",
                 "etc/pure-ftpd/pure-ftpd.conf"),
}

def discover(root: Path) -> Dict[str, List[Path]]:
    found: Dict[str, List[Path]] = {k: [] for k in PRODUCTS}
    seen: Set[str] = set()

    def add(k: str, p: Path) -> None:
        try:
            key = str(p.resolve())
        except OSError:
            key = str(p)
        if key not in seen:
            seen.add(key)
            found[k].append(p)

    for prod, pats in _DISCOVER.items():
        for pat in pats:
            for s in sorted(glob.glob(str(root / pat))):
                p = Path(s)
                if prod == "pureftpd":
                    if path_is_dir(p):
                        if path_is_dir(p / "conf") and any(path_entries(p / "conf")):
                            add(prod, p)
                        elif path_is_file(p / "pure-ftpd.conf"):
                            add(prod, p / "pure-ftpd.conf")
                    elif path_is_file(p):
                        add(prod, p)
                elif path_is_file(p):
                    add(prod, p)
    # drop pure-ftpd.conf if the conf/ directory of the same tree was found
    dirs = [p for p in found["pureftpd"] if path_is_dir(p)]
    found["pureftpd"] = [p for p in found["pureftpd"] if path_is_dir(p) or not any(p.parent == d for d in dirs)]
    return found

def expand_input(p: Path, product: str) -> List[Path]:
    """CLI/menu input → list of audit targets for one product."""
    if not path_is_dir(p):
        return [p]
    if product == "vsftpd":
        if path_is_file(p / "vsftpd.conf"):
            return [p / "vsftpd.conf"]
        return sorted(f for f in p.glob("*.conf") if path_is_file(f)) or [p]
    return [p]

def audit_targets(targets: Dict[str, List[Path]], ctx: Ctx) -> Dict[str, Any]:
    """targets: product → list of files / directories (one daemon instance each)."""
    reports: List[Dict[str, Any]] = []
    for product in PRODUCTS:
        for p in targets.get(product, []):
            for q in expand_input(p, product):
                disp = ctx.display(q) + ("/" if path_is_dir(q) else "")
                reports.append(audit_doc(Doc(product, [q], ctx, disp)))
    allf = [f for r in reports for f in r["findings"]]
    return {"tool": "OFtpdX", "version": __version__, "generated": stamp(utc=True) + "Z",
            "root": str(ctx.root) if ctx.root else None, "reports": reports,
            "overall": compute_score(allf)}

def filter_min(result: Dict[str, Any], min_sev: str) -> Dict[str, Any]:
    if min_sev in ("info", "pass", ""):
        return result
    out = dict(result)
    out["reports"] = []
    for r in result["reports"]:
        r2 = dict(r)
        r2["findings"] = [f for f in r["findings"] if sev_at_least(f["severity"], min_sev)]
        out["reports"].append(r2)
    return out

def worst_severity(result: Dict[str, Any]) -> str:
    best = "pass"
    for r in result["reports"]:
        for f in r["findings"]:
            if _SEV_RANK.get(f["severity"], 0) > _SEV_RANK.get(best, 0):
                best = f["severity"]
    return best
