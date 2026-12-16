from __future__ import annotations

from typing import Any, Dict, List, Set, Tuple
import time

from .audit_helpers import _safe_run
from .colour_design_system import C
from .finding_model import PRODUCTS, SEVERITIES, _SEV_PENALTY, _SEV_RANK
from .parsers import Doc
from .proftpd_checks import audit_proftpd, proftpd_summary
from .pureftpd_checks import audit_pureftpd, pureftpd_summary
from .rule_catalogue import finding
from .shared_checks import check_perms, check_platform
from .ui_primitives import stamp
from .vsftpd_checks import audit_vsftpd, vsftpd_summary

# ═══════════════════════════════════════════════════════════════
# AUDIT ORCHESTRATION & SCORING
# ═══════════════════════════════════════════════════════════════


def _letter(score: int) -> str:
    for th, g in ((95, "A+"), (85, "A"), (75, "B"), (60, "C"), (45, "D"), (30, "E")):
        if score >= th:
            return g
    return "F"

_GRADE_COLOR = {"A+": C.GREEN + C.BOLD, "A": C.GREEN, "B": C.GREEN, "C": C.YELLOW,
                "D": C.ORANGE, "E": C.RED, "F": C.RED + C.BOLD}

def grade_color(g: str) -> str:
    return _GRADE_COLOR.get(g, C.WHITE)

def compute_score(findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    pen = 0
    per_rule: Dict[str, int] = {}
    counts = {s: 0 for s in SEVERITIES}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
        p = _SEV_PENALTY.get(f["severity"], 0)
        # diminishing returns for repeats of the same rule
        n = per_rule.get(f["rule"], 0)
        per_rule[f["rule"]] = n + 1
        pen += int(p / (1 + n))
    score = max(0, 100 - pen)
    g = _letter(score)
    if counts["critical"] and g not in ("E", "F"):
        g = "E"
    elif counts["high"] >= 3 and g in ("A+", "A", "B", "C"):
        g = "D"
    return {"score": score, "grade": g, "counts": counts}

def dedupe(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    seen: Set[Tuple[str, str, str, int]] = set()
    out = []
    for f in findings:
        k = (f["rule"], f["evidence"], f["file"], f["line"])
        if k in seen:
            continue
        seen.add(k)
        out.append(f)
    return out

def sort_findings(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return sorted(findings, key=lambda f: (-_SEV_RANK.get(f["severity"], 0), f["rule"],
                                           f["file"], f["line"]))


_AUDITORS: Dict[str, Tuple[Any, Any]] = {
    "vsftpd":   (audit_vsftpd, vsftpd_summary),
    "proftpd":  (audit_proftpd, proftpd_summary),
    "pureftpd": (audit_pureftpd, pureftpd_summary),
}

def audit_doc(d: Doc) -> Dict[str, Any]:
    t0 = time.time()
    if not d.loaded:
        try:
            d.load()
        except Exception as e:
            d.read_errors.append((d.display, type(e).__name__ + ": " + str(e)))
    ff: List[Dict[str, Any]] = []
    for disp, e in d.read_errors:
        ff.append(finding("FTP-092", file=disp, evidence=e))
    for rid, disp, ln, ev in d.issues:
        ff.append(finding(rid, file=disp, line=ln, evidence=ev))
    summary: Dict[str, Any] = {}
    role = PRODUCTS.get(d.product, d.product)
    if d.files and d.dirs:
        fn, sfn = _AUDITORS[d.product]
        ff.extend(fn(d))
        try:
            summary = sfn(d)
            role = summary.get("role", role)
        except Exception as e:
            ff.append(finding("FTP-091", file=d.display, evidence=type(e).__name__ + ": " + str(e)))
        _safe_run(ff, lambda: check_perms(d), d.display)
        _safe_run(ff, lambda: check_platform(d), d.display)
        ff.append(finding("FTP-090", file=d.display,
                          evidence=role + ", " + str(len(d.dirs)) + " directives, " + str(len(d.files)) +
                          " file(s)"))
    elif d.files:
        ff.append(finding("FTP-090", file=d.display, evidence="no directives found — security checks skipped"))
    ff = sort_findings(dedupe(ff))
    return {
        "target": d.display, "path": str(d.paths[0]),
        "kind": d.product, "role": role, "summary": summary, "findings": ff,
        "score": compute_score(ff), "elapsed": round(time.time() - t0, 3),
        "timestamp": stamp(utc=True) + "Z",
    }
