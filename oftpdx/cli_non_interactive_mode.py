from __future__ import annotations

from .accepted import apply_accepted, load_accepted
from .compare import DIFF_FORMATS, compare_reports, load_report, render_diff
from .colour_design_system import _strip_ansi






from .recognise import known_only
from .presence import denied_notes
import contextlib
from .presence import path_exists, path_is_dir, path_is_file
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
import argparse
import csv
import io
import json
import sys

from .identity_constants import __edition__, __website__
from .colour_design_system import no_color, set_no_color
from .config import CONFIG
from .demo_selftest import run_demo
from .discovery import audit_targets, discover, filter_min, worst_severity
from .exports import EXPORTERS, _md_esc
from .finding_model import PRODUCTS, SEVERITIES, sev_at_least
from .hardened_templates import explain_rule, template_text
from .path_helpers import Ctx
from .rendering import render_result
from .rule_catalogue import RULES

# ═══════════════════════════════════════════════════════════════
# CLI MODE
# ═══════════════════════════════════════════════════════════════


_EPILOG = """examples:
  OFtpdX --vsftpd /etc/vsftpd.conf                        audit vsftpd (+ user_list / ftpusers)
  OFtpdX --proftpd /etc/proftpd/proftpd.conf              audit ProFTPD (Includes followed)
  OFtpdX --pureftpd /etc/pure-ftpd                        audit Pure-FTPd (conf/ one-file-per-option)
  OFtpdX --root /mnt/image                                discover & audit an offline tree
  OFtpdX --scan                                           discover configs on this host
  OFtpdX --root /mnt/img --sarif -o oftpdx.sarif --min-severity medium --fail-on high
  OFtpdX --list-rules --format md
  OFtpdX --explain PRO-016
  OFtpdX --template vsftpd > vsftpd-hardened.conf
  OFtpdX --demo                                           self-test (exit 3 if a detection is missed)

  OFtpdX … -o report.html --accept accepted.json      known exceptions stay out of the score
  OFtpdX … --baseline old.json                        what is new, what was resolved
exit codes: 0 ok · 1 error · 2 --fail-on threshold reached · 3 demo self-test failed
"""

def _emit(text: str, out: Optional[str]) -> int:
    if out:
        try:
            p = Path(out).expanduser()
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
            print(f"[+] written {p} ({p.stat().st_size} bytes)", file=sys.stderr)
        except OSError as e:
            print(f"[ERROR] cannot write {out}: {e}", file=sys.stderr)
            return 1
    else:
        print(text)
    return 0

def _list_rules_text(fmt: str) -> str:
    rules = [RULES[k] for k in sorted(RULES)]
    if fmt in ("json", "sarif"):
        return json.dumps(rules, indent=2)
    if fmt == "csv":
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["id", "severity", "category", "product", "title", "cwe", "mitre", "remediation"])
        for r in rules:
            w.writerow([r["id"], r["severity"], r["category"], r["product"], r["title"], r["cwe"], r["mitre"],
                        r["remediation"]])
        return buf.getvalue()
    if fmt == "md":
        L = ["| ID | Severity | Product | Category | Title | CWE | ATT&CK |", "|---|---|---|---|---|---|---|"]
        for r in rules:
            L.append("| " + " | ".join([r["id"], r["severity"], r["product"], r["category"], _md_esc(r["title"]),
                                        r["cwe"], r["mitre"]]) + " |")
        return "\n".join(L)
    L = []
    for r in rules:
        L.append(r["id"].ljust(9) + r["severity"].upper().ljust(10) + r["product"].ljust(10) +
                 r["category"].ljust(12) + r["title"] +
                 ("  [" + " ".join(x for x in (r["cwe"], r["mitre"]) if x) + "]" if r["cwe"] or r["mitre"] else ""))
    return "\n".join(L)

def _resolve_input(ctx: Ctx, c: str) -> Optional[Path]:
    p = ctx.real(c) if (ctx.root and c.startswith("/") and
                        not path_exists(Path(c).expanduser())) else Path(c).expanduser()
    return p if (path_is_file(p) or path_is_dir(p)) else None


def _show_diff(diff: Dict[str, Any], fmt: str, args: argparse.Namespace) -> int:
    """Print or save a comparison; --fail-on looks at the new findings."""
    if fmt not in DIFF_FORMATS:
        print(f"[ERROR] a comparison cannot be written as {fmt}", file=sys.stderr)
        return 1
    rc = 0
    if fmt != "txt" or args.output:
        rc = _emit(DIFF_FORMATS[fmt](diff), args.output)
    else:
        render_diff(diff)
    floor = args.fail_on or CONFIG.get("fail_on", "none")
    if floor != "none" and any(sev_at_least(f["severity"], floor) for f in diff["added"]):
        print(f"[FAIL] new finding at or above --fail-on '{floor}'", file=sys.stderr)
        return 2
    return rc


def cli_main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="OFtpdX", epilog=_EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter,
        description="OFtpdX — offline, read-only vsftpd / ProFTPD / Pure-FTPd configuration auditor")
    parser.add_argument("--vsftpd", metavar="FILE/DIR", action="append", help="vsftpd.conf or its directory (repeatable)")
    parser.add_argument("--proftpd", metavar="FILE/DIR", action="append",
                        help="proftpd.conf or /etc/proftpd (Includes followed; repeatable)")
    parser.add_argument("--pureftpd", metavar="DIR/FILE", action="append",
                        help="/etc/pure-ftpd (conf/ dir) or pure-ftpd.conf (repeatable)")
    parser.add_argument("-r", "--root", metavar="DIR",
                        help="offline filesystem root; discover configs & resolve paths inside it")
    parser.add_argument("--scan", action="store_true", help="discover configs on this host (or under --root)")
    parser.add_argument("--min-severity", choices=SEVERITIES, help="hide findings below this level")
    parser.add_argument("--fail-on", choices=["none"] + SEVERITIES[:5],
                        help="exit 2 if any finding is at/above this severity")
    parser.add_argument("-f", "--format", choices=list(EXPORTERS), help="report format")
    parser.add_argument("--json", action="store_true", help="shortcut for --format json")
    parser.add_argument("--sarif", action="store_true", help="shortcut for --format sarif")
    parser.add_argument("--md", action="store_true", help="shortcut for --format md")
    parser.add_argument("--csv", action="store_true", help="shortcut for --format csv")
    parser.add_argument("--html", action="store_true", help="shortcut for --format html")
    parser.add_argument("-o", "--output", metavar="FILE",
                        help="write the report to a file; its ending decides the format")
    parser.add_argument("--accept", metavar="FILE", help="JSON list of accepted findings (see the README)")
    parser.add_argument("--baseline", metavar="OLD.json",
                        help="audit, then show what is new and what was resolved since a saved report")
    parser.add_argument("--compare", nargs=2, metavar=("OLD.json", "NEW.json"), help="compare two saved reports")
    parser.add_argument("--no-perms", action="store_true", help="skip file permission checks")
    parser.add_argument("--no-platform", action="store_true", help="skip SFTP / package EOL checks")
    parser.add_argument("--show-secrets", action="store_true", help="do not mask secrets in output")
    parser.add_argument("--list-rules", action="store_true", help="print the rule catalogue")
    parser.add_argument("--explain", metavar="RULE", help="explain one rule (e.g. VSF-009)")
    parser.add_argument("--template", nargs="?", const="all", choices=["all"] + list(PRODUCTS),
                        help="print a hardened configuration template")
    parser.add_argument("--demo", action="store_true", help="run the built-in self-test")
    parser.add_argument("-q", "--quiet", action="store_true", help="compact output (no refs / fixes)")
    parser.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    parser.add_argument("--version", action="version",
                        version=f"OFtpdX {__edition__} ({__website__})")
    args = parser.parse_args(argv)

    if args.no_color:
        set_no_color(True)
    if args.no_perms:
        CONFIG["check_perms"] = False
    if args.no_platform:
        CONFIG["check_platform"] = False
    if args.show_secrets:
        CONFIG["show_secrets"] = True
    by_name = Path(args.output).suffix.lower().lstrip(".") if args.output else ""
    fmt = next((k for k in EXPORTERS if k != "txt" and getattr(args, k, False)), "") or args.format or (
        by_name if by_name in EXPORTERS else "txt")
    if args.compare:
        try:
            return _show_diff(compare_reports(*map(load_report, args.compare)), fmt, args)
        except (OSError, ValueError) as e:
            print(f"[ERROR] {e}", file=sys.stderr)
            return 1

    if args.list_rules:
        return _emit(_list_rules_text(fmt), args.output)
    if args.explain:
        txt = explain_rule(args.explain)
        if not txt:
            print(f"[ERROR] unknown rule: {args.explain}", file=sys.stderr)
            return 1
        return _emit(txt, args.output)
    if args.template:
        return _emit(template_text(args.template), args.output)
    if args.demo:
        if fmt != "txt":
            print("[ERROR] --demo writes plain text only", file=sys.stderr)
            return 1
        if not args.output:
            return run_demo(verbose=not args.quiet)
        with contextlib.redirect_stdout(io.StringIO()) as shown_text:
            rc = run_demo(verbose=not args.quiet)
        return _emit(_strip_ansi(shown_text.getvalue()), args.output) or rc

    if args.root and not path_is_dir(Path(args.root).expanduser()):
        print(f"[ERROR] --root is not a directory: {args.root}", file=sys.stderr)
        return 1
    ctx = Ctx(args.root, local=bool(args.scan and not args.root))
    targets: Dict[str, List[Path]] = {k: [] for k in PRODUCTS}
    for key, vals in (("vsftpd", args.vsftpd), ("proftpd", args.proftpd), ("pureftpd", args.pureftpd)):
        for c in vals or []:
            p = _resolve_input(ctx, c)
            if p is None:
                print(f"[ERROR] not found: {c}", file=sys.stderr)
                return 1
            targets[key].append(p)
    named = {str(p) for p in [p for v in targets.values() for p in v]}
    if args.root or args.scan:
        base = ctx.root if ctx.root else Path("/")
        found = discover(base)
        known = {str(p.resolve()) for g in targets.values() for p in g}
        for k, v in found.items():
            for p in v:
                if str(p.resolve()) not in known:
                    targets[k].append(p)
        if not any(found.values()):
            print(f"[!] no FTP server configs discovered under {base}", file=sys.stderr)
    if not any(targets.values()):
        if args.root or args.scan:
            return 1
        parser.print_help()
        return 0

    accepted = []
    if args.accept or CONFIG.get("accept_file"):
        try:
            accepted = load_accepted(args.accept or CONFIG["accept_file"])
        except (OSError, ValueError) as e:
            print(f"[ERROR] {e}", file=sys.stderr)
            return 1
    skipped: List[Tuple[Path, str]] = []
    targets = known_only(targets, skipped)
    for p, why in skipped:
        print(("[ERROR] " if str(p) in named else "[!] skipped, ") + f"not graded: {p} ({why})", file=sys.stderr)
    if not (any(targets.values())):
        return 1
    result = audit_targets(targets, ctx)
    if not result["reports"]:
        print("[ERROR] nothing to audit", file=sys.stderr)
        return 1
    if accepted:
        result = apply_accepted(result, accepted)
    result["notes"] = (result.get("notes") or []) + denied_notes()
    min_sev = args.min_severity or CONFIG.get("min_severity", "info")
    shown = dict(filter_min(result, min_sev), min_severity=min_sev)
    if args.baseline:
        try:
            return _show_diff(compare_reports(load_report(args.baseline), shown), fmt, args)
        except (OSError, ValueError) as e:
            print(f"[ERROR] {e}", file=sys.stderr)
            return 1
    rc = 1 if any(str(p) in named for p, _ in skipped) else 0
    if fmt != "txt" or args.output:
        rc = _emit(EXPORTERS[fmt][0](shown), args.output) or rc
    else:
        render_result(shown, verbose=not args.quiet)
    fail_on = args.fail_on or CONFIG.get("fail_on", "none")
    if fail_on and fail_on != "none":
        ws = worst_severity(result)
        if sev_at_least(ws, fail_on) and ws != "pass":
            print(f"[FAIL] worst severity '{ws}' ≥ --fail-on '{fail_on}'", file=sys.stderr)
            return 2
    return rc
