from __future__ import annotations

from pathlib import Path
from typing import List, Optional
import argparse
import csv
import io
import json
import sys

from .identity_constants import __version__, __website__
from .colour_design_system import no_color, set_no_color
from .config import CONFIG
from .config_parser import RedisConf
from .demo_selftest import run_demo
from .discovery import discover, drop_fragments
from .exports import EXPORTERS, _md_esc
from .finding_model import SEVERITIES, sev_at_least
from .interactive_modules import HARDENED_TEMPLATE
from .orchestration import audit_targets, filter_min, worst_severity
from .path_helpers import Ctx
from .rendering import render_result
from .rule_catalogue import RULES
from .safe_probe import parse_hostport

# ═══════════════════════════════════════════════════════════════
# CLI mode
# ═══════════════════════════════════════════════════════════════


_EPILOG = """examples:
  ORedisX --conf /etc/redis/redis.conf           audit one file (+ includes)
  ORedisX --root /mnt/image                      discover & audit an offline tree
  ORedisX --scan                                 discover configs on this host
  ORedisX --conf redis.conf --probe 10.0.0.5:6379 --timeout 2
  ORedisX --root /mnt/img --format sarif -o oredisx.sarif
  ORedisX --conf redis.conf --min-severity medium --fail-on high
  ORedisX --list-rules
  ORedisX --demo                                 self-test (exit 3 if a detection is missed)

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
    if fmt == "json":
        return json.dumps(list(RULES.values()), indent=2)
    if fmt == "csv":
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["id", "severity", "category", "title", "cwe", "mitre", "remediation"])
        for r in RULES.values():
            w.writerow([r["id"], r["severity"], r["category"], r["title"], r["cwe"], r["mitre"],
                        r["remediation"]])
        return buf.getvalue()
    if fmt == "md":
        L = ["| ID | Severity | Category | Title | CWE | ATT&CK |", "|---|---|---|---|---|---|"]
        for r in RULES.values():
            L.append("| " + " | ".join([r["id"], r["severity"], r["category"], _md_esc(r["title"]),
                                        r["cwe"], r["mitre"]]) + " |")
        return "\n".join(L)
    L = []
    for r in RULES.values():
        L.append(r["id"].ljust(9) + r["severity"].upper().ljust(10) + r["category"].ljust(13) +
                 r["title"] + ("  [" + " ".join(x for x in (r["cwe"], r["mitre"]) if x) + "]"
                               if r["cwe"] or r["mitre"] else ""))
    return "\n".join(L)

def cli_main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="ORedisX", epilog=_EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter,
        description="ORedisX — offline Redis / Valkey / KeyDB configuration auditor")
    parser.add_argument("-c", "--conf", metavar="FILE", action="append",
                        help="config file to audit (repeatable)")
    parser.add_argument("-r", "--root", metavar="DIR",
                        help="offline filesystem root; discover configs & resolve paths inside it")
    parser.add_argument("--scan", action="store_true",
                        help="discover configs on this host (or under --root)")
    parser.add_argument("--probe", metavar="HOST:PORT",
                        help="optional safe live probe (PING / INFO only, never AUTH)")
    parser.add_argument("--timeout", type=float, help="probe timeout in seconds (default 3)")
    parser.add_argument("--min-severity", choices=SEVERITIES, help="hide findings below this level")
    parser.add_argument("--fail-on", choices=["none"] + SEVERITIES[:5],
                        help="exit 2 if any finding is at/above this severity")
    parser.add_argument("-f", "--format", choices=list(EXPORTERS), help="report format")
    parser.add_argument("--json", action="store_true", help="shortcut for --format json")
    parser.add_argument("--sarif", action="store_true", help="shortcut for --format sarif")
    parser.add_argument("-o", "--output", help="write report to file")
    parser.add_argument("--no-includes", action="store_true", help="do not follow include directives")
    parser.add_argument("--no-perms", action="store_true", help="skip file-permission checks")
    parser.add_argument("--no-units", action="store_true", help="skip systemd unit checks")
    parser.add_argument("--show-secrets", action="store_true", help="do not mask secrets in output")
    parser.add_argument("--list-rules", action="store_true", help="print the rule catalogue")
    parser.add_argument("--template", action="store_true", help="print a hardened config template")
    parser.add_argument("--demo", action="store_true", help="run the built-in self-test")
    parser.add_argument("-q", "--quiet", action="store_true", help="compact output (no refs / fixes)")
    parser.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    parser.add_argument("--version", action="version",
                        version=f"ORedisX {__version__} — Professional Edition ({__website__})")
    args = parser.parse_args(argv)

    if args.no_color:
        set_no_color(True)
    if args.no_includes:
        CONFIG["follow_includes"] = False
    if args.no_perms:
        CONFIG["check_perms"] = False
    if args.show_secrets:
        CONFIG["show_pass"] = True
    if args.timeout is not None and not 0.2 <= args.timeout <= 60:
        parser.error("--timeout must be between 0.2 and 60 seconds")
    fmt = "json" if args.json else ("sarif" if args.sarif else (args.format or "txt"))

    if args.list_rules:
        return _emit(_list_rules_text(fmt), args.output)
    if args.template:
        return _emit(HARDENED_TEMPLATE, args.output)
    if args.demo:
        return run_demo(verbose=not args.quiet)

    if args.root and not Path(args.root).expanduser().is_dir():
        print(f"[ERROR] --root is not a directory: {args.root}", file=sys.stderr)
        return 1
    ctx = Ctx(args.root)
    paths: List[Path] = []
    for c in args.conf or []:
        p = ctx.real(c) if (ctx.root and c.startswith("/") and
                            not Path(c).expanduser().exists()) else Path(c).expanduser()
        if not p.is_file():
            print(f"[ERROR] config not found: {c}", file=sys.stderr)
            return 1
        paths.append(p)
    with_units = False
    if args.root or args.scan:
        base = ctx.root if ctx.root else Path("/")
        found = discover(base)
        confs = drop_fragments([RedisConf(f, ctx).load() for f in found])
        known = {str(p.resolve()) for p in paths}
        for c in confs:
            if str(c.path.resolve()) not in known:
                paths.append(c.path)
        with_units = not args.no_units
        if not found:
            print(f"[!] no Redis-family configs discovered under {base}", file=sys.stderr)
    if not paths and not args.probe:
        if args.root or args.scan:
            return 0
        parser.print_help()
        return 0
    if args.probe:
        try:
            parse_hostport(args.probe)
        except ValueError as e:
            print(f"[ERROR] invalid --probe target: {e}", file=sys.stderr)
            return 1

    result = audit_targets(paths, ctx, with_units=with_units, probe_target=args.probe,
                           probe_timeout=args.timeout)
    min_sev = args.min_severity or CONFIG.get("min_severity", "info")
    shown = filter_min(result, min_sev)

    rc = 0
    if fmt != "txt" or args.output:
        rc = _emit(EXPORTERS[fmt][0](shown), args.output)
    else:
        render_result(shown, verbose=not args.quiet)
    fail_on = args.fail_on or CONFIG.get("fail_on", "none")
    if fail_on and fail_on != "none":
        ws = worst_severity(result)
        if sev_at_least(ws, fail_on) and ws != "pass":
            print(f"[FAIL] worst severity '{ws}' ≥ --fail-on '{fail_on}'", file=sys.stderr)
            return 2
    return rc
