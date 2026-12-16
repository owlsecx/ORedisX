from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple
import time

from .identity_constants import __version__
from .checks_crypto_data import check_persistence, check_replication, check_tls
from .checks_exposure import check_auth, check_commands, check_network
from .checks_host import check_hardening, check_hygiene, check_perms, check_units
from .colour_design_system import C
from .config_parser import RedisConf, auth_mode, build_acl
from .finding_model import SEVERITIES, _SEV_PENALTY, _SEV_RANK, sev_at_least
from .path_helpers import Ctx
from .rule_catalogue import finding
from .safe_probe import probe
from .ui_primitives import stamp

# ═══════════════════════════════════════════════════════════════
# Audit orchestration & scoring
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

def audit_conf(path: Path, ctx: Ctx) -> Dict[str, Any]:
    t0 = time.time()
    conf = RedisConf(path, ctx).load()
    acl = build_acl(conf)
    ff: List[Dict[str, Any]] = []
    for fn in (lambda: check_network(conf, acl), lambda: check_auth(conf, acl),
               lambda: check_commands(conf, acl), lambda: check_tls(conf),
               lambda: check_persistence(conf), lambda: check_replication(conf, acl),
               lambda: check_perms(conf, acl), lambda: check_hardening(conf),
               lambda: check_hygiene(conf)):
        try:
            ff.extend(fn())
        except Exception as e:  # never let one check kill the audit
            ff.append(finding("RDX-113", title="Internal check error",
                              evidence=type(e).__name__ + ": " + str(e), file=conf.display,
                              severity="info"))
    ff.append(finding("RDX-114", file=conf.display,
                      evidence=conf.flavor + (" sentinel" if conf.is_sentinel else "") +
                      ", " + str(len(conf.directives)) + " directives in " +
                      str(len(conf.files)) + " file(s), auth=" + auth_mode(conf)))
    ff = sort_findings(dedupe(ff))
    return {
        "target": conf.display, "path": str(path), "flavor": conf.flavor,
        "sentinel": conf.is_sentinel, "summary": conf.summary(),
        "acl": [u.to_dict() for u in acl.users.values()],
        "findings": ff, "score": compute_score(ff),
        "elapsed": round(time.time() - t0, 3), "timestamp": stamp(utc=True) + "Z",
    }

def audit_targets(paths: List[Path], ctx: Ctx, with_units: bool = False,
                  probe_target: Optional[str] = None,
                  probe_timeout: Optional[float] = None) -> Dict[str, Any]:
    reports = []
    for p in paths:
        reports.append(audit_conf(p, ctx))
    extra: List[Dict[str, Any]] = []
    if with_units:
        extra.extend(check_units(ctx))
    pr = None
    if probe_target:
        pr = probe(probe_target, probe_timeout)
        extra.extend(pr["findings"])
    if extra:
        extra = sort_findings(dedupe(extra))
        reports.append({"target": "(host / live probe)", "path": "", "flavor": "-",
                        "sentinel": False, "summary": {}, "acl": [], "findings": extra,
                        "score": compute_score(extra), "elapsed": 0.0,
                        "timestamp": stamp(utc=True) + "Z"})
    allf = [f for r in reports for f in r["findings"]]
    return {"tool": "ORedisX", "version": __version__, "generated": stamp(utc=True) + "Z",
            "root": str(ctx.root) if ctx.root else None, "reports": reports,
            "probe": {k: v for k, v in pr.items() if k != "findings"} if pr else None,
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
