from __future__ import annotations

from typing import Any, Dict, List, Set, Tuple
import csv
import io
import json
import re

from .identity_constants import __version__, __website__
from .finding_model import SEVERITIES, _SARIF_LEVEL
from .rule_catalogue import RULES

# ═══════════════════════════════════════════════════════════════
# Exports — TXT / MD / JSON / CSV / SARIF
# ═══════════════════════════════════════════════════════════════


def report_to_txt(result: Dict[str, Any]) -> str:
    L: List[str] = []
    L.append("ORedisX " + __version__ + " — Redis / Valkey / KeyDB configuration audit")
    L.append("Generated: " + result["generated"] + "   Website: " + __website__)
    if result.get("root"):
        L.append("Root     : " + result["root"])
    L.append("=" * 78)
    for r in result["reports"]:
        sc = r["score"]
        L.append("")
        L.append("TARGET: " + r["target"] + "   flavour=" + str(r["flavor"]) +
                 "   score=" + str(sc["score"]) + "/100 grade=" + sc["grade"])
        L.append("-" * 78)
        s = r.get("summary") or {}
        if s:
            L.append("  bind=" + " ".join(s.get("bind", [])) + "  port=" + str(s.get("port")) +
                     "  tls-port=" + str(s.get("tls_port")) + "  protected-mode=" +
                     str(s.get("protected_mode")) + "  auth=" + str(s.get("auth")))
        for f in r["findings"]:
            loc = f["file"] + (":" + str(f["line"]) if f["line"] else "")
            L.append("  [" + f["severity"].upper() + "] " + f["rule"] + " " + f["title"])
            if f["evidence"]:
                L.append("      evidence : " + f["evidence"])
            if loc:
                L.append("      location : " + loc)
            if f["cwe"] or f["mitre"]:
                L.append("      refs     : " + " ".join(x for x in (f["cwe"], f["mitre"]) if x))
            if f["fix"] and f["severity"] not in ("info", "pass"):
                L.append("      fix      : " + f["fix"])
    ov = result["overall"]
    L.append("")
    L.append("=" * 78)
    L.append("OVERALL: " + str(ov["score"]) + "/100 grade " + ov["grade"] + "  " +
             ", ".join(k + "=" + str(v) for k, v in ov["counts"].items() if v))
    return "\n".join(L) + "\n"

def _md_esc(s: str) -> str:
    return str(s).replace("|", "\\|").replace("\n", " ")

def report_to_md(result: Dict[str, Any]) -> str:
    L: List[str] = ["# ORedisX audit report", ""]
    L.append("*Generated " + result["generated"] + " by ORedisX " + __version__ +
             " — " + __website__ + "*")
    L.append("")
    ov = result["overall"]
    L.append("**Overall:** " + str(ov["score"]) + "/100 — grade **" + ov["grade"] + "**")
    L.append("")
    L.append("| Severity | Count |")
    L.append("|---|---|")
    for s in SEVERITIES[:5]:
        L.append("| " + s + " | " + str(ov["counts"].get(s, 0)) + " |")
    for r in result["reports"]:
        sc = r["score"]
        L.append("")
        L.append("## " + _md_esc(r["target"]))
        L.append("")
        L.append("Flavour: `" + str(r["flavor"]) + "` · Score: **" + str(sc["score"]) +
                 "** · Grade: **" + sc["grade"] + "**")
        s = r.get("summary") or {}
        if s:
            L.append("")
            L.append("| Setting | Value |")
            L.append("|---|---|")
            for k in ("bind", "port", "tls_port", "protected_mode", "auth", "dir", "dbfilename",
                      "replicaof"):
                v = s.get(k)
                if isinstance(v, list):
                    v = " ".join(v)
                L.append("| " + k + " | `" + _md_esc(v or "-") + "` |")
        L.append("")
        L.append("| Sev | Rule | Finding | Evidence | Location | CWE | ATT&CK |")
        L.append("|---|---|---|---|---|---|---|")
        for f in r["findings"]:
            loc = f["file"] + (":" + str(f["line"]) if f["line"] else "")
            L.append("| " + f["severity"] + " | " + f["rule"] + " | " + _md_esc(f["title"]) +
                     " | " + _md_esc(f["evidence"]) + " | " + _md_esc(loc) + " | " +
                     f["cwe"] + " | " + f["mitre"] + " |")
        fixes = [f for f in r["findings"] if f["severity"] not in ("info", "pass")]
        if fixes:
            L.append("")
            L.append("### Remediation")
            L.append("")
            done: Set[str] = set()
            for f in fixes:
                if f["rule"] in done:
                    continue
                done.add(f["rule"])
                L.append("- **" + f["rule"] + " " + _md_esc(f["title"]) + "** — " + _md_esc(f["fix"]))
    return "\n".join(L) + "\n"

def report_to_json(result: Dict[str, Any]) -> str:
    return json.dumps(result, indent=2, default=str)

def report_to_csv(result: Dict[str, Any]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["target", "rule", "severity", "category", "title", "evidence", "file", "line",
                "cwe", "mitre", "remediation"])
    for r in result["reports"]:
        for f in r["findings"]:
            w.writerow([r["target"], f["rule"], f["severity"], f["category"], f["title"],
                        f["evidence"], f["file"], f["line"], f["cwe"], f["mitre"], f["fix"]])
    return buf.getvalue()

def report_to_sarif(result: Dict[str, Any]) -> str:
    used: List[str] = []
    for r in result["reports"]:
        for f in r["findings"]:
            if f["rule"] not in used:
                used.append(f["rule"])
    rules = []
    for rid in used:
        m = RULES.get(rid, {})
        tags = [t for t in (m.get("cwe", ""), ("attack/" + m["mitre"]) if m.get("mitre") else "",
                            m.get("category", "")) if t]
        rules.append({
            "id": rid, "name": re.sub(r"[^A-Za-z0-9]+", "", m.get("title", rid).title())[:60],
            "shortDescription": {"text": m.get("title", rid)},
            "fullDescription": {"text": m.get("description", "")},
            "help": {"text": m.get("remediation", "")},
            "defaultConfiguration": {"level": _SARIF_LEVEL.get(m.get("severity", "info"), "note")},
            "properties": {"tags": tags, "security-severity": str(
                {"critical": 9.5, "high": 7.5, "medium": 5.0, "low": 3.0}.get(
                    m.get("severity", ""), 0.0))},
        })
    results = []
    for r in result["reports"]:
        for f in r["findings"]:
            if f["severity"] == "pass":
                continue
            loc: Dict[str, Any] = {"physicalLocation": {"artifactLocation": {
                "uri": (f["file"] or r["target"]).lstrip("/") if not
                re.match(r"^[\w.-]+:\d+$", f["file"] or "") else f["file"]}}}
            if f["line"]:
                loc["physicalLocation"]["region"] = {"startLine": f["line"]}
            results.append({
                "ruleId": f["rule"], "ruleIndex": used.index(f["rule"]),
                "level": _SARIF_LEVEL.get(f["severity"], "note"),
                "message": {"text": f["title"] + (" — " + f["evidence"] if f["evidence"] else "")},
                "locations": [loc],
                "properties": {"severity": f["severity"], "cwe": f["cwe"], "mitre": f["mitre"]},
            })
    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "ORedisX", "version": __version__,
                                      "informationUri": "https://" + __website__,
                                      "rules": rules}},
                  "results": results}],
    }
    return json.dumps(doc, indent=2)

EXPORTERS: Dict[str, Tuple[Any, str]] = {
    "txt": (report_to_txt, ".txt"), "md": (report_to_md, ".md"),
    "json": (report_to_json, ".json"), "csv": (report_to_csv, ".csv"),
    "sarif": (report_to_sarif, ".sarif"),
}
