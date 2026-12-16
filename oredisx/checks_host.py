from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List
import difflib
import glob
import stat

from .config import CONFIG
from .config_parser import AclModel, RedisConf
from .knowledge_base import KNOWN_DIRECTIVES, SECURITY_DIRECTIVES, SENTINEL_DIRECTIVES
from .path_helpers import Ctx, file_mode, is_sticky, is_world_readable, is_world_writable, mode_str
from .rule_catalogue import finding

# ═══════════════════════════════════════════════════════════════
# Checks — permissions / hardening / service units
# ═══════════════════════════════════════════════════════════════


def conf_has_secrets(conf: RedisConf, disp: str) -> List[str]:
    keys: List[str] = []
    for d in conf.directives:
        if d.file != disp:
            continue
        if d.name in ("requirepass", "masterauth", "tls-key-file-pass", "tls-client-key-file-pass") \
                and d.first:
            keys.append(d.name)
        elif d.name == "user" and any(a.startswith(">") for a in d.args):
            keys.append("user " + d.first)
        elif d.name == "sentinel" and d.args and d.args[0].lower() in ("auth-pass",
                                                                       "sentinel-pass"):
            keys.append("sentinel " + d.args[0])
    return keys

def check_perms(conf: RedisConf, acl: AclModel) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    if not CONFIG.get("check_perms", True):
        return out
    for idx, (real, disp) in enumerate(conf.files):
        m = file_mode(real)
        if m is None:
            continue
        if m & stat.S_IWOTH or is_world_writable(real.parent) and not is_sticky(real.parent):
            rid = "RDX-043" if idx == 0 else "RDX-112"
            out.append(finding(rid, file=disp, severity="critical" if idx == 0 else "high",
                               evidence=disp + " mode " + oct(m)[2:].zfill(4) +
                               ("" if m & stat.S_IWOTH else " (parent dir world-writable)")))
        elif m & stat.S_IWGRP and idx > 0:
            out.append(finding("RDX-112", file=disp, severity="medium",
                               evidence=disp + " mode " + oct(m)[2:].zfill(4) + " (group-writable)"))
        secrets = conf_has_secrets(conf, disp)
        if secrets and m & stat.S_IROTH:
            out.append(finding("RDX-042", file=disp,
                               evidence=disp + " mode " + oct(m)[2:].zfill(4) + " exposes " +
                               ", ".join(sorted(set(secrets)))))
            if "masterauth" in secrets:
                ma = conf.last("masterauth")
                out.append(finding("RDX-040", file=disp, line=ma.line if ma else 0,
                                   evidence="masterauth in " + disp + " (mode " +
                                   oct(m)[2:].zfill(4) + ")"))
    if acl.aclfile_real is not None and acl.aclfile_real.exists():
        ar = acl.aclfile_real
        disp = conf.ctx.display(ar)
        if is_world_writable(ar):
            out.append(finding("RDX-043", file=disp, evidence=disp + " mode " + mode_str(ar)))
        elif is_world_readable(ar):
            out.append(finding("RDX-046", file=disp, evidence=disp + " mode " + mode_str(ar),
                               severity="high" if any(u.plain for u in acl.users.values())
                               else "medium"))
    return out

# ═══════════════════════════════════════════════════════════════
# CHECKS — HARDENING & HYGIENE
# ═══════════════════════════════════════════════════════════════

def check_hardening(conf: RedisConf) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    if conf.is_sentinel:
        return out
    if not conf.has("maxmemory") or conf.get("maxmemory").strip() in ("0", ""):
        out.append(finding("RDX-100", file=conf.display, evidence="maxmemory 0 / unset"))
    if conf.get("loglevel").strip().lower() in ("debug", "verbose"):
        f, ln = conf.where("loglevel")
        out.append(finding("RDX-101", file=f, line=ln, evidence="loglevel " + conf.get("loglevel"),
                           severity="low" if conf.get("loglevel").lower() == "debug" else "info"))
    if conf.yes("daemonize") and conf.has("logfile") and conf.get("logfile").strip() in ("", '""') \
            and not conf.yes("syslog-enabled"):
        f, ln = conf.where("logfile")
        out.append(finding("RDX-102", file=f, line=ln, evidence='daemonize yes, logfile ""'))
    mc = conf.int_of("maxclients", 10000)
    if mc > 50000:
        f, ln = conf.where("maxclients")
        out.append(finding("RDX-105", file=f, line=ln, evidence="maxclients " + str(mc)))
    return out

def check_hygiene(conf: RedisConf) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    known = SENTINEL_DIRECTIVES | KNOWN_DIRECTIVES if conf.is_sentinel else KNOWN_DIRECTIVES
    pool = sorted(known)
    for d in conf.directives:
        if d.name in known or d.name == "sentinel":
            continue
        sugg = difflib.get_close_matches(d.name.replace("_", "-"), pool, n=1, cutoff=0.75)
        sec = bool(sugg and sugg[0] in SECURITY_DIRECTIVES)
        out.append(finding("RDX-110", file=d.file, line=d.line,
                           severity="medium" if sec else "low",
                           evidence=d.name + (" → did you mean '" + sugg[0] + "'?" if sugg else "")))
    for name in SECURITY_DIRECTIVES - {"requirepass"}:
        occ = conf.all(name)
        if len(occ) > 1 and len({o.value for o in occ}) > 1:
            out.append(finding("RDX-045", file=occ[-1].file, line=occ[-1].line,
                               evidence=name + " set " + str(len(occ)) + "× (" +
                               " → ".join(o.value or '""' for o in occ) + "); effective: " +
                               (occ[-1].value or '""')))
    for target, d in conf.missing_includes:
        out.append(finding("RDX-111", file=d.file, line=d.line, evidence="include " + target))
    for disp, no, raw, why in conf.parse_errors:
        out.append(finding("RDX-113", file=disp, line=no, evidence=(raw.strip()[:80] + " — " + why)
                           if raw else why))
    for d in conf.directives:
        if d.name in ("bind", "port", "protected-mode", "dir", "dbfilename", "requirepass",
                      "masterauth", "tls-port") and not d.args:
            out.append(finding("RDX-113", file=d.file, line=d.line,
                               evidence=d.name + " without argument"))
    return out

# ═══════════════════════════════════════════════════════════════
# CHECKS — SERVICE UNITS (systemd, --root aware)
# ═══════════════════════════════════════════════════════════════

_UNIT_GLOBS: List[str] = [
    "etc/systemd/system/redis*.service", "etc/systemd/system/valkey*.service",
    "etc/systemd/system/keydb*.service", "lib/systemd/system/redis*.service",
    "lib/systemd/system/valkey*.service", "lib/systemd/system/keydb*.service",
    "usr/lib/systemd/system/redis*.service", "usr/lib/systemd/system/valkey*.service",
    "usr/lib/systemd/system/keydb*.service",
    "etc/systemd/system/redis*.service.d/*.conf", "etc/systemd/system/valkey*.service.d/*.conf",
]

def parse_unit(text: str) -> Dict[str, str]:
    kv: Dict[str, str] = {}
    sect = ""
    for raw in text.splitlines():
        s = raw.strip()
        if not s or s.startswith(("#", ";")):
            continue
        if s.startswith("[") and s.endswith("]"):
            sect = s[1:-1]
            continue
        if "=" in s and sect == "Service":
            k, v = s.split("=", 1)
            kv[k.strip()] = v.strip()
    return kv

def check_units(ctx: Ctx) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    base = ctx.root if ctx.root else Path("/")
    units: Dict[str, Dict[str, str]] = {}
    files: Dict[str, str] = {}
    for g in _UNIT_GLOBS:
        for m in sorted(glob.glob(str(base / g))):
            p = Path(m)
            try:
                kv = parse_unit(p.read_text(encoding="utf-8", errors="replace"))
            except OSError:
                continue
            name = p.name if p.suffix == ".service" else p.parent.name[:-2]
            units.setdefault(name, {}).update(kv)
            files.setdefault(name, ctx.display(p))
    for name, kv in units.items():
        user = kv.get("User", "").strip()
        disp = files.get(name, name)
        if not user or user in ("root", "0"):
            if kv.get("DynamicUser", "").lower() not in ("yes", "true", "1"):
                out.append(finding("RDX-103", file=disp,
                                   evidence=name + ": User=" + (user or "<unset → root>")))
        hard = [k for k in ("NoNewPrivileges", "ProtectSystem", "PrivateTmp", "ProtectHome")
                if kv.get(k, "").lower() not in ("", "no", "false", "0")]
        if len(hard) < 2:
            out.append(finding("RDX-104", file=disp,
                               evidence=name + ": present=" + (",".join(hard) or "none")))
    return out
