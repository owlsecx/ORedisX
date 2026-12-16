from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple
import re

from .config_parser import AclModel, Directive, RedisConf, mask_secret
from .knowledge_base import DANGEROUS_COMMANDS, _ACL_DANGEROUS_SET, _ACL_SCRIPTING_SET, _COMMON_PASSWORDS, _LOOPBACK_RE, _PRIVATE_RE, _TEMP_DIRS, _WILDCARD_BINDS
from .path_helpers import is_sticky, is_world_writable, mode_str
from .rule_catalogue import finding
from .secret_strength import charset_bits, hash_is_common, is_sha256_hex, secret_weakness

# ═══════════════════════════════════════════════════════════════
# Checks — network / auth / commands
# ═══════════════════════════════════════════════════════════════


def bind_class(binds: List[str]) -> str:
    """Classify the listener surface: all | wildcard | public | private | loopback."""
    if not binds:
        return "all"
    kinds = set()
    for b in binds:
        b0 = b.strip()
        if b0 in _WILDCARD_BINDS:
            kinds.add("wildcard")
        elif _LOOPBACK_RE.match(b0):
            kinds.add("loopback")
        elif _PRIVATE_RE.match(b0):
            kinds.add("private")
        else:
            kinds.add("public")
    for k in ("wildcard", "public", "private"):
        if k in kinds:
            return k
    return "loopback"

def is_exposed(conf: RedisConf) -> bool:
    return bind_class(conf.binds()) in ("all", "wildcard", "public", "private")

def check_network(conf: RedisConf, acl: AclModel) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    binds = conf.binds()
    bc = bind_class(binds)
    pm = conf.get("protected-mode").lower()
    noauth = acl.default().reachable_without_password()
    bf, bl = conf.where("bind")
    if bc == "all":
        sev = "high" if pm == "no" else "medium"
        out.append(finding("RDX-001", severity=sev, file=conf.display,
                           evidence="no `bind` directive (Redis listens on all interfaces)"))
    elif bc == "wildcard":
        sev = "high" if (pm == "no" or noauth) else "medium"
        out.append(finding("RDX-002", severity=sev, file=bf, line=bl,
                           evidence="bind " + " ".join(binds)))
    elif bc == "public":
        out.append(finding("RDX-002", severity="medium", file=bf, line=bl,
                           title="bind to a public (routable) address",
                           evidence="bind " + " ".join(binds),
                           detail="The server listens on a publicly routable address."))
    if pm == "no":
        pf, pl = conf.where("protected-mode")
        out.append(finding("RDX-003", file=pf, line=pl, evidence="protected-mode no",
                           severity="high" if bc != "loopback" else "low"))
    if bc != "loopback" and noauth and pm == "no":
        out.append(finding("RDX-004", file=conf.display,
                           evidence="bind=" + (" ".join(binds) or "<all>") +
                           " protected-mode=" + pm + " auth=none"))
    elif bc != "loopback" and noauth and pm != "no":
        out.append(finding("RDX-004", severity="medium", file=conf.display,
                           title="Exposed bind without auth (only protected-mode prevents access)",
                           evidence="bind=" + (" ".join(binds) or "<all>") + " protected-mode=yes",
                           detail="Protected-mode is the only barrier; a single config change or "
                                  "CONFIG SET protected-mode no (which an attacker on loopback, "
                                  "e.g. via SSRF, can issue) fully exposes the server."))
    port = conf.get("port").strip()
    tls_port = conf.get("tls-port").strip()
    pf, pl = conf.where("port")
    if port not in ("0", "") and bc != "loopback":
        sev = "medium" if tls_port in ("0", "") else "low"
        out.append(finding("RDX-005", severity=sev, file=pf, line=pl,
                           evidence="port " + port + (" (tls-port " + tls_port + " also set)"
                                                      if tls_port not in ("0", "") else "")))
    if port == "6379" and bc != "loopback" and not conf.is_sentinel:
        out.append(finding("RDX-006", file=pf, line=pl, evidence="port 6379"))
    if conf.has("unixsocket"):
        perm = conf.get("unixsocketperm", "0").strip()
        try:
            pv = int(perm, 8)
        except ValueError:
            pv = 0
        uf, ul = conf.where("unixsocketperm")
        if pv & 0o007:
            out.append(finding("RDX-007", file=uf, line=ul, evidence="unixsocketperm " + perm,
                               severity="high" if noauth else "medium"))
        elif pv & 0o070 and noauth:
            out.append(finding("RDX-007", severity="low", file=uf, line=ul,
                               evidence="unixsocketperm " + perm + " (group access, no auth)"))
    if conf.has("timeout") and conf.get("timeout").strip() == "0" and bc != "loopback":
        tf, tl = conf.where("timeout")
        out.append(finding("RDX-008", file=tf, line=tl, evidence="timeout 0"))
    if conf.get("tcp-keepalive").strip() == "0":
        tf, tl = conf.where("tcp-keepalive")
        out.append(finding("RDX-009", file=tf, line=tl, evidence="tcp-keepalive 0"))
    return out

# ═══════════════════════════════════════════════════════════════
# CHECKS — AUTHENTICATION & ACL
# ═══════════════════════════════════════════════════════════════

_ADMIN_NAME_RE = re.compile(r"^(admin|root|ops|operator|superuser|sre|dba|redis-admin|"
                            r"administrator|maint|maintenance|sentinel|replication|repl)", re.I)

def check_auth(conf: RedisConf, acl: AclModel) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    dflt = acl.default()
    users = acl.defined_users()
    if dflt.reachable_without_password() and not acl.explicit_default:
        if not users and not acl.aclfile:
            sev = "high" if is_exposed(conf) else "medium"
            out.append(finding("RDX-020", severity=sev, file=conf.display,
                               evidence="no requirepass / aclfile / user directives"))
    if acl.explicit_default and dflt.reachable_without_password():
        sev = "critical" if is_exposed(conf) else "high"
        out.append(finding("RDX-023", severity=sev, file=dflt.src, line=dflt.line,
                           evidence="user default " + " ".join(dflt.rules)))
    rps = conf.all("requirepass")
    if len(rps) > 1:
        out.append(finding("RDX-045", file=rps[-1].file, line=rps[-1].line,
                           evidence="requirepass defined " + str(len(rps)) + "× — " +
                           ", ".join(d.where() for d in rps)))
    if acl.requirepass is not None:
        rf, rl = conf.where("requirepass")
        why = secret_weakness(acl.requirepass)
        if why:
            out.append(finding("RDX-021", file=rf, line=rl,
                               evidence="requirepass " + mask_secret(acl.requirepass) + " — " + why,
                               severity="critical" if is_exposed(conf) and
                               "common" in why else "high"))
        if not users and not acl.aclfile:
            out.append(finding("RDX-022", file=rf, line=rl,
                               evidence="requirepass is the only authentication control"))
    elif conf.has("requirepass") and not (conf.last("requirepass") or Directive("", [], "", 0, "")).first:
        rf, rl = conf.where("requirepass")
        out.append(finding("RDX-113", file=rf, line=rl, evidence='requirepass ""',
                           detail="An empty requirepass disables password authentication."))
    # ACL users
    if acl.aclfile and acl.aclfile_missing:
        af, al = conf.where("aclfile")
        out.append(finding("RDX-027", file=af, line=al, evidence="aclfile " + acl.aclfile))
    if acl.aclfile and conf.has("user"):
        af, al = conf.where("aclfile")
        out.append(finding("RDX-113", file=af, line=al, severity="medium",
                           title="Both aclfile and inline user directives",
                           evidence="aclfile + " + str(len(conf.all("user"))) + " inline user(s)",
                           detail="Redis refuses to start when users are defined both inline and "
                                  "in an ACL file; the instance may fall back or fail open in "
                                  "orchestration scripts."))
    if users:
        out.append(finding("RDX-031", file=conf.display,
                           evidence=", ".join(u.name + ("" if u.enabled else "(off)")
                                              for u in users)))
    for u in users:
        if u.name != "default" and u.reachable_without_password():
            out.append(finding("RDX-028", file=u.src, line=u.line,
                               severity="high" if u.allowed & _ACL_DANGEROUS_SET else "medium",
                               evidence="user " + u.name + " on nopass"))
        for pw in u.plain:
            out.append(finding("RDX-025", file=u.src, line=u.line,
                               evidence="user " + u.name + " >" + mask_secret(pw)))
            why = secret_weakness(pw)
            if why:
                out.append(finding("RDX-026", file=u.src, line=u.line,
                                   evidence="user " + u.name + " — " + why))
        for h in u.hashes:
            if not is_sha256_hex(h):
                out.append(finding("RDX-113", file=u.src, line=u.line,
                                   evidence="user " + u.name + " #" + h[:16] + "…",
                                   detail="ACL #hash must be a 64-char lowercase SHA-256 hex digest."))
                continue
            pw = hash_is_common(h)
            if pw:
                out.append(finding("RDX-026", file=u.src, line=u.line,
                                   evidence="user " + u.name + " #sha256 of common password '" +
                                   mask_secret(pw) + "'"))
        if not u.enabled:
            continue
        is_admin = bool(_ADMIN_NAME_RE.match(u.name))
        if u.allowed >= set(DANGEROUS_COMMANDS) and u.allkeys and not is_admin and u.name != "default":
            out.append(finding("RDX-024", file=u.src, line=u.line,
                               evidence="user " + u.name + " +@all ~*"))
        dang = sorted(c for c in u.allowed if c in ("CONFIG", "MODULE", "DEBUG", "ACL",
                                                    "SLAVEOF", "REPLICAOF"))
        if dang and not is_admin and u.name != "default":
            out.append(finding("RDX-030", file=u.src, line=u.line,
                               evidence="user " + u.name + " may run " + ", ".join(dang)))
        if u.unknown:
            out.append(finding("RDX-113", file=u.src, line=u.line,
                               title="Unrecognised ACL rule",
                               evidence="user " + u.name + ": " + " ".join(u.unknown[:5])))
    if conf.get("acl-pubsub-default").strip().lower() == "allchannels":
        pf, pl = conf.where("acl-pubsub-default")
        out.append(finding("RDX-029", file=pf, line=pl, evidence="acl-pubsub-default allchannels"))
    # masterauth
    ma = conf.last("masterauth")
    if ma is not None and ma.first:
        why = secret_weakness(ma.first)
        if why:
            out.append(finding("RDX-041", file=ma.file, line=ma.line,
                               evidence="masterauth " + mask_secret(ma.first) + " — " + why))
        if not conf.has("masteruser"):
            out.append(finding("RDX-044", file=ma.file, line=ma.line,
                               evidence="masterauth set, masteruser absent"))
    return out

# ═══════════════════════════════════════════════════════════════
# CHECKS — DANGEROUS COMMANDS
# ═══════════════════════════════════════════════════════════════

def rename_map(conf: RedisConf) -> Dict[str, Tuple[str, Directive]]:
    m: Dict[str, Tuple[str, Directive]] = {}
    for d in conf.all("rename-command"):
        if len(d.args) >= 2:
            m[d.args[0].upper()] = (d.args[1], d)
        elif len(d.args) == 1:
            m[d.args[0].upper()] = ("", d)
    return m

def guessable_alias(orig: str, new: str) -> Optional[str]:
    if not new:
        return None
    lo, no = orig.lower(), new.lower()
    if len(new) < 10:
        return "short alias (" + str(len(new)) + " chars)"
    if lo in no or no in lo:
        return "alias contains the original name"
    if no in _COMMON_PASSWORDS or no in ("admin", "secret", "hidden", "disabled", "nope"):
        return "dictionary word"
    if charset_bits(new) < 50:
        return "low entropy"
    return None

_SEV_DOWN: Dict[str, str] = {"critical": "high", "high": "medium", "medium": "low",
                             "low": "info", "info": "info"}

def check_commands(conf: RedisConf, acl: AclModel) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    rn = rename_map(conf)
    dflt = acl.default()
    authed = dflt.needs_password() or not dflt.enabled
    exposed = is_exposed(conf)
    for orig, (new, d) in rn.items():
        why = guessable_alias(orig, new)
        if why:
            out.append(finding("RDX-051", file=d.file, line=d.line,
                               evidence="rename-command " + orig + " " + new + " — " + why))
    if rn:
        out.append(finding("RDX-053", file=conf.display,
                           evidence=str(len(rn)) + " rename-command directive(s)"))
    # alias-group completeness
    groups: Dict[str, List[str]] = {}
    for cmd, (_sev, _why, grp) in DANGEROUS_COMMANDS.items():
        groups.setdefault(grp, []).append(cmd)
    for grp, cmds in groups.items():
        if len(cmds) < 2 or grp in ("scripting", "save"):
            continue
        hardened = [c for c in cmds if c in rn]
        open_ = [c for c in cmds if c not in rn and dflt.can(c)]
        if hardened and open_:
            d = rn[hardened[0]][1]
            out.append(finding("RDX-052", file=d.file, line=d.line,
                               evidence="renamed: " + ",".join(hardened) +
                               " — still open: " + ",".join(open_)))
    core = ["CONFIG", "MODULE", "DEBUG", "FLUSHALL", "FLUSHDB", "SLAVEOF", "REPLICAOF", "KEYS"]
    if rn and any(c in rn for c in core):
        missing = [c for c in core if c not in rn and dflt.can(c)]
        if len(missing) >= 3:
            out.append(finding("RDX-052", file=conf.display,
                               evidence="rename-command used for " +
                               ",".join(c for c in core if c in rn) +
                               " but not " + ",".join(missing)))
    # per command reachability for the default user
    if dflt.enabled:
        for cmd, (sev, why, _grp) in DANGEROUS_COMMANDS.items():
            if cmd in _ACL_SCRIPTING_SET:
                continue
            if cmd in rn or not dflt.can(cmd):
                continue
            if cmd not in ("CONFIG", "MODULE", "DEBUG", "FLUSHALL", "FLUSHDB", "SLAVEOF",
                           "REPLICAOF", "KEYS", "SHUTDOWN", "ACL"):
                continue
            s = sev
            if authed:
                s = _SEV_DOWN.get(s, s)
            if not exposed and not authed:
                s = _SEV_DOWN.get(s, s)
            if cmd == "ACL" and not acl.defined_users():
                continue
            out.append(finding("RDX-050", severity=s, file=conf.display,
                               title="Dangerous command enabled: " + cmd,
                               evidence=cmd + " — " + why +
                               (" (requires AUTH)" if authed else " (no AUTH needed)")))
    # runtime enablement flags (Redis ≥ 7)
    for name, rid in (("enable-debug-command", "RDX-054"), ("enable-module-command", "RDX-055"),
                      ("enable-protected-configs", "RDX-056")):
        v = conf.get(name).strip().lower()
        if v in ("yes", "1"):
            f, ln = conf.where(name)
            out.append(finding(rid, file=f, line=ln, evidence=name + " " + v,
                               severity="critical" if (not authed and exposed) else None))
        elif v == "local" and exposed and not authed:
            f, ln = conf.where(name)
            out.append(finding(rid, file=f, line=ln, severity="low",
                               evidence=name + " local (loopback clients / SSRF)"))
    # scripting
    if dflt.enabled and any(dflt.can(c) and c not in rn for c in ("EVAL", "EVALSHA", "FUNCTION")):
        if not authed or not acl.defined_users():
            out.append(finding("RDX-057", file=conf.display,
                               severity="high" if (exposed and not authed) else "medium",
                               evidence="EVAL/EVALSHA/FUNCTION reachable by default user" +
                               ("" if authed else " without AUTH")))
    for u in acl.defined_users():
        if u.name != "default" and u.enabled and u.allowed & _ACL_SCRIPTING_SET \
                and not _ADMIN_NAME_RE.match(u.name) and u.allowed >= set(DANGEROUS_COMMANDS):
            out.append(finding("RDX-057", severity="low", file=u.src, line=u.line,
                               evidence="user " + u.name + " has unrestricted @scripting"))
    for name in ("lua-time-limit", "busy-reply-threshold"):
        if conf.has(name) and conf.get(name).strip() in ("0", "-1"):
            f, ln = conf.where(name)
            out.append(finding("RDX-058", file=f, line=ln, evidence=name + " " + conf.get(name)))
    # modules
    for d in conf.all("loadmodule"):
        path = d.first
        real = conf.ctx.real(path, conf.path.parent)
        bad = None
        if any(path.startswith(t + "/") for t in _TEMP_DIRS):
            bad = "temporary directory"
        elif real.exists() and (is_world_writable(real) or is_world_writable(real.parent)
                                and not is_sticky(real.parent)):
            bad = "world-writable file or directory (" + mode_str(real) + ")"
        elif not path.startswith("/"):
            bad = "relative path (resolves against CWD)"
        if bad:
            out.append(finding("RDX-060", file=d.file, line=d.line,
                               evidence="loadmodule " + path + " — " + bad))
        else:
            out.append(finding("RDX-059", file=d.file, line=d.line, evidence="loadmodule " + path))
    return out
