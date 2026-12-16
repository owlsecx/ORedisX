from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List
import re
import stat

from .checks_exposure import is_exposed
from .config import CONFIG
from .config_parser import AclModel, RedisConf, auth_mode, mask_secret
from .knowledge_base import _SENSITIVE_DIRS, _TEMP_DIRS, _WEAPON_FILENAMES
from .path_helpers import file_mode, is_group_writable, is_sticky, is_world_readable, is_world_writable, mode_str
from .rule_catalogue import finding
from .secret_strength import secret_weakness

# ═══════════════════════════════════════════════════════════════
# Checks — TLS / persistence / replication
# ═══════════════════════════════════════════════════════════════


_WEAK_CIPHER_RE = re.compile(r"(^|[:+\s])(?!!)[A-Z0-9-]*(NULL|EXPORT|EXP-|RC4|DES-CBC|DES|3DES|"
                             r"MD5|aNULL|eNULL|ADH|AECDH|PSK|SEED|IDEA)[A-Z0-9-]*", re.I)

def check_tls(conf: RedisConf) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    tls_port = conf.get("tls-port").strip()
    tls_on = tls_port not in ("", "0")
    exposed = is_exposed(conf)
    if not tls_on and exposed:
        out.append(finding("RDX-070", file=conf.display,
                           evidence="tls-port not set; port " + conf.get("port")))
    protos = conf.get("tls-protocols", "").replace('"', "")
    legacy = [p for p in re.split(r"[\s,]+", protos) if p.lower() in ("tlsv1", "tlsv1.0",
                                                                     "tlsv1.1", "sslv3")]
    if legacy:
        f, ln = conf.where("tls-protocols")
        out.append(finding("RDX-072", file=f, line=ln, evidence="tls-protocols " + protos))
    ciphers = conf.get("tls-ciphers", "")
    weak = [m.group(0).strip(":+ ") for m in _WEAK_CIPHER_RE.finditer(ciphers)
            if not m.group(0).strip(":+ ").startswith("!")]
    if weak:
        f, ln = conf.where("tls-ciphers")
        out.append(finding("RDX-073", file=f, line=ln,
                           evidence="tls-ciphers contains " + ", ".join(sorted(set(weak))[:6])))
    if not tls_on:
        return out
    v = conf.get("tls-auth-clients").strip().lower()
    if v == "no":
        f, ln = conf.where("tls-auth-clients")
        out.append(finding("RDX-071", file=f, line=ln, evidence="tls-auth-clients no",
                           severity="medium" if auth_mode(conf) == "none" else "low"))
    if conf.has("tls-prefer-server-ciphers") and not conf.yes("tls-prefer-server-ciphers"):
        f, ln = conf.where("tls-prefer-server-ciphers")
        out.append(finding("RDX-076", file=f, line=ln, evidence="tls-prefer-server-ciphers no"))
    for name in ("tls-cert-file", "tls-key-file", "tls-ca-cert-file", "tls-dh-params-file",
                 "tls-client-cert-file", "tls-client-key-file"):
        d = conf.last(name)
        if d is None or not d.first:
            if name in ("tls-cert-file", "tls-key-file"):
                out.append(finding("RDX-074", file=conf.display, severity="medium",
                                   title="TLS enabled without " + name,
                                   evidence="tls-port " + tls_port + " but no " + name))
            continue
        real = conf.ctx.real(d.first, conf.path.parent)
        if conf.ctx.root is None and not real.exists() and not d.first.startswith("/"):
            continue
        if not real.exists():
            out.append(finding("RDX-074", file=d.file, line=d.line,
                               evidence=name + " " + d.first + " (not found)"))
            continue
        if "key" in name and CONFIG.get("check_perms", True):
            m = file_mode(real)
            if m is not None and m & 0o044:
                out.append(finding("RDX-075", file=d.file, line=d.line,
                                   severity="high" if m & 0o004 else "medium",
                                   evidence=d.first + " mode " + mode_str(real)))
    if conf.has("tls-key-file-pass") and conf.get("tls-key-file-pass"):
        f, ln = conf.where("tls-key-file-pass")
        out.append(finding("RDX-025", file=f, line=ln, title="TLS key passphrase stored in plaintext",
                           evidence="tls-key-file-pass " + mask_secret(conf.get("tls-key-file-pass"))))
    return out

# ═══════════════════════════════════════════════════════════════
# CHECKS — PERSISTENCE / FILESYSTEM
# ═══════════════════════════════════════════════════════════════

def _norm_dir(d: str) -> str:
    d = d.strip().strip('"').strip("'")
    if len(d) > 1:
        d = d.rstrip("/")
    return d

def check_persistence(conf: RedisConf) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    dir_ = _norm_dir(conf.get("dir"))
    df, dl = conf.where("dir")
    if dir_ and not dir_.startswith("/"):
        out.append(finding("RDX-084", file=df, line=dl, evidence="dir " + dir_))
    for pat, why in _SENSITIVE_DIRS:
        if dir_.startswith("/") and re.search(pat, dir_):
            out.append(finding("RDX-081", file=df, line=dl, evidence="dir " + dir_ + " — " + why))
            break
    if dir_.startswith("/"):
        real = conf.ctx.real(dir_)
        in_tmp = any(dir_ == t or dir_.startswith(t + "/") for t in _TEMP_DIRS)
        if real.exists() and is_world_writable(real):
            out.append(finding("RDX-080", file=df, line=dl,
                               evidence="dir " + dir_ + " mode " + mode_str(real) +
                               (" (sticky)" if is_sticky(real) else "")))
        elif in_tmp and not real.exists():
            out.append(finding("RDX-080", file=df, line=dl,
                               evidence="dir " + dir_ + " (shared temporary filesystem)"))
        elif real.exists() and is_group_writable(real):
            out.append(finding("RDX-080", file=df, line=dl, severity="low",
                               title="Working directory is group-writable",
                               evidence="dir " + dir_ + " mode " + mode_str(real)))
        if real.exists() and CONFIG.get("check_perms", True):
            for fname in (conf.get("dbfilename"), conf.get("appendfilename")):
                fp = real / fname if fname else None
                if fp is not None and fp.exists() and is_world_readable(fp):
                    out.append(finding("RDX-083", file=df, line=dl,
                                       evidence=str(Path(dir_) / fname) + " mode " + mode_str(fp)))
            adir = conf.get("appenddirname", "appendonlydir")
            ap = real / adir
            if ap.is_dir() and is_world_readable(ap) and (ap.stat().st_mode & stat.S_IXOTH):
                out.append(finding("RDX-083", file=df, line=dl, severity="low",
                                   evidence=str(Path(dir_) / adir) + " mode " + mode_str(ap)))
    for name in ("dbfilename", "appendfilename"):
        d = conf.last(name)
        if d is None:
            continue
        fname = d.first
        if "/" in fname:
            out.append(finding("RDX-113", file=d.file, line=d.line,
                               evidence=name + " " + fname,
                               detail="File names must not contain a path; Redis rejects them."))
        for pat, why in _WEAPON_FILENAMES:
            if re.search(pat, Path(fname).name, re.I):
                out.append(finding("RDX-082", file=d.file, line=d.line,
                                   evidence=name + " " + fname + " — " + why))
                break
    saves = conf.all("save")
    rdb_off = bool(saves) and all((d.first == "" and len(d.args) <= 1) for d in saves[-1:])
    if rdb_off and not conf.yes("appendonly") and not conf.is_sentinel:
        out.append(finding("RDX-085", file=saves[-1].file, line=saves[-1].line,
                           evidence='save "" and appendonly no'))
    return out

# ═══════════════════════════════════════════════════════════════
# CHECKS — REPLICATION / CLUSTER / SENTINEL
# ═══════════════════════════════════════════════════════════════

def check_replication(conf: RedisConf, acl: AclModel) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    rep = conf.last("replicaof") or conf.last("slaveof")
    tls_rep = conf.yes("tls-replication")
    if rep is not None:
        if not tls_rep:
            out.append(finding("RDX-090", file=rep.file, line=rep.line,
                               evidence=rep.name + " " + rep.value + " (tls-replication no)"))
        if not conf.has("masterauth"):
            out.append(finding("RDX-092", file=rep.file, line=rep.line,
                               evidence=rep.name + " " + rep.value + " without masterauth"))
        if rep.name == "slaveof":
            out.append(finding("RDX-110", file=rep.file, line=rep.line, severity="info",
                               title="Deprecated directive 'slaveof'",
                               evidence="use replicaof", detail="`slaveof` is a legacy alias."))
    ro = conf.last("replica-read-only") or conf.last("slave-read-only")
    if ro is not None and ro.first.lower() == "no":
        out.append(finding("RDX-091", file=ro.file, line=ro.line, evidence=ro.name + " no",
                           severity="medium" if rep is not None else "low"))
    if conf.yes("cluster-enabled") and not conf.yes("tls-cluster"):
        f, ln = conf.where("cluster-enabled")
        out.append(finding("RDX-093", file=f, line=ln, evidence="cluster-enabled yes, tls-cluster no"))
    if conf.flavor == "keydb" and (conf.yes("active-replica") or conf.yes("multi-master")) \
            and not tls_rep:
        f, ln = conf.where("active-replica")
        out.append(finding("RDX-094", file=f, line=ln, evidence="active-replica/multi-master yes"))
    if conf.is_sentinel:
        if not conf.has("requirepass") and not conf.has("user") and not conf.has("aclfile"):
            out.append(finding("RDX-095", file=conf.display, severity="medium"
                               if is_exposed(conf) else "low",
                               evidence="sentinel conf without requirepass"))
        for d in conf.all("sentinel"):
            if d.args and d.args[0].lower() == "auth-pass" and len(d.args) >= 3:
                out.append(finding("RDX-096", file=d.file, line=d.line,
                                   evidence="sentinel auth-pass " + d.args[1] + " " +
                                   mask_secret(d.args[2])))
                why = secret_weakness(d.args[2])
                if why:
                    out.append(finding("RDX-041", file=d.file, line=d.line,
                                       title="Weak sentinel auth-pass",
                                       evidence=d.args[1] + " — " + why))
    return out
