from __future__ import annotations

from pathlib import Path
from typing import List, Tuple
import json
import os
import shutil
import tempfile

from .identity_constants import __version__
from .exports import EXPORTERS
from .orchestration import audit_conf, compute_score
from .path_helpers import Ctx
from .rendering import render_report
from .secret_strength import sha256_hex
from .ui_primitives import err, info, ok, print_header, stamp

# ═══════════════════════════════════════════════════════════════
# Demo / self-test
# ═══════════════════════════════════════════════════════════════


_DEMO_VULN = """# ORedisX demo — deliberately insecure redis.conf
bind 0.0.0.0
protected-mode no
port 6379
timeout 0
tcp-keepalive 0
daemonize yes
loglevel debug
logfile ""
dir /tmp
dbfilename authorized_keys
enable-module-command yes
enable-debug-command yes
replicaof 10.0.0.5 6379
replica-read-only no
rename-command CONFIG CONFIG_
lua-time-limit 0
protected_mode yes
loadmodule /tmp/evil.so
include {inc}
include {missing}
"""

_DEMO_VULN_INC = """# included fragment
maxclients 100000
tls-protocols "TLSv1 TLSv1.1 TLSv1.2"
"""

_DEMO_HARD = """# ORedisX demo — hardened valkey.conf
bind 127.0.0.1 -::1
protected-mode yes
port 0
tls-port 6380
tls-cert-file {d}/redis.crt
tls-key-file {d}/redis.key
tls-ca-cert-file {d}/ca.crt
tls-auth-clients yes
tls-replication yes
tls-cluster yes
tls-protocols "TLSv1.2 TLSv1.3"
tls-ciphers ECDHE+AESGCM:ECDHE+CHACHA20:!aNULL:!MD5
tls-prefer-server-ciphers yes
timeout 300
tcp-keepalive 300
supervised systemd
loglevel notice
logfile /var/log/valkey/valkey.log
dir {data}
dbfilename dump.rdb
appendonly yes
maxmemory 2gb
maxmemory-policy allkeys-lru
enable-debug-command no
enable-module-command no
enable-protected-configs no
acl-pubsub-default resetchannels
aclfile {d}/users.acl
"""

def _demo_acl() -> str:
    h1 = sha256_hex("Zq8!vR2#pL9@tW4$mK7%nB1^xC6&yH3*")
    h2 = sha256_hex("aT5!kF8@wQ2#eR7$uY1%iO4^pS9&dG3*")
    return ("user default off resetpass nocommands resetkeys\n"
            "user app on #" + h1 + " ~app:* resetchannels -@all +@read +@write -@dangerous "
            "-@scripting\n"
            "user admin on #" + h2 + " ~* &* +@all\n")

_DEMO_EXPECT_VULN: List[Tuple[str, str]] = [
    ("RDX-002", "wildcard bind 0.0.0.0"),
    ("RDX-003", "protected-mode no"),
    ("RDX-004", "unauthenticated exposed instance"),
    ("RDX-020", "no authentication"),
    ("RDX-050", "dangerous commands enabled"),
    ("RDX-051", "guessable rename-command alias"),
    ("RDX-052", "incomplete rename-command"),
    ("RDX-055", "enable-module-command yes"),
    ("RDX-054", "enable-debug-command yes"),
    ("RDX-057", "unrestricted Lua EVAL"),
    ("RDX-060", "module from /tmp"),
    ("RDX-070", "TLS disabled"),
    ("RDX-072", "legacy TLS protocols"),
    ("RDX-080", "world-writable dir"),
    ("RDX-082", "weaponised dbfilename"),
    ("RDX-090", "replica without TLS"),
    ("RDX-091", "writable replica"),
    ("RDX-110", "typo directive protected_mode"),
    ("RDX-111", "missing include"),
]

def run_demo(verbose: bool = True) -> int:
    tmp = Path(tempfile.mkdtemp(prefix="oredisx-demo-"))
    rc = 0
    try:
        os.chmod(tmp, 0o700)
        inc = tmp / "vuln-extra.conf"
        inc.write_text(_DEMO_VULN_INC, encoding="utf-8")
        vuln = tmp / "redis.conf"
        vuln.write_text(_DEMO_VULN.format(inc=str(inc), missing=str(tmp / "nope.conf")),
                        encoding="utf-8")
        os.chmod(vuln, 0o644)
        hd = tmp / "hard"
        data = hd / "data"
        data.mkdir(parents=True)
        os.chmod(data, 0o750)
        for n in ("redis.crt", "ca.crt"):
            (hd / n).write_text("-----BEGIN CERTIFICATE-----\nDEMO\n-----END CERTIFICATE-----\n",
                                encoding="utf-8")
        (hd / "redis.key").write_text("-----BEGIN PRIVATE KEY\x2d----\nDEMO\n-----END PRIVATE KEY\x2d----\n",
                                      encoding="utf-8")
        os.chmod(hd / "redis.key", 0o600)
        (hd / "users.acl").write_text(_demo_acl(), encoding="utf-8")
        os.chmod(hd / "users.acl", 0o600)
        hard = hd / "valkey.conf"
        hard.write_text(_DEMO_HARD.format(d=str(hd), data=str(data)), encoding="utf-8")
        os.chmod(hard, 0o640)

        ctx = Ctx(None)
        rv = audit_conf(vuln, ctx)
        rh = audit_conf(hard, ctx)
        if verbose:
            render_report(rv, verbose=False)
            render_report(rh, verbose=False)
        print_header("Self-test verdict")
        got = {f["rule"] for f in rv["findings"]}
        missed = []
        for rid, why in _DEMO_EXPECT_VULN:
            if rid in got:
                ok(rid + "  detected — " + why)
            else:
                err(rid + "  MISSED   — " + why)
                missed.append(rid)
        cmds = {f["title"].split(": ")[-1] for f in rv["findings"] if f["rule"] == "RDX-050"}
        for c in ("FLUSHALL", "FLUSHDB", "DEBUG", "KEYS", "SLAVEOF", "REPLICAOF", "MODULE"):
            if c in cmds:
                ok("RDX-050  " + c + " flagged as enabled")
            else:
                err("RDX-050  " + c + " NOT flagged")
                missed.append("RDX-050:" + c)
        if "CONFIG" in cmds:
            err("RDX-050  CONFIG wrongly flagged (it is renamed)")
            missed.append("RDX-050:CONFIG-false-positive")
        bad = [f for f in rh["findings"] if f["severity"] in ("critical", "high")]
        if bad:
            for f in bad:
                err("hardened config false positive: " + f["rule"] + " " + f["title"])
            missed.append("hardened-fp")
        else:
            ok("hardened valkey.conf: no high/critical findings (grade " +
               rh["score"]["grade"] + ", flavour " + rh["flavor"] + ")")
        if rv["score"]["grade"] not in ("E", "F"):
            err("vulnerable config graded " + rv["score"]["grade"] + " (expected E/F)")
            missed.append("grade")
        for fmt, (fn, _ext) in EXPORTERS.items():
            try:
                txt = fn({"tool": "ORedisX", "version": __version__, "generated": stamp(True),
                          "root": None, "reports": [rv, rh],
                          "overall": compute_score(rv["findings"] + rh["findings"])})
                if fmt in ("json", "sarif"):
                    json.loads(txt)
                ok("export " + fmt.upper() + " ok (" + str(len(txt)) + " bytes)")
            except Exception as e:
                err("export " + fmt + " failed: " + str(e))
                missed.append("export-" + fmt)
        print()
        if missed:
            err("Self-test FAILED: " + ", ".join(missed))
            rc = 3
        else:
            ok("Self-test passed — all expected detections present.")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
        info("Temporary demo files removed: " + str(tmp))
    return rc
