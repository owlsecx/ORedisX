from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional
import getpass

from .identity_constants import __author__, __version__, __website__
from .colour_design_system import C, color
from .config import CONFIG, _CONFIG_FILE, _DEFAULT_CONFIG, save_config
from .config_parser import RedisConf
from .demo_selftest import run_demo
from .discovery import discover, drop_fragments
from .finding_model import CATEGORIES, SEVERITIES, _SEV_PENALTY, sev_label
from .orchestration import audit_targets, filter_min
from .path_helpers import Ctx
from .rendering import render_findings, render_result, top_actions
from .rule_catalogue import RULES
from .safe_probe import parse_hostport
from .save_clipboard import _safe_name, offer_clipboard, offer_export, offer_save
from .secret_strength import charset_bits, secret_weakness, sha256_hex, shannon_bits
from .ui_primitives import ask, confirm, err, hint, info, menu_choice, ok, print_header, progress_bar, section, table, warn

# ═══════════════════════════════════════════════════════════════
# Interactive modules
# ═══════════════════════════════════════════════════════════════


_LAST: Dict[str, Any] = {}

def _ask_path(prompt: str, must_dir: bool = False) -> Optional[Path]:
    raw = ask(prompt).strip().strip("'\"")
    if not raw:
        err("No path entered.")
        return None
    p = Path(raw).expanduser()
    if must_dir and not p.is_dir():
        err("Not a directory: " + str(p))
        return None
    if not must_dir and not p.is_file():
        err("Not a file: " + str(p))
        return None
    return p

def _run_and_show(paths: List[Path], ctx: Ctx, units: bool = False,
                  probe_t: Optional[str] = None, label: str = "") -> None:
    if not paths and not probe_t and not units:
        warn("Nothing to audit.")
        return
    for i, p in enumerate(paths, 1):
        print(progress_bar(i, len(paths), label=ctx.display(p)), end="\r")
    if paths:
        print()
    res = audit_targets(paths, ctx, with_units=units, probe_target=probe_t)
    res = filter_min(res, CONFIG.get("min_severity", "info"))
    _LAST["result"] = res
    render_result(res, verbose=True)
    acts = top_actions(res)
    if acts:
        section("Top priority fixes")
        for i, f in enumerate(acts, 1):
            print("  │ " + str(i) + ". " + sev_label(f["severity"]) + " " + f["title"])
    offer_export(res, label)

def module_audit_file() -> None:
    print_header("Audit a configuration file")
    hint("redis.conf, valkey.conf, keydb.conf or sentinel.conf — includes are followed.")
    p = _ask_path("Path to config file")
    if p:
        _run_and_show([p], Ctx(None), label=_safe_name(str(p)))

def module_audit_root() -> None:
    print_header("Audit an offline filesystem tree (--root)")
    hint("e.g. a mounted image, container export or backup — paths resolve inside the root.")
    p = _ask_path("Root directory", must_dir=True)
    if not p:
        return
    ctx = Ctx(str(p))
    info("Discovering Redis-family configuration files ...")
    found = discover(ctx.root or p)
    if not found:
        warn("No Redis / Valkey / KeyDB configs found under " + str(p))
    else:
        for f in found:
            ok(ctx.display(f))
    confs = drop_fragments([RedisConf(f, ctx).load() for f in found])
    _run_and_show([c.path for c in confs], ctx, units=True, label=_safe_name(str(p)))

def module_scan_local() -> None:
    print_header("Scan this host")
    hint("Searches /etc, /opt, /srv, /usr/local/etc ... and systemd units. Read-only.")
    ctx = Ctx(None)
    found = discover(Path("/"))
    if not found:
        warn("No Redis-family configuration found on this host.")
    confs = drop_fragments([RedisConf(f, ctx).load() for f in found])
    _run_and_show([c.path for c in confs], ctx, units=True, label="localhost")

def module_probe() -> None:
    print_header("Safe live probe")
    warn("Sends PING (and INFO server only if no auth is required). Never sends AUTH.")
    hint("Probe only servers you own or are authorised to assess.")
    t = ask("Target host:port", "127.0.0.1:6379")
    try:
        parse_hostport(t)
    except ValueError as e:
        err("Invalid target: " + str(e)); return
    if not confirm("Connect to " + t + " now?", False):
        return
    _run_and_show([], Ctx(None), probe_t=t, label=_safe_name(t.replace(":", "_")))

def module_category_view() -> None:
    res = _LAST.get("result")
    if not res:
        warn("Run an audit first.")
        return
    print_header("Findings by category")
    keys = list(CATEGORIES)
    opts = {str(i): CATEGORIES[k] for i, k in enumerate(keys, 1)}
    ch = menu_choice(opts, "Category")
    if not ch:
        return
    cat = keys[int(ch) - 1]
    for r in res["reports"]:
        print_header(r["target"])
        render_findings(r, verbose=True, categories=[cat])

def module_secret_check() -> None:
    print_header("Secret strength check (offline)")
    hint("Evaluates a candidate requirepass / masterauth / ACL secret locally. Nothing is sent.")
    try:
        import getpass
        s = getpass.getpass(color("  [»] Secret (hidden): ", C.CYAN))
    except (EOFError, KeyboardInterrupt):
        return
    if not s:
        err("Empty secret."); return
    why = secret_weakness(s)
    bits = int(min(shannon_bits(s), charset_bits(s)))
    info("Length " + str(len(s)) + ", estimated entropy ~" + str(bits) + " bits")
    if why:
        err("Weak: " + why)
    else:
        ok("Strong enough for Redis AUTH.")
    info("ACL form:  user <name> on #" + sha256_hex(s) + " ~<prefix>:* +@read +@write -@dangerous")

def module_rules() -> None:
    print_header("Rule catalogue")
    rows = []
    for rid, r in RULES.items():
        rows.append([rid, sev_label(r["severity"]), CATEGORIES.get(r["category"], r["category"]),
                     r["title"], r["cwe"], r["mitre"]])
    table(["ID", "Severity", "Category", "Title", "CWE", "ATT&CK"], rows, max_col=52)
    print()
    info(str(len(RULES)) + " rules.")

def module_demo() -> None:
    print_header("Self-test demo")
    rc = run_demo(verbose=confirm("Show the full demo reports?", False))
    if rc == 0:
        ok("Demo exit code 0")
    else:
        err("Demo exit code " + str(rc))

def module_hardening_template() -> None:
    print_header("Hardened configuration template")
    print(color(HARDENED_TEMPLATE, C.GREEN))
    offer_save(HARDENED_TEMPLATE, "redis-hardened.conf")
    offer_clipboard(HARDENED_TEMPLATE)

HARDENED_TEMPLATE = """# ── ORedisX hardened baseline (Redis 7+/Valkey 8+) ──
bind 127.0.0.1 -::1
protected-mode yes
port 0
tls-port 6380
tls-cert-file /etc/redis/tls/redis.crt
tls-key-file /etc/redis/tls/redis.key
tls-ca-cert-file /etc/redis/tls/ca.crt
tls-auth-clients yes
tls-replication yes
tls-cluster yes
tls-protocols "TLSv1.2 TLSv1.3"
tls-prefer-server-ciphers yes
timeout 300
tcp-keepalive 300
supervised systemd
loglevel notice
dir /var/lib/redis
dbfilename dump.rdb
appendonly yes
maxmemory 1gb
maxmemory-policy allkeys-lru
enable-debug-command no
enable-module-command no
enable-protected-configs no
acl-pubsub-default resetchannels
aclfile /etc/redis/users.acl
# users.acl (chmod 600, owner redis):
#   user default off
#   user app   on #<sha256> ~app:* -@all +@read +@write -@dangerous -@scripting
#   user admin on #<sha256> ~* &* +@all
"""

def module_settings() -> None:
    while True:
        print_header("Settings")
        keys = list(_DEFAULT_CONFIG)
        for i, k in enumerate(keys, 1):
            print(f"  {color(f'[{i}]', C.GREEN)}  {k:<16} {color(str(CONFIG[k])[:60], C.CYAN)}")
        print(f"  {color('[R]', C.YELLOW)}  Reset defaults")
        print(f"  {color('[B]', C.RED)}  Back")
        ch = ask("Choose").upper()
        if ch in ("B", ""):
            return
        if ch == "R":
            CONFIG.clear(); CONFIG.update(_DEFAULT_CONFIG)
            save_config(CONFIG); ok("Defaults restored."); continue
        if not ch.isdigit() or not 1 <= int(ch) <= len(keys):
            err("Invalid choice."); continue
        k = keys[int(ch) - 1]
        cur = CONFIG[k]
        if isinstance(cur, bool):
            CONFIG[k] = not cur
            if k == "show_pass" and CONFIG[k]:
                warn("Secrets will be printed in clear text in reports.")
        else:
            v = ask(f"New value for {k}", str(cur))
            try:
                if isinstance(cur, float):
                    nv: Any = float(v)
                    if not 0.5 <= nv <= 60:
                        raise ValueError("timeout must be 0.5–60s")
                elif isinstance(cur, int):
                    nv = int(v)
                    if not 1 <= nv <= 100000:
                        raise ValueError("value must be 1–100000")
                elif k in ("min_severity",):
                    if v not in SEVERITIES:
                        raise ValueError("one of " + ", ".join(SEVERITIES))
                    nv = v
                elif k == "fail_on":
                    if v not in SEVERITIES + ["none"]:
                        raise ValueError("one of none, " + ", ".join(SEVERITIES[:5]))
                    nv = v
                else:
                    nv = v
                CONFIG[k] = nv
            except ValueError as e:
                err(f"Invalid value: {e}"); continue
            if k == "save_dir":
                try:
                    Path(CONFIG[k]).expanduser().mkdir(parents=True, exist_ok=True)
                    ok(f"Save dir → {Path(CONFIG[k]).expanduser().resolve()}")
                except OSError as e:
                    err(f"Cannot create directory: {e}")
        if save_config(CONFIG):
            ok(f"{k} = {CONFIG[k]}")

def module_about() -> None:
    print_header("About ORedisX")
    print()
    info(f"Version : {__version__} — Professional Edition")
    info(f"Author  : {__author__}")
    info(f"Website : {__website__}")
    info(f"Config  : {_CONFIG_FILE}")
    info(f"Rules   : {len(RULES)}")
    print()
    section("Scoring model")
    for s in SEVERITIES[:4]:
        print(f"  │ {sev_label(s)} penalty {_SEV_PENALTY[s]}")
    print()
    hint("Offline by design: configuration files are only read, never modified.")
    hint("--probe sends PING and, only when no auth is required, INFO server. No AUTH, no writes.")
    hint("Audit only systems you own or are authorised to assess.")
