from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple
import glob
import re

from .config import CONFIG
from .knowledge_base import DANGEROUS_COMMANDS, _ACL_ADMIN_SET, _ACL_DANGEROUS_SET, _ACL_KEYSPACE_SET, _ACL_SCRIPTING_SET, _DEFAULTS
from .path_helpers import Ctx

# ═══════════════════════════════════════════════════════════════
# Config parser (sdssplitargs + include) & ACL engine
# ═══════════════════════════════════════════════════════════════


class ParseError(Exception):
    pass

def _is_hex(ch: str) -> bool:
    return ch in "0123456789abcdefABCDEF"

def split_args(line: str) -> List[str]:
    """Port of Redis sdssplitargs(): handles "double" (with escapes) and 'single' quotes."""
    out: List[str] = []
    i, n = 0, len(line)
    while True:
        while i < n and line[i].isspace():
            i += 1
        if i >= n:
            return out
        inq = insq = False
        cur: List[str] = []
        done = False
        while not done:
            if inq:
                if i >= n:
                    raise ParseError("unbalanced double quotes")
                ch = line[i]
                if ch == "\\" and i + 3 < n and line[i + 1] == "x" and _is_hex(line[i + 2]) \
                        and _is_hex(line[i + 3]):
                    cur.append(chr(int(line[i + 2:i + 4], 16))); i += 3
                elif ch == "\\" and i + 1 < n:
                    i += 1
                    cur.append({"n": "\n", "r": "\r", "t": "\t", "b": "\b",
                                "a": "\a"}.get(line[i], line[i]))
                elif ch == '"':
                    if i + 1 < n and not line[i + 1].isspace():
                        raise ParseError("closing quote must be followed by a space")
                    done = True
                else:
                    cur.append(ch)
            elif insq:
                if i >= n:
                    raise ParseError("unbalanced single quotes")
                ch = line[i]
                if ch == "\\" and i + 1 < n and line[i + 1] == "'":
                    i += 1; cur.append("'")
                elif ch == "'":
                    if i + 1 < n and not line[i + 1].isspace():
                        raise ParseError("closing quote must be followed by a space")
                    done = True
                else:
                    cur.append(ch)
            else:
                if i >= n:
                    done = True
                    break
                ch = line[i]
                if ch in " \n\r\t\0":
                    done = True
                elif ch == '"':
                    inq = True
                elif ch == "'":
                    insq = True
                else:
                    cur.append(ch)
            if i < n:
                i += 1
        out.append("".join(cur))

class Directive:
    __slots__ = ("name", "args", "file", "line", "raw")

    def __init__(self, name: str, args: List[str], file: str, line: int, raw: str) -> None:
        self.name = name
        self.args = args
        self.file = file
        self.line = line
        self.raw = raw

    @property
    def value(self) -> str:
        return " ".join(self.args)

    @property
    def first(self) -> str:
        return self.args[0] if self.args else ""

    def where(self) -> str:
        return self.file + ":" + str(self.line)

    def to_dict(self) -> Dict[str, Any]:
        return {"name": self.name, "args": self.args, "file": self.file, "line": self.line}

class RedisConf:
    """Parsed, include-resolved configuration of one server instance."""

    def __init__(self, path: Path, ctx: Ctx) -> None:
        self.path = path
        self.ctx = ctx
        self.display = ctx.display(path)
        self.directives: List[Directive] = []
        self.files: List[Tuple[Path, str]] = []          # (real, display)
        self.missing_includes: List[Tuple[str, Directive]] = []
        self.parse_errors: List[Tuple[str, int, str, str]] = []
        self.flavor = "redis"
        self.is_sentinel = False
        self._seen: Set[str] = set()

    # ── loading ──
    def load(self) -> "RedisConf":
        self._load_file(self.path, depth=0)
        self.flavor = detect_flavor(self)
        self.is_sentinel = any(d.name == "sentinel" for d in self.directives) or \
            "sentinel" in self.path.name.lower()
        return self

    def _load_file(self, p: Path, depth: int) -> None:
        key = str(p.resolve()) if p.exists() else str(p)
        if key in self._seen:
            return
        self._seen.add(key)
        disp = self.ctx.display(p)
        try:
            text = p.read_text(encoding="utf-8", errors="replace")
        except OSError as e:
            self.parse_errors.append((disp, 0, "", "cannot read: " + str(e)))
            return
        self.files.append((p, disp))
        for no, raw in enumerate(text.splitlines(), 1):
            s = raw.strip()
            if not s or s.startswith("#"):
                continue
            try:
                parts = split_args(s)
            except ParseError as e:
                self.parse_errors.append((disp, no, raw, str(e)))
                continue
            if not parts:
                continue
            name = parts[0].lower()
            d = Directive(name, parts[1:], disp, no, raw)
            if name == "include":
                self.directives.append(d)
                if not CONFIG.get("follow_includes", True) or depth >= int(CONFIG.get("max_depth", 8)):
                    continue
                if not d.args:
                    self.parse_errors.append((disp, no, raw, "include without a path"))
                    continue
                self._include(d, p.parent, depth)
                continue
            self.directives.append(d)

    def _include(self, d: Directive, base: Path, depth: int) -> None:
        target = d.first
        real = self.ctx.real(target, base)
        if any(ch in target for ch in "*?["):
            matches = sorted(glob.glob(str(real)))
            if not matches:
                return                     # Redis tolerates empty glob includes
            for m in matches:
                self._load_file(Path(m), depth + 1)
            return
        if not real.exists():
            self.missing_includes.append((target, d))
            return
        self._load_file(real, depth + 1)

    # ── queries ──
    def all(self, name: str) -> List[Directive]:
        return [d for d in self.directives if d.name == name]

    def last(self, name: str) -> Optional[Directive]:
        for d in reversed(self.directives):
            if d.name == name:
                return d
        return None

    def get(self, name: str, default: Optional[str] = None) -> str:
        d = self.last(name)
        if d is not None:
            return d.value
        if default is not None:
            return default
        return _DEFAULTS.get(name, "")

    def has(self, name: str) -> bool:
        return self.last(name) is not None

    def yes(self, name: str) -> bool:
        return self.get(name).strip().lower() in ("yes", "1", "true", "on")

    def int_of(self, name: str, default: int = 0) -> int:
        v = self.get(name, str(default)).strip()
        try:
            return parse_mem(v) if re.match(r"^\d+[kmgb]", v, re.I) else int(v)
        except ValueError:
            return default

    def where(self, name: str) -> Tuple[str, int]:
        d = self.last(name)
        if d is None:
            return self.display, 0
        return d.file, d.line

    def binds(self) -> List[str]:
        d = self.last("bind")
        return list(d.args) if d else []

    def summary(self) -> Dict[str, Any]:
        return {
            "flavor": self.flavor, "sentinel": self.is_sentinel,
            "files": [disp for _, disp in self.files], "directives": len(self.directives),
            "bind": self.binds() or ["(all interfaces)"],
            "port": self.get("port"), "tls_port": self.get("tls-port"),
            "protected_mode": self.get("protected-mode"),
            "auth": auth_mode(self),
            "dir": self.get("dir"), "dbfilename": self.get("dbfilename"),
            "replicaof": self.get("replicaof") or self.get("slaveof"),
            "cluster": self.get("cluster-enabled"),
        }

def parse_mem(v: str) -> int:
    m = re.match(r"^(\d+)\s*(b|k|kb|m|mb|g|gb)?$", v.strip(), re.I)
    if not m:
        raise ValueError("bad memory value: " + v)
    n = int(m.group(1))
    unit = (m.group(2) or "b").lower()
    mult = {"b": 1, "k": 1000, "kb": 1024, "m": 1000 ** 2, "mb": 1024 ** 2,
            "g": 1000 ** 3, "gb": 1024 ** 3}[unit]
    return n * mult

def detect_flavor(conf: RedisConf) -> str:
    names = {d.name for d in conf.directives}
    low = conf.path.name.lower()
    if "keydb" in low or names & {"server-threads", "active-replica", "multi-master",
                                  "storage-provider", "enable-pro", "server-thread-affinity"}:
        return "keydb"
    if "valkey" in low or names & {"availability-zone", "extended-redis-compatibility",
                                   "hide-user-data-from-log", "import-mode",
                                   "cluster-announce-client-ipv4"}:
        return "valkey"
    for p, _ in conf.files:
        if "valkey" in str(p).lower():
            return "valkey"
        if "keydb" in str(p).lower():
            return "keydb"
    return "redis"

# ═══════════════════════════════════════════════════════════════
# ACL ENGINE
# ═══════════════════════════════════════════════════════════════

_ACL_CATEGORY_MAP: Dict[str, Set[str]] = {
    "all":       set(DANGEROUS_COMMANDS),
    "dangerous": _ACL_DANGEROUS_SET,
    "admin":     _ACL_ADMIN_SET,
    "scripting": _ACL_SCRIPTING_SET,
    "keyspace":  _ACL_KEYSPACE_SET,
    "write":     {"FLUSHALL", "FLUSHDB", "MIGRATE"},
    "read":      {"KEYS"},
    "slow":      {"KEYS", "FLUSHALL", "FLUSHDB", "CONFIG", "DEBUG", "MODULE", "SAVE", "BGSAVE",
                  "SHUTDOWN", "SLAVEOF", "REPLICAOF", "MIGRATE", "EVAL", "EVALSHA", "SCRIPT",
                  "FUNCTION", "ACL", "CLIENT"},
}

class AclUser:
    def __init__(self, name: str, src: str = "", line: int = 0) -> None:
        self.name = name
        self.src = src
        self.line = line
        self.enabled = False
        self.nopass = False
        self.plain: List[str] = []
        self.hashes: List[str] = []
        self.allowed: Set[str] = set()
        self.partial: Set[str] = set()     # some subcommands allowed
        self.allkeys = False
        self.allchannels = False
        self.key_patterns: List[str] = []
        self.selectors = 0
        self.rules: List[str] = []
        self.unknown: List[str] = []

    @classmethod
    def builtin_default(cls) -> "AclUser":
        u = cls("default", "(built-in)", 0)
        u.enabled = True
        u.nopass = True
        u.allowed = set(DANGEROUS_COMMANDS)
        u.allkeys = True
        u.allchannels = True
        u.rules = ["on", "nopass", "~*", "&*", "+@all"]
        return u

    def reset(self) -> None:
        self.enabled = False
        self.nopass = False
        self.plain.clear(); self.hashes.clear()
        self.allowed.clear(); self.partial.clear()
        self.allkeys = False; self.allchannels = False
        self.key_patterns.clear()

    def apply(self, rule: str) -> None:
        self.rules.append(rule)
        r = rule.strip()
        lo = r.lower()
        if not r:
            return
        if r.startswith("(") or r.endswith(")"):
            self.selectors += 1
            return
        if lo == "on":
            self.enabled = True
        elif lo == "off":
            self.enabled = False
        elif lo == "nopass":
            self.nopass = True
            self.plain.clear(); self.hashes.clear()
        elif lo == "resetpass":
            self.nopass = False
            self.plain.clear(); self.hashes.clear()
        elif lo == "reset":
            self.reset()
        elif r.startswith(">"):
            self.plain.append(r[1:]); self.nopass = False
        elif r.startswith("<"):
            if r[1:] in self.plain:
                self.plain.remove(r[1:])
        elif r.startswith("#"):
            self.hashes.append(r[1:].lower()); self.nopass = False
        elif r.startswith("!"):
            if r[1:].lower() in self.hashes:
                self.hashes.remove(r[1:].lower())
        elif lo in ("allkeys", "~*", "%rw~*"):
            self.allkeys = True
            self.key_patterns.append("*")
        elif lo == "resetkeys":
            self.allkeys = False; self.key_patterns.clear()
        elif r.startswith("~") or r.startswith("%"):
            pat = r.split("~", 1)[-1]
            self.key_patterns.append(pat)
            if pat == "*":
                self.allkeys = True
        elif lo in ("allchannels", "&*"):
            self.allchannels = True
        elif lo == "resetchannels":
            self.allchannels = False
        elif r.startswith("&"):
            pass
        elif lo in ("allcommands", "+@all"):
            self.allowed = set(DANGEROUS_COMMANDS)
        elif lo in ("nocommands", "-@all"):
            self.allowed.clear(); self.partial.clear()
        elif r[0] in "+-":
            self._cmd_rule(r[0] == "+", r[1:])
        elif lo in ("sanitize-payload", "skip-sanitize-payload", "clearselectors"):
            pass
        else:
            self.unknown.append(r)

    def _cmd_rule(self, allow: bool, body: str) -> None:
        if body.startswith("@"):
            cats = _ACL_CATEGORY_MAP.get(body[1:].lower(), set())
            if allow:
                self.allowed |= cats
            else:
                self.allowed -= cats
                self.partial -= cats
            return
        cmd, _, sub = body.partition("|")
        cmd = cmd.upper()
        if cmd not in DANGEROUS_COMMANDS:
            return
        if sub:
            if allow:
                if cmd not in self.allowed:
                    self.partial.add(cmd)
            else:
                # Denying the dangerous subcommand (e.g. -config|set) neuters the command
                if cmd == "CONFIG" and sub.lower() in ("set", "rewrite"):
                    self.allowed.discard(cmd)
                elif cmd == "DEBUG" or (cmd == "MODULE" and sub.lower() == "load"):
                    self.allowed.discard(cmd)
            return
        if allow:
            self.allowed.add(cmd)
        else:
            self.allowed.discard(cmd)
            self.partial.discard(cmd)

    def can(self, cmd: str) -> bool:
        return self.enabled and cmd in self.allowed

    def needs_password(self) -> bool:
        return not self.nopass and bool(self.plain or self.hashes)

    def reachable_without_password(self) -> bool:
        return self.enabled and self.nopass

    def to_dict(self) -> Dict[str, Any]:
        return {"name": self.name, "source": self.src, "line": self.line,
                "enabled": self.enabled, "nopass": self.nopass,
                "plaintext_passwords": len(self.plain), "hashed_passwords": len(self.hashes),
                "allkeys": self.allkeys, "allchannels": self.allchannels,
                "dangerous_allowed": sorted(c for c in self.allowed if c in _ACL_DANGEROUS_SET),
                "scripting_allowed": sorted(c for c in self.allowed if c in _ACL_SCRIPTING_SET),
                "rules": " ".join(mask_rule(x) for x in self.rules)}

def mask_rule(r: str) -> str:
    if r.startswith(">") and not CONFIG.get("show_pass", False):
        return ">" + mask_secret(r[1:])
    return r

def mask_secret(s: str) -> str:
    if CONFIG.get("show_pass", False):
        return s
    if len(s) <= 2:
        return "*" * len(s)
    return s[0] + "*" * min(len(s) - 2, 10) + s[-1] + " (" + str(len(s)) + " chars)"

class AclModel:
    def __init__(self) -> None:
        self.users: Dict[str, AclUser] = {}
        self.sources: List[str] = []
        self.aclfile: Optional[str] = None
        self.aclfile_real: Optional[Path] = None
        self.aclfile_missing = False
        self.requirepass: Optional[str] = None
        self.explicit_default = False

    def default(self) -> AclUser:
        return self.users["default"]

    def defined_users(self) -> List[AclUser]:
        return [u for n, u in self.users.items() if n != "default" or self.explicit_default]

def parse_user_line(args: List[str], src: str, line: int) -> Optional[AclUser]:
    if not args:
        return None
    u = AclUser(args[0], src, line)
    u.reset()
    for r in args[1:]:
        u.apply(r)
    return u

def build_acl(conf: RedisConf) -> AclModel:
    m = AclModel()
    m.users["default"] = AclUser.builtin_default()
    rp = conf.last("requirepass")
    if rp is not None and rp.first:
        m.requirepass = rp.first
        m.default().apply("resetpass")
        m.default().apply(">" + rp.first)
    for d in conf.all("user"):
        u = parse_user_line(d.args, d.file, d.line)
        if u is None:
            continue
        if u.name == "default":
            m.explicit_default = True
        m.users[u.name] = u
        m.sources.append(d.where())
    af = conf.last("aclfile")
    if af is not None and af.first:
        m.aclfile = af.first
        real = conf.ctx.real(af.first, conf.path.parent)
        m.aclfile_real = real
        if not real.exists():
            m.aclfile_missing = True
        else:
            disp = conf.ctx.display(real)
            try:
                text = real.read_text(encoding="utf-8", errors="replace")
            except OSError:
                m.aclfile_missing = True
                text = ""
            for no, raw in enumerate(text.splitlines(), 1):
                s = raw.strip()
                if not s or s.startswith("#"):
                    continue
                try:
                    parts = split_args(s)
                except ParseError as e:
                    conf.parse_errors.append((disp, no, raw, str(e)))
                    continue
                if not parts or parts[0].lower() != "user":
                    conf.parse_errors.append((disp, no, raw, "ACL file lines must start with 'user'"))
                    continue
                u = parse_user_line(parts[1:], disp, no)
                if u is None:
                    continue
                if u.name == "default":
                    m.explicit_default = True
                m.users[u.name] = u
                m.sources.append(disp + ":" + str(no))
    return m

def auth_mode(conf: RedisConf) -> str:
    acl = build_acl(conf)
    dflt = acl.default()
    if not dflt.enabled:
        return "acl (default user disabled)"
    if dflt.nopass:
        return "none" if not acl.defined_users() else "acl (default nopass!)"
    if acl.explicit_default or len(acl.users) > 1:
        return "acl"
    return "requirepass"
