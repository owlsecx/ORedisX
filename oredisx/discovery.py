from __future__ import annotations

from pathlib import Path
from typing import List, Optional, Set, Tuple
import glob
import os
import re

from .config import CONFIG
from .config_parser import RedisConf
from .knowledge_base import KNOWN_DIRECTIVES

# ═══════════════════════════════════════════════════════════════
# Discovery (--root / --scan)
# ═══════════════════════════════════════════════════════════════


_CONF_GLOBS: List[str] = [
    "etc/redis.conf", "etc/redis/*.conf", "etc/redis/*/*.conf", "etc/redis-*.conf",
    "etc/valkey.conf", "etc/valkey/*.conf", "etc/valkey/*/*.conf",
    "etc/keydb.conf", "etc/keydb/*.conf", "etc/keydb/*/*.conf",
    "etc/sentinel.conf", "etc/redis-sentinel.conf",
    "usr/local/etc/redis*.conf", "usr/local/etc/redis/*.conf", "usr/local/etc/valkey/*.conf",
    "opt/*/redis.conf", "opt/*/etc/redis.conf", "opt/redis*/*.conf", "opt/valkey*/*.conf",
    "opt/bitnami/redis/etc/*.conf", "srv/*/redis.conf", "data/redis.conf",
    "usr/local/redis/*.conf", "var/lib/redis/*.conf",
]

_NAME_RE = re.compile(r"^(redis|valkey|keydb|sentinel|redis-sentinel)([-_.][\w.-]*)?\.conf$", re.I)
_WALK_DIRS: Tuple[str, ...] = ("etc", "opt", "srv", "usr/local/etc", "data", "home", "root")
_SKIP_DIRS: Set[str] = {"proc", "sys", "dev", "run", "node_modules", ".git", "__pycache__",
                        "site-packages", "dist-packages", "share", "doc", "man"}

def looks_like_redis_conf(p: Path) -> bool:
    try:
        with open(p, "r", encoding="utf-8", errors="replace") as f:
            head = f.read(65536)
    except OSError:
        return False
    keys = 0
    for raw in head.splitlines():
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        w = s.split(None, 1)[0].lower()
        if w in KNOWN_DIRECTIVES or w == "sentinel":
            keys += 1
        if keys >= 2:
            return True
    return keys >= 1 and _NAME_RE.match(p.name) is not None

def discover(root: Path, limit: Optional[int] = None) -> List[Path]:
    limit = limit or int(CONFIG.get("max_files", 400))
    seen: Set[str] = set()
    found: List[Path] = []

    def add(p: Path) -> None:
        try:
            k = str(p.resolve())
        except OSError:
            k = str(p)
        if k in seen or not p.is_file():
            return
        seen.add(k)
        if looks_like_redis_conf(p):
            found.append(p)

    for g in _CONF_GLOBS:
        for m in sorted(glob.glob(str(root / g))):
            add(Path(m))
            if len(found) >= limit:
                return found
    for sub in _WALK_DIRS:
        top = root / sub
        if not top.is_dir():
            continue
        base_depth = len(top.parts)
        for dirpath, dirnames, filenames in os.walk(top, followlinks=False):
            if len(Path(dirpath).parts) - base_depth >= 5:
                dirnames[:] = []
            dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS]
            for fn in filenames:
                if _NAME_RE.match(fn):
                    add(Path(dirpath) / fn)
                    if len(found) >= limit:
                        return found
    return found

def drop_fragments(confs: List[RedisConf]) -> List[RedisConf]:
    """Remove files that are only included by another discovered config."""
    included: Set[str] = set()
    for c in confs:
        for real, _ in c.files[1:]:
            try:
                included.add(str(real.resolve()))
            except OSError:
                pass
    keep = []
    for c in confs:
        try:
            k = str(c.path.resolve())
        except OSError:
            k = str(c.path)
        if k not in included:
            keep.append(c)
    return keep or confs
