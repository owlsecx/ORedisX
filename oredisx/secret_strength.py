from __future__ import annotations

from typing import Dict, Optional
import hashlib
import math
import re

from .config import CONFIG
from .knowledge_base import _COMMON_PASSWORDS

# ═══════════════════════════════════════════════════════════════
# Secret strength
# ═══════════════════════════════════════════════════════════════


def shannon_bits(s: str) -> float:
    if not s:
        return 0.0
    freq: Dict[str, int] = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    ent = -sum((c / len(s)) * math.log2(c / len(s)) for c in freq.values())
    return ent * len(s)

def charset_bits(s: str) -> float:
    pool = 0
    if re.search(r"[a-z]", s): pool += 26
    if re.search(r"[A-Z]", s): pool += 26
    if re.search(r"\d", s): pool += 10
    if re.search(r"[^A-Za-z0-9]", s): pool += 33
    return len(s) * math.log2(pool) if pool else 0.0

def secret_weakness(s: str, min_len: Optional[int] = None) -> Optional[str]:
    """Return a human reason if the secret is weak, else None."""
    if min_len is None:
        min_len = int(CONFIG.get("min_pass_length", 16))
    low = s.lower()
    base = re.sub(r"[\d!@#$%^&*._-]+$", "", low)
    if low in _COMMON_PASSWORDS or base in _COMMON_PASSWORDS:
        return "common / default password"
    if low == "foobared":
        return "redis.conf sample password 'foobared'"
    if len(set(s)) <= 2:
        return "repeated characters"
    if re.fullmatch(r"(0123456789|1234567890|abcdefghij|qwertyuiop)+.*", low):
        return "keyboard / numeric sequence"
    if len(s) < min_len:
        return "too short (" + str(len(s)) + " < " + str(min_len) + " chars)"
    bits = min(shannon_bits(s), charset_bits(s))
    if bits < 64:
        return "low entropy (~" + str(int(bits)) + " bits)"
    return None

def is_sha256_hex(h: str) -> bool:
    return bool(re.fullmatch(r"[0-9a-f]{64}", h or ""))

def sha256_hex(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8")).hexdigest()

def hash_is_common(h: str) -> Optional[str]:
    """Check an ACL #hash against the common-password list (offline dictionary)."""
    for pw in _COMMON_PASSWORDS:
        if sha256_hex(pw) == h:
            return pw
    return None
