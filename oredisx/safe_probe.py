from __future__ import annotations

from typing import Any, Dict, Optional, Tuple
import json
import re
import socket
import time

from .config import CONFIG
from .knowledge_base import _EOL_BELOW, _SAFE_VERSIONS
from .rule_catalogue import finding

# ═══════════════════════════════════════════════════════════════
# Safe probe (PING + INFO only)
# ═══════════════════════════════════════════════════════════════


def parse_hostport(s: str) -> Tuple[str, int]:
    s = s.strip()
    if s.startswith("["):
        host, _, rest = s[1:].partition("]")
        port = rest.lstrip(":") or "6379"
    elif s.count(":") == 1:
        host, port = s.split(":", 1)
    elif s.count(":") > 1:
        host, port = s, "6379"
    else:
        host, port = s, "6379"
    if not host:
        raise ValueError("empty host")
    p = int(port)
    if not 1 <= p <= 65535:
        raise ValueError("port out of range")
    return host, p

def resp_cmd(*parts: str) -> bytes:
    out = "*" + str(len(parts)) + "\r\n"
    for x in parts:
        out += "$" + str(len(x.encode())) + "\r\n" + x + "\r\n"
    return out.encode()

def _recv_reply(sock: socket.socket, timeout: float, cap: int = 262144) -> bytes:
    sock.settimeout(timeout)
    buf = b""
    deadline = time.time() + timeout
    while time.time() < deadline and len(buf) < cap:
        try:
            chunk = sock.recv(8192)
        except socket.timeout:
            break
        if not chunk:
            break
        buf += chunk
        if buf[:1] in (b"+", b"-", b":") and buf.endswith(b"\r\n"):
            break
        if buf[:1] == b"$":
            hdr, _, rest = buf.partition(b"\r\n")
            try:
                n = int(hdr[1:])
            except ValueError:
                break
            if n < 0 or len(rest) >= n + 2:
                break
    return buf

def parse_info(text: str) -> Dict[str, str]:
    kv: Dict[str, str] = {}
    for ln in text.splitlines():
        if ":" in ln and not ln.startswith("#"):
            k, v = ln.split(":", 1)
            kv[k.strip()] = v.strip()
    return kv

def version_tuple(v: str) -> Tuple[int, int, int]:
    nums = [int(x) for x in re.findall(r"\d+", v)[:3]]
    while len(nums) < 3:
        nums.append(0)
    return nums[0], nums[1], nums[2]

def version_verdict(flavor: str, ver: str) -> Optional[str]:
    t = version_tuple(ver)
    if flavor in ("redis", "valkey") and (t[0], t[1]) < _EOL_BELOW and flavor == "redis":
        return "end-of-life series " + str(t[0]) + "." + str(t[1])
    table_ = _SAFE_VERSIONS.get(flavor, {})
    key = str(t[0]) + "." + str(t[1])
    if key in table_ and t < table_[key]:
        need = ".".join(str(x) for x in table_[key])
        return "below patched release " + need
    if flavor == "redis" and key in ("7.0", "6.0"):
        return "end-of-life series " + key
    return None

def probe(target: str, timeout: Optional[float] = None) -> Dict[str, Any]:
    """Connect once, send PING; if (and only if) unauthenticated access works send INFO server."""
    timeout = float(timeout if timeout is not None else CONFIG.get("probe_timeout", 3.0))
    res: Dict[str, Any] = {"target": target, "reachable": False, "state": "unknown",
                           "info": {}, "error": "", "findings": []}
    try:
        host, port = parse_hostport(target)
    except ValueError as e:
        res["error"] = "invalid target: " + str(e)
        res["findings"].append(finding("RDX-124", evidence=res["error"], file=target))
        return res
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            res["reachable"] = True
            s.sendall(resp_cmd("PING"))
            r = _recv_reply(s, timeout)
            txt = r.decode("utf-8", "replace")
            res["ping"] = txt.strip()[:200]
            if txt.startswith("+PONG"):
                res["state"] = "open"
                s.sendall(resp_cmd("INFO", "server"))
                info_raw = _recv_reply(s, timeout).decode("utf-8", "replace")
                res["info"] = parse_info(info_raw)
            elif txt.startswith("-NOAUTH") or "authentication required" in txt.lower():
                res["state"] = "auth"
            elif txt.startswith("-DENIED"):
                res["state"] = "protected"
            elif txt.startswith("-"):
                res["state"] = "error"
            else:
                res["state"] = "not-resp"
    except socket.timeout:
        res["error"] = "timed out after " + str(timeout) + "s"
    except OSError as e:
        res["error"] = str(e)
    f = res["findings"]
    if res["state"] == "open":
        inf = res["info"]
        ver = inf.get("valkey_version") or inf.get("redis_version", "?")
        flv = "valkey" if (inf.get("server_name", "").lower() == "valkey" or "valkey_version" in inf) \
            else ("keydb" if "keydb" in json.dumps(inf).lower() else "redis")
        res["flavor"] = flv
        res["version"] = ver
        f.append(finding("RDX-120", file=target,
                         evidence=flv + " " + ver + " mode=" + inf.get("redis_mode", "?") +
                         " os=" + inf.get("os", "?")))
        f.append(finding("RDX-125", file=target, evidence="PING → +PONG over cleartext TCP"))
        vv = version_verdict(flv, ver)
        if vv:
            f.append(finding("RDX-123", file=target, evidence=flv + " " + ver + " — " + vv))
    elif res["state"] == "auth":
        f.append(finding("RDX-121", file=target, evidence=res.get("ping", "")))
        f.append(finding("RDX-125", file=target, severity="low",
                         evidence="cleartext RESP listener (auth required)"))
    elif res["state"] == "protected":
        f.append(finding("RDX-122", file=target, evidence=res.get("ping", "")[:120]))
    else:
        f.append(finding("RDX-124", file=target,
                         evidence=res["error"] or ("reply: " + res.get("ping", "")[:80])))
    return res
