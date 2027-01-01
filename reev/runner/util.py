"""Runner utilities — stdlib only, Python 3.8+."""
from __future__ import annotations

import hashlib
import math
import os
import re
import shutil
import subprocess
from pathlib import Path


def entropy_bytes(data: bytes) -> float:
    """Shannon entropy in bits/byte (0..8)."""
    if not data:
        return 0.0
    n = len(data)
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    ent = 0.0
    for c in counts:
        if c:
            p = c / n
            ent -= p * math.log2(p)
    return round(ent, 4)


def entropy_range(data: bytes, offset: int, size: int, cap: int = 32 << 20) -> float:
    if offset < 0 or size <= 0 or offset >= len(data):
        return 0.0
    chunk = data[offset: offset + min(size, cap)]
    return entropy_bytes(chunk)


def run_cmd(cmd, timeout: int = 120, cwd=None, env=None) -> tuple[int, str, str]:
    """Run a passive tool. Never invokes a shell."""
    try:
        p = subprocess.run(
            cmd, capture_output=True, text=True, errors="replace",
            timeout=timeout, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
        )
        return p.returncode, p.stdout, p.stderr
    except FileNotFoundError:
        return 127, "", "not found: %s" % cmd[0]
    except subprocess.TimeoutExpired:
        return 124, "", "timeout after %ss" % timeout
    except OSError as exc:
        return 126, "", str(exc)


def tool_exists(name: str) -> bool:
    return shutil.which(name) is not None


def hashes(data: bytes) -> dict:
    return {
        "md5": hashlib.md5(data).hexdigest(),
        "sha1": hashlib.sha1(data).hexdigest(),
        "sha256": hashlib.sha256(data).hexdigest(),
    }


def safe_name(name: str, limit: int = 80) -> str:
    """Sanitize a single path component."""
    name = str(name).replace("\\", "/").split("/")[-1]
    name = re.sub(r"[^A-Za-z0-9._-]+", "_", name).strip("._") or "file"
    return name[:limit]


def safe_relpath(name: str) -> str | None:
    """Return a sanitized relative path for archive members, or None if unsafe."""
    raw = str(name).replace("\\", "/")
    if raw.startswith("/") or re.match(r"^[A-Za-z]:", raw):
        return None
    parts = [p for p in raw.split("/") if p not in ("", ".")]
    if any(p == ".." for p in parts):
        return None
    if not parts:
        return None
    clean = [safe_name(p, 100) for p in parts]
    return "/".join(clean)


def decode_text(data: bytes) -> str:
    return data.decode("utf-8", errors="replace")


def now_stamp() -> str:
    import time
    return time.strftime("%Y%m%d-%H%M%S", time.gmtime())


def ensure_dir(p) -> Path:
    p = Path(p)
    p.mkdir(parents=True, exist_ok=True)
    return p


def write_text(path, text: str) -> Path:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8", errors="replace")
    return p


def truncate(text: str, limit: int) -> str:
    if len(text) <= limit:
        return text
    return text[:limit] + "\n... [truncated %d bytes]\n" % (len(text) - limit)


def printable_ratio(data: bytes) -> float:
    if not data:
        return 0.0
    good = 0
    for b in data:
        if 32 <= b <= 126 or b in (9, 10, 13):
            good += 1
    return good / len(data)
