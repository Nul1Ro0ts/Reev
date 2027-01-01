"""Packer / cryptor / wrapper detection and safe UPX unpacking."""
from __future__ import annotations

import shutil
import tempfile
from pathlib import Path

from . import util

PACKER_MARKERS = [
    (b"UPX!", "UPX", "high"),
    (b"This file is packed with the UPX", "UPX", "high"),
    (b"UPX0", "UPX", "medium"),
    (b"Themida", "Themida/WinLicense", "medium"),
    (b"VMProtect", "VMProtect", "medium"),
    (b".vmp0", "VMProtect", "high"),
    (b".vmp1", "VMProtect", "medium"),
    (b"ASPack", "ASPack", "medium"),
    (b".aspack", "ASPack", "high"),
    (b"MPRESS", "MPRESS", "medium"),
    (b".MPRESS", "MPRESS", "high"),
    (b"PECompact", "PECompact", "medium"),
    (b"PEC2", "PECompact", "medium"),
    (b"Enigma Protector", "Enigma Protector", "medium"),
    (b"Obsidium", "Obsidium", "medium"),
    (b"MEI\014\013\012\013\016", "PyInstaller", "high"),
    (b"pyi-windows-manifest-filename", "PyInstaller", "high"),
    (b"PyInstaller", "PyInstaller", "medium"),
    (b"__nuitka", "Nuitka", "medium"),
    (b"PKG_EXECPATH", "pkg (Node SEA-like wrapper)", "low"),
    (b"NODE_SEA_BLOB", "Node.js SEA", "high"),
    (b"Bun!Bun!", "Bun compiled binary", "medium"),
    (b"dotnet publish", "self-contained .NET", "low"),
]

SECTION_MARKERS = [
    ("UPX0", "UPX"), ("UPX1", "UPX"), ("UPX2", "UPX"),
    (".aspack", "ASPack"), (".adata", "ASPack"), (".mpress1", "MPRESS"),
    (".vmp0", "VMProtect"), (".vmp1", "VMProtect"), (".themida", "Themida"),
    (".enigma1", "Enigma Protector"), (".enigma2", "Enigma Protector"),
    (".packed", "generic packer"), (".petite", "Petite"), (".pec", "PECompact"),
    (".nsp0", "NsPack"), (".nsp1", "NsPack"), (".rlpack", "RLPack"),
    ("PILOT", "PyInstaller"), ("pyi-", "PyInstaller"),
]


def _has(data: bytes, needle: bytes) -> bool:
    return data.find(needle) >= 0


def detect_packer(data: bytes, fmt_info: dict, strings: list[dict],
                  imports_count: int = 0) -> dict:
    """Heuristic packing/cryptor/wrapper detection with explicit reasons."""
    kind = fmt_info.get("kind")
    reasons: list[str] = []
    packer = None
    confidence = "low"

    def mark(name: str, reason: str, conf: str) -> None:
        nonlocal packer, confidence
        reasons.append(reason)
        if packer is None:
            packer = name
            confidence = conf
        elif conf == "high" and confidence != "high":
            confidence = conf

    if kind in ("elf", "pe", "macho", "dos", "unknown", "encrypted_or_unknown"):
        for marker, name, conf in PACKER_MARKERS:
            if _has(data, marker):
                mark(name, "marker %r found in file" % marker.decode("latin-1", errors="replace"), conf)

    for sec in fmt_info.get("sections", []) or []:
        sname = str(sec.get("name", ""))
        for marker, name in SECTION_MARKERS:
            if sname == marker or sname.startswith(marker):
                mark(name, "section %r present" % sname, "high")
        ent = float(sec.get("entropy") or 0.0)
        size = int(sec.get("size") or 0)
        if size >= 4096 and ent >= 7.2 and sec.get("executable", False):
            mark(packer or "high-entropy code section", "executable section %r entropy %.2f >= 7.2" % (sname, ent), "medium")
        if size >= 65536 and ent >= 7.5 and not sec.get("executable", False):
            reasons.append("large non-code section %r entropy %.2f (encrypted or compressed data)" % (sname, ent))

    if kind in ("elf", "pe", "macho", "unknown") and len(data) >= 65536:
        ent = util.entropy_bytes(data[: min(len(data), 8 << 20)])
        if ent >= 7.3:
            mark(packer or "high overall entropy", "overall entropy %.2f >= 7.3" % ent, "medium")

    if kind == "pe" and 0 < imports_count <= 8:
        reasons.append("very small import table (%d imports) — dynamic API resolution or packing likely" % imports_count)
        if packer:
            confidence = "high"

    for s in strings[:20000]:
        t = s.get("text", "")
        if "pyi-windows-manifest-filename" in t or t.startswith("_MEI"):
            mark("PyInstaller", "PyInstaller runtime string %r" % t[:60], "high")
            break
        if "NODE_SEA_BLOB" in t:
            mark("Node.js SEA", "Node.js single-executable string marker", "high")
            break

    return {
        "packed": bool(reasons and (packer is not None or any("entropy" in r for r in reasons))),
        "packer": packer,
        "confidence": confidence if reasons else "none",
        "reasons": reasons[:12],
    }


def attempt_upx_unpack(sample_path: Path, data: bytes, source_out_dir: Path) -> dict:
    """If UPX is present, try upx -d on a copy inside the sandbox and keep the result."""
    result = {"attempted": False, "ok": False, "path": None, "note": None}
    if b"UPX!" not in data and b"UPX0" not in data and b"UPX1" not in data:
        return result
    upx = shutil.which("upx")
    if not upx:
        result["note"] = "UPX signature present but upx binary is not installed"
        return result
    result["attempted"] = True
    try:
        source_out_dir.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="reev_upx_") as td:
            src = Path(td) / "packed.bin"
            src.write_bytes(data)
            dst = source_out_dir / ("unpacked_" + util.safe_name(sample_path.name))
            cmd = [upx, "-d", "-q", "-o", str(dst), str(src)]
            rc, out, err = util.run_cmd(cmd, timeout=120)
            if rc == 0 and dst.is_file() and dst.stat().st_size > 0:
                result["ok"] = True
                result["path"] = str(dst)
                result["size"] = dst.stat().st_size
                result["note"] = "UPX successfully unpacked by upx -d"
            else:
                result["note"] = ("upx -d failed rc=%d: %s" % (rc, (err or out).strip()[:300]))
    except Exception as exc:
        result["note"] = "upx unpack error: %s" % exc
    return result
