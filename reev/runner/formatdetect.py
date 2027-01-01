"""Format detection and passive binary metadata extraction (ELF / PE / Mach-O / archives)."""
from __future__ import annotations

import re
import struct
from pathlib import Path

from . import util

try:
    import pefile
except Exception:
    pefile = None


ARCH_MAP = {
    3: "x86", 8: "MIPS", 20: "PowerPC", 21: "PowerPC64", 40: "ARM",
    62: "x86-64", 183: "AArch64", 243: "RISC-V", 0x14C: "x86",
    0x8664: "x86-64", 0x1C0: "ARM", 0x1C4: "ARM Thumb", 0xAA64: "AArch64",
    0x100: "MIPS", 0x102: "PowerPC",
}
ELF_TYPES = {1: "REL", 2: "EXEC", 3: "DYN", 4: "CORE"}
MACHO_CPU = {7: "x86", 0x01000007: "x86-64", 12: "ARM", 0x0100000C: "AArch64",
             18: "PowerPC", 0x01000012: "PowerPC64"}
MACHO_TYPES = {1: "OBJECT", 2: "EXECUTE", 6: "DYLIB", 8: "BUNDLE"}

TEXT_EXTS = {
    ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript", ".jsx": "javascript",
    ".ts": "typescript", ".tsx": "typescript", ".ps1": "powershell", ".psm1": "powershell",
    ".py": "python", ".pyw": "python", ".sh": "shell", ".bash": "shell", ".zsh": "shell",
    ".php": "php", ".rb": "ruby", ".pl": "perl", ".lua": "lua", ".go": "go",
    ".c": "c", ".h": "c", ".cpp": "cpp", ".cc": "cpp", ".hpp": "cpp",
    ".cs": "csharp", ".java": "java", ".kt": "kotlin", ".swift": "swift",
    ".vbs": "vbscript", ".vbe": "vbscript", ".bat": "batch", ".cmd": "batch",
    ".html": "html", ".htm": "html", ".xml": "xml", ".json": "json", ".yaml": "yaml",
    ".yml": "yaml", ".sql": "sql", ".txt": "text", ".md": "text", ".csv": "text",
    ".ini": "config", ".conf": "config", ".cfg": "config", ".toml": "config",
}

SHEBANG_MAP = [
    ("python", "python"), ("node", "javascript"), ("deno", "javascript"), ("bun", "javascript"),
    ("bash", "shell"), ("sh", "shell"), ("zsh", "shell"), ("dash", "shell"),
    ("powershell", "powershell"), ("pwsh", "powershell"), ("php", "php"),
    ("perl", "perl"), ("ruby", "ruby"), ("lua", "lua"),
]

CARVE_MAGICS = [
    (b"\x7fELF", "ELF"),
    (b"MZ", "PE/DOS"),
    (b"PK\x03\x04", "ZIP"),
    (b"PK\x05\x06", "ZIP(end)"),
    (b"7z\xbc\xaf\x27\x1c", "7z"),
    (b"\x1f\x8b\x08", "gzip"),
    (b"BZh", "bzip2"),
    (b"\xfd7zXZ\x00", "xz"),
    (b"%PDF-", "PDF"),
    (b"\x00asm", "WASM"),
    (b"dex\n", "DEX"),
    (b"\xca\xfe\xba\xbe", "Java class / Mach-O fat"),
    (b"UPX!", "UPX"),
    (b"Rar!\x1a\x07", "RAR"),
    (b"ustar", "tar"),
    (b"-----BEGIN ", "PEM"),
]


def is_probably_text(data: bytes) -> bool:
    sample = data[:65536]
    if not sample:
        return False
    if b"\x00" in sample:
        return False
    try:
        sample.decode("utf-8")
    except UnicodeDecodeError:
        if util.printable_ratio(sample) < 0.92:
            return False
    return util.printable_ratio(sample) > 0.88


def classify_text(filename: str, data: bytes) -> str:
    ext = Path(filename).suffix.lower()
    first = data[:256].decode("utf-8", errors="replace").splitlines()[0] if data else ""
    if first.startswith("#!"):
        low = first.lower()
        for needle, lang in SHEBANG_MAP:
            if needle in low:
                return lang
    if ext in TEXT_EXTS:
        return TEXT_EXTS[ext]
    return "text"


def _elf_manual_header(data: bytes) -> dict:
    out = {}
    if len(data) < 52 or data[:4] != b"\x7fELF":
        return out
    cls = data[4]
    endian = "<" if data[5] == 1 else ">"
    out["bits"] = 32 if cls == 1 else 64
    out["endian"] = "little" if data[5] == 1 else "big"
    if cls == 2 and len(data) >= 64:
        e_type, e_machine, _ver, e_entry = struct.unpack_from(endian + "HHIQ", data, 16)
    elif cls == 1 and len(data) >= 52:
        e_type, e_machine, _ver, e_entry = struct.unpack_from(endian + "HHII", data, 16)
        e_entry = e_entry
    else:
        return out
    out["type"] = ELF_TYPES.get(e_type, str(e_type))
    out["arch"] = ARCH_MAP.get(e_machine, "machine-%d" % e_machine)
    out["machine_id"] = e_machine
    out["entry"] = hex(e_entry)
    return out


def _parse_kv_lines(text: str) -> dict:
    d = {}
    for line in text.splitlines():
        if ":" not in line:
            continue
        k, v = line.split(":", 1)
        k = k.strip()
        v = v.strip()
        if k and v and k not in d:
            d[k] = v
    return d


def parse_elf(path: Path, data: bytes) -> dict:
    info = {"format": "ELF"}
    info.update(_elf_manual_header(data))
    rc, out, _err = util.run_cmd(["readelf", "-hW", str(path)], timeout=60)
    if rc == 0 and out:
        kv = _parse_kv_lines(out)
        cls = kv.get("Class", "")
        if "64" in cls:
            info["bits"] = 64
        elif "32" in cls:
            info["bits"] = 32
        if "little" in kv.get("Data", ""):
            info["endian"] = "little"
        elif "big" in kv.get("Data", ""):
            info["endian"] = "big"
        t = kv.get("Type", "")
        info["type_detail"] = t
        if t:
            info["type"] = t.split()[0]
        mach = kv.get("Machine", "")
        if mach:
            info["machine_name"] = mach
        ep = kv.get("Entry point address", "")
        if ep:
            info["entry"] = ep
        info["elftype_detail"] = t
    sections = []
    rc, out, _err = util.run_cmd(["readelf", "-SW", str(path)], timeout=90)
    if rc == 0 and out:
        for line in out.splitlines():
            m = re.match(r"^\s*\[\s*(\d+)\]\s*(.*)$", line)
            if not m:
                continue
            toks = m.group(2).split()
            if len(toks) < 9:
                continue
            try:
                name, stype = toks[0], toks[1]
                addr = int(toks[2], 16)
                off = int(toks[3], 16)
                size = int(toks[4], 16)
                flags = " ".join(toks[6:-3])
            except ValueError:
                continue
            ent = 0.0
            if stype != "NOBITS" and size > 0 and off < len(data):
                ent = util.entropy_range(data, off, size)
            sections.append({
                "index": int(m.group(1)), "name": name, "type": stype,
                "addr": hex(addr), "offset": off, "size": size,
                "flags": flags, "executable": "X" in flags.split(),
                "writable": "W" in flags.split(), "entropy": ent,
            })
    info["sections"] = sections
    if not sections:
        info["sections"] = []

    libs, imports, exports = [], [], []
    rc, out, _err = util.run_cmd(["readelf", "-dW", str(path)], timeout=60)
    if rc == 0 and out:
        for m in re.finditer(r"\(NEEDED\)\s+Shared library: \[(.+?)\]", out):
            libs.append(m.group(1))
    rc, out, _err = util.run_cmd(["readelf", "-sW", str(path)], timeout=120)
    if rc == 0 and out:
        seen_imp = set()
        seen_exp = set()
        for line in out.splitlines()[1:]:
            parts = line.split()
            if len(parts) < 8 or not parts[0].endswith(":"):
                continue
            try:
                idx = parts.index("UND") if "UND" in parts[:9] else None
                if idx is not None and idx <= 8:
                    name = parts[-1].split("@")[0]
                    if name and name not in seen_imp and not name.startswith("__"):
                        seen_imp.add(name)
                        imports.append(name)
                    continue
                if len(parts) >= 8 and parts[6] not in ("UND",):
                    typ, bind = parts[3], parts[4]
                    name = parts[7] if len(parts) > 7 else ""
                    name = name.split("@")[0]
                    if name and typ in ("FUNC", "OBJECT") and bind in ("GLOBAL", "WEAK") and name not in seen_exp:
                        seen_exp.add(name)
                        exports.append(name)
            except (ValueError, IndexError):
                continue
            if len(imports) >= 8000 and len(exports) >= 8000:
                break
    info["libraries"] = sorted(set(libs))
    info["imports"] = imports[:8000]
    info["exports"] = exports[:8000]

    for sec in sections:
        if sec["name"] == ".interp" and sec["offset"] < len(data):
            raw = data[sec["offset"]:sec["offset"] + sec["size"]].split(b"\x00")[0]
            info["interpreter"] = raw.decode("utf-8", errors="replace")
    info["build_id"] = None
    m = re.search(rb"GNU\x00.{0,4}([\x20-\x7e]{8,80})", data[:2 << 20])
    if m:
        info["build_id"] = m.group(1).decode("ascii", errors="replace")
    return info


def _pe_manual_header(data: bytes) -> dict:
    out = {}
    if len(data) < 0x40 or data[:2] != b"MZ":
        return out
    try:
        e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
        if e_lfanew + 24 > len(data) or data[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
            return out
        machine, nsec, ts, _sym, _nsym, optsize, chars = struct.unpack_from("<HHIIIHH", data, e_lfanew + 4)
        out["arch"] = ARCH_MAP.get(machine, "machine-%d" % machine)
        out["machine_id"] = machine
        out["sections_count"] = nsec
        out["timestamp"] = ts
        out["characteristics"] = hex(chars)
        opt_off = e_lfanew + 24
        if opt_off + 2 <= len(data):
            magic = struct.unpack_from("<H", data, opt_off)[0]
            out["bits"] = 64 if magic == 0x20B else 32
            out["pe_magic"] = hex(magic)
            ep_off = opt_off + 16
            base_off = opt_off + (24 if magic == 0x20B else 28)
            if ep_off + 4 <= len(data):
                out["entry_rva"] = hex(struct.unpack_from("<I", data, ep_off)[0])
            if base_off + 8 <= len(data):
                out["image_base"] = hex(struct.unpack_from("<Q" if magic == 0x20B else "<I", data, base_off)[0])
        sections = []
        sec_off = opt_off + optsize
        for i in range(min(nsec, 96)):
            off = sec_off + i * 40
            if off + 40 > len(data):
                break
            raw_name = data[off:off + 8].split(b"\x00")[0]
            name = raw_name.decode("utf-8", errors="replace")
            vsize, vaddr, rsize, rptr = struct.unpack_from("<IIII", data, off + 8)
            schars = struct.unpack_from("<I", data, off + 36)[0]
            ok_range = rsize > 0 and 0 <= rptr <= len(data) - rsize
            ent = util.entropy_range(data, rptr, rsize) if ok_range else 0.0
            sections.append({
                "name": name, "addr": hex(vaddr), "offset": rptr, "size": rsize,
                "virtual_size": vsize, "entropy": ent, "flags": hex(schars),
                "executable": bool(schars & 0x20000000),
                "writable": bool(schars & 0x80000000),
            })
        out["sections"] = sections
    except Exception as exc:
        out["parse_error"] = str(exc)
    return out


def parse_pe(path: Path, data: bytes) -> dict:
    info = {"format": "PE"}
    info.update(_pe_manual_header(data))
    if pefile is not None:
        try:
            pe = pefile.PE(str(path), fast_load=True)
            pe.parse_data_directories(directories=[
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"],
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_TLS"],
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR"],
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_RESOURCE"],
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"],
            ])
            info["machine_name"] = pefile.MACHINE_TYPE.get(pe.FILE_HEADER.Machine, str(pe.FILE_HEADER.Machine))
            info["subsystem"] = getattr(pe.OPTIONAL_HEADER, "Subsystem", None)
            info["dll"] = bool(pe.FILE_HEADER.Characteristics & 0x2000)
            info["timestamp"] = pe.FILE_HEADER.TimeDateStamp
            info["dotnet"] = hasattr(pe, "DIRECTORY_ENTRY_COM_DESCRIPTOR") and \
                pe.OPTIONAL_HEADER.DATA_DIRECTORY[14].VirtualAddress != 0
            info["entry_rva"] = hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint)
            info["image_base"] = hex(pe.OPTIONAL_HEADER.ImageBase)
            try:
                info["imphash"] = pe.get_imphash()
            except Exception:
                info["imphash"] = None
            try:
                ov = pe.get_overlay_data_start_offset()
                if ov is not None:
                    info["overlay_offset"] = ov
                    info["overlay_size"] = max(0, len(data) - ov)
            except Exception:
                pass
            sections = []
            for s in pe.sections:
                sections.append({
                    "name": s.Name.rstrip(b"\x00").decode("utf-8", errors="replace"),
                    "addr": hex(s.VirtualAddress), "offset": s.PointerToRawData,
                    "size": s.SizeOfRawData, "virtual_size": s.Misc_VirtualSize,
                    "entropy": round(float(s.get_entropy()), 4),
                    "flags": hex(s.Characteristics),
                    "executable": bool(s.Characteristics & 0x20000000),
                    "writable": bool(s.Characteristics & 0x80000000),
                })
            info["sections"] = sections
            imports, libs = [], []
            if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
                for entry in pe.DIRECTORY_ENTRY_IMPORT:
                    dll = entry.dll.decode("utf-8", errors="replace") if isinstance(entry.dll, bytes) else str(entry.dll)
                    libs.append(dll)
                    for imp in entry.imports:
                        nm = imp.name.decode("utf-8", errors="replace") if imp.name else "ord_%s" % imp.ordinal
                        imports.append({"library": dll, "name": nm, "ordinal": imp.ordinal})
            info["libraries"] = sorted(set(libs))
            info["imports"] = imports
            exports = []
            if hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
                for sym in pe.DIRECTORY_ENTRY_EXPORT.symbols:
                    nm = sym.name.decode("utf-8", errors="replace") if sym.name else "ord_%s" % sym.ordinal
                    exports.append({"name": nm, "ordinal": sym.ordinal, "rva": hex(sym.address)})
            info["exports"] = exports
            if hasattr(pe, "DIRECTORY_ENTRY_TLS"):
                try:
                    cb = pe.DIRECTORY_ENTRY_TLS.struct.AddressOfCallBacks
                    info["tls_callbacks"] = hex(cb) if cb else None
                except Exception:
                    pass
            try:
                info["signed"] = pe.OPTIONAL_HEADER.DATA_DIRECTORY[4].Size > 0
            except Exception:
                pass
            pe.close()
        except Exception as exc:
            info["pefile_error"] = str(exc)
    else:
        info["note"] = "pefile not installed; header/section metadata only"
    return info


def parse_macho(data: bytes) -> dict:
    info = {"format": "Mach-O"}
    if len(data) < 32:
        return info
    magic_be = struct.unpack_from(">I", data, 0)[0]
    if magic_be in (0xCAFEBABE, 0xCAFEBABF):
        info["fat"] = True
        info["bits"] = 64 if magic_be == 0xCAFEBABF else 32
        info["note"] = "universal/fat Mach-O; slice-level analysis not performed"
        return info
    le = data[:4] in (b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe")
    endian = "<" if le else ">"
    magic = struct.unpack_from(endian + "I", data, 0)[0]
    is64 = magic in (0xFEEDFACF,)
    info["bits"] = 64 if is64 else 32
    try:
        cputype, _sub, filetype, ncmds, _sizeofcmds, flags = struct.unpack_from(endian + "IIIIII", data, 4)
        info["arch"] = MACHO_CPU.get(cputype, "cpu-%d" % cputype)
        info["type"] = MACHO_TYPES.get(filetype, str(filetype))
        info["load_commands"] = ncmds
        info["flags"] = hex(flags)
    except struct.error:
        pass
    return info


def detect_format(path, data: bytes) -> dict:
    """Return the detected container format and decoded text kind when applicable."""
    head = data[:4096]
    res = {"kind": "unknown", "label": "data", "arch": None, "bits": None, "endian": None}
    if head.startswith(b"\x7fELF"):
        res.update({"kind": "elf", "label": "ELF executable/object"})
        res.update(_elf_manual_header(data))
        return res
    if head[:2] == b"MZ" and len(data) >= 0x40:
        try:
            e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
            if data[e_lfanew:e_lfanew + 4] == b"PE\x00\x00":
                res.update({"kind": "pe", "label": "PE (Windows) executable"})
                res.update({k: v for k, v in _pe_manual_header(data).items()
                            if k in ("arch", "bits", "entry_rva", "image_base")})
                return res
        except Exception:
            pass
        res.update({"kind": "dos", "label": "DOS MZ executable"})
        return res
    if head[:4] == b"dex\n":
        ver = head[4:7].decode("ascii", errors="replace")
        res.update({"kind": "dex", "label": "Dalvik DEX (%s)" % ver, "arch": "Dalvik", "bits": 32})
        return res
    if head[:4] == b"\xca\xfe\xba\xbe" and len(data) > 8:
        maj = struct.unpack_from(">H", data, 6)[0]
        if 20 <= maj <= 100:
            res.update({"kind": "class", "label": "Java class file"})
            return res
        res.update(parse_macho(data))
        res["kind"] = "macho"
        res["label"] = "Mach-O (universal)"
        return res
    if head[:4] in (b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe"):
        res.update({"kind": "macho", "label": "Mach-O executable"})
        res.update(parse_macho(data))
        return res
    if head[:4] in (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"):
        res.update({"kind": "zip", "label": "ZIP archive"})
        return res
    if head.startswith(b"7z\xbc\xaf\x27\x1c"):
        res.update({"kind": "7z", "label": "7-Zip archive"})
        return res
    if head.startswith(b"\x1f\x8b"):
        res.update({"kind": "gzip", "label": "gzip stream"})
        return res
    if head.startswith(b"BZh"):
        res.update({"kind": "bzip2", "label": "bzip2 stream"})
        return res
    if head.startswith(b"\xfd7zXZ\x00"):
        res.update({"kind": "xz", "label": "xz stream"})
        return res
    if head.startswith(b"%PDF-"):
        res.update({"kind": "pdf", "label": "PDF document"})
        return res
    if head.startswith(b"\x00asm"):
        res.update({"kind": "wasm", "label": "WebAssembly module"})
        return res
    if len(data) > 262 and data[257:262] == b"ustar":
        res.update({"kind": "tar", "label": "tar archive"})
        return res
    if head.startswith(b"Rar!\x1a\x07"):
        res.update({"kind": "rar", "label": "RAR archive"})
        return res
    if is_probably_text(data):
        lang = classify_text(str(path), data)
        res.update({"kind": "text", "text_kind": lang,
                    "label": "text source (%s)" % lang})
        return res
    ent = util.entropy_bytes(data[: min(len(data), 4 << 20)])
    if len(data) >= 64 and ent >= 7.4:
        res.update({"kind": "encrypted_or_unknown", "label": "high-entropy data (encrypted/packed/compressed)",
                    "entropy": ent})
        return res
    res.update({"label": "unknown binary", "entropy": ent})
    return res


def carve_signatures(data: bytes, limit: int = 32) -> list[dict]:
    """Find embedded known-format signatures (carving preview)."""
    hits = []
    for magic, name in CARVE_MAGICS:
        start = 0
        while len(hits) < limit:
            idx = data.find(magic, start)
            if idx < 0:
                break
            if idx > 0 or name in ("UPX",):
                hits.append({"offset": idx, "type": name})
            start = idx + 1
            if start > (64 << 20):
                break
    hits.sort(key=lambda h: h["offset"])
    return hits[:limit]
