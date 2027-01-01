"""Safe archive inspection and bounded extraction (zip/jar/apk/7z/tar/gzip/xz/bz2)."""
from __future__ import annotations

import bz2
import gzip
import io
import lzma
import shutil
import tarfile
import zipfile
from pathlib import Path

from . import util

MAX_FILES = 120
MAX_MEMBER = 32 << 20
MAX_TOTAL = 192 << 20
MAX_LIST = 5000

INTERESTING_EXTS = {
    ".exe", ".dll", ".sys", ".scr", ".com", ".so", ".elf", ".bin", ".out",
    ".js", ".mjs", ".cjs", ".ts", ".ps1", ".psm1", ".vbs", ".vbe", ".bat", ".cmd",
    ".py", ".pyc", ".sh", ".php", ".pl", ".rb", ".lua", ".jar", ".class", ".dex",
    ".apk", ".zip", ".7z", ".rar", ".gz", ".xz", ".tar", ".json", ".xml", ".txt",
    ".dat", ".db", ".sql", ".conf", ".ini", ".yml", ".yaml", ".html", ".hta", ".lnk",
}


def _is_interesting(name: str) -> bool:
    return Path(name).suffix.lower() in INTERESTING_EXTS


def _write_member(dest_root: Path, rel: str, reader, limit: int) -> tuple[Path | None, int, str | None]:
    """Copy one stream to dest_root/rel with a hard byte limit."""
    safe = util.safe_relpath(rel)
    if safe is None:
        return None, 0, "unsafe path skipped"
    target = dest_root / safe
    target.parent.mkdir(parents=True, exist_ok=True)
    total = 0
    try:
        with open(target, "wb") as fh:
            while True:
                chunk = reader.read(1 << 20)
                if not chunk:
                    break
                total += len(chunk)
                if total > limit:
                    fh.close()
                    target.unlink(missing_ok=True)
                    return None, 0, "member exceeds %d bytes" % limit
                fh.write(chunk)
    except Exception as exc:
        target.unlink(missing_ok=True)
        return None, 0, "extract failed: %s" % exc
    return target, total, None


def _analyze_zip(path: Path, data: bytes, out_dir: Path, log) -> dict:
    res = {"container": "zip", "members": [], "extracted": [], "notes": [], "flags": {}}
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except Exception as exc:
        res["notes"].append("zip open failed: %s" % exc)
        return res
    names = zf.namelist()
    lower = [n.lower() for n in names]
    is_apk = "androidmanifest.xml" in lower and any(n.startswith("classes") and n.endswith(".dex") for n in lower)
    is_jar = any(n.endswith(".class") for n in lower) and any(n.startswith("meta-inf/") for n in lower)
    res["container"] = "apk" if is_apk else ("jar" if is_jar else "zip")
    dest_root = out_dir / "sources" / "extracted"
    dest_root.mkdir(parents=True, exist_ok=True)
    total_out = 0
    extracted_count = 0
    skipped = []
    unsafe = []
    encrypted_count = 0
    for info in zf.infolist()[:MAX_LIST]:
        if info.is_dir():
            continue
        enc = bool(info.flag_bits & 0x1)
        if enc:
            encrypted_count += 1
        entry = {
            "name": info.filename, "size": info.file_size,
            "compressed": info.compress_size, "encrypted": enc,
            "interesting": _is_interesting(info.filename),
        }
        res["members"].append(entry)
        if enc:
            skipped.append("%s (encrypted)" % info.filename)
            continue
        if util.safe_relpath(info.filename) is None:
            unsafe.append(info.filename)
            continue
        if extracted_count >= MAX_FILES or total_out >= MAX_TOTAL or info.file_size > MAX_MEMBER:
            skipped.append(info.filename)
            continue
        reader = None
        try:
            reader = zf.open(info, "r")
            target, n, err = _write_member(dest_root, info.filename, reader, MAX_MEMBER)
        except Exception as exc:
            target, n, err = None, 0, str(exc)
        finally:
            if reader is not None:
                reader.close()
        if target is None:
            skipped.append("%s (%s)" % (info.filename, err))
            continue
        total_out += n
        extracted_count += 1
        rel = str(target.relative_to(out_dir))
        res["extracted"].append({"name": info.filename, "path": rel, "size": n,
                                  "interesting": entry["interesting"]})
    res["flags"] = {
        "total_entries": len(names), "listed": len(res["members"]),
        "extracted_count": extracted_count, "extracted_bytes": total_out,
        "encrypted_members": encrypted_count, "unsafe_paths": unsafe[:20],
        "skipped": skipped[:30], "truncated_list": len(names) > MAX_LIST,
        "apk": is_apk, "jar": is_jar,
    }
    if is_apk:
        res["notes"].append("APK detected (AndroidManifest.xml + classes*.dex); dex/manifest strings analysed via nested pass")
    if encrypted_count:
        res["notes"].append("%d encrypted member(s): password required; contents not recovered" % encrypted_count)
    if unsafe:
        res["notes"].append("%d member(s) with path-traversal/absolute paths were NOT extracted" % len(unsafe))
    return res


def _analyze_tar(path: Path, data: bytes, out_dir: Path, log) -> dict:
    res = {"container": "tar", "members": [], "extracted": [], "notes": [], "flags": {}}
    dest_root = out_dir / "sources" / "extracted"
    dest_root.mkdir(parents=True, exist_ok=True)
    try:
        tf = tarfile.open(fileobj=io.BytesIO(data), mode="r:*")
    except Exception as exc:
        res["notes"].append("tar open failed: %s" % exc)
        return res
    total_out = 0
    count = 0
    for m in tf.getmembers()[:MAX_LIST]:
        if not m.isfile():
            continue
        res["members"].append({"name": m.name, "size": m.size, "interesting": _is_interesting(m.name)})
        if count >= MAX_FILES or total_out + m.size > MAX_TOTAL or m.size > MAX_MEMBER:
            continue
        if util.safe_relpath(m.name) is None:
            continue
        try:
            reader = tf.extractfile(m)
            if reader is None:
                continue
            target, n, err = _write_member(dest_root, m.name, reader, MAX_MEMBER)
        except Exception:
            continue
        if target is None:
            continue
        total_out += n
        count += 1
        res["extracted"].append({"name": m.name, "path": str(target.relative_to(out_dir)),
                                  "size": n, "interesting": _is_interesting(m.name)})
    res["flags"] = {"total_entries": len(res["members"]), "extracted_count": count,
                    "extracted_bytes": total_out}
    return res


def _analyze_7z(path: Path, data: bytes, out_dir: Path, log) -> dict:
    res = {"container": "7z", "members": [], "extracted": [], "notes": [], "flags": {}}
    seven = shutil.which("7z") or shutil.which("7za") or shutil.which("7zr")
    if not seven:
        res["notes"].append("7z binary unavailable; archive not expanded (install p7zip-full)")
        return res
    rc, out, err = util.run_cmd([seven, "l", "-slt", "--", str(path)], timeout=120)
    if rc != 0:
        res["notes"].append("7z list failed: %s" % (err or out).strip()[:200])
        return res
    members = []
    cur: dict = {}
    for line in out.splitlines():
        if not line.strip():
            if cur.get("Path"):
                members.append(cur)
            cur = {}
            continue
        if " = " in line:
            k, v = line.split(" = ", 1)
            cur[k.strip()] = v.strip()
    if cur.get("Path"):
        members.append(cur)
    dest_root = out_dir / "sources" / "extracted"
    dest_root.mkdir(parents=True, exist_ok=True)
    safe_members = []
    for m in members:
        if "Path" not in m or "Size" not in m:
            continue
        if m.get("Folder") == "+":
            continue
        entry = {"name": m["Path"], "size": int(m["Size"]) if m["Size"].isdigit() else 0,
                 "interesting": _is_interesting(m["Path"]),
                 "encrypted": m.get("Encrypted") == "+"}
        res["members"].append(entry)
        if entry["encrypted"] or util.safe_relpath(entry["name"]) is None:
            continue
        if entry["size"] > MAX_MEMBER:
            continue
        safe_members.append(entry)
    safe_members = safe_members[:MAX_FILES]
    if safe_members:
        tmpdir = out_dir / "sources" / ".7z_extract"
        tmpdir.mkdir(parents=True, exist_ok=True)
        rc, out2, err2 = util.run_cmd([seven, "x", "-y", "-o" + str(tmpdir), "--", str(path)] +
                                      [e["name"] for e in safe_members], timeout=300)
        total = 0
        for e in safe_members:
            rel = util.safe_relpath(e["name"])
            if rel is None:
                continue
            src = tmpdir / rel
            if not src.is_file() or total + src.stat().st_size > MAX_TOTAL:
                continue
            target = dest_root / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(src, target)
            total += src.stat().st_size
            res["extracted"].append({"name": e["name"], "path": str(target.relative_to(out_dir)),
                                      "size": src.stat().st_size, "interesting": e["interesting"]})
        shutil.rmtree(tmpdir, ignore_errors=True)
        if rc != 0:
            res["notes"].append("7z extract rc=%d: %s" % (rc, (err2 or out2).strip()[:200]))
    res["flags"] = {"total_entries": len(res["members"]), "extracted_count": len(res["extracted"])}
    return res


def _analyze_stream(container: str, name: str, data: bytes, out_dir: Path) -> dict:
    """gzip / xz / bzip2 single-stream decompression with a hard cap."""
    res = {"container": container, "members": [], "extracted": [], "notes": [], "flags": {}}
    dest_root = out_dir / "sources" / "extracted"
    dest_root.mkdir(parents=True, exist_ok=True)
    out_name = Path(name).name
    for ext in (".gz", ".gzip", ".xz", ".bz2", ".bzip2"):
        if out_name.lower().endswith(ext):
            out_name = out_name[:-len(ext)]
            break
    if not out_name or out_name == name:
        out_name = out_name + ".decompressed"
    game = {"gzip": gzip.GzipFile, "xz": lzma.LZMAFile, "bzip2": bz2.BZ2File}[container]
    target = dest_root / util.safe_name(out_name)
    total = 0
    try:
        with game(fileobj=io.BytesIO(data)) as reader, open(target, "wb") as fh:
            while True:
                chunk = reader.read(1 << 20)
                if not chunk:
                    break
                total += len(chunk)
                if total > MAX_TOTAL:
                    res["notes"].append("decompressed stream exceeds %d bytes; truncated" % MAX_TOTAL)
                    break
                fh.write(chunk)
    except Exception as exc:
        res["notes"].append("decompression failed: %s" % exc)
        target.unlink(missing_ok=True)
        return res
    res["extracted"].append({"name": out_name, "path": str(target.relative_to(out_dir)),
                              "size": total, "interesting": True})
    res["flags"] = {"extracted_count": 1, "extracted_bytes": total}
    return res


def analyze_archive(path: Path, data: bytes, out_dir: Path, kind: str, log) -> dict:
    if kind in ("zip", "apk", "jar"):
        return _analyze_zip(path, data, out_dir, log)
    if kind == "tar":
        return _analyze_tar(path, data, out_dir, log)
    if kind == "7z":
        return _analyze_7z(path, data, out_dir, log)
    if kind in ("gzip", "xz", "bzip2"):
        return _analyze_stream(kind, path.name, data, out_dir)
    return {"container": kind, "members": [], "extracted": [], "notes": ["unsupported archive container"], "flags": {}}
