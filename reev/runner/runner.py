"""Reev analysis runner — orchestrates every passive analysis stage.

Usage:
    python3 -m reev.runner.runner --input SAMPLE --out OUTDIR --options OPTIONS_JSON

Never executes the sample. Runs inside the Docker sandbox in normal operation;
when invoked by the host in local mode it is static-only on the same pipeline.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import time
from pathlib import Path

from . import archives, behavior, decompile, disasm, formatdetect, packer, source_analysis, stringsextract, yara_scan
from . import util

MAX_LOAD = 384 << 20


def _hash_file(path: Path) -> dict:
    h_md5 = hashlib.md5()
    h_sha1 = hashlib.sha1()
    h_sha256 = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(1 << 20)
            if not chunk:
                break
            h_md5.update(chunk)
            h_sha1.update(chunk)
            h_sha256.update(chunk)
    return {"md5": h_md5.hexdigest(), "sha1": h_sha1.hexdigest(), "sha256": h_sha256.hexdigest()}


class Log:
    def __init__(self):
        self.lines: list[str] = []

    def __call__(self, msg: str) -> None:
        line = "[reev] " + msg
        print(line, flush=True)
        self.lines.append(msg)
        if len(self.lines) > 2000:
            del self.lines[:500]


def _parse_for_format(fmt: dict, path: Path, data: bytes) -> dict:
    """Parse format-specific metadata; merge into a copy of fmt."""
    merged = dict(fmt)
    kind = fmt.get("kind")
    try:
        if kind == "elf":
            merged.update(formatdetect.parse_elf(path, data))
            merged["kind"] = "elf"
        elif kind == "pe":
            merged.update(formatdetect.parse_pe(path, data))
            merged["kind"] = "pe"
        elif kind == "macho":
            merged.update(formatdetect.parse_macho(data))
            merged["kind"] = "macho"
    except Exception as exc:
        merged["parse_error"] = str(exc)
    merged.setdefault("sections", [])
    merged.setdefault("libraries", [])
    merged.setdefault("imports", [])
    merged.setdefault("exports", [])
    return merged


def _imports_count(imports) -> int:
    return len(imports or [])


def _nested_analyze(out_dir: Path, extracted: list[dict], log, max_members: int = 6) -> list[dict]:
    """Static triage of extracted archive members (depth 1, no decompilation)."""
    priority_ext = (".exe", ".dll", ".so", ".elf", ".bin", ".scr", ".sys", ".js", ".ps1", ".py",
                    ".sh", ".php", ".vbs", ".bat", ".cmd", ".dex", ".class", ".jar", ".hta")

    def rank(e):
        low = e["name"].lower()
        return (0 if low.endswith(priority_ext) else 1, -int(e.get("size") or 0))

    results = []
    for e in sorted(extracted, key=rank)[:max_members]:
        p = out_dir / e["path"]
        try:
            if not p.is_file() or p.stat().st_size > (48 << 20):
                continue
            raw = p.read_bytes()
        except OSError:
            continue
        fmt = formatdetect.detect_format(Path(e["name"]), raw)
        if fmt.get("kind") in ("zip", "tar", "gzip", "xz", "bzip2", "7z"):
            results.append({"name": e["name"], "path": e["path"], "size": len(raw),
                            "format": fmt.get("label"), "note": "nested archive not expanded (depth limit 1)"})
            continue
        info = _parse_for_format(fmt, p, raw)
        strings, st = stringsextract.extract_strings(raw, max_unique=15000)
        decoded = stringsextract.decode_strings(strings, max_decoded=40)
        ind = stringsextract.extract_indicators(
            [(s["text"], "nested:%s" % e["name"]) for s in strings] +
            [(d["text"], "nested-decoded") for d in decoded])
        imports = info.get("imports", [])
        caps = behavior.analyze_capabilities(imports, strings, decoded)
        present = [{"id": c["id"], "name": c["name"], "confidence": c["confidence"]}
                   for c in caps if c["present"]]
        nested_score = int(round(sum(c["weight"] * behavior.CONF_MULT.get(c["confidence"], 0.35)
                                     for c in caps if c["present"])))
        ent = util.entropy_bytes(raw[: min(len(raw), 4 << 20)])
        results.append({
            "name": e["name"], "path": e["path"], "size": len(raw),
            "sha256": hashlib.sha256(raw).hexdigest(),
            "format": info.get("label"), "kind": fmt.get("kind"), "arch": fmt.get("arch"),
            "entropy": round(ent, 3), "strings_count": st["unique"],
            "indicator_counts": stringsextract.summarize_indicators(ind),
            "interesting_indicators": {k: [x["value"] for x in v[:5]] for k, v in ind.items() if v},
            "capabilities": present,
            "heuristic_score": min(100, nested_score),
            "imports_preview": [i.get("name") if isinstance(i, dict) else i for i in imports[:12]],
        })
        log("nested: %s — %s, %d capability indicator(s), score %d" %
            (e["name"], fmt.get("label"), len(present), min(100, nested_score)))
    return results


def run(input_path: Path, out_dir: Path, options: dict) -> dict:
    log = Log()
    t0 = time.time()
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "artifacts").mkdir(parents=True, exist_ok=True)
    (out_dir / "sources").mkdir(parents=True, exist_ok=True)

    coverage: list[dict] = []
    limitations: list[str] = []
    warnings: list[str] = []
    artifacts: list[str] = []

    def cov(stage: str, status: str, detail: str = "") -> None:
        coverage.append({"stage": stage, "status": status, "detail": detail})

    task = options.get("task", "full")
    input_path = input_path.resolve()
    size = input_path.stat().st_size
    log("intake: %s (%s bytes) task=%s" % (input_path.name, size, task))

    try:
        hashes = _hash_file(input_path)
        with open(input_path, "rb") as fh:
            data = fh.read(MAX_LOAD)
        if size > MAX_LOAD:
            warnings.append("sample truncated to first %d bytes for analysis (file is %d bytes)" % (MAX_LOAD, size))
            limitations.append("File exceeds %d MB; bytes after the cutoff were not analysed." % (MAX_LOAD >> 20))
    except OSError as exc:
        raise SystemExit("cannot read input: %s" % exc)

    original_name = options.get("original_name") or input_path.name
    detect_path = Path(original_name) if (Path(original_name).suffix and not input_path.suffix) else input_path
    fmt = formatdetect.detect_format(detect_path, data)
    fmt = _parse_for_format(fmt, input_path, data)
    overall_entropy = util.entropy_bytes(data[: min(len(data), 16 << 20)])
    file_desc = None
    if util.tool_exists("file"):
        rc, fout, _ = util.run_cmd(["file", "-b", "--", str(input_path)], timeout=20)
        if rc == 0:
            file_desc = fout.strip()[:400]
    cov("intake", "ok", "sha256=%s size=%d format=%s" % (hashes["sha256"][:16] + "…", size, fmt.get("kind")))

    sample = {
        "name": original_name, "size": size, "path": str(input_path),
        "hashes": hashes, "format": fmt.get("kind"), "format_label": fmt.get("label"),
        "file_description": file_desc, "arch": fmt.get("arch"), "bits": fmt.get("bits"),
        "endian": fmt.get("endian"), "entry": fmt.get("entry") or fmt.get("entry_rva"),
        "entropy": round(overall_entropy, 4),
        "text_kind": fmt.get("text_kind"),
    }
    log("format: %s | arch=%s bits=%s | entropy=%.2f" %
        (fmt.get("label"), fmt.get("arch"), fmt.get("bits"), overall_entropy))

    strings, string_stats = stringsextract.extract_strings(data)
    decoded = stringsextract.decode_strings(strings)
    indicator_corpus = [(s["text"], "str:0x%x" % (s.get("offset") or 0)) for s in strings]
    indicator_corpus += [(d["text"], "decoded:%s" % d["encoding"]) for d in decoded]
    indicators = stringsextract.extract_indicators(indicator_corpus)
    cov("strings", "ok" if not string_stats.get("truncated") else "partial",
        "%d unique (%d ascii, %d utf-16), %d decoded strings" %
        (string_stats["unique"], string_stats["ascii"], string_stats["utf16"], len(decoded)))
    log("strings: %d unique, %d decoded layers, indicators: %s" %
        (string_stats["unique"], len(decoded), stringsextract.summarize_indicators(indicators)))

    work_path = input_path
    work_data = data
    work_fmt = fmt
    packing = packer.detect_packer(data, fmt, strings, _imports_count(fmt.get("imports")))
    cov("packing", "ok", "packed=%s packer=%s (%s)" %
        (packing["packed"], packing.get("packer"), packing.get("confidence")))
    if packing["packed"]:
        log("packing: %s (confidence %s): %s" %
            (packing.get("packer"), packing.get("confidence"), "; ".join(packing["reasons"][:3])))

    if task == "full" and (b"UPX!" in data or b"UPX0" in data):
        upx = packer.attempt_upx_unpack(input_path, data, out_dir / "sources")
        packing["upx_unpack"] = upx
        if upx.get("ok"):
            unpacked_path = Path(upx["path"])
            unpacked_data = unpacked_path.read_bytes()
            packing["unpacked_sha256"] = hashlib.sha256(unpacked_data).hexdigest()
            packing["unpacked_size"] = len(unpacked_data)
            log("packing: UPX unpacked successfully (%d bytes) — continuing on unpacked image" % len(unpacked_data))
            upx_fmt = formatdetect.detect_format(unpacked_path, unpacked_data)
            upx_fmt = _parse_for_format(upx_fmt, unpacked_path, unpacked_data)
            upx_strings, upx_stats = stringsextract.extract_strings(unpacked_data)
            upx_decoded = stringsextract.decode_strings(upx_strings)
            upx_indicators = stringsextract.extract_indicators(
                [(s["text"], "unpacked") for s in upx_strings] +
                [(d["text"], "unpacked-decoded") for d in upx_decoded])
            seen_text = {s["text"] for s in strings}
            for s in upx_strings:
                if s["text"] not in seen_text:
                    strings.append(s)
            decoded = decoded + upx_decoded
            for k, v in upx_indicators.items():
                indicators.setdefault(k, [])
                existing = {x["value"] for x in indicators[k]}
                for item in v:
                    if item["value"] not in existing:
                        indicators[k].append(item)
            work_path, work_data, work_fmt = unpacked_path, unpacked_data, upx_fmt
            cov("unpack", "ok", "upx -d produced %d bytes" % len(unpacked_data))
        elif upx.get("note"):
            log("packing: " + upx["note"])
            cov("unpack", "skipped", upx["note"])
    elif task == "full" and packing.get("packed"):
        cov("unpack", "skipped", "no automated unpacker for %s" % (packing.get("packer") or "unknown packer"))

    source_info = None
    kind = fmt.get("kind")
    if kind == "text":
        source_info = source_analysis.analyze_source(input_path, data, out_dir, fmt.get("text_kind", "text"))
        cov("source", "ok", "%s, %d lines, %d suspicious construct(s)" %
            (fmt.get("text_kind"), source_info["lines"], len(source_info["suspicious"])))
        log("source: %s (%d lines, %d suspicious constructs)" %
            (fmt.get("text_kind"), source_info["lines"], len(source_info["suspicious"])))
        for s in source_info.get("decoded", []):
            if not any(d["text"] == s["text"] for d in decoded):
                decoded.append(s)
            indicators2 = stringsextract.extract_indicators([(s["text"], "source-decoded")])
            for k, v in indicators2.items():
                indicators.setdefault(k, [])
                have = {x["value"] for x in indicators[k]}
                for item in v:
                    if item["value"] not in have:
                        indicators[k].append(item)
        strings = strings + [{"offset": None, "enc": "source", "text": t, "count": 1}
                             for t in source_info.get("strings", [])[:4000]]
        log("indicators (source): %s" % stringsextract.summarize_indicators(indicators))

    archive_info = None
    nested: list[dict] = []
    if task == "full" and kind in ("zip", "apk", "jar", "7z", "gzip", "xz", "bzip2", "tar"):
        archive_info = archives.analyze_archive(input_path, data, out_dir, kind, log)
        cov("archive", "ok", "%s: %d listed, %d extracted" %
            (archive_info.get("container"), len(archive_info.get("members", [])),
             len(archive_info.get("extracted", []))))
        log("archive: %s — %d listed, %d extracted" %
            (archive_info.get("container"), len(archive_info.get("members", [])),
             len(archive_info.get("extracted", []))))
        nested = _nested_analyze(out_dir, archive_info.get("extracted", []), log)
        for note in archive_info.get("notes", []):
            log("archive: " + note)
            warnings.append(note)

    if task == "decompile":
        disasm_res = {"available": False, "note": "skipped in decompile-only task"}
        if kind in ("elf", "pe", "macho"):
            disasm_res = disasm.disassemble(work_path, out_dir, timeout=int(options.get("timeout", 600)) // 3 or 120)
            if disasm_res.get("available"):
                log("disassembly: %d instructions, %d symbols" %
                    (disasm_res["instructions"], disasm_res.get("function_count", 0)))
        decomp = _run_decompile(options, work_path, work_fmt, out_dir, disasm_res, log)
        results = {
            "task": "decompile", "reev_version": _version(),
            "sample": sample, "format": work_fmt, "packing": packing,
            "disassembly": disasm_res, "decompilation": decomp,
            "coverage": coverage, "limitations": limitations, "warnings": warnings,
            "logs": log.lines, "elapsed_s": round(time.time() - t0, 2),
        }
        util.write_text(out_dir / "results.json", json.dumps(results, indent=2, default=str))
        log("decompile task complete in %.1fs" % (time.time() - t0))
        return results

    disasm_res = {"available": False, "note": "not a binary format"}
    if work_fmt.get("kind") in ("elf", "pe", "macho", "dos", "unknown"):
        disasm_res = disasm.disassemble(work_path, out_dir, timeout=min(int(options.get("timeout", 600)), 240))
        if disasm_res.get("available"):
            cov("disassembly", "ok" if not disasm_res.get("truncated") else "partial",
                "objdump: %d instructions, %d symbols" %
                (disasm_res["instructions"], disasm_res.get("function_count", 0)))
            log("disassembly: %d instructions, %d symbols" %
                (disasm_res["instructions"], disasm_res.get("function_count", 0)))
            if disasm_res.get("truncated"):
                limitations.append("Disassembly truncated at 32 MB of text.")
        else:
            cov("disassembly", "skipped", disasm_res.get("note") or "objdump unavailable/failed")
            log("disassembly: skipped (%s)" % (disasm_res.get("note") or "unavailable"))

    decomp = None
    if kind in ("elf", "pe", "macho", "dos", "unknown"):
        if options.get("decompile", True):
            decomp = _run_decompile(options, work_path, work_fmt, out_dir, disasm_res, log, cov)
        else:
            decomp = {"status": "skipped", "notes": ["decompilation disabled by options"],
                      "source_path": None, "index_path": None, "functions": [],
                      "top_functions": [], "functions_total": 0, "functions_decompiled": 0}
            cov("decompile", "skipped", "disabled by options")
    else:
        decomp = {"status": "skipped", "notes": ["input is not a native binary"],
                  "source_path": None, "index_path": None, "functions": [],
                  "top_functions": [], "functions_total": 0, "functions_decompiled": 0}
        cov("decompile", "skipped", "input is not a native binary (%s)" % kind)

    if isinstance(decomp, dict) and isinstance(decomp.get("program"), dict):
        prog = decomp["program"]
        merged = _apply_ghidra_intel(work_fmt, strings, indicators, prog)
        gs = prog.get("summary") or {}
        gv = prog.get("ghidra_version") or "?"
        cov("ghidra-analysis", "ok",
            "Ghidra %s: %d functions (%d with body), %d imports (%d new), %d exports, %d call relationships, %d strings (%d new)" %
            (gv, gs.get("functions", 0), gs.get("functions_with_body", 0),
             gs.get("imports", 0), merged["imports_added"], gs.get("exports", 0),
             gs.get("call_relationships", 0), gs.get("strings_reported", 0),
             merged["strings_added"]))
        log("ghidra-analysis: %d functions (%d with body), %d imports (%d new), %d call relationships, %d strings (%d new)" %
            (gs.get("functions", 0), gs.get("functions_with_body", 0),
             gs.get("imports", 0), merged["imports_added"],
             gs.get("call_relationships", 0), gs.get("strings_reported", 0),
             merged["strings_added"]))

    yara_res = yara_scan.run_yara(input_path, data, options, log)
    if packing.get("upx_unpack", {}).get("ok") and work_data is not data:
        y2 = yara_scan.run_yara(work_path, work_data, options, log)
        have = {m["rule"] for m in yara_res.get("matches", [])}
        for m in y2.get("matches", []):
            if m["rule"] not in have:
                yara_res.setdefault("matches", []).append(m)
    if yara_res.get("available"):
        cov("yara", "ok", "%d rule match(es), %d rule file(s)" %
            (len(yara_res["matches"]), len(yara_res.get("rule_files", []))))
        log("yara: %d match(es)" % len(yara_res["matches"]))
    else:
        cov("yara", "skipped", yara_res.get("note") or "unavailable")
        limitations.append("YARA engine unavailable in this environment (%s); pattern rules were not run."
                           % (yara_res.get("note") or "no engine"))
        log("yara: unavailable (%s)" % (yara_res.get("note") or "no engine"))

    imports_for_behavior = work_fmt.get("imports") or (fmt.get("imports") if fmt.get("imports") else [])
    caps = behavior.analyze_capabilities(imports_for_behavior, strings, decoded)
    present_caps = [c for c in caps if c["present"]]
    kill_switch = behavior.analyze_kill_switch(imports_for_behavior, strings, decoded, indicators, caps)
    crypto_consts = behavior.scan_crypto_constants(data)
    ransomware = behavior.analyze_ransomware(strings, decoded, imports_for_behavior, indicators, caps,
                                             crypto_consts)
    score, findings = behavior.score_and_findings(caps, kill_switch, ransomware, packing,
                                                  yara_res.get("matches", []), crypto_consts)
    log("capabilities: %s" % (", ".join("%s(%s)" % (c["name"], c["confidence"]) for c in present_caps) or "none"))
    log("kill switch: %s (%d candidate finding(s)) | ransomware: %s | score: %d %s" %
        (kill_switch["verdict"], len(kill_switch["findings"]), ransomware["verdict"],
         score["value"], score["label"]))
    cov("behavior", "ok" if not source_info else "partial",
        "%d/%d capabilities present; kill-switch=%s; ransomware=%s; %d finding(s)" %
        (len(present_caps), len(caps), kill_switch["verdict"], ransomware["verdict"], len(findings)))
    limitations.append("Behavioral conclusions are static inference from imports, strings, constants and "
                       "metadata. The sample was never executed; runtime behavior is not observed.")

    nested_hot = [n for n in nested if n.get("heuristic_score", 0) >= 35]
    if nested_hot:
        bonus = min(15, 7 * len(nested_hot))
        score["value"] = min(100, score["value"] + bonus)
        score["reasons"].append({"reason": "Nested archive member(s) with malicious indicators: %s" %
                                           ", ".join(n["name"] for n in nested_hot[:4]), "weight": float(bonus)})
        findings.append({
            "id": "F-%03d" % (len(findings) + 1), "severity": "high",
            "title": "Malicious nested archive member(s)",
            "summary": "Nested members with heuristic score >= 35: " +
                       ", ".join("%s (%d)" % (n["name"], n["heuristic_score"]) for n in nested_hot[:5]),
            "confidence": "medium",
            "evidence": [{"kind": "nested", "value": n["name"]} for n in nested_hot[:5]],
        })

    if kind in ("macho",):
        limitations.append("Mach-O metadata is limited (header/architecture only); native disassembly/"
                           "decompilation coverage depends on Ghidra support in the sandbox image.")
    if kind in ("elf", "pe") and fmt.get("format") == "PE" and fmt.get("dotnet"):
        limitations.append(".NET assembly: managed IL is not decompiled by the native Ghidra pipeline; "
                           "strings/metadata analysis only.")
    if kind in ("encrypted_or_unknown",):
        limitations.append("Content is high-entropy with no recognised container: likely encrypted or "
                           "compressed; only carving and header heuristics were possible.")
    if kind in ("dex", "class"):
        limitations.append("Bytecode container: strings and indicators extracted; full decompilation "
                           "requires a dedicated DEX/Java backend not bundled in the sandbox.")
    if archive_info and archive_info.get("container") == "apk":
        limitations.append("APK: nested member triage is static, depth-1; DEX bytecode is not decompiled to Java.")
    if string_stats.get("truncated"):
        limitations.append("String table truncated at %d unique strings." % string_stats["unique"])
    if task == "full" and not (work_fmt.get("imports")):
        if kind in ("elf", "pe"):
            limitations.append("No import table recovered (statically linked, stripped, or packed): "
                               "API-based behaviour inference is weaker; strings/constants dominate.")
    if options.get("local_mode"):
        limitations.append("Local static mode: sandbox isolation of the analysis toolchain is not active; "
                           "the sample itself is still never executed.")

    art = out_dir / "artifacts"
    lines = []
    for s in strings[:40000]:
        off = s.get("offset")
        lines.append("%s\t%s\t%s" % ("0x%08x" % off if isinstance(off, int) else "-",
                                     s.get("enc", "?"), s["text"][:512].replace("\t", " ")))
    util.write_text(art / "strings.txt", "\n".join(lines) + "\n")
    artifacts.append("artifacts/strings.txt")
    util.write_text(art / "indicators.json", json.dumps(indicators, indent=2, default=str))
    artifacts.append("artifacts/indicators.json")
    util.write_text(art / "decoded.json", json.dumps(decoded, indent=2, default=str))
    artifacts.append("artifacts/decoded.json")
    util.write_text(art / "sections.json", json.dumps(work_fmt.get("sections", []), indent=2, default=str))
    artifacts.append("artifacts/sections.json")
    imports_payload = {
        "libraries": work_fmt.get("libraries", []),
        "imports": work_fmt.get("imports", []),
        "exports": work_fmt.get("exports", []),
        "imphash": work_fmt.get("imphash"),
    }
    util.write_text(art / "imports.json", json.dumps(imports_payload, indent=2, default=str))
    artifacts.append("artifacts/imports.json")
    util.write_text(art / "findings.json", json.dumps(findings, indent=2, default=str))
    artifacts.append("artifacts/findings.json")
    if isinstance(decomp, dict) and isinstance(decomp.get("program"), dict):
        util.write_text(art / decomp.get("program_path", decompile.PROGRAM_JSON),
                        json.dumps(decomp["program"], indent=2, default=str))
        artifacts.append("artifacts/" + decomp.get("program_path", decompile.PROGRAM_JSON))
    util.write_text(art / "yara.json", json.dumps(yara_res, indent=2, default=str))
    artifacts.append("artifacts/yara.json")
    util.write_text(art / "capabilities.json", json.dumps(caps, indent=2, default=str))
    artifacts.append("artifacts/capabilities.json")
    if archive_info:
        util.write_text(art / "archive.json", json.dumps(archive_info, indent=2, default=str))
        artifacts.append("artifacts/archive.json")
    if nested:
        util.write_text(art / "nested.json", json.dumps(nested, indent=2, default=str))
        artifacts.append("artifacts/nested.json")
    if source_info:
        util.write_text(art / "source_patterns.json", json.dumps(source_info, indent=2, default=str))
        artifacts.append("artifacts/source_patterns.json")
    util.write_text(art / "kill_switch.json", json.dumps(kill_switch, indent=2, default=str))
    artifacts.append("artifacts/kill_switch.json")
    util.write_text(art / "ransomware.json", json.dumps(ransomware, indent=2, default=str))
    artifacts.append("artifacts/ransomware.json")
    util.write_text(art / "strings_stats.json", json.dumps(string_stats, indent=2))
    artifacts.append("artifacts/strings_stats.json")

    results = {
        "task": "full", "reev_version": _version(),
        "sample": sample, "format": work_fmt, "original_format": fmt if work_path != input_path else None,
        "entropy": overall_entropy,
        "strings": {"stats": string_stats, "total_unique": len(strings),
                    "sample_interesting": _interesting_strings(strings, indicators)[:60]},
        "decoded": decoded[:300],
        "indicators": indicators,
        "indicator_counts": stringsextract.summarize_indicators(indicators),
        "packing": packing,
        "disassembly": {k: v for k, v in disasm_res.items() if k != "functions"},
        "disassembly_symbols": disasm_res.get("functions", [])[:2000],
        "decompilation": decomp,
        "yara": yara_res,
        "capabilities": caps,
        "capability_summary": [{"id": c["id"], "name": c["name"], "present": c["present"],
                                "confidence": c["confidence"], "weight": c["weight"],
                                "api_count": len(c["api_hits"]), "string_count": len(c["string_hits"])}
                               for c in caps],
        "kill_switch": kill_switch,
        "ransomware": ransomware,
        "crypto_constants": crypto_consts,
        "source_analysis": source_info,
        "archive": archive_info,
        "nested": nested,
        "score": score,
        "findings": findings,
        "coverage": coverage,
        "limitations": limitations,
        "warnings": warnings,
        "artifacts": artifacts,
        "logs": log.lines,
        "elapsed_s": round(time.time() - t0, 2),
    }
    util.write_text(out_dir / "results.json", json.dumps(results, indent=2, default=str))
    log("analysis complete in %.1fs — score %d (%s), %d finding(s)" %
        (time.time() - t0, score["value"], score["verdict"], len(findings)))
    return results


def _interesting_strings(strings: list[dict], indicators: dict) -> list[dict]:
    values = set()
    for cat in indicators.values():
        for item in cat:
            v = item.get("value", "")
            if len(v) >= 5:
                values.add(v.lower())
    keywords = ("http", "password", "encrypt", "decrypt", "ransom", "bitcoin", "wallet", "run\\",
                "cron", "powershell", "cmd", "/tmp/", "mutex", "kill", "expire", "token", "socket",
                "key", "inject", "lsass", "chrome", "firefox", "vmware", "virtualbox")
    out = []
    for s in strings:
        t = s["text"]
        tl = t.lower()
        if any(k in tl for k in keywords) or any(v in tl for v in values):
            out.append({"offset": s.get("offset"), "text": t[:300]})
        if len(out) >= 200:
            break
    return out


def _merge_ghidra_imports(fmt_obj: dict, prog: dict) -> dict:
    imports = list(fmt_obj.get("imports") or [])
    def imp_name(item):
        return str(item.get("name", "")) if isinstance(item, dict) else str(item)
    have = {imp_name(i) for i in imports}
    style_dict = bool(imports) and isinstance(imports[0], dict)
    imports_added = 0
    for imp in prog.get("imports") or []:
        if not isinstance(imp, dict):
            continue
        name = str(imp.get("name") or "").strip()
        if not name or name in have:
            continue
        lib = str(imp.get("library") or "").strip()
        if style_dict:
            imports.append({"library": lib, "name": name, "ordinal": None, "source": "ghidra"})
        else:
            imports.append(name)
        have.add(name)
        imports_added += 1
    fmt_obj["imports"] = imports
    libs = list(fmt_obj.get("libraries") or [])
    lib_names = {str(x) for x in libs}
    libraries_added = 0
    for lib in prog.get("import_libraries") or []:
        lib = str(lib or "").strip()
        if not lib or lib.startswith("<") or lib in lib_names:
            continue
        libs.append(lib)
        lib_names.add(lib)
        libraries_added += 1
    fmt_obj["libraries"] = libs
    exports = list(fmt_obj.get("exports") or [])
    def exp_name(item):
        return str(item.get("name", "")) if isinstance(item, dict) else str(item)
    ex_have = {exp_name(e) for e in exports}
    ex_dict = bool(exports) and isinstance(exports[0], dict)
    exports_added = 0
    for ex in prog.get("exports") or []:
        if not isinstance(ex, dict):
            continue
        name = str(ex.get("name") or "").strip()
        if not name or name in ex_have:
            continue
        if ex_dict:
            exports.append({"name": name, "ordinal": None, "rva": str(ex.get("address") or ""),
                            "source": "ghidra"})
        else:
            exports.append(name)
        ex_have.add(name)
        exports_added += 1
    fmt_obj["exports"] = exports
    return {"imports_added": imports_added, "libraries_added": libraries_added,
            "exports_added": exports_added}


def _merge_ghidra_strings(strings: list, indicators: dict, prog: dict) -> dict:
    have = {s.get("text") for s in strings if isinstance(s, dict)}
    added = []
    for item in prog.get("strings") or []:
        if not isinstance(item, dict):
            continue
        val = item.get("value")
        if not isinstance(val, str) or len(val) < 3 or val in have:
            continue
        have.add(val)
        row = {"offset": None, "enc": "ghidra", "text": val, "count": 1,
               "ghidra_address": item.get("address"), "references": item.get("references", 0)}
        strings.append(row)
        added.append(row)
    ind_added = 0
    if added:
        corpus = [(s["text"], "ghidra:%s" % (s.get("ghidra_address") or "?")) for s in added]
        found = stringsextract.extract_indicators(corpus)
        for key, items in found.items():
            bucket = indicators.setdefault(key, [])
            have_vals = {x.get("value") for x in bucket if isinstance(x, dict)}
            for item in items:
                if item.get("value") not in have_vals:
                    bucket.append(item)
                    have_vals.add(item.get("value"))
                    ind_added += 1
    return {"strings_added": len(added), "indicators_added": ind_added}


def _apply_ghidra_intel(fmt_obj: dict, strings: list, indicators: dict, prog: dict) -> dict:
    merged = _merge_ghidra_imports(fmt_obj, prog)
    merged.update(_merge_ghidra_strings(strings, indicators, prog))
    return merged


def _run_decompile(options, work_path, work_fmt, out_dir, disasm_res, log, cov=None) -> dict:
    ghidra_dir = decompile.find_ghidra(options)
    if ghidra_dir:
        try:
            res = decompile.run_ghidra(ghidra_dir, work_path, out_dir, options, log,
                                       timeout=int(options.get("timeout", 900)),
                                       max_functions=int(options.get("max_functions", 0) or 0))
        except Exception as exc:
            res = {"status": "failed", "note": "Ghidra invocation error: %s" % exc}
        if res.get("status") in ("ok", "partial"):
            res["engine"] = "ghidra"
            gv = (res.get("program") or {}).get("ghidra_version") if isinstance(res.get("program"), dict) else None
            res["engine_version"] = "Ghidra headless%s (%s)" % ((" " + str(gv)) if gv else "", ghidra_dir)
            if cov:
                cov("decompile", "ok" if res["status"] == "ok" else "partial",
                    "%s: %d/%d functions -> %s" %
                    (res["engine_version"], res.get("functions_decompiled", 0),
                     res.get("functions_total", 0), res.get("source_path")))
            log("decompile: Ghidra %d/%d functions -> %s" %
                (res.get("functions_decompiled", 0), res.get("functions_total", 0), res.get("source_path")))
            return res
        note = "Ghidra present at %s but failed: %s" % (ghidra_dir, res.get("note"))
        log(note)
        fb = decompile.fallback_decompile(work_path, out_dir, disasm_res, work_fmt, note)
        if cov:
            cov("decompile", "failed", note)
        return fb
    note = "Ghidra headless not found (local tools dir, PATH, or /opt/ghidra)"
    if cov:
        cov("decompile", "unavailable", note + " — install Ghidra or run with Docker")
    log("decompile: unavailable (%s)" % note)
    return decompile.fallback_decompile(work_path, out_dir, disasm_res, work_fmt, note)


def _version() -> str:
    try:
        from .. import __version__
        return __version__
    except Exception:
        return "1.0.0"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Reev analysis runner (passive)")
    ap.add_argument("--input", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--options", default=None, help="path to options JSON")
    args = ap.parse_args(argv)
    options = {}
    if args.options:
        try:
            options = json.loads(Path(args.options).read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            print("[reev] cannot read options: %s" % exc, flush=True)
    try:
        run(Path(args.input), Path(args.out), options)
        return 0
    except SystemExit:
        raise
    except Exception as exc:
        print("[reev] fatal: %s" % exc, flush=True)
        import traceback
        traceback.print_exc()
        return 1


if __name__ == "__main__":
    sys.exit(main())
