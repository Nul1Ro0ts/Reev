"""Decompilation backend orchestration (Ghidra headless primary, honest fallback)."""
from __future__ import annotations

import glob
import json
import os
import re
import shutil
import tempfile
from pathlib import Path

from . import util

FUNC_MARK_RE = re.compile(r"^/\* ==== FUNC (.+?) @ (\S+) ==== \*/$", re.M)
PROGRAM_JSON = "ghidra_analysis.json"
DECOMP_SCRIPT = "DecompileAll.java"
INTEL_SCRIPT = "ProgramIntel.java"

TOP_PATTERNS = [
    ("network", re.compile(r"https?://|socket\(|connect\(|WinHttp|InternetOpen|URLDownload|curl_|send\(|recv\(|bind\(|listen\(", re.I)),
    ("crypto", re.compile(r"AES|ChaCha|Salsa|RC4|EVP_|BCrypt|CryptEncrypt|CryptGenKey|crypto_|encrypt|decrypt", re.I)),
    ("file-system", re.compile(r"CreateFile|fopen|open\(|readdir|FindFirst|FindNext|unlink|remove\(|rename\(|DeleteFile", re.I)),
    ("persistence", re.compile(r"RegSet|RegCreate|schtasks|crontab|systemd|CreateService|Startup|LaunchAgent|rc\.local", re.I)),
    ("process-exec", re.compile(r"system\(|exec[lv]|CreateProcess|ShellExecute|popen|WinExec|posix_spawn", re.I)),
    ("anti-analysis", re.compile(r"IsDebugger|ptrace|VMware|VirtualBox|VBOX|QEMU|TracerPid|sandbox|GetTickCount|QueryPerformance", re.I)),
    ("termination", re.compile(r"ExitProcess|TerminateProcess|exit\(|_exit\(|abort\(|kill\(|shutdown|taskkill", re.I)),
    ("time/date", re.compile(r"GetSystemTime|GetLocalTime|localtime|mktime|time\(|strftime|SystemTimeToFileTime", re.I)),
    ("credential", re.compile(r"Login Data|key4\.db|logins\.json|lsass|CryptUnprotect|GetAsyncKeyState|SetWindowsHookEx", re.I)),
    ("obfuscation", re.compile(r"LoadLibrary|GetProcAddress|VirtualAlloc|VirtualProtect|NtUnmapView|Base64|RtlDecompress", re.I)),
]


def _candidate_dirs(options: dict) -> list[str]:
    cands = []
    for key in ("ghidra_dir", "GHIDRA_INSTALL_DIR", "GHIDRA_HOME"):
        if options.get(key):
            cands.append(str(options[key]))
    for env_key in ("GHIDRA_INSTALL_DIR", "GHIDRA_HOME"):
        if os.environ.get(env_key):
            cands.append(os.environ[env_key])
    cands += ["/opt/ghidra", os.path.expanduser("~/ghidra"), os.path.expanduser("~/ghidra_*")]
    tools = options.get("tools_dir") or os.path.expanduser("~/.local/share/reev/tools")
    cands.append(os.path.join(str(tools), "ghidra*"))
    which = shutil.which("analyzeHeadless")
    if which:
        cands.append(str(Path(which).resolve().parent.parent))
    out = []
    for c in cands:
        for match in sorted(glob.glob(c)):
            if match not in out:
                out.append(match)
    return out


def find_ghidra(options: dict) -> str | None:
    for d in _candidate_dirs(options):
        if os.path.isfile(os.path.join(d, "support", "analyzeHeadless")):
            return d
    return None


def find_java_home(options: dict) -> str | None:
    cands = []
    if options.get("java_home"):
        cands.append(str(options["java_home"]))
    if os.environ.get("JAVA_HOME"):
        cands.append(os.environ["JAVA_HOME"])
    tools = options.get("tools_dir") or os.path.expanduser("~/.local/share/reev/tools")
    cands += sorted(glob.glob(os.path.join(str(tools), "jdk*"))) + sorted(glob.glob(os.path.join(str(tools), "jre*")))
    for c in cands:
        if os.path.isfile(os.path.join(c, "bin", "java")):
            return c
    return None


def _parse_decompiled(path: Path, tsv_path: Path | None) -> dict:
    """Return per-function blocks, index and top-interesting list."""
    text = path.read_text(encoding="utf-8", errors="replace") if path.is_file() else ""
    marks = list(FUNC_MARK_RE.finditer(text))
    funcs = []
    for i, m in enumerate(marks):
        end = marks[i + 1].start() if i + 1 < len(marks) else len(text)
        body = text[m.end():end]
        name, addr = m.group(1), m.group(2)
        reasons = []
        for label, rx in TOP_PATTERNS:
            if rx.search(body):
                reasons.append(label)
        failed = "DECOMPILE_FAILED" in body[:200] or " ERROR " in body[:200]
        funcs.append({"name": name, "addr": addr, "reasons": reasons, "failed": failed,
                      "lines": body.count("\n")})
    tsv = []
    if tsv_path and tsv_path.is_file():
        lines = tsv_path.read_text(encoding="utf-8", errors="replace").splitlines()
        header = lines[0].split("\t") if lines else []
        for line in lines[1:]:
            parts = line.split("\t")
            if len(parts) >= 3:
                tsv.append({"entry": parts[0], "name": parts[1],
                            "size": int(parts[2]) if parts[2].isdigit() else None,
                            "calls": [c for c in (parts[3].split(",") if len(parts) > 3 else []) if c]})
    tsv_by_addr = {t["entry"]: t for t in tsv}
    for f in funcs:
        t = tsv_by_addr.get(f["addr"], {})
        f["size"] = t.get("size")
        f["calls"] = t.get("calls", [])
    top = [f for f in funcs if f["reasons"] and not f["failed"]]
    top.sort(key=lambda f: (-len(f["reasons"]), -(f.get("size") or 0)))
    total = len(funcs)
    ok = sum(1 for f in funcs if not f["failed"])
    return {"functions": funcs, "top": top[:24], "total": total, "decompiled": ok, "tsv": tsv}


def _parse_program(path: Path) -> dict | None:
    if not path.is_file():
        return None
    try:
        obj = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError):
        return None
    if not isinstance(obj, dict) or obj.get("engine") != "Ghidra":
        return None
    for key in ("program", "summary", "functions", "imports", "strings"):
        if not isinstance(obj.get(key), (dict, list)):
            return None
    return obj


def _merge_function_intel(info: dict, prog: dict | None) -> None:
    if not isinstance(prog, dict):
        return
    funcs = {}
    for f in prog.get("functions") or []:
        if isinstance(f, dict) and f.get("entry"):
            funcs[str(f["entry"])] = f
    for f in info.get("functions") or []:
        pf = funcs.get(str(f.get("addr")))
        if not pf:
            continue
        f["function"] = pf.get("name") or f.get("name")
        f["signature"] = pf.get("signature")
        f["calling_convention"] = pf.get("calling_convention")
        f["namespace"] = pf.get("namespace")
        f["call_count"] = pf.get("call_count")
        f["caller_count"] = pf.get("caller_count")
        f["xref_count"] = pf.get("xref_count")
        f["thunk"] = bool(pf.get("thunk"))
        f["external"] = bool(pf.get("external"))
        f["entry_point"] = bool(pf.get("entry_point"))
    for f in info.get("top") or []:
        pf = funcs.get(str(f.get("addr")))
        if pf and "call_count" not in f:
            f["call_count"] = pf.get("call_count")
            f["caller_count"] = pf.get("caller_count")
            f["signature"] = pf.get("signature")


def run_ghidra(ghidra_dir: str, sample_path: Path, out_dir: Path, options: dict,
               log, timeout: int = 600, max_functions: int = 0) -> dict:
    """Invoke Ghidra analyzeHeadless with Reev's decompiler and program-intel scripts."""
    script_dir = Path(__file__).parent / "ghidra_scripts"
    if not (script_dir / DECOMP_SCRIPT).is_file():
        return {"status": "failed", "note": DECOMP_SCRIPT + " missing from runner package"}
    intel_ready = (script_dir / INTEL_SCRIPT).is_file()
    sources = out_dir / "sources"
    sources.mkdir(parents=True, exist_ok=True)
    out_c = sources / "decompiled.c"
    out_tsv = sources / "functions.tsv"
    out_json = sources / PROGRAM_JSON
    headless = os.path.join(ghidra_dir, "support", "analyzeHeadless")
    env = os.environ.copy()
    java_home = find_java_home(options)
    if java_home:
        env["JAVA_HOME"] = java_home
        env["PATH"] = os.path.join(java_home, "bin") + os.pathsep + env.get("PATH", "")
    proj = tempfile.mkdtemp(prefix="reev_ghidra_", dir="/tmp")
    cmd = [
        headless, proj, "ReevProj",
        "-import", str(sample_path),
        "-scriptPath", str(script_dir),
        "-postScript", DECOMP_SCRIPT, str(out_c), str(out_tsv), "60",
    ]
    if intel_ready:
        cmd += ["-postScript", INTEL_SCRIPT, str(out_json)]
    cmd += ["-deleteProject", "-analysisTimeoutPerFile", str(int(timeout))]
    log("ghidra: %s (java_home=%s)" % (" ".join(cmd[:4]) + " …", java_home or "system"))
    rc, out, err = util.run_cmd(cmd, timeout=timeout + 180, env=env)
    try:
        shutil.rmtree(proj, ignore_errors=True)
    except Exception:
        pass
    tail = (out + "\n" + err).strip().splitlines()[-12:]
    for line in tail:
        if line.strip():
            log("ghidra> " + line.strip()[:300])
    prog = _parse_program(out_json) if intel_ready else None
    if prog:
        log("ghidra-analysis: %s functions, %d imports, %d call relationships, %d strings -> %s" %
            ((prog.get("summary") or {}).get("functions", 0),
             len(prog.get("imports") or []),
             (prog.get("summary") or {}).get("call_relationships", 0),
             len(prog.get("strings") or []), PROGRAM_JSON))
    if not out_c.is_file() or out_c.stat().st_size < 16:
        if prog:
            return {
                "status": "partial", "source_path": None, "index_path": None,
                "functions": [], "top_functions": [],
                "functions_total": (prog.get("summary") or {}).get("functions", 0),
                "functions_decompiled": 0,
                "notes": ["Ghidra produced program analysis but no decompiled C output (rc=%d)" % rc],
                "ghidra_dir": ghidra_dir, "program": prog, "program_path": PROGRAM_JSON,
            }
        return {
            "status": "failed",
            "note": "Ghidra exited rc=%d without decompiled output. %s" %
                    (rc, " | ".join(tail[-5:])[:600]),
        }
    info = _parse_decompiled(out_c, out_tsv)
    _merge_function_intel(info, prog)
    notes = []
    if rc != 0:
        notes.append("analyzeHeadless exited rc=%d (partial output kept)" % rc)
    if info["total"] == 0:
        notes.append("no functions recovered by Ghidra (raw/binary format or stripped tiny object?)")
    if intel_ready and not prog:
        notes.append("Ghidra program intelligence export did not produce %s" % PROGRAM_JSON)
    return {
        "status": "ok" if info["decompiled"] > 0 else "partial",
        "source_path": "decompiled.c",
        "index_path": "functions.tsv",
        "functions": info["functions"],
        "top_functions": info["top"],
        "functions_total": info["total"],
        "functions_decompiled": info["decompiled"],
        "notes": notes,
        "ghidra_dir": ghidra_dir,
        "program": prog,
        "program_path": PROGRAM_JSON if prog else None,
    }


def fallback_decompile(sample_path: Path, out_dir: Path, disasm: dict, fmt: dict,
                       note: str) -> dict:
    """When no decompiler engine exists: save a symbol/section map, be explicit about it."""
    sources = out_dir / "sources"
    sources.mkdir(parents=True, exist_ok=True)
    lines = [
        "# Reev fallback reconstruction map",
        "# " + note,
        "# No decompiled C is available in this environment. This file maps recovered",
        "# function symbols and sections so the disassembly can be navigated.",
        "",
        "program: %s" % sample_path.name,
        "format: %s %s %s" % (fmt.get("label"), fmt.get("arch") or "", fmt.get("bits") or ""),
        "entry: %s" % (fmt.get("entry") or fmt.get("entry_rva") or "unknown"),
        "",
        "## sections",
    ]
    for sec in fmt.get("sections", []) or []:
        lines.append("  %-18s addr=%-12s off=%-8s size=%-8s entropy=%.2f %s" % (
            sec.get("name", "?"), sec.get("addr", "?"), sec.get("offset", "?"),
            sec.get("size", "?"), float(sec.get("entropy") or 0),
            "X" if sec.get("executable") else "-"))
    lines.append("")
    lines.append("## functions (symbol labels recovered from disassembly)")
    funcs = disasm.get("functions") or []
    if funcs:
        for f in funcs[:4000]:
            lines.append("  %s  %s" % (f["addr"], f["name"]))
    else:
        lines.append("  (none — stripped binary; use disassembly.asm offsets)")
    path = sources / "decompiled_fallback.txt"
    util.write_text(path, "\n".join(lines) + "\n")
    return {
        "status": "unavailable",
        "source_path": "decompiled_fallback.txt",
        "index_path": None,
        "functions": [],
        "top_functions": [],
        "functions_total": len(funcs),
        "functions_decompiled": 0,
        "notes": [note, "Fallback symbol map written; install Ghidra locally or run with Docker for C decompilation."],
    }
