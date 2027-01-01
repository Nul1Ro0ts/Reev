"""Static analysis of source-code and script inputs (JS/PS1/Python/shell/...)."""
from __future__ import annotations

import ast
import base64
import binascii
import re
from pathlib import Path

from . import util

JS_ATOB_RE = re.compile(r"atob\(\s*['\"]([A-Za-z0-9+/=]{8,})['\"]\s*\)")
JS_FROMCHAR_RE = re.compile(r"String\.fromCharCode\(\s*([0-9xXa-fA-F,\s]{3,600})\s*\)")
JS_HEX_ESC_RE = re.compile(r"(?:\\x[0-9a-fA-F]{2}){2,}")
JS_UNI_ESC_RE = re.compile(r"(?:\\u[0-9a-fA-F]{4}){2,}")
PS_ENC_RE = re.compile(r"(?:-enc(?:odedcommand)?\s+|FromBase64String\(\s*['\"])([A-Za-z0-9+/=]{16,})", re.I)

KIND_EXT = {
    "javascript": ".js", "typescript": ".ts", "powershell": ".ps1", "python": ".py",
    "shell": ".sh", "php": ".php", "ruby": ".rb", "perl": ".pl", "lua": ".lua",
    "vbscript": ".vbs", "batch": ".bat", "html": ".html", "xml": ".xml", "json": ".json",
    "yaml": ".yaml", "sql": ".sql", "c": ".c", "cpp": ".cpp", "csharp": ".cs", "java": ".java",
}

SUSPICIOUS_PATTERNS = {
    "javascript": [
        (r"\beval\s*\(", "dynamic code execution via eval()"),
        (r"new\s+Function\s*\(", "dynamic code execution via Function()"),
        (r"\batob\s*\(", "base64 decoding via atob()"),
        (r"String\.fromCharCode", "character-code string construction"),
        (r"\\x[0-9a-fA-F]{2}", "hex-escaped strings"),
        (r"unescape\s*\(", "unescape() string decoding"),
        (r"document\.write\s*\(", "document.write() injection"),
        (r"XMLHttpRequest|fetch\s*\(|WebSocket|require\(['\"]https?|require\(['\"]net", "network capability"),
        (r"child_process|execSync|spawnSync|exec\s*\(", "process execution capability"),
        (r"process\.env|os\.homedir|fs\.readdir|fs\.readFile|fs\.writeFile", "filesystem/environment access"),
    ],
    "powershell": [
        (r"Invoke-Expression|\bIEX\b", "Invoke-Expression (dynamic code execution)"),
        (r"DownloadString|DownloadFile|WebClient|Invoke-WebRequest|Invoke-RestMethod", "web download/exfiltration"),
        (r"FromBase64String|-EncodedCommand", "base64-encoded payload"),
        (r"-w(?:in(?:dow)?)?\s*hidden|-nop|-noni", "hidden/no-profile execution flags"),
        (r"ExecutionPolicy\s+Bypass", "execution policy bypass"),
        (r"AMS[Ii]|AmsiUtils|Bypass", "AMSI tampering / bypass"),
        (r"VirtualAlloc|Marshal\.Copy|CreateThread|Shellcode", "in-memory native code loading"),
        (r"Reg(?:istry)?::|New-ItemProperty.*Run|schtasks|New-Service", "persistence"),
        (r"Get-Credential|ConvertTo-SecureString|SecureString", "credential handling"),
    ],
    "python": [
        (r"\beval\s*\(|\bexec\s*\(|\bcompile\s*\(", "dynamic code execution"),
        (r"subprocess|os\.system|os\.popen|pty\.spawn", "process execution"),
        (r"ctypes|mmap|VirtualAlloc", "native memory access"),
        (r"base64\.b64decode|codecs\.decode|marshal\.loads|pickle\.loads", "payload decoding/deserialization"),
        (r"socket\.|requests\.|urllib|http\.client|aiohttp", "network capability"),
        (r"shutil\.rmtree|os\.remove|os\.unlink|subprocess.*rm", "destructive file operations"),
        (r"winreg|_winreg|HKEY_", "Windows registry access"),
        (r"cryptography|Crypto\.|nacl|Fernet|AES", "cryptographic library use"),
    ],
    "shell": [
        (r"curl\s|wget\s", "network download"),
        (r"nc\s+-e|/dev/tcp/|bash\s+-i", "reverse shell primitive"),
        (r"base64\s+-d|xxd\s+-r", "payload decoding"),
        (r"chmod\s+\+x", "make downloaded payload executable"),
        (r"crontab|systemctl|rc\.local|\.bashrc", "persistence"),
        (r"rm\s+-rf|dd\s+if=|mkfs", "destructive commands"),
        (r"powershell|cmd\.exe", "Windows command invocation"),
    ],
    "php": [
        (r"\beval\s*\(|\bassert\s*\(|create_function", "dynamic code execution"),
        (r"base64_decode\s*\(|gzinflate\s*\(|str_rot13\s*\(", "payload decoding"),
        (r"\$_(?:GET|POST|REQUEST|COOKIE)\s*\[", "attacker-controlled input"),
        (r"\bsystem\s*\(|\bshell_exec\s*\(|\bpassthru\s*\(|\bexec\s*\(", "command execution"),
    ],
}


def _try_b64(text: str) -> bytes | None:
    try:
        return base64.b64decode(text + "=" * ((4 - len(text) % 4) % 4), validate=False)
    except (binascii.Error, ValueError):
        return None


def _decode_powershell(text: str, decoded: list[dict]) -> None:
    for m in PS_ENC_RE.finditer(text):
        raw = _try_b64(m.group(1))
        if not raw:
            continue
        out = None
        try:
            out = raw.decode("utf-16-le")
            if sum(c.isprintable() for c in out[:200]) < 0.8 * max(1, len(out[:200])):
                out = None
        except UnicodeDecodeError:
            out = None
        if out is None:
            out = raw.decode("utf-8", errors="replace")
        decoded.append({"encoding": "powershell-base64", "source": m.group(0)[:80], "text": out[:4096]})


def _decode_js(text: str, decoded: list[dict]) -> str:
    """Decode visible JS obfuscation layers statically. Returns an analysis preview."""
    for m in JS_ATOB_RE.finditer(text):
        raw = _try_b64(m.group(1))
        if raw:
            try:
                decoded.append({"encoding": "atob", "source": m.group(0)[:80],
                                "text": raw.decode("utf-8", errors="replace")[:4096]})
            except Exception:
                pass

    def fromchar(m: re.Match) -> str:
        parts = [p.strip() for p in m.group(1).split(",") if p.strip()]
        chars = []
        for p in parts[:200]:
            try:
                chars.append(chr(int(p, 0)))
            except (ValueError, OverflowError):
                pass
        if len(chars) >= 3:
            s = "".join(chars)
            decoded.append({"encoding": "fromCharCode", "source": m.group(0)[:80], "text": s[:4096]})
            return repr(s)
        return m.group(0)

    preview = JS_FROMCHAR_RE.sub(fromchar, text)

    def unescape_hex(m: re.Match) -> str:
        try:
            return bytes(int(m.group(0)[i + 2:i + 4], 16) for i in range(0, len(m.group(0)), 4)).decode("latin-1")
        except Exception:
            return m.group(0)

    preview2 = JS_HEX_ESC_RE.sub(unescape_hex, preview)
    for m in JS_UNI_ESC_RE.finditer(preview):
        try:
            s = m.group(0).encode("utf-8").decode("unicode_escape")
            if len(s) >= 3:
                decoded.append({"encoding": "unicode-escape", "source": m.group(0)[:80], "text": s[:4096]})
        except Exception:
            pass
    for m in re.finditer(r"[ -~]{6,}", preview2):
        s = m.group(0)
        if "\\x" in s or len(decoded) < 400:
            pass
    return preview2


def _python_ast_info(text: str) -> tuple[list[str], list[str], list[str]]:
    strings_out, imports, notes = [], [], []
    try:
        tree = ast.parse(text)
    except SyntaxError as exc:
        return [], [], ["Python source did not parse (SyntaxError line %s): %s" % (exc.lineno, exc.msg)]
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and len(node.value) >= 4:
            strings_out.append(node.value)
        elif isinstance(node, ast.Import):
            imports += [a.name for a in node.names]
        elif isinstance(node, ast.ImportFrom) and node.module:
            imports.append(node.module)
    if imports:
        notes.append("imports: " + ", ".join(sorted(set(imports))[:60]))
    return strings_out, sorted(set(imports)), notes


def analyze_source(path: Path, data: bytes, out_dir: Path, text_kind: str) -> dict:
    text = data.decode("utf-8", errors="replace")
    sources = out_dir / "sources"
    sources.mkdir(parents=True, exist_ok=True)
    ext = path.suffix or KIND_EXT.get(text_kind, ".txt")
    src_out = sources / ("source" + ext)
    util.write_text(src_out, text)

    res = {
        "kind": text_kind, "source_path": src_out.name,
        "lines": text.count("\n") + 1, "bytes": len(data),
        "decoded": [], "notes": [], "suspicious": [], "strings": [],
    }
    decoded: list[dict] = []

    if text_kind in ("javascript", "typescript"):
        preview = _decode_js(text, decoded)
        if preview != text:
            util.write_text(sources / "source.deobfuscated_preview.txt", preview)
            res["preview_path"] = "source.deobfuscated_preview.txt"
        res["strings"] = [m.group(0) for m in re.finditer(r"[ -~]{8,}", preview)][:3000]
    elif text_kind == "powershell":
        _decode_powershell(text, decoded)
        res["strings"] = [m.group(0) for m in re.finditer(r"[ -~]{6,}", text)][:3000]
    elif text_kind == "python":
        pystrings, imports, notes = _python_ast_info(text)
        res["strings"] = pystrings[:3000]
        res["notes"] += notes
        res["imports"] = imports
    else:
        res["strings"] = [m.group(0) for m in re.finditer(r"[ -~]{6,}", text)][:3000]
        if text_kind == "php":
            for m in re.finditer(r"base64_decode\(\s*['\"]([A-Za-z0-9+/=]{8,})['\"]\s*\)", text):
                raw = _try_b64(m.group(1))
                if raw:
                    decoded.append({"encoding": "base64_decode", "source": m.group(0)[:80],
                                    "text": raw.decode("utf-8", errors="replace")[:4096]})
    res["decoded"] = decoded[:200]

    pats = SUSPICIOUS_PATTERNS.get(text_kind, [])
    hits = []
    for rx, why in pats:
        matches = list(re.finditer(rx, text, re.I if text_kind != "javascript" else 0))
        if matches:
            first = matches[0]
            line_no = text.count("\n", 0, first.start()) + 1
            hits.append({"pattern": rx, "note": why, "hits": len(matches), "line": line_no,
                         "snippet": text[first.start():first.start() + 100].replace("\n", " ")})
    res["suspicious"] = hits

    if text_kind == "javascript":
        obfusc = sum(1 for h in hits if h["note"] in (
            "dynamic code execution via eval()", "dynamic code execution via Function()",
            "character-code string construction", "hex-escaped strings",
            "base64 decoding via atob()", "unescape() string decoding"))
        if obfusc >= 2:
            res["notes"].append("obfuscated JavaScript indicators: %d of 6 obfuscation constructs present" % obfusc)
    if text_kind == "powershell" and decoded:
        res["notes"].append("decoded %d PowerShell encoded payload block(s)" % len(decoded))
    return res
