"""YARA scanning: yara-python if importable, else the yara CLI; degrades gracefully."""
from __future__ import annotations

import glob
import shutil
from pathlib import Path

from . import util

RULE_META = {
    "Reev_UPX_Packer": ("medium", "UPX packer signature"),
    "Reev_Ransomware_Note": ("high", "Ransom-note language found in strings"),
    "Reev_Ransomware_AntiRecovery": ("high", "Shadow-copy / backup / recovery destruction commands"),
    "Reev_Telegram_BotToken": ("high", "Telegram bot token pattern"),
    "Reev_Discord_Webhook": ("medium", "Discord webhook URL (common exfiltration channel)"),
    "Reev_Bitcoin_Wallet": ("medium", "Bitcoin wallet address pattern"),
    "Reev_Ethereum_Wallet": ("medium", "Ethereum wallet address pattern"),
    "Reev_PowerShell_Encoded": ("medium", "PowerShell encoded command usage"),
    "Reev_Reverse_Shell": ("high", "Reverse shell primitives"),
    "Reev_VM_Detection": ("medium", "VM / sandbox detection strings"),
    "Reev_Browser_Credential_Access": ("high", "Browser credential store artifacts"),
    "Reev_Keylogger_Hooks": ("medium", "Keyboard hook / key-state APIs"),
    "Reev_AntiDebug": ("low", "Anti-debugging primitives"),
    "Reev_Webshell": ("medium", "PHP/JSP webshell primitives"),
    "Reev_Encrypted_HighEntropy": ("low", "High-entropy container (informational)"),
}


def _rule_files(options: dict) -> list[str]:
    here = Path(__file__).parent / "rules"
    files = []
    for pat in ("*.yar", "*.yara"):
        files += sorted(glob.glob(str(here / pat)))
    extra_dirs = []
    if options.get("yara_rules_dir"):
        extra_dirs.append(str(options["yara_rules_dir"]))
    extra_dirs.append("/rules")
    for d in extra_dirs:
        if Path(d).is_dir():
            for pat in ("*.yar", "*.yara"):
                files += sorted(glob.glob(str(Path(d) / pat)))
    seen, out = set(), []
    for f in files:
        if f not in seen:
            seen.add(f)
            out.append(f)
    return out


def _match_entry(rule_name: str, meta: dict | None, strings_matched: list[str], tags=None) -> dict:
    default_sev, default_desc = RULE_META.get(rule_name, ("medium", "YARA rule matched"))
    meta = meta or {}
    return {
        "rule": rule_name,
        "severity": str(meta.get("severity", default_sev)).lower(),
        "description": meta.get("description", default_desc),
        "tags": tags or [],
        "strings_matched": strings_matched[:10],
    }


def _run_yara_python(cli_yara, rule_files, sample_path, data) -> dict:
    last_err = None
    for rf in rule_files:
        try:
            rules = cli_yara.compile(filepath=rf)
        except Exception as exc:
            last_err = "%s: %s" % (Path(rf).name, exc)
            continue
        try:
            matches = rules.match(data=data)
        except Exception as exc:
            last_err = "match failed: %s" % exc
            continue
        out = []
        for m in matches:
            insts = []
            for s in getattr(m, "strings", [])[:10]:
                try:
                    ident = getattr(s, "identifier", "?")
                    for inst in getattr(s, "instances", [])[:3]:
                        off = getattr(inst, "offset", None)
                        raw = getattr(inst, "matched_data", b"")
                        if isinstance(raw, bytes):
                            raw = raw[:64].decode("utf-8", errors="replace")
                        insts.append("%s@%s: %s" % (ident, off, raw))
                except Exception:
                    continue
            out.append(_match_entry(m.rule, getattr(m, "meta", {}), insts, getattr(m, "tags", [])))
        return {"available": True, "engine": "yara-python", "matches": out, "note": last_err,
                "rule_files": rule_files}
    return {"available": False, "engine": None, "matches": [], "note": last_err or "no rules compiled",
            "rule_files": rule_files}


def _run_yara_cli(yara_bin, rule_files, sample_path) -> dict:
    out_matches = []
    note = None
    for rf in rule_files:
        rc, out, err = util.run_cmd([yara_bin, "-w", "-s", "-f", rf, str(sample_path)], timeout=180)
        if rc != 0 and not out.strip():
            note = "yara rc=%d: %s" % (rc, (err or "").strip()[:200])
            continue
        cur = None
        for line in out.splitlines():
            if not line.strip():
                continue
            if line.startswith("0x") and cur is not None:
                cur["strings_matched"].append(line.strip()[:200])
                continue
            toks = line.split(None, 1)
            if not toks:
                continue
            rule = toks[0]
            cur = _match_entry(rule, None, [])
            out_matches.append(cur)
    return {"available": True, "engine": "yara-cli", "matches": out_matches, "note": note,
            "rule_files": rule_files}


def run_yara(sample_path: Path, data: bytes, options: dict, log) -> dict:
    rule_files = _rule_files(options)
    if not rule_files:
        return {"available": False, "engine": None, "matches": [],
                "note": "no YARA rule files found", "rule_files": []}
    try:
        import yara as yara_py
        res = _run_yara_python(yara_py, rule_files, sample_path, data)
        if res["available"]:
            return res
        log("yara-python unavailable (%s); trying CLI" % res.get("note"))
    except ImportError:
        pass
    yara_bin = shutil.which("yara")
    if yara_bin:
        return _run_yara_cli(yara_bin, rule_files, sample_path)
    return {"available": False, "engine": None, "matches": [],
            "note": "YARA engine not installed (no yara-python module, no yara CLI)", "rule_files": rule_files}
