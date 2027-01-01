"""Auto-detect coding agents and install the Reev MCP server + RE skill.

Supported layouts (detected by directory presence):
  OpenCode   ~/.config/opencode/opencode.json                (mcp.<name>, local command array)
  Claude     ~/.claude + ~/.claude.json                      (mcpServers.<name>)
  Codex      ~/.codex + ~/.codex/config.toml                 ([mcp_servers.<name>])
  Gemini     ~/.gemini + ~/.gemini/settings.json             (mcpServers.<name>)
  Agents     ~/.agents + ~/.agents/mcp.json                  (mcpServers.<name>)
  VSCode OSS ~/.vscode-oss/User/mcp.json                     (servers.<name>, stdio)

Every edit is backed up next to the original and merged — unrelated keys are
preserved. `dry_run=True` reports planned actions without writing anything.
"""
from __future__ import annotations

import json
import os
import shutil
import time
from pathlib import Path

from .. import __version__

SERVER_KEY = "reev"
SKILL_NAME = "reev"

SKILL_BODY = """# Reev — deep reverse engineering & decompilation

Use Reev for reverse-engineering work: static analysis of binaries, scripts,
archives and unknown blobs; decompilation/disassembly; packer identification; unpacking;
capability and behaviour reconstruction; kill-switch/self-termination logic; ransomware
indicators; IOC extraction; and recovered source artefacts.

**Scope rule:** invoke Reev tools only when the task is reverse-engineering related
(decompiling, disassembling, unpacking, malware/binary/script analysis, source recovery,
IOC and kill-switch discovery). Do not use them for ordinary coding, web requests,
writing tasks, or anything outside reverse engineering.

## What it does

Reev is a passive analysis platform. The sample is **never executed**. In normal mode
the pipeline runs inside a disposable Docker sandbox with `--network none`, a read-only
rootfs, all capabilities dropped and no privilege escalation. When Docker is not
available the same static pipeline runs locally (the sample is still never executed).
Every conclusion carries evidence, coverage and limitations.

Outputs:

- Reports: `~/reports/<slug>-<sha8>-<timestamp>/report.md` + `report.html` + `report.json`
  plus `artifacts/` (strings, indicators, decoded layers, sections, imports, YARA,
  capabilities, kill-switch, ransomware, findings).
- Recovered source: `~/source_codes/<slug>-<sha8>-<timestamp>/source/` (Ghidra C,
  functions index `functions.tsv`, `ghidra_analysis.json` program intelligence —
  functions/signatures, imports, exports, call graph, referenced strings, memory blocks —
  decompiled fallback map, deobfuscated scripts, extracted archive members, UPX-unpacked images).

## Tools (MCP server `reev`)

| Tool | When to use |
| --- | --- |
| `reev_analyze` | Full deep analysis of a file, folder, archive, script or binary. Returns score, verdict, findings, report and source paths. |
| `reev_decompile` | Recover decompiled C/source for a native binary only. |
| `reev_report` | Read a stored report (markdown + metadata). Omit `id` for the latest. |
| `reev_list_reports` | List previous analyses. |
| `reev_doctor` | Check Docker, Ghidra, YARA, output folders and agent install status. |
| `reev_status` | Quick runtime status summary. |

Arguments for `reev_analyze`: `path` (required), `mode` (`auto` | `docker` | `local`),
`deep` (bool, default true), `decompile` (bool, default true), `timeout` (seconds).

## Workflow

1. Call `reev_doctor` only if the environment is unknown or the user asks about setup.
2. Call `reev_analyze` with the absolute sample path. Use `mode: "docker"` when the
   user explicitly requires container isolation; `auto` is the default and falls back
   to the static-only local runner if Docker is unavailable.
3. Read the returned evidence: capability matrix, kill-switch findings, ransomware
   signals, score reasons, coverage and limitations. Treat coverage gaps as unknowns —
   never silently upgrade a heuristic to a fact.
4. Open `report.md` / `report.html` for the full narrative and evidence register,
   `~/source_codes/.../source/decompiled.c` (or the fallback map) for recovered logic, and
   `ghidra_analysis.json` for Ghidra program intelligence: function signatures, imports,
   exports, call graph and string cross-references.
5. Cite the report ID, score, file paths and concrete evidence in your answer to the
   operator. Distinguish static inference from observed behaviour.

## Notes

- Static inference only: the runner never executes the sample.
- If Docker is unavailable, the report's `mode` is `local` and a limitation entry says
  the sandbox isolation was not active. The sample still was not executed.
- CLI equivalents: `reev analyze <path>`, `reev decompile <path>`, `reev reports`,
  `reev gui`, `reev doctor`, `reev sandbox setup`, `reev tools setup-ghidra`.
"""


def skill_markdown() -> str:
    return (
        "---\n"
        "name: %s\n"
        "description: Deep reverse engineering, decompilation, and malware static analysis "
        "with Reev. Use ONLY for reverse-engineering tasks such as decompiling "
        "binaries, disassembly, unpacking, malware/binary/script analysis, kill-switch or "
        "ransomware indicator discovery, IOC extraction, and source recovery.\n"
        "---\n\n" % SKILL_NAME
    ) + SKILL_BODY




def _reev_bin(home: Path) -> str:
    """Absolute launcher path for MCP configs. Prefer the installed symlink."""
    installed = home / ".local" / "bin" / "reev"
    if installed.is_file() and os.access(installed, os.X_OK):
        return str(installed)
    project_bin = Path(__file__).resolve().parent.parent.parent / "bin" / "reev"
    return str(project_bin)


def _specs(home: Path) -> list[dict]:
    gemini_skills = home / ".gemini" / "config" / "skills"
    if not gemini_skills.exists():
        gemini_skills = home / ".gemini" / "skills"
    return [
        {
            "id": "opencode", "name": "OpenCode",
            "agent_dir": home / ".config" / "opencode",
            "config_path": home / ".config" / "opencode" / "opencode.json",
            "kind": "opencode",
            "skill_path": home / ".config" / "opencode" / "skills" / SKILL_NAME / "SKILL.md",
        },
        {
            "id": "claude", "name": "Claude Code",
            "agent_dir": home / ".claude",
            "config_path": home / ".claude.json",
            "kind": "standard",
            "skill_path": home / ".claude" / "skills" / SKILL_NAME / "SKILL.md",
        },
        {
            "id": "codex", "name": "Codex",
            "agent_dir": home / ".codex",
            "config_path": home / ".codex" / "config.toml",
            "kind": "codex",
            "skill_path": home / ".codex" / "skills" / SKILL_NAME / "SKILL.md",
        },
        {
            "id": "gemini", "name": "Gemini CLI",
            "agent_dir": home / ".gemini",
            "config_path": home / ".gemini" / "settings.json",
            "kind": "standard",
            "skill_path": gemini_skills / SKILL_NAME / "SKILL.md",
        },
        {
            "id": "agents", "name": "Agents (generic)",
            "agent_dir": home / ".agents",
            "config_path": home / ".agents" / "mcp.json",
            "kind": "standard",
            "skill_path": home / ".agents" / "skills" / SKILL_NAME / "SKILL.md",
        },
        {
            "id": "vscode", "name": "VSCode OSS",
            "agent_dir": home / ".vscode-oss",
            "config_path": home / ".vscode-oss" / "User" / "mcp.json",
            "kind": "vscode",
            "skill_path": home / ".vscode-oss" / "skills" / SKILL_NAME / "SKILL.md",
        },
    ]


def _load_json(path: Path) -> tuple[dict, str | None]:
    if not path.exists():
        return {}, None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return {}, "cannot parse %s as JSON: %s" % (path, exc)
    if not isinstance(data, dict):
        return {}, "%s root is not a JSON object" % path
    return data, None


def _config_has_entry(kind: str, path: Path) -> bool:
    if not path.exists():
        return False
    text = path.read_text(encoding="utf-8", errors="replace")
    if kind == "codex":
        return any(line.strip() == "[mcp_servers.%s]" % SERVER_KEY for line in text.splitlines())
    data, err = _load_json(path)
    if err:
        return False
    if kind == "opencode":
        if isinstance(data.get("mcp"), dict) and SERVER_KEY in data["mcp"]:
            return True
        return isinstance(data.get("mcpServers"), dict) and SERVER_KEY in data["mcpServers"]
    if kind == "vscode":
        return isinstance(data.get("servers"), dict) and SERVER_KEY in data["servers"]
    return isinstance(data.get("mcpServers"), dict) and SERVER_KEY in data["mcpServers"]


def detect_agents(home: str | os.PathLike | None = None) -> list[dict]:
    root = Path(home).expanduser() if home else Path.home()
    out = []
    for spec in _specs(root):
        detected = spec["agent_dir"].exists()
        cfg = spec["config_path"]
        sk = spec["skill_path"]
        out.append({
            **spec,
            "detected": detected,
            "config_exists": cfg.exists(),
            "skill_exists": sk.exists(),
            "mcp_installed": _config_has_entry(spec["kind"], cfg) if detected else False,
            "skill_installed": sk.is_file() if detected else False,
        })
    return out




def _backup(path: Path, stamp: str) -> str | None:
    if not path.is_file():
        return None
    dest = path.with_name(path.name + ".reev-backup-" + stamp)
    try:
        shutil.copy2(path, dest)
        return str(dest)
    except OSError:
        return None


def _write_atomic(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".reev.tmp")
    tmp.write_text(text, encoding="utf-8")
    os.replace(tmp, path)


def _entry_for(kind: str, binary: str) -> dict:
    if kind == "opencode":
        return {"type": "local", "command": [binary, "mcp", "serve"], "enabled": True}
    if kind == "vscode":
        return {"type": "stdio", "command": binary, "args": ["mcp", "serve"]}
    return {"type": "stdio", "command": binary, "args": ["mcp", "serve"], "env": {}}


def _render_config(kind: str, existing_text: str | None, binary: str) -> tuple[str | None, str | None]:
    """Return (new_text, error). For codex, existing is TOML; others JSON."""
    if kind == "codex":
        return _render_codex_toml(existing_text or "", binary)
    data, err = ({}, None) if not existing_text else _parse_json_text(existing_text)
    if err:
        return None, err
    if kind == "opencode":
        bucket = data.get("mcp")
        if not isinstance(bucket, dict):
            bucket = {}
            data["mcp"] = bucket
        bucket[SERVER_KEY] = _entry_for(kind, binary)
    elif kind == "vscode":
        bucket = data.get("servers")
        if not isinstance(bucket, dict):
            bucket = {}
            data["servers"] = bucket
        bucket[SERVER_KEY] = _entry_for(kind, binary)
    else:
        bucket = data.get("mcpServers")
        if not isinstance(bucket, dict):
            bucket = {}
            data["mcpServers"] = bucket
        bucket[SERVER_KEY] = _entry_for(kind, binary)
    return json.dumps(data, indent=2, ensure_ascii=False) + "\n", None


def _parse_json_text(text: str) -> tuple[dict, str | None]:
    try:
        data = json.loads(text)
    except ValueError as exc:
        return {}, "existing JSON is malformed: %s" % exc
    if not isinstance(data, dict):
        return {}, "existing JSON root is not an object"
    return data, None


def _render_codex_toml(existing: str, binary: str) -> tuple[str | None, str | None]:
    lines = existing.splitlines()
    section = "[mcp_servers.%s]" % SERVER_KEY
    block = [
        section,
        "command = %s" % json.dumps(binary),
        "args = [\"mcp\", \"serve\"]",
    ]
    out: list[str] = []
    i = 0
    replaced = False
    while i < len(lines):
        stripped = lines[i].strip()
        if stripped == section:
            replaced = True
            i += 1
            while i < len(lines):
                nxt = lines[i].strip()
                if nxt.startswith("[") and nxt.endswith("]"):
                    break
                i += 1
            out.extend(block)
            out.append("")
            continue
        out.append(lines[i])
        i += 1
    text = "\n".join(out).rstrip("\n") + "\n"
    if not replaced:
        if text.strip():
            text += "\n"
        text += "\n".join(block) + "\n"
    try:
        import tomllib
        try:
            parsed = tomllib.loads(text)
            if parsed.get("mcp_servers", {}).get(SERVER_KEY, {}).get("command") != binary:
                return None, "TOML validation did not round-trip the reev section"
        except Exception as exc:
            return None, "generated TOML is invalid: %s" % exc
    except ImportError:
        pass
    return text, None


def _remove_from_config(kind: str, path: Path, text: str | None) -> tuple[str | None, str]:
    if text is None:
        if not path.is_file():
            return None, "missing"
        text = path.read_text(encoding="utf-8", errors="replace")
    if kind == "codex":
        lines = text.splitlines()
        section = "[mcp_servers.%s]" % SERVER_KEY
        out: list[str] = []
        i = 0
        found = False
        while i < len(lines):
            if lines[i].strip() == section:
                found = True
                i += 1
                while i < len(lines):
                    nxt = lines[i].strip()
                    if nxt.startswith("[") and nxt.endswith("]"):
                        break
                    i += 1
                continue
            out.append(lines[i])
            i += 1
        if not found:
            return None, "unchanged"
        new = "\n".join(out).rstrip("\n") + "\n" if out else ""
        return new, "removed"
    data, err = _parse_json_text(text)
    if err:
        return None, err
    removed = False
    if kind == "opencode":
        for key in ("mcp", "mcpServers"):
            bucket = data.get(key)
            if isinstance(bucket, dict) and SERVER_KEY in bucket:
                del bucket[SERVER_KEY]
                removed = True
    elif kind == "vscode":
        bucket = data.get("servers")
        if isinstance(bucket, dict) and SERVER_KEY in bucket:
            del bucket[SERVER_KEY]
            removed = True
    else:
        bucket = data.get("mcpServers")
        if isinstance(bucket, dict) and SERVER_KEY in bucket:
            del bucket[SERVER_KEY]
            removed = True
    if not removed:
        return None, "unchanged"
    return json.dumps(data, indent=2, ensure_ascii=False) + "\n", "removed"




def install(cfg: dict | None = None, dry_run: bool = False,
            home: str | os.PathLike | None = None, force_skill: bool = True) -> dict:
    root = Path(home).expanduser() if home else Path.home()
    binary = _reev_bin(root)
    stamp = time.strftime("%Y%m%d-%H%M%S", time.gmtime())
    skill_text = skill_markdown()
    result = {"ok": True, "dry_run": dry_run, "home": str(root), "binary": binary,
              "timestamp": stamp, "agents": [], "warnings": [], "message": ""}
    detected_any = False
    changed_total = 0

    for spec in _specs(root):
        entry = {"id": spec["id"], "name": spec["name"], "agent_dir": str(spec["agent_dir"]),
                 "detected": spec["agent_dir"].exists(), "config_path": str(spec["config_path"]),
                 "skill_path": str(spec["skill_path"]), "changes": [], "backups": [],
                 "status": "skipped"}
        result["agents"].append(entry)
        if not entry["detected"]:
            continue
        detected_any = True
        entry["status"] = "installed"

        cfg_path = spec["config_path"]
        existing_text = None
        if cfg_path.is_file():
            try:
                existing_text = cfg_path.read_text(encoding="utf-8")
            except OSError as exc:
                result["warnings"].append("%s: cannot read %s: %s" % (spec["name"], cfg_path, exc))
                entry["status"] = "partial"
                existing_text = None
                cfg_path = None
        if cfg_path is not None:
            new_text, err = _render_config(spec["kind"], existing_text, binary)
            if err:
                result["warnings"].append("%s: %s — config left untouched" % (spec["name"], err))
                entry["status"] = "partial"
            elif new_text == existing_text:
                entry["changes"].append({"action": "unchanged", "path": str(spec["config_path"])})
            else:
                action = "create" if existing_text is None else "update"
                backup = None
                if not dry_run:
                    try:
                        backup = _backup(spec["config_path"], stamp)
                        _write_atomic(spec["config_path"], new_text)
                    except OSError as exc:
                        result["warnings"].append("%s: write failed: %s" % (spec["name"], exc))
                        entry["status"] = "partial"
                        backup = None
                    else:
                        changed_total += 1
                else:
                    changed_total += 1
                if backup:
                    entry["backups"].append(backup)
                entry["changes"].append({"action": action + (" (dry-run)" if dry_run else ""),
                                         "path": str(spec["config_path"]),
                                         "backup": backup})

        sk_path = spec["skill_path"]
        current = None
        if sk_path.is_file():
            try:
                current = sk_path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                current = None
        if current == skill_text:
            entry["changes"].append({"action": "unchanged", "path": str(sk_path)})
        else:
            action = "update" if current is not None else "create"
            if not dry_run:
                try:
                    _write_atomic(sk_path, skill_text)
                    changed_total += 1
                except OSError as exc:
                    result["warnings"].append("%s: skill write failed: %s" % (spec["name"], exc))
                    entry["status"] = "partial"
                else:
                    entry["changes"].append({"action": action, "path": str(sk_path)})
            else:
                changed_total += 1
                entry["changes"].append({"action": action + " (dry-run)", "path": str(sk_path)})

    if not detected_any:
        result["ok"] = False
        result["message"] = ("No supported agent directories found under %s. Nothing changed." % root)
    elif dry_run:
        result["message"] = ("Dry run: %d planned change(s) across %d agent(s). Re-run without --dry-run to write."
                             % (changed_total, sum(1 for a in result["agents"] if a["detected"])))
    else:
        result["message"] = ("Reev MCP server + skill installed for %d agent(s), %d change(s). Restart the agent(s) "
                             "to pick up the MCP server." % (sum(1 for a in result["agents"] if a["detected"]), changed_total))
    return result


def uninstall(dry_run: bool = False, home: str | os.PathLike | None = None) -> dict:
    root = Path(home).expanduser() if home else Path.home()
    stamp = time.strftime("%Y%m%d-%H%M%S", time.gmtime())
    result = {"dry_run": dry_run, "home": str(root), "config_changes": [], "skill_removals": [],
              "warnings": [], "unchanged": []}
    for spec in _specs(root):
        if not spec["agent_dir"].exists():
            continue
        cfg_path = spec["config_path"]
        if cfg_path.is_file():
            try:
                text = cfg_path.read_text(encoding="utf-8", errors="replace")
                new_text, status = _remove_from_config(spec["kind"], cfg_path, text)
            except OSError as exc:
                result["warnings"].append("%s: %s" % (cfg_path, exc))
                new_text, status = None, "error"
            if new_text is not None and status == "removed":
                backup = None
                if not dry_run:
                    backup = _backup(cfg_path, stamp)
                    _write_atomic(cfg_path, new_text)
                result["config_changes"].append({"action": "removed" + (" (dry-run)" if dry_run else ""),
                                                 "path": str(cfg_path), "backup": backup})
            elif status == "unchanged":
                result["unchanged"].append(str(cfg_path))
            elif status not in ("missing",):
                result["warnings"].append("%s: %s" % (cfg_path, status))
        sk = spec["skill_path"]
        if sk.is_file():
            if not dry_run:
                try:
                    sk.unlink()
                    parent = sk.parent
                    if parent.is_dir() and not any(parent.iterdir()):
                        parent.rmdir()
                except OSError as exc:
                    result["warnings"].append("%s: %s" % (sk, exc))
                    continue
            result["skill_removals"].append({"path": str(sk),
                                             "action": "removed" + (" (dry-run)" if dry_run else "")})
    return result
