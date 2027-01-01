"""Reev MCP server — JSON-RPC 2.0 over stdio (newline or Content-Length framing).

Only reverse-engineering tools are exposed. stdout carries protocol messages
exclusively; all diagnostics go to stderr.
"""
from __future__ import annotations

import json
import os
import shutil
import sys
import traceback
from pathlib import Path

from .. import __version__, config as cfgmod
from ..engine import Engine, EngineError
from .. import installer, sandbox

SERVER_NAME = "reev"
PROTOCOL_FALLBACK = "2024-11-05"

PATH_PROP = {"type": "string", "description": "Absolute path to the sample file, folder, archive or binary."}
MODE_PROP = {"type": "string", "enum": ["auto", "docker", "local"], "default": "auto",
             "description": "Execution environment: docker (sandbox), local (static-only), auto."}

TOOLS = [
    {
        "name": "reev_analyze",
        "description": (
            "Reverse-engineering only. Run Reev's passive analysis pipeline on a binary, script, "
            "archive, folder or unknown blob: format detection, strings + multi-layer decoding, IOC "
            "extraction, packer detection/unpacking, disassembly, Ghidra decompilation + program "
            "intelligence (imports, symbols, functions, call graph, strings), YARA, capability "
            "inference, kill-switch logic, ransomware indicators, evidence-backed findings and a risk "
            "score. The sample is never executed. Produces report.md/html/json in ~/reports and "
            "recovered source in ~/source_codes."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": PATH_PROP,
                "mode": MODE_PROP,
                "deep": {"type": "boolean", "default": True,
                         "description": "Enable deep stages (archive expansion, UPX unpacking)."},
                "decompile": {"type": "boolean", "default": True,
                              "description": "Run Ghidra headless decompilation + program intelligence (when available)."},
                "timeout": {"type": "integer", "minimum": 10, "maximum": 7200,
                            "description": "Timeout in seconds (default from config, 900)."},
                "auto_setup": {"type": "boolean", "default": True,
                               "description": "Attempt non-interactive Docker setup if Docker is unavailable."},
            },
            "required": ["path"],
            "additionalProperties": False,
        },
    },
    {
        "name": "reev_decompile",
        "description": (
            "Reverse-engineering only. Decompile a native binary (ELF/PE/Mach-O) to recovered C/source "
            "using Ghidra headless (or an explicit symbol map fallback when Ghidra is unavailable), "
            "plus Ghidra program intelligence (functions, imports, exports, call graph, strings). "
            "Saves output under ~/source_codes and returns function counts, paths and Ghidra summary."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": PATH_PROP,
                "mode": MODE_PROP,
                "timeout": {"type": "integer", "minimum": 10, "maximum": 7200},
            },
            "required": ["path"],
            "additionalProperties": False,
        },
    },
    {
        "name": "reev_report",
        "description": (
            "Reverse-engineering only. Read a stored Reev analysis report (markdown + metadata + paths). "
            "Omit id to fetch the most recent report. Use after reev_analyze or for previous analyses."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "id": {"type": "string", "description": "Analysis ID, e.g. 20261231-151100-a1b2c3d4."},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "reev_list_reports",
        "description": "Reverse-engineering only. List stored Reev analysis reports with scores, verdicts and paths.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "limit": {"type": "integer", "minimum": 1, "maximum": 200, "default": 20},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "reev_doctor",
        "description": (
            "Reverse-engineering environment diagnostics: Docker sandbox readiness, Ghidra/YARA "
            "availability, output folders, and agent MCP/skill install status."
        ),
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "reev_status",
        "description": "Quick Reev runtime status: version, modes, report counts and latest analysis.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
]


class ToolArgumentError(ValueError):
    pass


class ReevMCPServer:
    def __init__(self, cfg: dict | None = None, log_stream=None):
        self.cfg = cfg or cfgmod.load_config()
        self.engine = Engine(self.cfg)
        self.log_stream = log_stream or sys.stderr

    def log(self, msg: str) -> None:
        try:
            self.log_stream.write("[reev-mcp] %s\n" % msg)
            self.log_stream.flush()
        except Exception:
            pass

    def handle(self, msg) -> dict | None:
        if not isinstance(msg, dict):
            return self._error(None, -32600, "Invalid Request")
        msg_id = msg.get("id")
        method = msg.get("method")
        if not isinstance(method, str):
            if msg_id is None:
                return None
            return self._error(msg_id, -32600, "Invalid Request: method missing")
        is_notification = "id" not in msg
        params = msg.get("params") or {}
        if not isinstance(params, dict):
            params = {}

        if is_notification:
            return None

        try:
            if method == "initialize":
                return self._ok(msg_id, {
                    "protocolVersion": params.get("protocolVersion") or PROTOCOL_FALLBACK,
                    "capabilities": {
                        "tools": {"listChanged": False},
                        "resources": {"subscribe": False, "listChanged": False},
                        "prompts": {"listChanged": False},
                    },
                    "serverInfo": {"name": SERVER_NAME, "version": __version__},
                    "instructions": (
                        "Reev: passive reverse engineering, decompilation and malware static "
                        "analysis. Use these tools ONLY for reverse-engineering tasks. Samples are never "
                        "executed; reports go to ~/reports and recovered source to ~/source_codes."
                    ),
                })
            if method == "ping":
                return self._ok(msg_id, {})
            if method == "tools/list":
                return self._ok(msg_id, {"tools": TOOLS})
            if method == "tools/call":
                name = params.get("name")
                args = params.get("arguments") or {}
                if not isinstance(name, str) or not isinstance(args, dict):
                    return self._error(msg_id, -32602, "tools/call requires name and arguments object")
                if name not in {t["name"] for t in TOOLS}:
                    return self._error(msg_id, -32602, "unknown tool: %s" % name)
                try:
                    text, is_error = self._call_tool(name, args)
                except ToolArgumentError as exc:
                    text, is_error = "Argument error: %s" % exc, True
                except Exception as exc:
                    self.log("tool %s failed: %s" % (name, traceback.format_exc()))
                    text, is_error = "Tool failed: %s" % exc, True
                return self._ok(msg_id, {
                    "content": [{"type": "text", "text": text}],
                    "isError": bool(is_error),
                })
            if method in ("resources/list", "resources/templates/list"):
                return self._ok(msg_id, {"resources": [], "resourceTemplates": []} if method.startswith("resources/list") else {"resourceTemplates": []})
            if method == "prompts/list":
                return self._ok(msg_id, {"prompts": []})
            return self._error(msg_id, -32601, "Method not found: %s" % method)
        except Exception as exc:
            self.log("protocol error: %s" % traceback.format_exc())
            return self._error(msg_id, -32603, "Internal error: %s" % exc)

    @staticmethod
    def _ok(msg_id, result) -> dict:
        return {"jsonrpc": "2.0", "id": msg_id, "result": result}

    @staticmethod
    def _error(msg_id, code: int, message: str) -> dict:
        return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": code, "message": message}}

    def _call_tool(self, name: str, args: dict) -> tuple[str, bool]:
        if name == "reev_analyze":
            return self._tool_analyze(args)
        if name == "reev_decompile":
            return self._tool_decompile(args)
        if name == "reev_report":
            return self._tool_report(args)
        if name == "reev_list_reports":
            return self._tool_list_reports(args)
        if name == "reev_doctor":
            return self._tool_doctor(args)
        if name == "reev_status":
            return self._tool_status(args)
        raise ToolArgumentError("unknown tool: %s" % name)

    @staticmethod
    def _require_path(args: dict) -> str:
        p = args.get("path")
        if not isinstance(p, str) or not p.strip():
            raise ToolArgumentError("'path' is required and must be a string")
        path = Path(p).expanduser()
        if not path.exists():
            raise ToolArgumentError("path does not exist: %s" % path)
        return str(path)

    @staticmethod
    def _optional_mode(args: dict) -> str | None:
        mode = args.get("mode")
        if mode is None:
            return None
        if mode not in ("auto", "docker", "local"):
            raise ToolArgumentError("'mode' must be auto, docker or local")
        return mode

    def _tool_analyze(self, args: dict) -> tuple[str, bool]:
        path = self._require_path(args)
        mode = self._optional_mode(args)
        deep = bool(args.get("deep", True))
        decompile = bool(args.get("decompile", True))
        timeout = args.get("timeout")
        if timeout is not None:
            if not isinstance(timeout, int) or timeout < 10:
                raise ToolArgumentError("'timeout' must be an integer >= 10")
        auto_setup = bool(args.get("auto_setup", True))
        self.log("analyze %s (mode=%s)" % (path, mode or self.cfg.get("mode", "auto")))
        try:
            rec = self.engine.analyze(
                path, mode=mode, deep=deep, decompile=decompile, timeout=timeout,
                log=lambda m: self.log(m), auto_setup=auto_setup,
            )
        except EngineError as exc:
            return "Analysis failed: %s" % exc, True
        rec = dict(rec)
        summary = {
            "id": rec.get("id"), "name": rec.get("name"), "sha256": rec.get("sha256"),
            "size_human": rec.get("size_human"), "format": rec.get("format"),
            "format_label": rec.get("format_label"), "mode": rec.get("mode"),
            "duration_s": rec.get("duration_s"), "score": rec.get("score"),
            "verdict": rec.get("verdict"), "verdict_label": rec.get("verdict_label"),
            "kill_switch": rec.get("kill_switch"), "ransomware": rec.get("ransomware"),
            "packed": rec.get("packed"), "findings_count": rec.get("findings_count"),
            "top_findings": rec.get("top_findings"),
            "report_md": rec.get("report_md"), "report_html": rec.get("report_html"),
            "report_json": rec.get("report_json"), "source_dir": rec.get("source_dir"),
        }
        try:
            full = self.engine.get_report(rec.get("id"))
            res_json = Path(rec.get("report_json", ""))
            if res_json.is_file():
                data = json.loads(res_json.read_text(encoding="utf-8"))
                r = data.get("results", {})
                summary["score_reasons"] = r.get("score", {}).get("reasons", [])[:10]
                summary["coverage"] = r.get("coverage", [])
                summary["limitations"] = r.get("limitations", [])
                summary["indicator_counts"] = r.get("indicator_counts", {})
                dec = r.get("decompilation", {})
                summary["decompilation"] = {
                    "status": dec.get("status"), "engine": dec.get("engine") or dec.get("engine_version"),
                    "functions_decompiled": dec.get("functions_decompiled", 0),
                    "functions_total": dec.get("functions_total", 0),
                    "source_path": dec.get("source_path"),
                }
                prog = dec.get("program") if isinstance(dec.get("program"), dict) else None
                if prog:
                    summary["ghidra_program"] = {
                        "ghidra_version": prog.get("ghidra_version"),
                        "program": prog.get("program") or {},
                        "summary": prog.get("summary") or {},
                        "top_called": (prog.get("top_called") or [])[:12],
                    }
                summary["yara_matches"] = [m.get("rule") for m in r.get("yara", {}).get("matches", [])]
                summary["capabilities"] = [
                    {"id": c.get("id"), "name": c.get("name"), "confidence": c.get("confidence")}
                    for c in r.get("capabilities", []) if c.get("present")
                ]
                summary["kill_switch_findings"] = [
                    {"title": f.get("title"), "confidence": f.get("confidence"),
                     "detail": f.get("detail"), "verify_hint": f.get("verify_hint")}
                    for f in r.get("kill_switch", {}).get("findings", [])
                ]
                summary["ransomware_signals"] = [
                    s.get("signal") for s in r.get("ransomware", {}).get("signals", [])
                ]
                if full:
                    summary["report_dir"] = full.get("report_dir")
        except Exception as exc:
            summary["report_detail_note"] = "could not enrich summary: %s" % exc
        return json.dumps(summary, indent=2, ensure_ascii=False), False

    def _tool_decompile(self, args: dict) -> tuple[str, bool]:
        path = self._require_path(args)
        mode = self._optional_mode(args)
        timeout = args.get("timeout")
        if timeout is not None and (not isinstance(timeout, int) or timeout < 10):
            raise ToolArgumentError("'timeout' must be an integer >= 10")
        self.log("decompile %s (mode=%s)" % (path, mode or self.cfg.get("mode", "auto")))
        try:
            res = self.engine.decompile_only(path, mode=mode, timeout=timeout, log=lambda m: self.log(m))
        except EngineError as exc:
            return "Decompilation failed: %s" % exc, True
        return json.dumps(res, indent=2, ensure_ascii=False), False

    def _tool_report(self, args: dict) -> tuple[str, bool]:
        rid = args.get("id")
        if rid is not None and not isinstance(rid, str):
            raise ToolArgumentError("'id' must be a string")
        if rid:
            rec = self.engine.get_report(rid)
        else:
            rows = self.engine.list_reports()
            rec = self.engine.get_report(rows[0]["id"]) if rows else None
        if rec is None:
            return "No report found%s." % ((" for id %s" % rid) if rid else " — run reev_analyze first"), True
        payload = dict(rec)
        md = payload.get("markdown") or ""
        payload["markdown"] = md if len(md) <= 400_000 else md[:400_000] + "\n\n…[truncated in MCP response; read report.md on disk]"
        payload["files"] = payload.get("files", [])[:100]
        return json.dumps(payload, indent=2, ensure_ascii=False), False

    def _tool_list_reports(self, args: dict) -> tuple[str, bool]:
        limit = args.get("limit", 20)
        if not isinstance(limit, int) or limit < 1:
            raise ToolArgumentError("'limit' must be a positive integer")
        rows = self.engine.list_reports()[:limit]
        return json.dumps({"count": len(rows), "reports": rows}, indent=2, ensure_ascii=False), False

    def _tool_doctor(self, args: dict) -> tuple[str, bool]:
        docker = sandbox.docker_status(self.cfg)
        gs = sandbox.ghidra_status(self.cfg)
        tools = {}
        for name in ("objdump", "readelf", "strings", "file", "upx", "yara", "7z", "java"):
            tools[name] = bool(shutil.which(name))
        try:
            import yara
            py_yara = True
        except Exception:
            py_yara = False
        try:
            import pefile
            py_pefile = True
        except Exception:
            py_pefile = False
        agents = installer.detect_agents()
        doctor = {
            "version": __version__,
            "docker": {k: docker.get(k) for k in ("state", "ok", "message", "hint", "image", "image_exists", "version")},
            "ghidra": gs,
            "tools": tools,
            "python_modules": {"yara": py_yara, "pefile": py_pefile},
            "paths": {
                "reports_dir": str(cfgmod.reports_dir(self.cfg)),
                "source_dir": str(cfgmod.source_dir(self.cfg)),
                "state_dir": str(cfgmod.state_dir(self.cfg)),
            },
            "agents": [{"id": a["id"], "name": a["name"], "detected": a["detected"],
                        "mcp_installed": a["mcp_installed"], "skill_installed": a["skill_installed"],
                        "config_path": str(a["config_path"]), "skill_path": str(a["skill_path"])}
                       for a in agents],
        }
        return json.dumps(doctor, indent=2, ensure_ascii=False), False

    def _tool_status(self, args: dict) -> tuple[str, bool]:
        docker = sandbox.docker_status(self.cfg)
        gs = sandbox.ghidra_status(self.cfg)
        rows = self.engine.list_reports()
        latest = rows[0] if rows else None
        payload = {
            "version": __version__,
            "docker_state": docker.get("state"),
            "sandbox_ready": bool(docker.get("ok") and docker.get("image_exists")),
            "local_ghidra": gs.get("available"),
            "reports_count": len(rows),
            "latest_report": None if not latest else {
                "id": latest.get("id"), "name": latest.get("name"),
                "score": latest.get("score"), "verdict": latest.get("verdict"),
                "report_md": latest.get("report_md"),
            },
            "default_mode": self.cfg.get("mode", "auto"),
        }
        return json.dumps(payload, indent=2, ensure_ascii=False), False




def _write_message(out, response: dict, framing: str) -> None:
    raw = json.dumps(response, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    if framing == "lsp":
        out.write(b"Content-Length: %d\r\n\r\n" % len(raw))
        out.write(raw)
    else:
        out.write(raw + b"\n")
    out.flush()


def serve_stdio(cfg: dict | None = None) -> int:
    server = ReevMCPServer(cfg or cfgmod.load_config())
    inp = sys.stdin.buffer
    out = sys.stdout.buffer
    server.log("MCP server %s started (stdio)" % __version__)
    while True:
        try:
            first = inp.readline()
        except KeyboardInterrupt:
            break
        if not first:
            break
        framing = "newline"
        raw = b""
        line = first
        if line.lower().startswith(b"content-length:"):
            framing = "lsp"
            headers = {}
            while line and line not in (b"\r\n", b"\n"):
                try:
                    k, _, v = line.decode("ascii", errors="replace").partition(":")
                    headers[k.strip().lower()] = v.strip()
                except Exception:
                    pass
                line = inp.readline()
                if not line:
                    break
            try:
                length = int(headers.get("content-length", "0"))
            except ValueError:
                length = 0
            if length <= 0 or length > (64 << 20):
                _write_message(out, {"jsonrpc": "2.0", "id": None,
                                     "error": {"code": -32700, "message": "Invalid Content-Length"}}, framing)
                continue
            raw = inp.read(length)
        else:
            raw = line.strip()
            if not raw:
                continue
        try:
            msg = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as exc:
            _write_message(out, {"jsonrpc": "2.0", "id": None,
                                 "error": {"code": -32700, "message": "Parse error: %s" % exc}}, framing)
            continue
        if isinstance(msg, list):
            responses = [r for r in (server.handle(m) for m in msg) if r is not None]
            if responses:
                _write_message(out, responses, framing)
            continue
        response = server.handle(msg)
        if response is not None:
            _write_message(out, response, framing)
    server.log("MCP server stopped")
    return 0


def main(argv=None) -> int:
    import argparse
    ap = argparse.ArgumentParser(prog="reev-mcp", description="Reev MCP server (stdio)")
    ap.add_argument("--config", default=None)
    args = ap.parse_args(argv)
    cfg = cfgmod.load_config(args.config) if args.config else cfgmod.load_config(os.environ.get("REEV_CONFIG"))
    try:
        return serve_stdio(cfg)
    except BrokenPipeError:
        return 0
    except KeyboardInterrupt:
        return 0


if __name__ == "__main__":
    sys.exit(main())
