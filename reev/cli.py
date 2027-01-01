"""Reev command line interface."""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path

from . import __app_name__, __version__, config as cfgmod


def _color_enabled(stream) -> bool:
    if os.environ.get("NO_COLOR"):
        return False
    try:
        return bool(stream.isatty())
    except Exception:
        return False


class C:
    def __init__(self, stream):
        on = _color_enabled(stream)
        self.on = on
        self.bold = "\033[1m" if on else ""
        self.dim = "\033[2m" if on else ""
        self.cyan = "\033[38;5;80m" if on else ""
        self.violet = "\033[38;5;141m" if on else ""
        self.green = "\033[38;5;78m" if on else ""
        self.yellow = "\033[38;5;220m" if on else ""
        self.red = "\033[38;5;203m" if on else ""
        self.reset = "\033[0m" if on else ""
        self.tty = on


def _banner():
    return (
        "  ██████╗ ███████╗███████╗██╗   ██╗\n"
        "  ██╔══██╗██╔════╝██╔════╝██║   ██║ Made\n"
        "  ██████╔╝█████╗  █████╗  ██║   ██║ By\n"
        "  ██╔══██╗██╔══╝  ██╔══╝  ╚██╗ ██╔╝ Nul1Ro0ts\n"
        "  ██║  ██║███████╗███████╗ ╚████╔╝\n"
        "  ╚═╝  ╚═╝╚══════╝╚══════╝  ╚═══╝ \n"
        "  deep reverse engineering · decompilation · analysis\n"
    )


def _stream_logger(stream, quiet: bool = False, prefix_color: str = ""):
    lock = None
    try:
        import threading
        lock = threading.Lock()
    except Exception:
        pass
    c = C(stream)

    def log(msg: str) -> None:
        s = str(msg)
        if quiet:
            return
        try:
            if lock:
                with lock:
                    stream.write(("%s[reev]%s %s\n" % (prefix_color or c.cyan, c.reset if c.tty else "", s)))
                    stream.flush()
            else:
                stream.write("[reev] %s\n" % s)
                stream.flush()
        except Exception:
            pass

    return log


def _read_json_stdin_or_arg(value: str | None):
    if not value:
        return None
    if value == "-":
        return json.loads(sys.stdin.read())
    p = Path(value)
    if p.is_file():
        return json.loads(p.read_text(encoding="utf-8"))
    return json.loads(value)


def _human_time(ts: float | None) -> str:
    if not ts:
        return "—"
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts))




def cmd_analyze(args) -> int:
    from .engine import Engine, EngineError
    from .util import human_size

    out_stream = sys.stderr if args.json else sys.stdout
    c = C(out_stream)
    cfg = cfgmod.load_config(args.config) if args.config else cfgmod.load_config()
    if args.mode:
        cfg["mode"] = args.mode
    if args.timeout:
        cfg["timeout_seconds"] = args.timeout
    log = _stream_logger(out_stream)
    engine = Engine(cfg)
    if not args.json:
        print("%s%s%s  %s" % (c.violet, __app_name__, c.reset, "v" + __version__))
        print("%s%s%s" % (c.dim, "passive static analysis · sample is never executed", c.reset))
    try:
        rec = engine.analyze(
            args.path,
            mode=args.mode or cfg.get("mode", "auto"),
            deep=not args.no_deep,
            decompile=not args.no_decompile,
            timeout=args.timeout or cfg.get("timeout_seconds"),
            log=log,
            auto_setup=not args.no_auto_setup,
        )
    except EngineError as exc:
        print("%serror:%s %s" % (c.red if args.json else "", c.reset if args.json else "", exc),
              file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("\ninterrupted", file=sys.stderr)
        return 130

    if args.json:
        sys.stdout.write(json.dumps(rec, indent=2, ensure_ascii=False) + "\n")
        return 0

    sc = int(rec.get("score", 0))
    tone = c.red if sc >= 60 else (c.yellow if sc >= 35 else c.green)
    print("")
    print("%s┌─ result ─────────────────────────────────────────────────────────────%s" % (c.dim, c.reset))
    print("  %sScore%s      %s%s/100%s  %s" % (c.bold, c.reset, tone, sc, c.reset, rec.get("verdict_label", "")))
    print("  %sVerdict%s    %s" % (c.bold, c.reset, rec.get("verdict", "")))
    print("  %sSample%s     %s (%s)" % (c.bold, c.reset, rec.get("name"), human_size(rec.get("size", 0))))
    print("  %sFormat%s     %s" % (c.bold, c.reset, rec.get("format_label") or rec.get("format")))
    print("  %sKill switch%s %s · %sransomware%s %s · %spacked%s %s" % (
        c.bold, c.reset, rec.get("kill_switch"), c.bold, c.reset, rec.get("ransomware"),
        c.bold, c.reset, "yes" if rec.get("packed") else "no"))
    print("  %sMode%s       %s" % (c.bold, c.reset, rec.get("mode")))
    top = rec.get("top_findings") or []
    if top:
        print("  %sTop findings%s" % (c.bold, c.reset))
        for t in top:
            print("    · %s" % t)
    print("  %sReport%s      %s" % (c.bold, c.reset, rec.get("report_md")))
    print("  %sHTML%s        %s" % (c.bold, c.reset, rec.get("report_html")))
    print("  %sSources%s     %s" % (c.bold, c.reset, rec.get("source_dir")))
    print("%s└──────────────────────────────────────────────────────────────────────%s" % (c.dim, c.reset))
    if args.open:
        _open_path(rec.get("report_html") or rec.get("report_md"))
    return 0


def cmd_decompile(args) -> int:
    from .engine import Engine, EngineError

    out_stream = sys.stderr if args.json else sys.stdout
    c = C(out_stream)
    cfg = cfgmod.load_config(args.config) if args.config else cfgmod.load_config()
    log = _stream_logger(out_stream)
    engine = Engine(cfg)
    try:
        res = engine.decompile_only(args.path, mode=args.mode, timeout=args.timeout, log=log)
    except EngineError as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 2
    if args.json:
        sys.stdout.write(json.dumps(res, indent=2, ensure_ascii=False) + "\n")
        return 0
    print("")
    print("%sDecompilation%s  %s" % (c.bold, c.reset, res.get("status")))
    print("  engine    %s" % (res.get("engine") or "—"))
    print("  functions %s/%s" % (res.get("functions_decompiled", 0), res.get("functions_total", 0)))
    print("  source    %s" % (res.get("source_path") or "—"))
    print("  folder    %s" % res.get("source_dir"))
    for n in res.get("notes") or []:
        print("  note      %s" % n)
    return 0




def cmd_reports(args) -> int:
    from .engine import Engine
    c = C(sys.stdout)
    cfg = cfgmod.load_config(args.config) if args.config else cfgmod.load_config()
    rows = Engine(cfg).list_reports()
    if args.json:
        print(json.dumps(rows, indent=2, ensure_ascii=False))
        return 0
    if not rows:
        print("No analyses yet. Run: reev analyze <file>")
        return 0
    print("%s%-22s %5s  %-28s %-16s %s%s" % (c.bold, "ID", "SCORE", "VERDICT", "FORMAT", "SAMPLE", c.reset))
    for r in rows[: args.limit]:
        print("%-22s %5s  %-28s %-16s %s" % (
            r.get("id", ""), r.get("score", 0), (r.get("verdict_label") or "")[:28],
            (r.get("format") or "?")[:16], r.get("name", "")))
    if len(rows) > args.limit:
        print("%s…and %d more. Use --limit or --json.%s" % (c.dim, len(rows) - args.limit, c.reset))
    return 0


def cmd_report(args) -> int:
    from .engine import Engine
    c = C(sys.stdout)
    cfg = cfgmod.load_config(args.config) if args.config else cfgmod.load_config()
    engine = Engine(cfg)
    rec = engine.get_report(args.id) if args.id else None
    if rec is None and not args.id:
        rows = engine.list_reports()
        if rows:
            rec = engine.get_report(rows[0]["id"])
    if rec is None:
        print("report not found: %s" % (args.id or "(latest)"), file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(rec, indent=2, ensure_ascii=False))
        return 0
    if args.markdown:
        sys.stdout.write(rec.get("markdown") or "")
        return 0
    print("%s%s%s — %s" % (c.bold, rec.get("id"), c.reset, rec.get("name")))
    print("  score      %s/100 (%s)" % (rec.get("score"), rec.get("verdict_label")))
    print("  report     %s" % rec.get("report_md"))
    print("  html       %s" % rec.get("report_html"))
    print("  json       %s" % rec.get("report_json"))
    print("  sources    %s" % rec.get("source_dir"))
    print("  findings   %d" % rec.get("findings_count", 0))
    if args.open:
        _open_path(rec.get("report_html"))
    return 0




def cmd_sandbox(args) -> int:
    from . import sandbox
    cfg = cfgmod.load_config(args.config) if args.config else cfgmod.load_config()
    c = C(sys.stdout)
    if args.action == "status":
        st = sandbox.docker_status(cfg)
        gs = sandbox.ghidra_status(cfg)
        if args.json:
            print(json.dumps({"docker": st, "ghidra": gs}, indent=2))
            return 0
        tone = c.green if st["ok"] else (c.yellow if st["state"] != "no_cli" else c.red)
        print("docker: %s%s%s (%s)" % (tone, st["state"], c.reset, st["message"]))
        if not st["ok"] and st.get("hint"):
            print("hint:   %s" % st["hint"])
        print("image:  %s%s" % (cfg.get("docker_image"), " (built)" if st.get("image_exists") else " (not built)"))
        print("ghidra: %s" % (gs.get("ghidra") or "not installed locally (Docker sandbox provides it)"))
        return 0
    if args.action == "setup":
        log = _stream_logger(sys.stdout)
        res = sandbox.setup_docker(cfg, log)
        if args.json:
            print(json.dumps(res, indent=2))
        else:
            print(res.get("message", ""))
        return 0 if res.get("ok") else 1
    if args.action == "build":
        log = _stream_logger(sys.stdout)
        try:
            sandbox.ensure_image(cfg, log, force=args.force)
        except sandbox.SandboxError as exc:
            print("error: %s" % exc, file=sys.stderr)
            return 1
        print("sandbox image ready: %s" % cfg.get("docker_image"))
        return 0
    if args.action == "cleanup":
        log = _stream_logger(sys.stdout)
        n = sandbox.cleanup_containers(log)
        print("removed %d orphan container(s)" % n)
        return 0
    return 2


def cmd_tools(args) -> int:
    from . import sandbox
    cfg = cfgmod.load_config(args.config) if args.config else cfgmod.load_config()
    if args.action == "status":
        gs = sandbox.ghidra_status(cfg)
        if args.json:
            print(json.dumps(gs, indent=2))
            return 0
        print("ghidra:    %s" % (gs.get("ghidra") or "not installed"))
        print("java_home: %s" % (gs.get("java_home") or "not found"))
        print("available: %s" % ("yes" if gs.get("available") else "no"))
        return 0
    if args.action == "setup-ghidra":
        log = _stream_logger(sys.stdout)
        cfg = dict(cfg)
        if args.force:
            cfg["_force"] = True
        res = sandbox.setup_ghidra(cfg, log)
        if args.json:
            print(json.dumps(res, indent=2))
        else:
            print(res.get("message", ""))
        return 0 if res.get("ok") else 1
    return 2




def _open_path(path: str | None) -> None:
    if not path:
        return
    try:
        import webbrowser
        webbrowser.open("file://" + str(Path(path).resolve()))
    except Exception:
        pass


def cmd_gui(args) -> int:
    from .gui.server import run_server

    cfg = cfgmod.load_config(args.config) if args.config else cfgmod.load_config()
    if args.host:
        cfg["gui_host"] = args.host
    if args.port:
        cfg["gui_port"] = args.port
    return run_server(cfg, open_browser=not args.no_open, background=False)


def cmd_mcp(args) -> int:
    if args.action == "serve":
        from .mcp.server import main as mcp_main
        argv = ["--config", args.config] if getattr(args, "config", None) else []
        return mcp_main(argv)
    return 2


def cmd_install(args) -> int:
    from . import installer
    cfg = cfgmod.load_config(args.config) if args.config else cfgmod.load_config()
    res = installer.install(cfg, dry_run=args.dry_run, home=args.home, force_skill=not args.no_skill)
    if args.json:
        print(json.dumps(res, indent=2))
        return 0 if res.get("ok") else 1
    c = C(sys.stdout)
    print("%sReev agent install%s%s" % (c.bold, " (dry run)" if args.dry_run else "", c.reset))
    for ag in res.get("agents", []):
        mark = "detected" if ag.get("detected") else "missing"
        tone = c.green if ag.get("detected") else c.dim
        print("  %s[%s]%s %-18s %s" % (tone, mark, c.reset, ag.get("name"), ag.get("agent_dir")))
        for ch in ag.get("changes", []):
            print("      · %s (%s)" % (ch.get("action"), ch.get("path")))
    if res.get("warnings"):
        for w in res["warnings"]:
            print("  %swarning:%s %s" % (c.yellow, c.reset, w))
    print(res.get("message", ""))
    return 0 if res.get("ok") else 1


def cmd_uninstall(args) -> int:
    from . import installer
    res = installer.uninstall(dry_run=args.dry_run, home=args.home)
    if args.json:
        print(json.dumps(res, indent=2))
        return 0
    print("uninstall%s: %d config change(s), %d skill removal(s)" % (
        " (dry run)" if args.dry_run else "", len(res.get("config_changes", [])),
        len(res.get("skill_removals", []))))
    for ch in res.get("config_changes", []):
        print("  · %s" % ch.get("path"))
    return 0


def cmd_doctor(args) -> int:
    from . import installer, sandbox
    from .runner import decompile as rdec

    cfg = cfgmod.load_config(args.config) if args.config else cfgmod.load_config()
    docker = sandbox.docker_status(cfg)
    gs = sandbox.ghidra_status(cfg)
    agents = installer.detect_agents(home=args.home)
    tools = {}
    for name in ("objdump", "readelf", "strings", "file", "upx", "yara", "7z", "java", "chromium", "chromium-browser"):
        tools[name] = bool(__import__("shutil").which(name))
    try:
        import yara as _y
        py_yara = True
    except Exception:
        py_yara = False
    try:
        import pefile as _p
        py_pefile = True
    except Exception:
        py_pefile = False
    report = {
        "version": __version__, "python": sys.version.split()[0],
        "platform": sys.platform,
        "paths": {
            "reports_dir": str(cfgmod.reports_dir(cfg)),
            "source_dir": str(cfgmod.source_dir(cfg)),
            "state_dir": str(cfgmod.state_dir(cfg)),
            "config": str(cfgmod.path_of(cfg, "config_path")),
        },
        "docker": docker, "ghidra": gs,
        "ghidra_available": bool(gs.get("available")),
        "tools": tools, "python_modules": {"yara": py_yara, "pefile": py_pefile},
        "agents": [{"id": a["id"], "name": a["name"], "detected": a["detected"],
                    "agent_dir": str(a["agent_dir"]), "config_path": str(a.get("config_path")),
                    "skill_path": str(a.get("skill_path"))} for a in agents],
    }
    if args.json:
        print(json.dumps(report, indent=2))
        return 0
    c = C(sys.stdout)
    print("%sReev %s — doctor%s" % (c.bold, __version__, c.reset))
    print("  python      %s" % report["python"])
    print("  reports     %s" % report["paths"]["reports_dir"])
    print("  sources     %s" % report["paths"]["source_dir"])
    tone = c.green if docker["ok"] else c.yellow
    print("  docker      %s%s%s — %s" % (tone, docker["state"], c.reset, docker["message"]))
    if docker.get("hint"):
        print("              %s%s%s" % (c.dim, docker["hint"], c.reset))
    if docker.get("image_exists"):
        print("  image       %s (built)" % docker.get("image"))
    print("  ghidra      %s" % (gs.get("ghidra") or "not installed locally (Docker image provides Ghidra)"))
    print("  yara        %s" % ("python module" if py_yara else ("CLI" if tools.get("yara") else "unavailable")))
    print("  binutils    objdump=%s readelf=%s strings=%s file=%s" % (
        tools.get("objdump"), tools.get("readelf"), tools.get("strings"), tools.get("file")))
    for a in report["agents"]:
        print("  agent       %-14s %s" % (a["name"], "detected" if a["detected"] else "not found"))
    return 0


def cmd_config(args) -> int:
    cfg = cfgmod.load_config(args.config) if args.config else cfgmod.load_config()
    if args.set:
        for pair in args.set:
            if "=" not in pair:
                print("config --set expects key=value", file=sys.stderr)
                return 2
            k, v = pair.split("=", 1)
            if k not in cfgmod.DEFAULTS:
                print("unknown key: %s" % k, file=sys.stderr)
                return 2
            default = cfgmod.DEFAULTS[k]
            if isinstance(default, bool):
                cfg[k] = v.lower() in ("1", "true", "yes", "on")
            elif isinstance(default, int):
                cfg[k] = int(v)
            else:
                cfg[k] = v
        p = cfgmod.save_config(cfg, args.config)
        print("saved %s" % p)
        return 0
    print(json.dumps(cfg, indent=2, sort_keys=True))
    return 0


def cmd_version(args) -> int:
    print("%s %s" % (__app_name__, __version__))
    return 0




def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="reev",
        description="Reev — passive reverse engineering, decompilation and malware triage.",
    )
    ap.add_argument("--version", action="version", version="%(prog)s " + __version__)
    ap.add_argument("--config", help="path to config.json (default ~/.config/reev/config.json)")
    sub = ap.add_subparsers(dest="command")

    a = sub.add_parser("analyze", help="analyse a file, folder or archive (static, sandboxed)")
    a.add_argument("path")
    a.add_argument("--mode", choices=["auto", "docker", "local"], default=None,
                   help="docker (sandboxed), local (static-only fallback), auto (default)")
    a.add_argument("--deep", action="store_true", default=True, help="enable deep stages (default)")
    a.add_argument("--no-deep", action="store_true", help="skip archive/unpack stages")
    a.add_argument("--decompile", action="store_true", default=True)
    a.add_argument("--no-decompile", action="store_true", help="skip decompilation")
    a.add_argument("--timeout", type=int, default=None, help="analysis timeout in seconds")
    a.add_argument("--auto-setup", action="store_true", default=True,
                   help="try non-interactive Docker setup when Docker is unavailable")
    a.add_argument("--no-auto-setup", action="store_true", help="do not attempt Docker setup")
    a.add_argument("--json", action="store_true", help="machine-readable output")
    a.add_argument("--open", action="store_true", help="open report in browser")
    a.set_defaults(func=cmd_analyze)

    d = sub.add_parser("decompile", help="decompile a binary into recovered C/source")
    d.add_argument("path")
    d.add_argument("--mode", choices=["auto", "docker", "local"], default=None)
    d.add_argument("--timeout", type=int, default=None)
    d.add_argument("--json", action="store_true")
    d.set_defaults(func=cmd_decompile)

    r = sub.add_parser("reports", help="list stored reports")
    r.add_argument("--limit", type=int, default=30)
    r.add_argument("--json", action="store_true")
    r.set_defaults(func=cmd_reports)

    rp = sub.add_parser("report", help="show a stored report (latest when id omitted)")
    rp.add_argument("id", nargs="?")
    rp.add_argument("--markdown", action="store_true")
    rp.add_argument("--json", action="store_true")
    rp.add_argument("--open", action="store_true")
    rp.set_defaults(func=cmd_report)

    sb = sub.add_parser("sandbox", help="Docker sandbox lifecycle")
    sb.add_argument("action", choices=["status", "setup", "build", "cleanup"])
    sb.add_argument("--force", action="store_true")
    sb.add_argument("--json", action="store_true")
    sb.set_defaults(func=cmd_sandbox)

    tl = sub.add_parser("tools", help="optional local tools (Ghidra)")
    tl.add_argument("action", choices=["status", "setup-ghidra"])
    tl.add_argument("--force", action="store_true")
    tl.add_argument("--json", action="store_true")
    tl.set_defaults(func=cmd_tools)

    g = sub.add_parser("gui", help="launch the modern web console")
    g.add_argument("--host", default=None)
    g.add_argument("--port", type=int, default=None)
    g.add_argument("--no-open", action="store_true")
    g.set_defaults(func=cmd_gui)

    m = sub.add_parser("mcp", help="MCP server for coding agents")
    m.add_argument("action", choices=["serve"])
    m.set_defaults(func=cmd_mcp)

    ins = sub.add_parser("install", help="auto-detect agents and install MCP server + skill")
    ins.add_argument("--dry-run", action="store_true")
    ins.add_argument("--home", default=None)
    ins.add_argument("--no-skill", action="store_true")
    ins.add_argument("--json", action="store_true")
    ins.set_defaults(func=cmd_install)

    un = sub.add_parser("uninstall", help="remove Reev MCP entries and skills from agents")
    un.add_argument("--dry-run", action="store_true")
    un.add_argument("--home", default=None)
    un.add_argument("--json", action="store_true")
    un.set_defaults(func=cmd_uninstall)

    doc = sub.add_parser("doctor", help="check runtime, Docker, Ghidra, YARA and agents")
    doc.add_argument("--json", action="store_true")
    doc.add_argument("--home", default=None)
    doc.set_defaults(func=cmd_doctor)

    cf = sub.add_parser("config", help="show or update configuration")
    cf.add_argument("--set", action="append", metavar="KEY=VALUE")
    cf.set_defaults(func=cmd_config)

    v = sub.add_parser("version", help="print version")
    v.set_defaults(func=cmd_version)

    return ap


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    parser = build_parser()
    if not argv:
        c = C(sys.stdout)
        print("%s%s%s  v%s" % (c.violet, __app_name__, c.reset, __version__))
        if _color_enabled(sys.stdout):
            print(c.cyan + _banner() + c.reset)
        parser.print_help()
        print("\nStart here:  reev analyze <file>   ·   reev gui   ·   reev install")
        return 0
    args = parser.parse_args(argv)
    if not hasattr(args, "func"):
        parser.print_help()
        return 0
    try:
        return int(args.func(args) or 0)
    except KeyboardInterrupt:
        print("\ninterrupted", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())
