"""Host-side orchestration: job workspace → sandbox → report + source recovery → index."""
from __future__ import annotations

import json
import os
import shutil
import threading
import time
import zipfile
from pathlib import Path

from . import __version__, config as cfgmod, report as reportmod, sandbox
from .util import (atomic_write_json, atomic_write_text, human_size, now_utc, read_json,
                   sha256_file, slugify, stamp_utc)

_INDEX_LOCK = threading.Lock()
_VERSION = __version__


class EngineError(RuntimeError):
    pass


def _load_index(cfg: dict) -> list[dict]:
    data = read_json(cfgmod.index_path(cfg), default=[])
    return data if isinstance(data, list) else []


def _save_index(cfg: dict, records: list[dict]) -> None:
    atomic_write_json(cfgmod.index_path(cfg), records[:500])


def _zip_directory(src: Path, dest: Path, max_total: int = 512 << 20) -> int:
    total = 0
    count = 0
    with zipfile.ZipFile(dest, "w", zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        for root, dirs, files in os.walk(src):
            dirs[:] = [d for d in dirs if not os.path.islink(os.path.join(root, d))]
            for fn in files:
                p = Path(root) / fn
                if p.is_symlink() or not p.is_file():
                    continue
                sz = p.stat().st_size
                total += sz
                if total > max_total:
                    raise EngineError("directory exceeds %d MB zip limit" % (max_total >> 20))
                rel = p.relative_to(src)
                zf.write(p, rel.as_posix())
                count += 1
    return count


class Engine:
    def __init__(self, cfg: dict | None = None):
        self.cfg = cfg or cfgmod.load_config()

    def list_reports(self) -> list[dict]:
        reports = _load_index(self.cfg)
        live = [r for r in reports if r.get("report_dir") and Path(r["report_dir"]).is_dir()]
        if len(live) != len(reports):
            _save_index(self.cfg, live)
        return live

    def get_report(self, report_id: str) -> dict | None:
        reports = _load_index(self.cfg)
        rec = next((r for r in reports if r.get("id") == report_id), None)
        if rec is None:
            return None
        rdir = Path(rec["report_dir"])
        if not rdir.is_dir():
            return None
        rec = dict(rec)
        md_path = rdir / "report.md"
        rec["markdown"] = md_path.read_text(encoding="utf-8", errors="replace") if md_path.is_file() else ""
        files = []
        for base_label, base in (("report", rdir), ("source", Path(rec["source_dir"]))):
            if not base.is_dir():
                continue
            for p in sorted(base.rglob("*")):
                if p.is_file():
                    files.append({"root": base_label, "path": p.relative_to(base).as_posix(),
                                  "size": p.stat().st_size})
                    if len(files) >= 400:
                        break
        rec["files"] = files
        return rec

    def read_report_file(self, report_id: str, root: str, rel_path: str) -> Path | None:
        reports = _load_index(self.cfg)
        rec = next((r for r in reports if r.get("id") == report_id), None)
        if rec is None:
            return None
        base = Path(rec["report_dir"] if root == "report" else rec["source_dir"]).resolve()
        target = (base / rel_path).resolve()
        if not str(target).startswith(str(base) + os.sep) or not target.is_file():
            return None
        return target

    def _prepare(self, path: str | Path, task: str, mode: str, deep: bool, decompile: bool,
                 timeout: int, log, extra_options: dict | None):
        src = Path(path).expanduser()
        if not src.exists():
            raise EngineError("input not found: %s" % src)
        stamp = stamp_utc()
        job_tmp = cfgmod.jobs_dir(self.cfg) / ("tmp-" + stamp)
        job_tmp.mkdir(parents=True, exist_ok=True)
        input_note = None
        if src.is_dir():
            zpath = job_tmp / "sample.zip"
            log("directory input: packing folder into a zip for analysis")
            n = _zip_directory(src, zpath)
            input_note = "directory packed into zip (%d files)" % n
            src = zpath
            display_name = (Path(path).name or "directory") + ".zip"
        else:
            display_name = src.name
        sha = sha256_file(src)
        size = src.stat().st_size
        rid = "%s-%s" % (stamp, sha[:8])
        slug = slugify(display_name)
        reports_root = cfgmod.reports_dir(self.cfg)
        source_root = cfgmod.source_dir(self.cfg)
        suffix = "%s-%s-%s" % (slug, sha[:8], rid)
        report_dir = reports_root / suffix
        source_dir = source_root / suffix
        job_dir = cfgmod.jobs_dir(self.cfg) / rid
        in_dir = job_dir / "in"
        out_dir = job_dir / "out"
        for d in (in_dir, out_dir, source_dir):
            d.mkdir(parents=True, exist_ok=True)
        sample_copy = in_dir / "sample"
        shutil.copyfile(src, sample_copy)
        if src.name == "sample.zip" and input_note:
            (source_dir / "source").mkdir(parents=True, exist_ok=True)

        req_mode = (mode or self.cfg.get("mode") or "auto").lower()
        st = sandbox.docker_status(self.cfg)
        if req_mode == "auto":
            chosen = "docker" if st["ok"] else "local"
            if chosen == "local":
                log("mode: docker unavailable (%s) — using static-only local mode" % st["state"])
        elif req_mode == "docker":
            if not st["ok"]:
                raise EngineError("Docker mode requested but unavailable: %s. %s" %
                                  (st["message"], st.get("hint", "")))
            chosen = "docker"
        elif req_mode == "local":
            chosen = "local"
        else:
            raise EngineError("unknown mode: %s" % req_mode)

        ghidra_local = sandbox.ghidra_status(self.cfg)
        options = {
            "task": task,
            "deep": bool(deep),
            "decompile": bool(decompile),
            "timeout": int(timeout),
            "local_mode": chosen == "local",
            "original_name": display_name,
        }
        if chosen == "local":
            options["tools_dir"] = str(cfgmod.ghidra_tools_dir(self.cfg))
            if ghidra_local.get("ghidra"):
                options["ghidra_dir"] = ghidra_local["ghidra"]
            if ghidra_local.get("java_home"):
                options["java_home"] = ghidra_local["java_home"]
            yara_dir = cfgmod.path_of(self.cfg, "yara_rules_dir")
            if yara_dir.is_dir():
                options["yara_rules_dir"] = str(yara_dir)
        if extra_options:
            options.update(extra_options)
        options_path = in_dir / "options.json"
        atomic_write_json(options_path, options)

        ctx = {
            "id": rid, "slug": slug, "name": display_name, "sha256": sha, "size": size,
            "report_dir": report_dir, "source_dir": source_dir, "job_dir": job_dir,
            "in_dir": in_dir, "out_dir": out_dir, "sample_copy": sample_copy,
            "options_path": options_path, "mode": chosen, "docker_state": st,
            "ghidra_local": ghidra_local, "input_note": input_note, "started": time.time(),
        }
        return ctx

    def _run_runner(self, ctx: dict, log, timeout: int) -> None:
        if ctx["mode"] == "docker":
            rules_dir = cfgmod.path_of(self.cfg, "yara_rules_dir")
            sandbox.run_docker(
                self.cfg, "reev-" + ctx["id"], ctx["in_dir"], ctx["out_dir"],
                ctx["options_path"], log, timeout=timeout,
                extra_rules_dir=rules_dir if rules_dir.is_dir() else None)
        else:
            sandbox.run_local(ctx["sample_copy"], ctx["out_dir"], ctx["options_path"],
                              self.cfg, log, timeout=timeout)
        res_path = ctx["out_dir"] / "results.json"
        if not res_path.is_file():
            raise EngineError("runner produced no results.json")
        ctx["results"] = read_json(res_path, default={})

    def analyze(self, path: str | Path, mode: str | None = None, deep: bool = True,
                decompile: bool = True, timeout: int | None = None, log=None,
                auto_setup: bool = True, extra_options: dict | None = None,
                on_job=None) -> dict:
        """Full analysis → ~/reports + ~/source_codes. Returns the index record."""
        logs: list[str] = []

        def emit(msg: str) -> None:
            line = str(msg)
            logs.append(line)
            if len(logs) > 4000:
                del logs[:500]
            if log:
                log(line)

        timeout = int(timeout or self.cfg.get("timeout_seconds", 900))
        ctx = self._prepare(path, "full", mode, deep, decompile, timeout, emit, extra_options)
        if ctx["mode"] == "local" and ctx["docker_state"]["state"] != "ok" and auto_setup:
            setup = sandbox.setup_docker(self.cfg, emit)
            if setup.get("ok"):
                ctx["mode"] = "docker"
                emit("setup: Docker became available — switching to sandbox mode")
                atomic_write_json(ctx["options_path"], {**read_json(ctx["options_path"], {}), "local_mode": False})
        if on_job:
            on_job({"id": ctx["id"], "status": "running", "mode": ctx["mode"],
                    "report_dir": str(ctx["report_dir"]), "source_dir": str(ctx["source_dir"]),
                    "name": ctx["name"], "sha256": ctx["sha256"]})
        emit("reev %s — analysis %s (%s mode)" % (_VERSION, ctx["id"], ctx["mode"]))
        emit("sample: %s | sha256 %s | %s" % (ctx["name"], ctx["sha256"], human_size(ctx["size"])))
        try:
            self._run_runner(ctx, emit, timeout)
        except Exception as exc:
            self._write_job_log(ctx, logs, status="failed", error=str(exc))
            if isinstance(exc, sandbox.SandboxError):
                raise EngineError(str(exc)) from exc
            raise
        results = ctx.get("results") or {}
        if not isinstance(results, dict) or "sample" not in results:
            self._write_job_log(ctx, logs, status="failed", error="malformed results.json")
            raise EngineError("runner results.json is malformed")

        out_sources = ctx["out_dir"] / "sources"
        src_dst = ctx["source_dir"] / "source"
        if src_dst.exists():
            shutil.rmtree(src_dst)
        if out_sources.is_dir():
            shutil.copytree(out_sources, src_dst)
        else:
            src_dst.mkdir(parents=True, exist_ok=True)
        out_art = ctx["out_dir"] / "artifacts"
        if out_art.is_dir():
            shutil.copytree(out_art, ctx["report_dir"] / "artifacts", dirs_exist_ok=True)
        shutil.copyfile(ctx["out_dir"] / "results.json", ctx["report_dir"] / "results.json")

        duration = round(time.time() - ctx["started"], 2)
        sandbox_label = ("Docker sandbox (network=none, read-only rootfs, cap-drop ALL)" if ctx["mode"] == "docker"
                         else "Local static-only runner (Docker unavailable)")
        meta = {
            "id": ctx["id"], "name": ctx["name"], "timestamp": now_utc(), "version": _VERSION,
            "mode": ctx["mode"], "mode_label": "Docker sandbox" if ctx["mode"] == "docker" else "Local static-only",
            "sandbox_label": sandbox_label, "report_dir": str(ctx["report_dir"]),
            "source_dir": str(ctx["source_dir"]), "size_human": human_size(ctx["size"]),
            "duration_s": duration, "sha256": ctx["sha256"],
            "repro_command": "reev analyze %s --mode %s%s" % (
                json.dumps(str(Path(path).expanduser())),
                "docker" if ctx["mode"] == "docker" else "local",
                "" if deep else " --no-deep") + ("" if decompile else " --no-decompile"),
        }
        if ctx.get("input_note"):
            meta["input_note"] = ctx["input_note"]
        paths = reportmod.build_reports(meta, results, ctx["report_dir"], ctx["source_dir"])

        dec = results.get("decompilation", {})
        readme = [
            "# Reev recovered source — %s" % ctx["name"], "",
            "- Analysis ID: `%s`" % ctx["id"],
            "- Sample SHA-256: `%s`" % ctx["sha256"],
            "- Report: `%s`" % paths["md"],
            "- Decompilation: %s (%s/%s functions, engine %s)" % (
                dec.get("status"), dec.get("functions_decompiled", 0), dec.get("functions_total", 0),
                dec.get("engine") or "—"),
            "", "## Contents", "",
        ]
        for p in sorted(src_dst.rglob("*")):
            if p.is_file():
                readme.append("- `%s` (%s)" % (p.relative_to(src_dst).as_posix(), human_size(p.stat().st_size)))
        atomic_write_text(ctx["source_dir"] / "README.md", "\n".join(readme) + "\n")

        score = results.get("score", {})
        records = _load_index(self.cfg)
        record = {
            "id": ctx["id"], "name": ctx["name"], "sha256": ctx["sha256"], "size": ctx["size"],
            "size_human": human_size(ctx["size"]),
            "format": results.get("sample", {}).get("format"),
            "format_label": results.get("sample", {}).get("format_label"),
            "timestamp": meta["timestamp"], "duration_s": duration, "mode": ctx["mode"],
            "score": score.get("value", 0), "verdict": score.get("verdict", "unknown"),
            "verdict_label": score.get("label", "Unknown"),
            "kill_switch": results.get("kill_switch", {}).get("verdict", "none"),
            "ransomware": results.get("ransomware", {}).get("verdict", "none"),
            "packed": bool(results.get("packing", {}).get("packed")),
            "findings_count": len(results.get("findings", [])),
            "top_findings": [f.get("title") for f in results.get("findings", [])[:4]],
            "report_dir": str(ctx["report_dir"]), "source_dir": str(ctx["source_dir"]),
            "report_md": paths["md"], "report_html": paths["html"], "report_json": paths["json"],
        }
        with _INDEX_LOCK:
            current = _load_index(self.cfg)
            current.insert(0, record)
            _save_index(self.cfg, current)
        atomic_write_json(ctx["report_dir"] / "record.json", record)
        self._write_job_log(ctx, logs, status="done", result=record)
        emit("report: %s" % paths["md"])
        emit("source: %s" % ctx["source_dir"])
        if log:
            if ctx["mode"] == "local":
                log("note: Docker was unavailable — this run used the static-only local runner; "
                    "install/enable Docker (`reev sandbox setup`) for container isolation.")
        return record

    def decompile_only(self, path: str | Path, mode: str | None = None, timeout: int | None = None,
                       backend: str = "auto", log=None) -> dict:
        """Run decompilation only; save C/fallback source under ~/source_codes."""
        logs: list[str] = []

        def emit(msg: str) -> None:
            logs.append(str(msg))
            if log:
                log(str(msg))

        timeout = int(timeout or self.cfg.get("timeout_seconds", 900))
        ctx = self._prepare(path, "decompile", mode, True, True, timeout, emit, None)
        emit("reev %s — decompile %s (%s mode)" % (_VERSION, ctx["id"], ctx["mode"]))
        try:
            self._run_runner(ctx, emit, timeout)
        except Exception as exc:
            self._write_job_log(ctx, logs, status="failed", error=str(exc))
            raise EngineError(str(exc)) from exc
        res = ctx.get("results") or {}
        dec = res.get("decompilation", {})
        out_sources = ctx["out_dir"] / "sources"
        src_dst = ctx["source_dir"] / "source"
        if src_dst.exists():
            shutil.rmtree(src_dst)
        if out_sources.is_dir():
            shutil.copytree(out_sources, src_dst)
        dec_copy = dict(dec)
        dec_copy.pop("functions", None)
        prog = dec.get("program") if isinstance(dec.get("program"), dict) else None
        summary = {
            "id": ctx["id"], "name": ctx["name"], "sha256": ctx["sha256"],
            "mode": ctx["mode"], "source_dir": str(ctx["source_dir"]),
            "source_dir_path": str(src_dst),
            "status": dec.get("status"), "engine": dec.get("engine") or dec.get("engine_version"),
            "functions_total": dec.get("functions_total", 0),
            "functions_decompiled": dec.get("functions_decompiled", 0),
            "source_path": str(src_dst / dec["source_path"]) if dec.get("source_path") else None,
            "notes": dec.get("notes", []), "timestamp": now_utc(),
        }
        if prog:
            summary["ghidra"] = {"ghidra_version": prog.get("ghidra_version"),
                                 "program": prog.get("program") or {},
                                 "summary": prog.get("summary") or {}}
        atomic_write_json(ctx["source_dir"] / "decompile.json", summary)
        if summary["source_path"]:
            emit("source: %s" % summary["source_path"])
        emit("decompile: %s (%s/%s functions)" % (summary["status"], summary["functions_decompiled"],
                                                  summary["functions_total"]))
        self._write_job_log(ctx, logs, status="done", result=summary)
        return summary

    def _write_job_log(self, ctx: dict, logs: list[str], status: str, error: str | None = None,
                       result: dict | None = None) -> None:
        try:
            atomic_write_text(ctx["job_dir"] / "job.log", "\n".join(logs) + "\n")
            state = {"id": ctx["id"], "name": ctx["name"], "status": status,
                     "mode": ctx["mode"], "error": error, "result": result,
                     "started": ctx["started"], "finished": time.time()}
            atomic_write_json(ctx["job_dir"] / "job.json", state)
        except OSError:
            pass



class JobHandle:
    def __init__(self, job_id: str, kind: str, params: dict):
        self.id = job_id
        self.kind = kind
        self.params = params
        self.status = "queued"
        self.stage = "queued"
        self.logs: list[str] = []
        self.result: dict | None = None
        self.error: str | None = None
        self.started = time.time()
        self.finished: float | None = None
        self._lock = threading.Lock()

    def log(self, msg: str) -> None:
        with self._lock:
            self.logs.append(str(msg))
            if len(self.logs) > 4000:
                del self.logs[:500]
            low = str(msg)
            if low.startswith("[stage]") or ":" in low[:40]:
                self.stage = low.split(":", 1)[0].strip("[] ")[:60] or self.stage

    def snapshot(self) -> dict:
        with self._lock:
            return {
                "id": self.id, "kind": self.kind, "params": self.params, "status": self.status,
                "stage": self.stage, "logs": self.logs[-400:], "result": self.result,
                "error": self.error, "started": self.started, "finished": self.finished,
                "elapsed": round((self.finished or time.time()) - self.started, 1),
            }


class JobManager:
    def __init__(self, engine: Engine):
        self.engine = engine
        self.jobs: dict[str, JobHandle] = {}
        self._counter = 0
        self._lock = threading.Lock()

    def submit(self, kind: str, params: dict) -> JobHandle:
        with self._lock:
            self._counter += 1
            jid = "job-%s-%d" % (stamp_utc(), self._counter)
            handle = JobHandle(jid, kind, params)
            self.jobs[jid] = handle
            if len(self.jobs) > 100:
                for old in list(self.jobs)[:20]:
                    if self.jobs[old].status in ("done", "failed"):
                        self.jobs.pop(old, None)
        t = threading.Thread(target=self._run, args=(handle,), daemon=True)
        t.start()
        return handle

    def _run(self, h: JobHandle) -> None:
        h.status = "running"

        def log(msg):
            h.log(msg)

        try:
            if h.kind == "decompile":
                res = self.engine.decompile_only(
                    h.params["path"], mode=h.params.get("mode"), timeout=h.params.get("timeout"),
                    backend=h.params.get("backend", "auto"), log=log)
            else:
                res = self.engine.analyze(
                    h.params["path"], mode=h.params.get("mode"), deep=h.params.get("deep", True),
                    decompile=h.params.get("decompile", True), timeout=h.params.get("timeout"),
                    log=log, auto_setup=h.params.get("auto_setup", True))
            h.result = res
            h.status = "done"
        except Exception as exc:
            h.error = str(exc)
            h.status = "failed"
            h.log("error: %s" % exc)
        finally:
            h.finished = time.time()
            h.stage = h.status
