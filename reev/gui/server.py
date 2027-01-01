"""HTTP API + static SPA server for the Reev GUI.

Stdlib only (ThreadingHTTPServer). Binds 127.0.0.1 by default. Serves the
modern single-page console in reev/gui/static and a JSON API for uploads,
analysis jobs, reports, agent installation, settings and sandbox setup.
"""
from __future__ import annotations

import hashlib
import json
import mimetypes
import os
import re
import secrets
import shutil
import subprocess
import sys
import threading
import time
import urllib.parse
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from .. import __app_name__, __version__, config as cfgmod, installer, sandbox
from ..engine import Engine, JobManager
from ..util import atomic_write_json, human_size, now_utc, sha256_file, stamp_utc

STATIC_DIR = Path(__file__).resolve().parent / "static"
MAX_UPLOAD = 2 << 30
UID_RE = re.compile(r"^[A-Za-z0-9_-]{4,80}$")
ALLOWED_SETTINGS = {
    "reports_dir", "source_dir", "mode", "deep", "decompile", "timeout_seconds",
    "docker_image", "docker_memory", "docker_cpus", "docker_pids", "docker_shm",
    "gui_host", "gui_port", "yara_rules_dir", "local_ghidra_dir",
}

MIME_OVERRIDE = {
    ".md": "text/markdown; charset=utf-8",
    ".markdown": "text/markdown; charset=utf-8",
    ".txt": "text/plain; charset=utf-8",
    ".c": "text/x-c; charset=utf-8",
    ".h": "text/x-c; charset=utf-8",
    ".tsv": "text/tab-separated-values; charset=utf-8",
    ".json": "application/json; charset=utf-8",
    ".asm": "text/plain; charset=utf-8",
    ".yar": "text/plain; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
    ".svg": "image/svg+xml",
    ".html": "text/html; charset=utf-8",
}


def _safe_filename(name: str) -> str:
    name = str(name or "upload.bin").replace("\\", "/").split("/")[-1]
    name = re.sub(r"[^A-Za-z0-9._() +\-]+", "_", name).strip(" .")
    if not name:
        name = "upload.bin"
    if len(name) > 120:
        stem, dot, ext = name.rpartition(".")
        name = (stem[: 110] + (dot + ext[:9] if dot else ""))[:120]
    return name


class AppState:
    def __init__(self, cfg: dict):
        self.cfg = cfg
        self.engine = Engine(cfg)
        self.jobs = JobManager(self.engine)
        self.uploads = cfgmod.uploads_dir(cfg)
        self._setup_lock = threading.Lock()
        self._setup: dict = {"running": False, "kind": None, "done": False, "ok": None,
                             "message": "", "logs": [], "started": None, "finished": None}

    def status(self) -> dict:
        docker = sandbox.docker_status(self.cfg)
        gs = sandbox.ghidra_status(self.cfg)
        reports = self.engine.list_reports()
        agents = installer.detect_agents()
        yara_cli = bool(shutil.which("yara"))
        try:
            import yara
            yara_py = True
        except Exception:
            yara_py = False
        try:
            import pefile
            pefile_mod = True
        except Exception:
            pefile_mod = False
        return {
            "app_name": __app_name__,
            "version": __version__,
            "python": sys.version.split()[0],
            "platform": sys.platform,
            "timestamp": now_utc(),
            "docker": {k: docker.get(k) for k in
                       ("ok", "state", "message", "hint", "image", "image_exists", "version", "cli")},
            "ghidra": gs,
            "yara": {"available": bool(yara_py or yara_cli),
                     "engine": "yara-python" if yara_py else ("yara-cli" if yara_cli else None)},
            "pefile": pefile_mod,
            "paths": {
                "reports_dir": str(cfgmod.reports_dir(self.cfg)),
                "source_dir": str(cfgmod.source_dir(self.cfg)),
                "state_dir": str(cfgmod.state_dir(self.cfg)),
                "config": str(cfgmod.path_of(self.cfg, "config_path")),
                "uploads": str(self.uploads),
            },
            "counts": {"reports": len(reports)},
            "latest_report": reports[0] if reports else None,
            "agents": {
                "detected": sum(1 for a in agents if a["detected"]),
                "installed": sum(1 for a in agents if a["detected"] and a["mcp_installed"] and a["skill_installed"]),
                "total": len(agents),
            },
            "setup": self.setup_snapshot(include_logs=False),
            "config": self.public_config(),
        }

    def public_config(self) -> dict:
        keys = ["mode", "deep", "decompile", "timeout_seconds", "docker_image", "docker_memory",
                "docker_cpus", "docker_pids", "docker_shm", "gui_host", "gui_port",
                "reports_dir", "source_dir", "yara_rules_dir", "local_ghidra_dir"]
        return {k: self.cfg.get(k, cfgmod.DEFAULTS.get(k)) for k in keys}

    def agents(self) -> list[dict]:
        out = []
        for a in installer.detect_agents():
            item = dict(a)
            for k in ("agent_dir", "config_path", "skill_path"):
                if isinstance(item.get(k), Path):
                    item[k] = str(item[k])
            item["installed"] = bool(a["detected"] and a["mcp_installed"] and a["skill_installed"])
            out.append(item)
        return out

    def save_upload(self, filename: str, stream, length: int) -> dict:
        uid = "%s-%s" % (stamp_utc(), secrets.token_hex(4))
        folder = self.uploads / uid
        folder.mkdir(parents=True, exist_ok=True)
        safe = _safe_filename(filename)
        dest = folder / safe
        tmp = folder / (safe + ".part")
        h = hashlib.sha256()
        got = 0
        try:
            with open(tmp, "wb") as fh:
                while got < length:
                    chunk = stream.read(min(1 << 20, length - got))
                    if not chunk:
                        break
                    fh.write(chunk)
                    h.update(chunk)
                    got += len(chunk)
            if got != length:
                raise IOError("upload truncated: got %d of %d bytes" % (got, length))
            os.replace(tmp, dest)
        except Exception:
            try:
                tmp.unlink(missing_ok=True)
            except OSError:
                pass
            raise
        meta = {"id": uid, "name": safe, "path": str(dest), "size": got,
                "size_human": human_size(got), "sha256": h.hexdigest(), "timestamp": now_utc()}
        atomic_write_json(self.uploads / (uid + ".json"), meta)
        return meta

    def upload_info(self, uid: str) -> dict:
        if not isinstance(uid, str) or not UID_RE.match(uid):
            raise ValueError("invalid upload id")
        meta = self.uploads / (uid + ".json")
        if not meta.is_file():
            raise ValueError("upload not found: %s" % uid)
        data = json.loads(meta.read_text(encoding="utf-8"))
        p = Path(data.get("path", ""))
        if not p.is_file():
            raise ValueError("uploaded file is missing on disk")
        return data

    def submit_analysis(self, payload: dict) -> dict:
        upload_id = payload.get("upload_id")
        path = payload.get("path")
        if upload_id:
            info = self.upload_info(str(upload_id))
            path = info["path"]
        if not path or not str(path).strip():
            raise ValueError("provide upload_id or path")
        p = Path(str(path)).expanduser()
        if not p.exists():
            raise ValueError("path does not exist: %s" % p)
        mode = payload.get("mode") or self.cfg.get("mode", "auto")
        if mode not in ("auto", "docker", "local"):
            raise ValueError("invalid mode")
        timeout = payload.get("timeout")
        if timeout is not None:
            try:
                timeout = int(timeout)
            except (TypeError, ValueError):
                raise ValueError("timeout must be an integer")
            if timeout < 5 or timeout > 86400:
                raise ValueError("timeout out of range (5..86400 seconds)")
        params = {
            "path": str(p), "mode": mode,
            "deep": bool(payload.get("deep", True)),
            "decompile": bool(payload.get("decompile", True)),
            "timeout": timeout, "auto_setup": bool(payload.get("auto_setup", True)),
            "display_name": p.name,
        }
        handle = self.jobs.submit("analyze", params)
        return handle.snapshot()

    def submit_decompile(self, payload: dict) -> dict:
        upload_id = payload.get("upload_id")
        path = payload.get("path")
        if upload_id:
            path = self.upload_info(str(upload_id))["path"]
        if not path or not str(path).strip():
            raise ValueError("provide upload_id or path")
        p = Path(str(path)).expanduser()
        if not p.exists():
            raise ValueError("path does not exist: %s" % p)
        mode = payload.get("mode") or self.cfg.get("mode", "auto")
        if mode not in ("auto", "docker", "local"):
            raise ValueError("invalid mode")
        params = {"path": str(p), "mode": mode, "timeout": payload.get("timeout"),
                  "display_name": p.name}
        handle = self.jobs.submit("decompile", params)
        return handle.snapshot()

    def job(self, jid: str) -> dict | None:
        h = self.jobs.jobs.get(jid)
        return h.snapshot() if h else None

    def list_jobs(self) -> list[dict]:
        out = []
        for h in list(self.jobs.jobs.values())[-40:][::-1]:
            snap = h.snapshot()
            snap.pop("logs", None)
            if snap.get("result"):
                r = snap["result"]
                snap["result"] = {k: r.get(k) for k in
                                  ("id", "name", "score", "verdict", "verdict_label", "report_md",
                                   "report_html", "source_dir", "status", "source_path",
                                   "functions_decompiled", "functions_total", "mode")
                                  if k in r}
            out.append(snap)
        return out

    def setup_snapshot(self, include_logs: bool = True) -> dict:
        with self._setup_lock:
            snap = dict(self._setup)
            snap["logs"] = list(self._setup["logs"])[-300:] if include_logs else []
            return snap

    def start_setup(self, kind: str) -> dict:
        with self._setup_lock:
            if self._setup["running"]:
                return {**self._setup, "logs": list(self._setup["logs"])[-300:]}
            self._setup = {"running": True, "kind": kind, "done": False, "ok": None,
                           "message": "", "logs": [], "started": time.time(), "finished": None}
        t = threading.Thread(target=self._run_setup, args=(kind,), daemon=True)
        t.start()
        time.sleep(0.05)
        return self.setup_snapshot()

    def _run_setup(self, kind: str) -> None:
        logs: list[str] = []

        def log(msg: str) -> None:
            line = str(msg)
            logs.append(line)
            with self._setup_lock:
                self._setup["logs"].append(line)

        try:
            if kind == "docker":
                res = sandbox.setup_docker(self.cfg, log)
            elif kind == "ghidra":
                res = sandbox.setup_ghidra(dict(self.cfg), log)
            else:
                res = {"ok": False, "message": "unknown setup kind"}
            with self._setup_lock:
                self._setup.update({"ok": bool(res.get("ok")), "message": res.get("message", ""),
                                    "done": True, "running": False, "finished": time.time()})
        except Exception as exc:
            log("error: %s" % exc)
            with self._setup_lock:
                self._setup.update({"ok": False, "message": str(exc), "done": True,
                                    "running": False, "finished": time.time()})


class ReevHandler(BaseHTTPRequestHandler):
    server_version = "Reev/" + __version__
    protocol_version = "HTTP/1.1"

    @property
    def state(self) -> AppState:
        return self.server.state

    def log_message(self, fmt, *args):
        if os.environ.get("REEV_GUI_DEBUG"):
            sys.stderr.write("[gui] %s - %s\n" % (self.address_string(), fmt % args))

    def _send(self, code: int, body: bytes, content_type: str, extra: dict | None = None) -> None:
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _json(self, code: int, obj) -> None:
        body = json.dumps(obj, ensure_ascii=False, default=str).encode("utf-8")
        self._send(code, body, "application/json; charset=utf-8")

    def _error(self, code: int, message: str) -> None:
        self._json(code, {"error": message, "status": code})

    def _read_json(self, limit: int = 2 << 20) -> dict:
        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0:
            return {}
        if length > limit:
            raise ValueError("request body too large")
        raw = self.rfile.read(length)
        if not raw.strip():
            return {}
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("JSON body must be an object")
        return data

    def _serve_file(self, path: Path, download: bool = False, content_type: str | None = None,
                    csp: str | None = None) -> None:
        if not path.is_file():
            self._error(404, "file not found")
            return
        ctype = content_type or MIME_OVERRIDE.get(path.suffix.lower()) or \
            mimetypes.guess_type(str(path))[0] or "application/octet-stream"
        try:
            size = path.stat().st_size
        except OSError:
            self._error(404, "file not found")
            return
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(size))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        if csp:
            self.send_header("Content-Security-Policy", csp)
        if download:
            self.send_header("Content-Disposition",
                             'attachment; filename="%s"' % path.name.replace('"', "'"))
        self.end_headers()
        try:
            with open(path, "rb") as fh:
                while True:
                    chunk = fh.read(1 << 20)
                    if not chunk:
                        break
                    self.wfile.write(chunk)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _static(self, rel: str) -> None:
        base = STATIC_DIR.resolve()
        target = (base / rel.lstrip("/")).resolve()
        if not str(target).startswith(str(base) + os.sep) and target != base:
            self._error(403, "forbidden")
            return
        if not target.is_file():
            self._error(404, "not found")
            return
        self._serve_file(target)

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        query = urllib.parse.parse_qs(parsed.query)
        try:
            if path in ("/", "/index.html"):
                self._static("index.html")
                return
            if path == "/favicon.ico":
                self._static("favicon.svg")
                return
            if path == "/favicon.svg" or path == "/icon.svg":
                self._static("favicon.svg")
                return
            if path.startswith("/static/"):
                self._static(path[len("/static/"):])
                return
            if path == "/api/status":
                self._json(200, self.state.status())
                return
            if path == "/api/settings":
                self._json(200, {"config": self.state.public_config(),
                                 "defaults": {k: cfgmod.DEFAULTS[k] for k in sorted(ALLOWED_SETTINGS)}})
                return
            if path == "/api/agents":
                self._json(200, {"agents": self.state.agents()})
                return
            if path == "/api/jobs":
                self._json(200, {"jobs": self.state.list_jobs()})
                return
            m = re.match(r"^/api/jobs/([A-Za-z0-9_.-]+)$", path)
            if m:
                snap = self.state.job(m.group(1))
                if not snap:
                    self._error(404, "job not found")
                else:
                    self._json(200, snap)
                return
            if path == "/api/reports":
                self._json(200, {"reports": self.state.engine.list_reports()})
                return
            m = re.match(r"^/api/reports/([A-Za-z0-9_.-]+)$", path)
            if m:
                rec = self.state.engine.get_report(m.group(1))
                if not rec:
                    self._error(404, "report not found")
                else:
                    self._json(200, rec)
                return
            m = re.match(r"^/api/reports/([A-Za-z0-9_.-]+)/view$", path)
            if m:
                rec = self.state.engine.get_report(m.group(1))
                if not rec:
                    self._error(404, "report not found")
                else:
                    self._serve_file(Path(rec["report_dir"]) / "report.html",
                                     csp="default-src 'none'; style-src 'unsafe-inline'; img-src data:; font-src data:")
                return
            m = re.match(r"^/api/reports/([A-Za-z0-9_.-]+)/file$", path)
            if m:
                root = (query.get("root") or ["report"])[0]
                rel = (query.get("path") or [""])[0]
                if root not in ("report", "source"):
                    self._error(400, "invalid root")
                    return
                target = self.state.engine.read_report_file(m.group(1), root, rel)
                if not target:
                    self._error(404, "file not found")
                    return
                download = (query.get("download") or [""])[0] in ("1", "true", "yes")
                inline = (query.get("inline") or [""])[0] in ("1", "true", "yes")
                self._serve_file(target, download=download and not inline)
                return
            if path == "/api/sandbox/status":
                self._json(200, {"docker": sandbox.docker_status(self.state.cfg),
                                 "ghidra": sandbox.ghidra_status(self.state.cfg),
                                 "setup": self.state.setup_snapshot(include_logs=True)})
                return
            if path == "/api/setup/status":
                self._json(200, self.state.setup_snapshot(include_logs=True))
                return
            if path.startswith("/api/"):
                self._error(404, "unknown API endpoint")
                return
            self._static("index.html")
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception as exc:
            self._error(500, "server error: %s" % exc)

    def do_POST(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        query = urllib.parse.parse_qs(parsed.query)
        try:
            if path == "/api/upload":
                self._handle_upload(query)
                return
            if path == "/api/analyze":
                try:
                    payload = self._read_json()
                    snap = self.state.submit_analysis(payload)
                except ValueError as exc:
                    self._error(400, str(exc))
                    return
                self._json(202, snap)
                return
            if path == "/api/decompile":
                try:
                    payload = self._read_json()
                    snap = self.state.submit_decompile(payload)
                except ValueError as exc:
                    self._error(400, str(exc))
                    return
                self._json(202, snap)
                return
            if path == "/api/install":
                try:
                    payload = self._read_json()
                except ValueError as exc:
                    self._error(400, str(exc))
                    return
                res = installer.install(self.state.cfg, dry_run=bool(payload.get("dry_run")),
                                        home=payload.get("home") or None)
                self._json(200, res)
                return
            if path == "/api/uninstall":
                try:
                    payload = self._read_json()
                except ValueError as exc:
                    self._error(400, str(exc))
                    return
                res = installer.uninstall(dry_run=bool(payload.get("dry_run")),
                                          home=payload.get("home") or None)
                self._json(200, res)
                return
            if path == "/api/settings":
                try:
                    payload = self._read_json()
                except ValueError as exc:
                    self._error(400, str(exc))
                    return
                try:
                    self._apply_settings(payload)
                except ValueError as exc:
                    self._error(400, str(exc))
                    return
                self._json(200, {"config": self.state.public_config(), "saved": True})
                return
            if path == "/api/sandbox/setup":
                self._json(202, self.state.start_setup("docker"))
                return
            if path == "/api/tools/setup-ghidra":
                self._json(202, self.state.start_setup("ghidra"))
                return
            self._error(404, "unknown API endpoint")
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception as exc:
            try:
                self._error(500, "server error: %s" % exc)
            except Exception:
                pass

    def _handle_upload(self, query: dict) -> None:
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            self._error(400, "invalid Content-Length")
            return
        if length <= 0:
            self._error(400, "empty upload (Content-Length required)")
            return
        if length > MAX_UPLOAD:
            self._error(413, "upload exceeds %d GiB limit" % (MAX_UPLOAD >> 30))
            return
        raw_name = self.headers.get("X-Filename") or (query.get("name") or ["upload.bin"])[0]
        try:
            filename = urllib.parse.unquote(raw_name)
        except Exception:
            filename = "upload.bin"
        try:
            meta = self.state.save_upload(filename, self.rfile, length)
        except (IOError, OSError) as exc:
            self._error(400, str(exc))
            return
        self._json(201, meta)

    def _apply_settings(self, payload: dict) -> None:
        updates = payload.get("config") if isinstance(payload.get("config"), dict) else payload
        cfg = self.state.cfg
        for key, value in updates.items():
            if key not in ALLOWED_SETTINGS:
                continue
            default = cfgmod.DEFAULTS.get(key)
            try:
                if isinstance(default, bool):
                    if isinstance(value, str):
                        value = value.lower() in ("1", "true", "yes", "on")
                    value = bool(value)
                elif isinstance(default, int):
                    value = int(value)
                else:
                    value = str(value).strip()
            except (TypeError, ValueError):
                raise ValueError("invalid value for %s" % key)
            if key == "mode" and value not in ("auto", "docker", "local"):
                raise ValueError("mode must be auto, docker or local")
            if key == "timeout_seconds" and not (5 <= value <= 86400):
                raise ValueError("timeout_seconds must be 5..86400")
            if key == "gui_port" and not (1 <= value <= 65535):
                raise ValueError("gui_port must be 1..65535")
            if key in ("docker_pids",) and not (16 <= value <= 100000):
                raise ValueError("docker_pids must be 16..100000")
            if key in ("docker_cpus", "docker_memory", "docker_shm", "docker_image", "docker_host") \
                    and isinstance(value, str) and not value.strip():
                raise ValueError("%s cannot be empty" % key)
            cfg[key] = value
        cfgmod.save_config(cfg)




def create_server(cfg: dict | None = None, host: str | None = None, port: int | None = None):
    cfg = cfg or cfgmod.load_config()
    host = host or cfg.get("gui_host", "127.0.0.1")
    port = int(port if port is not None else cfg.get("gui_port", 7331))
    cfgmod.reports_dir(cfg)
    cfgmod.source_dir(cfg)
    cfgmod.state_dir(cfg)
    state = AppState(cfg)
    httpd = ThreadingHTTPServer((host, port), ReevHandler)
    httpd.daemon_threads = True
    httpd.state = state
    return httpd, state


def _open_browser(url: str) -> None:
    if os.environ.get("REEV_NO_BROWSER"):
        return
    for name in ("chromium", "chromium-browser", "google-chrome", "google-chrome-stable"):
        exe = shutil.which(name)
        if exe:
            try:
                subprocess.Popen([exe, "--disable-extensions", "--app=" + url,
                                  "--class=Reev", "--new-window"],
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                 start_new_session=True)
                return
            except Exception:
                continue
    try:
        webbrowser.open(url)
    except Exception:
        pass


def _probe_reev(host: str, port: int, timeout: float = 0.75) -> dict | None:
    import urllib.request
    probe_host = "127.0.0.1" if host in ("0.0.0.0", "::", "") else host
    url = "http://%s:%d/api/status" % (probe_host, port)
    try:
        with urllib.request.urlopen(url, timeout=timeout) as resp:
            if getattr(resp, "status", 200) != 200:
                return None
            data = json.loads(resp.read().decode("utf-8", "replace"))
    except Exception:
        return None
    if not isinstance(data, dict):
        return None
    if data.get("app_name") != __app_name__ or data.get("version") != __version__:
        return None
    if not all(k in data for k in ("docker", "paths", "config")):
        return None
    return data


def run_server(cfg: dict | None = None, host: str | None = None, port: int | None = None,
               open_browser: bool = True, background: bool = False):
    cfg = cfg or cfgmod.load_config()
    host = host or cfg.get("gui_host", "127.0.0.1")
    port = int(port if port is not None else cfg.get("gui_port", 7331))
    original_port = port
    try:
        httpd, state = create_server(cfg, host, port)
    except OSError as exc:
        if _probe_reev(host, port) is not None:
            url = "http://%s:%d" % (host, port)
            print("Reev console already running — %s" % url, flush=True)
            if open_browser:
                threading.Thread(target=_open_browser, args=(url,), daemon=True).start()
            return 0
        httpd = None
        state = None
        last_exc = exc
        for alt in range(port + 1, min(port + 21, 65536)):
            try:
                httpd, state = create_server(cfg, host, alt)
                port = alt
                print("note: port %d is busy — Reev console using port %d" % (original_port, alt),
                      file=sys.stderr, flush=True)
                break
            except OSError as exc2:
                last_exc = exc2
        if httpd is None:
            print("error: cannot bind %s:%s — %s" % (host, original_port, last_exc),
                  file=sys.stderr)
            return 1
    actual_port = httpd.server_address[1]
    url = "http://%s:%d" % (host, actual_port)
    print("Reev console — %s" % url, flush=True)
    print("API ready · reports: %s · sources: %s" % (cfgmod.reports_dir(cfg), cfgmod.source_dir(cfg)),
          flush=True)
    if open_browser:
        threading.Thread(target=_open_browser, args=(url,), daemon=True).start()
    if background:
        t = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.25}, daemon=True)
        t.start()
        return httpd, state, url
    try:
        httpd.serve_forever(poll_interval=0.35)
    except KeyboardInterrupt:
        print("\nshutting down Reev console")
    finally:
        httpd.shutdown()
        httpd.server_close()
    return 0


def main(argv=None) -> int:
    import argparse
    ap = argparse.ArgumentParser(prog="reev-gui", description="Reev console")
    ap.add_argument("--host", default=None)
    ap.add_argument("--port", type=int, default=None)
    ap.add_argument("--no-open", action="store_true")
    ap.add_argument("--config", default=None)
    args = ap.parse_args(argv)
    cfg = cfgmod.load_config(args.config) if args.config else cfgmod.load_config()
    return run_server(cfg, host=args.host, port=args.port, open_browser=not args.no_open)


if __name__ == "__main__":
    sys.exit(main())
