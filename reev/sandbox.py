"""Docker sandbox orchestration for Reev (plus static-only local fallback)."""
from __future__ import annotations

import json
import os
import queue
import shutil
import stat
import subprocess
import sys
import tarfile
import threading
import time
import urllib.request
import zipfile
from collections import deque
from pathlib import Path

from . import config as cfgmod

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DOCKERFILE = PROJECT_ROOT / "Dockerfile"
GHIDRA_VERSION = "12.2"
GHIDRA_URL = ("https://github.com/NationalSecurityAgency/ghidra/releases/download/"
              "Ghidra_12.2_build/ghidra_12.2_PUBLIC_20261016.zip")
ADOPTIUM_JDK_URL = "https://api.adoptium.net/v3/binary/latest/25/ga/linux/x64/jdk/hotspot/normal/eclipse"


class SandboxError(RuntimeError):
    pass


def docker_status(cfg: dict | None = None) -> dict:
    cfg = cfg or cfgmod.load_config()
    image = cfg.get("docker_image", "reev-sandbox:latest")
    st = {"cli": shutil.which("docker"), "ok": False, "state": "no_cli", "message": "",
          "version": None, "image_exists": False, "image": image, "hint": ""}
    if not st["cli"]:
        st["message"] = "docker CLI not installed"
        st["hint"] = "Install Docker (e.g. `sudo apt install docker.io` or `sudo pacman -S docker`) or run `reev sandbox setup`."
        return st
    rc, out, err = _run([st["cli"], "info", "--format", "{{.ServerVersion}}"], timeout=20)
    if rc == 0 and out.strip():
        st["ok"] = True
        st["state"] = "ok"
        st["version"] = out.strip().splitlines()[-1]
        rc2, out2, _ = _run([st["cli"], "image", "inspect", "-f", "{{.Id}}", image], timeout=20)
        st["image_exists"] = rc2 == 0 and bool(out2.strip())
        st["message"] = "docker daemon reachable (server %s)" % st["version"]
        return st
    low = (err + " " + out).lower()
    if "permission denied" in low:
        st["state"] = "permission_denied"
        st["message"] = "docker socket permission denied (user not in docker group)"
        st["hint"] = "Run: sudo usermod -aG docker $USER && newgrp docker   (or `reev sandbox setup`)"
    elif "cannot connect" in low or "is the docker daemon running" in low or "connection refused" in low:
        st["state"] = "daemon_down"
        st["message"] = "docker daemon is not running"
        st["hint"] = "Run: sudo systemctl enable --now docker   (or `reev sandbox setup`)"
    else:
        st["state"] = "error"
        st["message"] = (err or out).strip()[:300] or "docker info failed"
        st["hint"] = "Inspect `docker info` output; run `reev sandbox setup`."
    return st


def _run(cmd, timeout=60):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, errors="replace",
                           timeout=timeout, stdin=subprocess.DEVNULL)
        return p.returncode, p.stdout, p.stderr
    except FileNotFoundError:
        return 127, "", "not found: %s" % cmd[0]
    except subprocess.TimeoutExpired:
        return 124, "", "timeout after %ss" % timeout


def _stream(cmd, log, timeout: int, env: dict | None = None, kill_cb=None,
            max_line: int = 400) -> tuple[int, bool, list[str]]:
    """Run a subprocess, stream merged output lines to log, enforce timeout."""
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            stdin=subprocess.DEVNULL, text=True, errors="replace", env=env)
    q: "queue.Queue[str | None]" = queue.Queue()

    def reader():
        try:
            assert proc.stdout is not None
            for line in proc.stdout:
                q.put(line.rstrip("\n"))
        finally:
            q.put(None)

    t = threading.Thread(target=reader, daemon=True)
    t.start()
    deadline = time.monotonic() + timeout
    timed_out = False
    tail: deque[str] = deque(maxlen=60)
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            timed_out = True
            if kill_cb:
                try:
                    kill_cb()
                except Exception:
                    pass
            try:
                proc.kill()
            except Exception:
                pass
            break
        try:
            item = q.get(timeout=min(1.0, max(0.05, remaining)))
        except queue.Empty:
            if proc.poll() is not None and not t.is_alive():
                break
            continue
        if item is None:
            break
        if item.strip():
            line = item if len(item) <= max_line else item[:max_line] + " …"
            if line.startswith("[reev] "):
                line = line[7:]
            tail.append(item)
            log(line)
    try:
        rc = proc.wait(timeout=15)
    except Exception:
        proc.kill()
        rc = -9
    return rc, timed_out, list(tail)


def ensure_image(cfg: dict, log, force: bool = False) -> bool:
    st = docker_status(cfg)
    if not st["ok"]:
        raise SandboxError("%s — %s" % (st["message"], st["hint"]))
    if st["image_exists"] and not force:
        return True
    image = cfg.get("docker_image", "reev-sandbox:latest")
    if not DOCKERFILE.is_file():
        raise SandboxError("Dockerfile missing at %s" % DOCKERFILE)
    log("sandbox: building image %s from %s (first build downloads Ghidra + JDK; several minutes)" %
        (image, DOCKERFILE))
    cmd = [st["cli"], "build", "--progress=plain", "-t", image, "-f", str(DOCKERFILE), str(PROJECT_ROOT)]
    rc, timed_out, tail = _stream(cmd, log, timeout=3600)
    if rc != 0:
        raise SandboxError("docker build failed rc=%d%s: %s" %
                           (rc, " (timeout)" if timed_out else "", " | ".join(tail[-6:])[:600]))
    log("sandbox: image %s built" % image)
    return True


def build_run_command(cfg: dict, container_name: str, in_dir: Path, out_dir: Path,
                      options_rel: str = "options.json", extra_rules_dir: Path | None = None) -> list[str]:
    """Pure builder for the hardened `docker run` invocation (unit-tested)."""
    image = cfg.get("docker_image", "reev-sandbox:latest")
    docker = shutil.which("docker") or "docker"
    cmd = [
        docker, "run", "--rm", "--name", container_name,
        "--network", "none",
        "--read-only",
        "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges:true",
        "--pids-limit", str(cfg.get("docker_pids", 512)),
        "--memory", str(cfg.get("docker_memory", "4g")),
        "--memory-swap", str(cfg.get("docker_memory", "4g")),
        "--cpus", str(cfg.get("docker_cpus", "4")),
        "--shm-size", str(cfg.get("docker_shm", "512m")),
        "--ulimit", "nofile=2048:2048",
        "--tmpfs", "/tmp:rw,nosuid,nodev,size=1g",
        "--user", "1000:1000",
        "-e", "HOME=/tmp",
        "-e", "TMPDIR=/tmp",
        "-e", "PYTHONDONTWRITEBYTECODE=1",
        "-e", "REEV_SANDBOX=1",
        "-v", "%s:/in:ro" % str(in_dir),
        "-v", "%s:/out:rw" % str(out_dir),
    ]
    if extra_rules_dir and Path(extra_rules_dir).is_dir():
        cmd += ["-v", "%s:/rules:ro" % str(extra_rules_dir)]
    cmd += [image, "--input", "/in/sample", "--out", "/out", "--options", "/in/" + options_rel]
    return cmd


def run_docker(cfg: dict, container_name: str, in_dir: Path, out_dir: Path, options_path: Path,
               log, timeout: int, extra_rules_dir: Path | None = None) -> dict:
    ensure_image(cfg, log)
    docker = shutil.which("docker") or "docker"
    cmd = build_run_command(cfg, container_name, in_dir, out_dir,
                            options_rel=options_path.name, extra_rules_dir=extra_rules_dir)
    log("sandbox: starting container %s (network=none, read-only rootfs, cap-drop ALL)" % container_name)

    def kill():
        subprocess.run([docker, "kill", container_name], capture_output=True, timeout=30)

    rc, timed_out, tail = _stream(cmd, log, timeout=timeout, kill_cb=kill)
    if timed_out:
        raise SandboxError("sandbox analysis timed out after %ds (container killed)" % timeout)
    if rc != 0:
        raise SandboxError("sandbox container exited rc=%d: %s" % (rc, " | ".join(tail[-5:])[:500]))
    if not (out_dir / "results.json").is_file():
        raise SandboxError("sandbox finished without results.json: %s" % " | ".join(tail[-5:])[:500])
    return {"rc": rc, "timed_out": False}


def run_local(sample_path: Path, out_dir: Path, options_path: Path, cfg: dict, log,
              timeout: int) -> dict:
    """Static-only local run of the same runner (no Docker; sample never executed)."""
    env = os.environ.copy()
    env["PYTHONPATH"] = str(PROJECT_ROOT) + os.pathsep + env.get("PYTHONPATH", "")
    env["REEV_LOCAL"] = "1"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    cmd = [sys.executable, "-m", "reev.runner.runner", "--input", str(sample_path),
           "--out", str(out_dir), "--options", str(options_path)]
    log("sandbox: Docker unavailable — running static-only local runner (sample is NOT executed)")
    rc, timed_out, tail = _stream(cmd, log, timeout=timeout, env=env)
    if timed_out:
        raise SandboxError("local static analysis timed out after %ds" % timeout)
    if rc != 0:
        raise SandboxError("local runner exited rc=%d: %s" % (rc, " | ".join(tail[-5:])[:500]))
    if not (out_dir / "results.json").is_file():
        raise SandboxError("local runner finished without results.json")
    return {"rc": rc, "timed_out": False}


def setup_docker(cfg: dict, log) -> dict:
    """Attempt non-interactive Docker setup; returns actions + message."""
    res = {"ok": False, "actions": [], "message": ""}
    st = docker_status(cfg)
    if st["ok"]:
        res["ok"] = True
        res["message"] = st["message"]
        return res
    sudo_ok = False
    if shutil.which("sudo"):
        rc, _, _ = _run(["sudo", "-n", "true"], timeout=10)
        sudo_ok = rc == 0
    if not sudo_ok:
        res["message"] = ("Docker needs setup but passwordless sudo is unavailable. Run manually:\n  " +
                          st.get("hint", ""))
        return res
    if st["state"] == "no_cli":
        pkg_cmds = []
        if shutil.which("pacman"):
            pkg_cmds.append(["sudo", "pacman", "-S", "--noconfirm", "docker"])
        elif shutil.which("apt-get"):
            pkg_cmds.append(["sudo", "apt-get", "update"])
            pkg_cmds.append(["sudo", "apt-get", "install", "-y", "docker.io"])
        elif shutil.which("dnf"):
            pkg_cmds.append(["sudo", "dnf", "install", "-y", "docker"])
        for c in pkg_cmds:
            rc, out, err = _run(c, timeout=900)
            res["actions"].append({"cmd": " ".join(c), "rc": rc})
            if rc != 0:
                res["message"] = "package install failed: %s" % (err or out).strip()[:300]
                return res
    if shutil.which("systemctl"):
        _run(["sudo", "systemctl", "enable", "--now", "docker"], timeout=120)
        res["actions"].append({"cmd": "systemctl enable --now docker", "rc": 0})
    rc, _, _ = _run(["sudo", "usermod", "-aG", "docker", os.environ.get("USER", "root")], timeout=30)
    res["actions"].append({"cmd": "usermod -aG docker $USER", "rc": rc})
    st2 = docker_status(cfg)
    res["ok"] = bool(st2["ok"])
    if st2["ok"]:
        res["message"] = "Docker is ready."
    elif st2["state"] == "permission_denied":
        res["message"] = ("Docker installed and user added to the docker group. Log out/in (or run "
                          "`newgrp docker`) and rerun; until then Reev uses static-only local mode.")
    else:
        res["message"] = st2["message"] + ". " + st2.get("hint", "")
    log("sandbox setup: " + res["message"])
    return res


def cleanup_containers(log) -> int:
    docker = shutil.which("docker")
    if not docker:
        return 0
    rc, out, _ = _run([docker, "ps", "-aq", "--filter", "name=reev-"], timeout=30)
    if rc != 0:
        return 0
    ids = [x for x in out.split() if x]
    for cid in ids:
        _run([docker, "rm", "-f", cid], timeout=60)
    if ids:
        log("sandbox: removed %d orphan container(s)" % len(ids))
    return len(ids)



def ghidra_status(cfg: dict) -> dict:
    from .runner import decompile as rdec
    opts = {"tools_dir": str(cfgmod.ghidra_tools_dir(cfg))}
    g = rdec.find_ghidra(opts)
    j = rdec.find_java_home(opts)
    return {"ghidra": g, "java_home": j, "available": bool(g)}


def _download(url: str, dest: Path, log, label: str) -> None:
    req = urllib.request.Request(url, headers={"User-Agent": "reev/1.0"})
    with urllib.request.urlopen(req, timeout=60) as resp:
        total = int(resp.headers.get("Content-Length") or 0)
        got = 0
        last = 0.0
        with open(dest, "wb") as fh:
            while True:
                chunk = resp.read(1 << 20)
                if not chunk:
                    break
                fh.write(chunk)
                got += len(chunk)
                now = time.monotonic()
                if now - last > 4:
                    last = now
                    log("download %s: %d MB%s" % (label, got >> 20,
                                                  (" / %d MB" % (total >> 20)) if total else ""))
    log("download %s complete: %d MB" % (label, dest.stat().st_size >> 20))


def setup_ghidra(cfg: dict, log) -> dict:
    """Download Ghidra 12.2 + Temurin JDK 25 into ~/.local/share/reev/tools for local decompilation."""
    tools = cfgmod.ghidra_tools_dir(cfg)
    tools.mkdir(parents=True, exist_ok=True)
    st = ghidra_status(cfg)
    if st["available"] and not cfg.get("_force"):
        restored = _mark_executables(Path(st["ghidra"]))
        if restored:
            log("tools: restored execute bits on %d Ghidra file(s) (zip extraction strips them)" % restored)
        return {"ok": True, "ghidra": st["ghidra"], "java_home": st["java_home"],
                "message": "Ghidra already installed at %s" % st["ghidra"]}
    result = {"ok": False, "ghidra": None, "java_home": None, "message": ""}
    try:
        jdk_home = st["java_home"]
        if not jdk_home:
            log("tools: downloading Temurin JDK 25 (Adoptium)…")
            jdk_archive = tools / "jdk25.tar.gz"
            _download(ADOPTIUM_JDK_URL, jdk_archive, log, "jdk25")
            jdk_dir = tools / "jdk-25"
            if jdk_dir.exists():
                shutil.rmtree(jdk_dir)
            jdk_dir.mkdir(parents=True)
            with tarfile.open(jdk_archive, "r:*") as tf:
                _safe_extract_tar(tf, jdk_dir)
            jdk_archive.unlink(missing_ok=True)
            entries = [p for p in jdk_dir.iterdir() if p.is_dir()]
            if len(entries) == 1 and (entries[0] / "bin" / "java").is_file():
                tmp = tools / "jdk25_tmpmove"
                if tmp.exists():
                    shutil.rmtree(tmp)
                entries[0].rename(tmp)
                jdk_dir.rmdir()
                tmp.rename(jdk_dir)
            jdk_home = str(jdk_dir)
            log("tools: JDK extracted to %s" % jdk_home)
        ghidra_dir = st["ghidra"]
        if not ghidra_dir:
            log("tools: downloading Ghidra %s (about 570 MB)…" % GHIDRA_VERSION)
            archive = tools / "ghidra.zip"
            _download(GHIDRA_URL, archive, log, "ghidra")
            extract_dir = tools / "ghidra_extract"
            if extract_dir.exists():
                shutil.rmtree(extract_dir)
            extract_dir.mkdir(parents=True)
            with zipfile.ZipFile(archive) as zf:
                _safe_extract_zip(zf, extract_dir)
            archive.unlink(missing_ok=True)
            candidates = [p for p in extract_dir.iterdir() if p.is_dir() and (p / "support" / "analyzeHeadless").is_file()]
            if not candidates:
                raise SandboxError("Ghidra archive did not contain support/analyzeHeadless")
            final = tools / ("ghidra_%s" % GHIDRA_VERSION)
            if final.exists():
                shutil.rmtree(final)
            candidates[0].rename(final)
            shutil.rmtree(extract_dir, ignore_errors=True)
            ghidra_dir = str(final)
            restored = _mark_executables(final)
            log("tools: Ghidra extracted to %s (%d executable(s) marked)" % (ghidra_dir, restored))
        result.update({"ok": True, "ghidra": ghidra_dir, "java_home": jdk_home,
                       "message": "Ghidra ready at %s (JAVA_HOME=%s)" % (ghidra_dir, jdk_home)})
    except Exception as exc:
        result["message"] = "Ghidra setup failed: %s" % exc
        log("tools: " + result["message"])
    return result


def _mark_executables(root: Path) -> int:
    """Restore +x bits that zip extraction strips: ELF binaries and #! scripts only."""
    count = 0
    for dirpath, _dirnames, filenames in os.walk(root):
        for fn in filenames:
            p = Path(dirpath) / fn
            try:
                with open(p, "rb") as fh:
                    head = fh.read(4)
                if head.startswith(b"\x7fELF") or head.startswith(b"#!"):
                    st = p.stat()
                    if not (st.st_mode & 0o111):
                        os.chmod(p, stat.S_IMODE(st.st_mode) | 0o755)
                        count += 1
            except OSError:
                continue
    return count


def _safe_extract_tar(tf: tarfile.TarFile, dest: Path) -> None:
    for m in tf.getmembers():
        if m.name.startswith("/") or ".." in Path(m.name).parts:
            continue
        if m.issym() or m.islnk():
            continue
        tf.extract(m, dest)


def _safe_extract_zip(zf: zipfile.ZipFile, dest: Path) -> None:
    for info in zf.infolist():
        if info.is_dir():
            continue
        raw = info.filename.replace("\\", "/")
        if raw.startswith("/") or ".." in Path(raw).parts:
            continue
        target = dest / raw
        target.parent.mkdir(parents=True, exist_ok=True)
        with zf.open(info) as src, open(target, "wb") as dst:
            shutil.copyfileobj(src, dst)
