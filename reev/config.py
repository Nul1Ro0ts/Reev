"""Configuration for Reev (JSON at ~/.config/reev/config.json)."""
from __future__ import annotations

import copy
import json
import os
from pathlib import Path

DEFAULTS = {
    "reports_dir": "~/reports",
    "source_dir": "~/source_codes",
    "state_dir": "~/.local/share/reev",
    "config_path": "~/.config/reev/config.json",
    "mode": "auto",
    "deep": True,
    "decompile": True,
    "timeout_seconds": 900,
    "docker_image": "reev-sandbox:latest",
    "docker_memory": "4g",
    "docker_cpus": "4",
    "docker_pids": 512,
    "docker_shm": "512m",
    "gui_host": "127.0.0.1",
    "gui_port": 7331,
    "yara_rules_dir": "~/.config/reev/yara",
    "local_ghidra_dir": "~/.local/share/reev/tools",
}


def _expand(value: str) -> str:
    return os.path.expanduser(os.path.expandvars(str(value)))


def load_config(path: str | os.PathLike | None = None) -> dict:
    cfg = copy.deepcopy(DEFAULTS)
    cfg_path = Path(_expand(path or DEFAULTS["config_path"]))
    if cfg_path.is_file():
        try:
            data = json.loads(cfg_path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                for k, v in data.items():
                    if k in cfg:
                        cfg[k] = v
        except (OSError, ValueError):
            pass
    return cfg


def save_config(cfg: dict, path: str | os.PathLike | None = None) -> Path:
    cfg_path = Path(_expand(path or cfg.get("config_path") or DEFAULTS["config_path"]))
    cfg_path.parent.mkdir(parents=True, exist_ok=True)
    tmp = cfg_path.with_suffix(cfg_path.suffix + ".tmp")
    tmp.write_text(json.dumps(cfg, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(tmp, cfg_path)
    return cfg_path


def path_of(cfg: dict, key: str) -> Path:
    return Path(_expand(cfg.get(key, DEFAULTS[key])))


def reports_dir(cfg: dict) -> Path:
    p = path_of(cfg, "reports_dir")
    p.mkdir(parents=True, exist_ok=True)
    return p


def source_dir(cfg: dict) -> Path:
    p = path_of(cfg, "source_dir")
    p.mkdir(parents=True, exist_ok=True)
    return p


def state_dir(cfg: dict) -> Path:
    p = path_of(cfg, "state_dir")
    p.mkdir(parents=True, exist_ok=True)
    return p


def jobs_dir(cfg: dict) -> Path:
    p = state_dir(cfg) / "jobs"
    p.mkdir(parents=True, exist_ok=True)
    return p


def uploads_dir(cfg: dict) -> Path:
    p = state_dir(cfg) / "uploads"
    p.mkdir(parents=True, exist_ok=True)
    return p


def index_path(cfg: dict) -> Path:
    return state_dir(cfg) / "index.json"


def ghidra_tools_dir(cfg: dict) -> Path:
    return Path(_expand(cfg.get("local_ghidra_dir") or DEFAULTS["local_ghidra_dir"]))
