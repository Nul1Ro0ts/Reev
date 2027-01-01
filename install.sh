#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PREFIX="${PREFIX:-$HOME/.local/bin}"
DO_AGENTS=1
DO_DOCKER=0
DO_GHIDRA=0
DRY_RUN=0

usage() {
    cat <<'EOF'
Reev installer

  --prefix DIR     install the `reev` launcher symlink into DIR (default: ~/.local/bin)
  --no-agents      skip auto-detecting coding agents (MCP server + skill install)
  --docker         run `reev sandbox setup` (install/start Docker if needed, build image)
  --ghidra         download JDK 25 + Ghidra 12.2 into ~/.local/share/reev/tools
  --dry-run        show what the agent installer would change; write no agent files
  -h, --help       this text

What it always does:
  1. verifies Python >= 3.8
  2. symlinks <prefix>/reev -> <repo>/bin/reev
  3. runs `reev install` (OpenCode, Claude Code, Codex, Gemini CLI, .agents, VS Code OSS)
  4. prints `reev doctor` status
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        --prefix)   PREFIX="${2:?--prefix needs a directory}"; shift 2 ;;
        --no-agents) DO_AGENTS=0; shift ;;
        --docker)   DO_DOCKER=1; shift ;;
        --ghidra)   DO_GHIDRA=1; shift ;;
        --dry-run)  DRY_RUN=1; shift ;;
        -h|--help)  usage; exit 0 ;;
        *) echo "unknown option: $1" >&2; usage >&2; exit 2 ;;
    esac
done

if ! command -v python3 >/dev/null 2>&1; then
    echo "error: python3 not found on PATH" >&2
    exit 1
fi
if ! python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)'; then
    echo "error: Python 3.8+ is required (found $(python3 -V 2>&1))" >&2
    exit 1
fi

chmod +x "$ROOT/bin/reev"
mkdir -p "$PREFIX"
TARGET="$PREFIX/reev"

if [ "$DRY_RUN" = "1" ]; then
    echo "[install] dry-run: would link $TARGET -> $ROOT/bin/reev"
else
    ln -sfn "$ROOT/bin/reev" "$TARGET"
    echo "[install] linked $TARGET -> $ROOT/bin/reev"
fi

case ":$PATH:" in
    *":$PREFIX:"*) ;;
    *) echo "[install] note: $PREFIX is not on PATH; add it to use 'reev' by name:" \
              "export PATH=\"$PREFIX:\$PATH\"" ;;
esac

if [ "$DRY_RUN" = "1" ]; then
    echo "[install] dry-run: would install desktop entry + icon under ~/.local/share"
else
    APPS_DIR="$HOME/.local/share/applications"
    ICON_DIR="$HOME/.local/share/icons/hicolor/scalable/apps"
    mkdir -p "$APPS_DIR" "$ICON_DIR"
    sed "s|@REEV_BIN@|$TARGET|g" "$ROOT/packaging/reev.desktop" > "$APPS_DIR/reev.desktop"
    cp -f "$ROOT/packaging/reev.svg" "$ICON_DIR/reev.svg"
    if command -v desktop-file-validate >/dev/null 2>&1; then
        desktop-file-validate "$APPS_DIR/reev.desktop" || true
    fi
    if command -v update-desktop-database >/dev/null 2>&1; then
        update-desktop-database "$APPS_DIR" >/dev/null 2>&1 || true
    fi
    if command -v gtk-update-icon-cache >/dev/null 2>&1 && [ -d "$HOME/.local/share/icons/hicolor" ]; then
        gtk-update-icon-cache -q -t "$HOME/.local/share/icons/hicolor" >/dev/null 2>&1 || true
    fi
    echo "[install] desktop entry: $APPS_DIR/reev.desktop (launcher: Reev)"
fi

if [ "$DRY_RUN" = "0" ]; then
    "$TARGET" --version
fi

if [ "$DO_AGENTS" = "1" ]; then
    echo "[install] configuring coding agents (MCP server + skill)…"
    if [ "$DRY_RUN" = "1" ]; then
        "$ROOT/bin/reev" install --dry-run
    else
        "$ROOT/bin/reev" install
    fi
fi

if [ "$DO_DOCKER" = "1" ]; then
    echo "[install] Docker sandbox setup…"
    "$ROOT/bin/reev" sandbox setup || echo "[install] Docker setup incomplete — see output above."
fi

if [ "$DO_GHIDRA" = "1" ]; then
    echo "[install] installing local Ghidra + JDK 25 (needs ~700 MB download)…"
    "$ROOT/bin/reev" tools setup-ghidra || echo "[install] Ghidra setup incomplete — see output above."
fi

echo
echo "[install] status:"
"$ROOT/bin/reev" doctor || true
echo
cat <<EOF
Next steps:
  reev analyze <file>          deep static analysis -> ~/reports + ~/source_codes
  reev decompile <binary>      decompiled C or reconstruction map -> ~/source_codes
  reev gui                     launch the modern web console (http://127.0.0.1:7331)
  reev sandbox setup           create/build the Docker sandbox image (recommended)
  reev tools setup-ghidra      local Ghidra decompiler fallback (optional)
Docs: $ROOT/README.md
EOF
