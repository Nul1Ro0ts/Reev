# Reev

Deep reverse engineering, decompilation and malware triage — as a **CLI**, a **modern web GUI**, and an **MCP server + agent skill** for coding agents.

Reev is a passive analysis platform. It never executes the sample under analysis. Every conclusion is evidence-backed, with explicit coverage and limitations, following an REA-style evidence contract.

```
sample ──► intake/hash ──► format detect ──► strings + decode layers ──► indicators
              │                                     │
              ├─► sections / imports / YARA         ├─► capability matrix
              ├─► disassembly (objdump/capstone)    ├─► kill-switch & termination logic
              ├─► Ghidra headless analyze/decompile ├─► ransomware indicators
              ├─► archive/UPX expansion             └─► findings register + score
              └─► source/script analysis
                         │
                         ▼
        ~/reports/<slug>-<sha8>-<stamp>/   report.md · report.html · report.json · artifacts/
        ~/source_codes/<slug>-<sha8>-<stamp>/   source/ (decompiled C, scripts, extracted members)
```

## Highlights

- **Two interfaces, one engine** — `reev` CLI and a modern SPA console served locally (`reev gui`, port 7331) with drag-and-drop upload, live job logs, report viewer, agent install toggles and one-click Docker/Ghidra setup.
- **Docker-sandboxed toolchain** — analysis runs in a disposable container (`reev-sandbox:latest`) with `--network none`, read-only rootfs, all capabilities dropped, `no-new-privileges`, memory/CPU/PID limits and a non-root user. The sample is bind-mounted **read-only** at `/in/sample`.
- **Static-only** — the sample is never executed, in Docker or local mode.
- **Deep pipeline** — ELF/PE/Mach-O/APK/JAR/archive/script/binary detection, multi-layer string decoding (base64/hex/PowerShell/URL/JS obfuscation), IOC extraction, section entropy & packer detection (incl. UPX unpacking), imports, disassembly, Ghidra decompilation + program intelligence (symbols, imports, exports, function signatures, call graph, referenced strings), recursive archive expansion, source analysis, YARA scanning.
- **Behaviour reconstruction** — capability matrix (execution, persistence, C2, credential access, ransomware impact, anti-analysis, kill switch…), kill-switch / time-bomb candidates with verification hints, ransomware indicators, scored findings.
- **Evidence contract** — every finding carries concrete evidence (string + offset, import, section, constant), a confidence label, coverage per stage, and a limitations list. No dynamic claim is made from static data.
- **Agent integration** — `reev install` auto-detects OpenCode, Claude Code, Codex, Gemini CLI, generic `.agents` and VS Code OSS; merges MCP server config (with backups), installs a scoped `reev` skill, and is idempotent + reversible (`reev uninstall`).

## Requirements

- Linux, Python **3.8+** (stdlib only on the host; optional `pefile`, `capstone`, `yara-python` improve local mode).
- Docker (recommended) for sandboxed analysis; local static fallback works without it.
- Ghidra 12.2 + JDK 25 are bundled in the Docker image. For local mode you can install them with `reev tools setup-ghidra` (or point `local_ghidra_dir` at an existing Ghidra).

## Install

```bash
git clone https://github.com/Nul1Ro0ts/Reev.git
cd Reev
./install.sh                 # link CLI -> ~/.local/bin/reev, configure agents, print doctor
./install.sh --docker        # also run `reev sandbox setup` (install/start docker, build image)
./install.sh --ghidra        # also download JDK 25 + Ghidra 12.2 to ~/.local/share/reev/tools
./install.sh --dry-run       # preview agent changes, write nothing
./install.sh --no-agents     # CLI only
```

Manual install:

```bash
chmod +x bin/reev
ln -sfn "$PWD/bin/reev" ~/.local/bin/reev
reev install                 # agents (MCP + skill)
reev sandbox setup           # Docker image (optional but recommended)
```

`install.sh` options: `--prefix DIR` (default `~/.local/bin`), `--no-agents`, `--docker`, `--ghidra`, `--dry-run`, `--help`.

## Docker sandbox

`reev sandbox setup` will use sudo non-interactively (if available) to install Docker when missing, enable/start the service, add the user to the `docker` group, and build `reev-sandbox:latest` from the repo `Dockerfile` (Ubuntu 24.04 + binutils + YARA + UPX + capstone/pefile/pyelftools + Temurin JDK 25 + Ghidra 12.2).

If passwordless sudo is unavailable, Reev prints the exact commands to run manually. Once Docker works, the per-analysis command is:

```
docker run --rm --name reev-<id> \
  --network none --read-only --cap-drop ALL --security-opt no-new-privileges:true \
  --pids-limit 512 --memory 4g --memory-swap 4g --cpus 4 --user 1000:1000 \
  --tmpfs /tmp:rw,nosuid,nodev,size=512m \
  -v <job>/in:/in:ro -v <job>/out:/out:rw -v <rules>:/rules:ro -v <job>/tmp:/work:rw \
  reev-sandbox:latest --input /in/sample --out /out --options /in/options.json
```

- Analysis runs in `auto` mode by default: Docker when available, otherwise the static-only local runner. The report records the actual mode and adds a limitation entry when the sandbox was not active.
- `--mode docker` forces Docker (fails if unavailable); `--mode local` forces the local static runner.
- Custom YARA rules: drop `*.yar` into `~/.config/reev/yara/` (mounted read-only as `/rules`).
- `reev sandbox status | setup | build | cleanup` manage the sandbox; `--auto-setup` on `analyze` attempts setup automatically when Docker is missing.

### Local mode (static only)

Same runner module, no container: `objdump`/`readelf`/`strings`/`file`/`7z`/`unzip` on the host, optional `capstone`/`pefile`/`yara`. Decompilation uses Ghidra headless if found (`local_ghidra_dir`, `PATH`, or `/opt/ghidra`), otherwise a **fallback reconstruction map** is written (`decompiled_fallback.txt`: disassembly-derived function/symbol map with addresses) and `decompilation.status` is `unavailable` — never mislabelled as decompiled C.

```bash
reev tools status
reev tools setup-ghidra        # JDK 25 + Ghidra 12.2 -> ~/.local/share/reev/tools
```

## CLI

```
reev analyze <path> [--mode auto|docker|local] [--deep|--no-deep] [--decompile|--no-decompile]
                    [--timeout N] [--auto-setup|--no-auto-setup] [--json] [--open]
reev decompile <path> [--mode ...] [--timeout N] [--json]
reev reports [--limit N] [--json]
reev report [id] [--markdown] [--json] [--open]
reev sandbox status|setup|build|cleanup [--force] [--json]
reev tools status|setup-ghidra [--force] [--json]
reev gui [--host 127.0.0.1] [--port 7331] [--no-open]
reev mcp serve
reev install [--dry-run] [--home DIR] [--no-skill] [--json]
reev uninstall [--dry-run] [--home DIR] [--json]
reev doctor [--json] [--home DIR]
reev config [--set key=value ...]
reev version
```

- `analyze` accepts a file, a folder (packed to zip for analysis) or an archive.
- `--json` keeps stdout pure JSON; log lines go to stderr.
- `report --open` / `analyze --open` launch the HTML report in the browser.

Examples:

```bash
reev analyze ./suspicious.elf
reev analyze ./suspicious.elf --mode docker --json | jq '{id, score, kill_switch, ransomware, report_md}'
reev decompile ./suspicious.elf --json
reev report --markdown
reev gui
```

`reev analyze` stdout (plain):

```
Score        75/100 — Likely malicious
Kill switch  weak (4 candidate finding(s))
Ransomware   likely ransomware
Report       /home/you/reports/rat_sample-3ca70efc-.../report.html
Sources      /home/you/source_codes/rat_sample-3ca70efc-.../source/
```

## GUI

`reev gui` starts a local HTTP server (`127.0.0.1:7331`) and opens it in Chromium (`--app=` window, launched with `--disable-extensions` so Omarchy's browser extensions cannot tear the app window down) — or use any browser. If an identical Reev instance is already listening on the port, the launcher reuses it and opens the window instead of failing; if a different process owns the port it walks up to 20 ports to find a free one. `--no-open` / `REEV_NO_BROWSER=1` suppress auto-open.

Pages:

| Page | What it does |
| --- | --- |
| **Analyze** | Drag-drop or pick a sample, choose mode (auto/docker/local), deep/decompile toggles, timeout; streams live job logs and renders result cards (score, summary, capabilities, kill switch, ransomware, report link). |
| **Reports** | List of stored analyses, score chips, inline HTML report viewer (sandboxed iframe), file browser for report artifacts and recovered source. |
| **Agents** | Detected agents with MCP/skill install status; one-click **Install**, **Dry-run**, **Uninstall**. |
| **System** | Docker + Ghidra status, **Set up Docker sandbox**, **Install local Ghidra**, live setup logs; settings form (mode, timeout, paths, docker limits, GUI host/port). |

Keyboard: `1`–`4` switch pages. API: `GET /api/status`, `/api/settings`, `/api/agents`, `/api/jobs`, `/api/jobs/<id>`, `/api/reports`, `/api/reports/<id>`, `/api/reports/<id>/view`, `/api/reports/<id>/file?root=report|source&path=…`, `/api/setup/status`; `POST /api/upload` (raw body + `X-Filename`), `/api/analyze`, `/api/decompile`, `/api/install`, `/api/uninstall`, `/api/settings`, `/api/sandbox/setup`, `/api/tools/setup-ghidra`.

## Agent integration (MCP + skill)

`reev install` scans and merges:

| Agent | MCP config | Key shape | Skill |
| --- | --- | --- | --- |
| OpenCode | `~/.config/opencode/opencode.json` | `mcp.reev = {type:"local", command:[bin,"mcp","serve"], enabled:true}` | `~/.config/opencode/skills/reev/SKILL.md` |
| Claude Code | `~/.claude.json` | `mcpServers.reev = {type:"stdio", command, args, env}` | `~/.claude/skills/reev/SKILL.md` |
| Codex | `~/.codex/config.toml` | `[mcp_servers.reev] command = ... args = [...]` | `~/.codex/skills/reev/SKILL.md` |
| Gemini CLI | `~/.gemini/settings.json` | `mcpServers.reev = {type:"stdio", command, args, env}` | `~/.gemini/skills/reev/SKILL.md` (or `.gemini/config/skills/…` if that dir exists) |
| Generic agents | `~/.agents/mcp.json` | `mcpServers.reev = {type:"stdio", command, args, env}` | `~/.agents/skills/reev/SKILL.md` |
| VS Code OSS | `~/.vscode-oss/User/mcp.json` | `servers.reev = {type:"stdio", command, args}` | `~/.vscode-oss/skills/reev/SKILL.md` |

- Existing keys are preserved; a timestamped backup (`<file>.reev-backup-<stamp>`) is written before modifying any config file.
- Malformed configs are reported and left untouched; the skill is still installed.
- Second run reports `unchanged` for everything (idempotent); `uninstall` removes only Reev's entries and skill directory, leaving other MCP servers/skills intact.
- Entry command points at `~/.local/bin/reev` when executable, else the project `bin/reev`.
- The installed `SKILL.md` states the **scope rule**: use Reev tools *only* for reverse-engineering tasks (decompiling, disassembling, unpacking, malware/binary/script analysis, source recovery, IOC/kill-switch discovery) — not ordinary coding or unrelated requests.

MCP server (`reev mcp serve`, JSON-RPC 2.0 over stdio, newline or `Content-Length` framing):

| Tool | Purpose |
| --- | --- |
| `reev_analyze` | Deep analysis (`path`, optional `mode`, `deep`, `decompile`, `timeout`, `auto_setup`). Returns summary + paths. |
| `reev_decompile` | Decompile/recover source from a native binary only. |
| `reev_report` | Read a stored report (`id` optional → latest). |
| `reev_list_reports` | List stored analyses. |
| `reev_doctor` | Docker/Ghidra/YARA/paths/agents status. |
| `reev_status` | Quick runtime status. |

## What the analysis covers

Pipeline stages (each with `ok | skipped | failed | unavailable` coverage):

1. **intake** — SHA-256/MD5/SHA-1, size, magic.
2. **format** — ELF, PE (PE32/PE32+), Mach-O, APK/ZIP/JAR/archives, scripts/text (JS, PS1, Python, shell, PHP, VBS, BAT…), high-entropy `encrypted_or_unknown`, unknown binary. Sections with entropy, flags, virtual size.
3. **strings** — ASCII/UTF-16 extraction, dedupe, offsets, then second-layer decoding: base64, hex, PowerShell `-enc`/`FromBase64String`, URL-encoding, UTF-16.
4. **indicators** — URLs, domains, IPs, emails, wallets (BTC/ETH/XMR), onion addresses, Windows registry keys/paths, Unix paths, command strings, Telegram tokens.
5. **imports / symbols** — via PE headers (`pefile`) or `readelf`/`nm`/objdump.
6. **disassembly** — `objdump` (host/container), capstone if available; function count and symbol map.
7. **decompilation & Ghidra program intelligence** — Ghidra headless with `DecompileAll.java` → `decompiled.c` + `functions.tsv` and `ProgramIntel.java` → `ghidra_analysis.json` (Ghidra program metadata, memory blocks, entry points, imports + libraries, exports, function signatures/callers/call graph, referenced strings, top-called ranking via Ghidra analysis APIs). Ghidra imports/exports/strings are merged back into the format and indicator model before behaviour scoring; fallback reconstruction map when Ghidra is absent.
8. **packer/unpack** — UPX signature/headers, `upx -d` unpack attempt; entropy heuristics.
9. **archives** — recursive expansion (`zip`, `7z`, `tar`, `gz`, `xz`, `bz2`), member classification, nested member heuristics.
10. **source analysis** — JS/PS1/Python/shell/PHP heuristics, AST import inspection for Python, obfuscation unfold (atob, `String.fromCharCode`, `\x` escapes, eval/Function, encoded PowerShell), deobfuscated preview.
11. **YARA** — built-in rule pack (`reev/runner/rules/builtin.yar`) + user rules from `~/.config/reev/yara/` when YARA is installed; otherwise stage marked unavailable.
12. **behaviour** — capability matrix with per-capability evidence/confidence: process execution, persistence, C2/network, credential access, cryptographic operations, defense evasion/anti-forensics, anti-debug/VM/sandbox, destructive/ransomware impact, privilege escalation, kill switch/self-termination, etc.
13. **kill switch** — date literals × time/exit APIs, anti-analysis + exit, destructive commands, mutex markers, wallet addresses; each finding has evidence and a `verify_hint`.
14. **ransomware** — ransomware-likely scoring from notes, extensions, shadow-copy deletion, wallet addresses, crypto constants, file-encryption APIs.
15. **scoring & findings** — weighted 0–100 score with verdict (`benign`, `suspicious`, `likely_malicious`, `high_confidence_malicious`), reason list, severity-tagged findings register.
16. **report** — Markdown + HTML + JSON and artifact copies.

## Outputs

```
~/reports/<slug>-<sha8>-<YYMMDD-HHMMSS>-<sha8>/
  report.md            full narrative (§1–12) with evidence, coverage, limitations
  report.html          self-contained render of report.md
  report.json          {meta, results}
  results.json         raw runner result
  record.json          index record
  artifacts/           strings.txt, indicators.json, decoded.json, sections.json, imports.json,
                       disassembly.asm, ghidra_analysis.json, in-binary/…, capabilities.json,
                       kill_switch.json, ransomware.json, findings.json, yara.json, nested/, …

~/source_codes/<slug>-<sha8>-<YYMMDD-HHMMSS>-<sha8>/
  README.md            what was recovered + provenance
  source/              decompiled.c + functions.tsv + ghidra_analysis.json (Ghidra) | decompiled_fallback.txt,
                       source.<ext> + deobfuscation preview (scripts), extracted/ (archives),
                       unpacked/ (UPX)
  decompile.json       decompile-only runs
```

Report sections: 1 Executive Summary · 2 Evidence, Coverage & Limitations · 3 Sample Identity · 4 Sections/Segments · 5 Capability Matrix · 6 Kill Switch & Termination Logic · 7 Findings Register · 8 Ransomware & Impact Indicators · 9 Indicators of Compromise · 10 YARA Matches · 11 Decompilation & Source Recovery · 12 Artifacts & Reproduction.

State lives in `~/.local/share/reev/` (`index.json`, `jobs/`, `uploads/`); config in `~/.config/reev/config.json`; local Ghidra in `~/.local/share/reev/tools/`.

## Configuration

`reev config` prints the effective config; `reev config --set KEY=VALUE` updates it (also editable in the GUI System page).

| Key | Default | Meaning |
| --- | --- | --- |
| `reports_dir` | `~/reports` | Markdown/HTML/JSON reports |
| `source_dir` | `~/source_codes` | recovered source / artifacts |
| `state_dir` | `~/.local/share/reev` | index, jobs, uploads |
| `mode` | `auto` | `auto` / `docker` / `local` |
| `deep` | `true` | deep stages (archives, unpack, source, …) |
| `decompile` | `true` | Ghidra/fallback stage |
| `timeout_seconds` | `900` | per-analysis timeout |
| `docker_image` | `reev-sandbox:latest` | sandbox image |
| `docker_memory` | `4g` | container memory (+ swap equal) |
| `docker_cpus` | `4` | container CPU quota |
| `docker_pids` | `512` | pids limit |
| `docker_shm` | `512m` | `/tmp` tmpfs size |
| `gui_host` / `gui_port` | `127.0.0.1` / `7331` | GUI bind |
| `yara_rules_dir` | `~/.config/reev/yara` | extra YARA rules |
| `local_ghidra_dir` | `~/.local/share/reev/tools` | local Ghidra/JDK install root |

## Testing

```bash
python3 -m unittest discover -s tests -v     # 37 tests, offline, ~6s
```

`tests/fixtures/` contains synthetic indicator carriers (an ELF compiled from `rat_sample.c`, an obfuscated JS, a zip bundle, an encoded payload text, a high-entropy blob, benign text). They are **never executed** by the suite; they exist to exercise detection, decoding and report generation. Fixtures are rebuilt with:

```bash
gcc -O0 -g0 -o tests/fixtures/rat_sample.elf tests/fixtures/rat_sample.c && strip tests/fixtures/rat_sample.elf
```

Coverage: runner stages (format, indicators, decode, behaviour/kill-switch/ransomware, archive, encrypted blob, full ELF pipeline), Docker command hardening + Ghidra exec-bit repair, report + engine index/retrieval/path-traversal/pruning, MCP protocol (newline + Content-Length stdio + CLI `mcp serve`), installer (detect/merge/backup/idempotent/malformed/uninstall/dry-run), GUI HTTP API (static, upload, analyze job, reports, file serving, settings validation), CLI end-to-end. Tests force an isolated `tools_dir`, so they do not depend on a local Ghidra install.

## Uninstall

```bash
reev uninstall           # remove Reev MCP entries + skills from all detected agents
rm -f ~/.local/bin/reev
# optional: rm -rf ~/.local/share/reev ~/.config/reev
```

## Verification notes

- Verified in this workspace: all **44** unit/integration tests pass (**43** offline + **1** installed-Ghidra integration test gated by `REEV_LIVE_GHIDRA=1`, which also passes); CLI `analyze` / `reports` / `report` / `decompile` flows against fixtures; GUI server, HTTP API and headless Chromium screenshots of all four pages; agent install/uninstall (6 agents, conflicts preserved, idempotent re-run); MCP server initialized over stdio both directly and through the installed `~/.local/bin/reev mcp serve` command.
- **Ghidra decompilation + program intelligence verified**: JDK 25 + Ghidra 12.2 were installed via `reev tools setup-ghidra` into `~/.local/share/reev/tools/`. `reev analyze tests/fixtures/rat_sample.elf` produced `decompilation: ok, engine: ghidra, 43/43 functions` and `~/source_codes/.../source/decompiled.c` (~12 KB of pseudo-C), `functions.tsv`, and `ghidra_analysis.json` (Ghidra 12.2: 61 functions / 43 with bodies, 18 imports, 8 exports, 38 call relationships, 66 strings; 16 imports and 4 strings newly surfaced by Ghidra and merged into behaviour scoring, lifting the fixture to score 100 with a strong kill-switch signal). The expander restores `+x` bits that zip extraction drops (72 ELF scripts/binaries incl. the native decompiler), without which Ghidra exits `rc=126`.
- Local mode was also exercised with Ghidra absent (fallback reconstruction map): the test suite isolates `tools_dir` so the fallback path stays covered; `decompilation.status = unavailable` and `decompiled_fallback.txt` are produced.
- The Docker daemon in this workspace was not accessible to the build user (`/var/run/docker.sock` permission denied, no passwordless sudo), so **image build and a containerized run were not exercised here**. The container command builder (`--network none`, `--read-only`, `--cap-drop ALL`, `no-new-privileges`, limits, non-root user, read-only sample mount) and Dockerfile contract are covered by unit tests; run `reev sandbox setup` from an account with Docker access to build and use the sandbox.
