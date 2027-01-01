"""Report generation: Markdown, self-contained HTML and JSON for Reev."""
from __future__ import annotations

import html as H
import json
import re
from pathlib import Path

from .util import atomic_write_text

SEV_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}
ICON_SEV = {"high": "HIGH", "medium": "MED", "low": "LOW", "info": "INFO"}


def _code(s) -> str:
    t = str(s).replace("\n", " ").replace("`", "'")
    if len(t) > 180:
        t = t[:177] + "…"
    return "`" + t + "`"


def _cell(s, limit: int = 140) -> str:
    t = str(s).replace("\r", " ").replace("\n", " ").replace("|", "\\|")
    if len(t) > limit:
        t = t[: limit - 1] + "…"
    return t


def _fence(text: str, lang: str = "") -> str:
    body = str(text).replace("```", "'''")
    return "```%s\n%s\n```\n" % (lang, body)


def _table(headers: list[str], rows: list[list], limit: int | None = None) -> str:
    if not rows:
        return "_None._\n"
    out = ["| " + " | ".join(_cell(h, 60) for h in headers) + " |",
           "|" + "|".join(["---"] * len(headers)) + "|"]
    use = rows if limit is None else rows[:limit]
    for r in use:
        out.append("| " + " | ".join(_cell(c) for c in r) + " |")
    if limit is not None and len(rows) > limit:
        out.append("")
        out.append("_…and %d more row(s)._ " % (len(rows) - limit))
    return "\n".join(out) + "\n"


def _inline_ev(ev: dict) -> str:
    kind = ev.get("kind", "?")
    if kind == "import":
        lib = ev.get("library")
        return "import: `%s`%s" % (ev.get("value"), (" (%s)" % lib) if lib else "")
    if kind == "string":
        ctx = ev.get("context") or ev.get("value") or ""
        return "string: `%s`" % str(ctx)[:150].replace("`", "'")
    return "%s: `%s`" % (kind, str(ev.get("value", ""))[:160].replace("`", "'"))


def _ev_list(evs: list[dict], limit: int = 8) -> str:
    evs = evs or []
    if not evs:
        return "_no evidence entries_"
    lines = []
    for ev in evs[:limit]:
        off = ev.get("offset")
        suffix = " (offset 0x%x)" % off if isinstance(off, int) else ""
        lines.append("- %s%s" % (_inline_ev(ev), suffix))
    if len(evs) > limit:
        lines.append("- _…and %d more evidence item(s) in report.json_" % (len(evs) - limit))
    return "\n".join(lines)


def render_markdown(meta: dict, r: dict, source_dir: Path) -> str:
    L: list[str] = []
    sample = r.get("sample", {})
    score = r.get("score", {})
    hashes = sample.get("hashes", {})
    fmt = r.get("format", {})
    name = meta.get("name") or sample.get("name") or "sample"

    L.append("# Reev — Analysis Report")
    L.append("")
    L.append("**Sample:** %s  " % _code(name))
    L.append("**Analysis ID:** %s · **Generated:** %s · **Engine:** Reev %s · **Execution mode:** %s  " %
             (_code(meta.get("id", "")), meta.get("timestamp", ""), r.get("reev_version", meta.get("version", "1.0.0")),
              meta.get("mode_label", meta.get("mode", "?"))))
    L.append("**Sandbox:** %s  " % meta.get("sandbox_label", "Docker sandbox (reev-sandbox)" if meta.get("mode") == "docker" else "local static-only"))
    L.append("**Report files:** `%s` (this file) · `report.html` · `report.json`  " % (Path(meta.get("report_dir", "")) / "report.md").as_posix())
    L.append("**Recovered source:** %s" % _code(str(source_dir)))
    L.append("")
    L.append("> **Verdict: %s** — risk score **%s/100** (heuristic, static). %s" %
             (score.get("label", "?"), score.get("value", 0),
              "No dynamic execution was performed."))
    L.append("")

    ind_counts = r.get("indicator_counts", {})
    findings = r.get("findings", [])
    L.append("## 1. Executive Summary")
    L.append("")
    summary = (
        "Reev performed a passive analysis of **%s** (SHA-256 `%s`, %s bytes), identified as **%s**%s. "
        "The pipeline extracted %d unique strings, decoded %d secondary layers, recovered %d indicators and "
        "%d capability/behaviour findings. The heuristic risk score is **%d/100 — %s**." %
        (name, hashes.get("sha256", "?"), f"{sample.get('size', 0):,}",
         sample.get("format_label", fmt.get("label", "unknown")),
         (" (%s %s)" % (fmt.get("arch"), fmt.get("bits"))) if fmt.get("arch") else "",
         r.get("strings", {}).get("total_unique", 0), len(r.get("decoded", [])),
         sum(ind_counts.values()), len(findings), score.get("value", 0), score.get("label", "?"))
    )
    L.append(summary)
    L.append("")
    top = sorted(findings, key=lambda f: (SEV_ORDER.get(f.get("severity", "low"), 3), -len(f.get("evidence", []))))[:6]
    if top:
        L.append("**Top findings**")
        L.append("")
        for f in top:
            L.append("- **%s [%s] %s** (%s confidence) — %s" %
                     (f.get("id"), f.get("severity", "?").upper(), f.get("title"),
                      f.get("confidence", "?"), _cell(f.get("summary", ""), 220)))
    else:
        L.append("_No behavioural findings were triggered._")
    L.append("")
    pk = r.get("packing", {})
    dec = r.get("decompilation", {})
    notes = []
    if pk.get("packed"):
        notes.append("packed/obfuscated: %s (%s)" % (pk.get("packer") or "high entropy", pk.get("confidence")))
    if pk.get("upx_unpack", {}).get("ok"):
        notes.append("UPX layer unpacked successfully; deep analysis continued on the unpacked image")
    if dec.get("status") == "ok":
        notes.append("decompiled %d/%d functions via %s" % (dec.get("functions_decompiled", 0),
                                                           dec.get("functions_total", 0), dec.get("engine", "Ghidra")))
    elif dec.get("status") in ("unavailable", "failed"):
        notes.append("no decompiled C available (%s)" % dec.get("status"))
    prog_summary = (dec.get("program") or {}).get("summary") if isinstance(dec.get("program"), dict) else None
    if prog_summary:
        notes.append("Ghidra program analysis: %d functions, %d imports, %d call relationships, %d strings" %
                     (prog_summary.get("functions", 0), prog_summary.get("imports", 0),
                      prog_summary.get("call_relationships", 0), prog_summary.get("strings_reported", 0)))
    if notes:
        L.append("**Depth notes:** " + "; ".join(notes) + ".")
        L.append("")
    ksw = r.get("kill_switch", {})
    rw = r.get("ransomware", {})
    L.append("**Kill switch:** %s · **Ransomware heuristics:** %s · **Packed:** %s · **YARA matches:** %d" %
             (ksw.get("verdict", "none"), rw.get("verdict", "none"),
              "yes" if pk.get("packed") else "no", len(r.get("yara", {}).get("matches", []))))
    L.append("")

    L.append("## 2. Evidence, Coverage & Limitations")
    L.append("")
    L.append("Every conclusion below is tied to artifact evidence. Coverage records what actually ran; "
             "limitations record what could not be established. Unknowns are not silently upgraded to facts.")
    L.append("")
    cov_rows = [[c.get("stage", ""), c.get("status", ""), c.get("detail", "")] for c in r.get("coverage", [])]
    L.append(_table(["Stage", "Status", "Detail"], cov_rows))
    lims = r.get("limitations", [])
    if lims:
        L.append("**Limitations & unknowns**")
        L.append("")
        for item in lims:
            L.append("- " + _cell(item, 400))
        L.append("")
    warns = r.get("warnings", [])
    if warns:
        L.append("**Warnings**")
        L.append("")
        for item in warns:
            L.append("- " + _cell(item, 400))
        L.append("")

    L.append("## 3. Sample Identity")
    L.append("")
    ident = [
        ("File name", sample.get("name", "")),
        ("Size", "%s bytes (%s)" % (f"{sample.get('size', 0):,}", meta.get("size_human", ""))),
        ("MD5", hashes.get("md5", "")),
        ("SHA-1", hashes.get("sha1", "")),
        ("SHA-256", hashes.get("sha256", "")),
        ("Detected format", "%s — %s" % (sample.get("format"), sample.get("format_label", ""))),
        ("file(1) description", sample.get("file_description") or "—"),
        ("Architecture", "%s / %s-bit / %s-endian" % (fmt.get("arch") or "?", fmt.get("bits") or "?", fmt.get("endian") or "?")),
        ("Entry point", fmt.get("entry") or fmt.get("entry_rva") or "—"),
        ("Overall entropy", "%.3f bits/byte" % float(sample.get("entropy") or 0)),
        ("Packer detected", str(pk.get("packer") or ("high-entropy/generic" if pk.get("packed") else "none"))),
        ("Imphash (PE)", fmt.get("imphash") or "—"),
        ("Libraries / imports / exports", "%d / %d / %d" % (len(fmt.get("libraries", []) or []),
                                                            len(fmt.get("imports", []) or []),
                                                            len(fmt.get("exports", []) or []))),
        ("Interpreter (ELF)", fmt.get("interpreter") or "—"),
        ("Text kind", sample.get("text_kind") or "—"),
    ]
    L.append(_table(["Property", "Value"], [[a, b] for a, b in ident]))
    if pk.get("reasons"):
        L.append("**Packing / obfuscation evidence**")
        L.append("")
        for reason in pk["reasons"][:10]:
            L.append("- " + _cell(reason, 300))
        L.append("")
    if pk.get("upx_unpack"):
        up = pk["upx_unpack"]
        L.append("**UPX unpack attempt:** attempted=%s ok=%s%s%s" % (
            up.get("attempted"), up.get("ok"),
            (" path=`%s`" % up.get("path")) if up.get("path") else "",
            (" note=%s" % _cell(up.get("note"), 200)) if up.get("note") else ""))
        L.append("")

    sections = fmt.get("sections", []) or []
    if sections:
        L.append("## 4. Sections / Segments")
        L.append("")
        rows = []
        for s in sections[:80]:
            rows.append([s.get("index", ""), s.get("name", ""), s.get("type", ""), s.get("addr", ""),
                         ("0x%x" % s["offset"]) if isinstance(s.get("offset"), int) else s.get("offset", ""),
                         s.get("size", ""), "%.2f" % float(s.get("entropy") or 0),
                         ("X" if s.get("executable") else "-") + ("W" if s.get("writable") else "-"),
                         s.get("flags", "")])
        L.append(_table(["#", "Name", "Type", "Address", "Offset", "Size", "Entropy", "Perm", "Flags"], rows, limit=80))
        if len(sections) > 80:
            L.append("_…and %d further section(s) in `artifacts/sections.json`._" % (len(sections) - 80))
            L.append("")

    L.append("## 5. Capability Matrix")
    L.append("")
    caps = r.get("capabilities", [])
    rows = []
    for c in caps:
        api_ex = ", ".join(h.get("symbol", "") for h in (c.get("api_hits") or [])[:4])
        str_ex = "; ".join(str(h.get("value", ""))[:40] for h in (c.get("string_hits") or [])[:3])
        ev = api_ex or str_ex or "—"
        rows.append([c.get("name", ""), "YES" if c.get("present") else "no",
                     c.get("confidence", "none"), len(c.get("api_hits", [])), len(c.get("string_hits", [])),
                     ev])
    L.append(_table(["Capability", "Present", "Confidence", "API hits", "String hits", "Example evidence"], rows))
    L.append("")

    L.append("## 6. Kill Switch & Termination Logic")
    L.append("")
    ks = r.get("kill_switch", {})
    L.append("**Verdict:** **%s** — %d candidate finding(s). %s" %
             (ks.get("verdict", "none"), len(ks.get("findings", [])), ks.get("caveat", "")))
    L.append("")
    for f in ks.get("findings", []):
        L.append("### %s — %s (%s confidence)" % (f.get("title", ""), "candidate", f.get("confidence", "?")))
        L.append("")
        L.append(f.get("detail", ""))
        L.append("")
        L.append("**Evidence**")
        L.append("")
        L.append(_ev_list(f.get("evidence", [])))
        L.append("")
        L.append("**Static verification / patch hint:** %s" % f.get("verify_hint", ""))
        L.append("")
    raw = ks.get("raw_signals", {})
    if any(raw.values()):
        L.append("**Raw switch signals**")
        L.append("")
        L.append("- Date literals: %s" % (", ".join(_code(x) for x in raw.get("date_literals", [])[:10]) or "—"))
        L.append("- Kill/expiry terms: %s" % (", ".join(_code(x) for x in raw.get("kill_words", [])[:10]) or "—"))
        L.append("- Time APIs: %s" % (", ".join(_code(x) for x in raw.get("time_apis", [])[:12]) or "—"))
        L.append("- Exit/terminate APIs: %s" % (", ".join(_code(x) for x in raw.get("exit_apis", [])[:12]) or "—"))
        L.append("- Anti-analysis APIs: %s" % (", ".join(_code(x) for x in raw.get("anti_analysis_apis", [])[:12]) or "—"))
        L.append("- Mutex-like strings: %s" % (", ".join(_code(x) for x in raw.get("mutex_strings", [])[:8]) or "—"))
        L.append("- Destructive commands: %s" % (", ".join(_code(x) for x in raw.get("destructive_commands", [])[:8]) or "—"))
        L.append("")
    if not ks.get("findings"):
        L.append("_No kill-switch indicators were found by the static heuristics. Absence of evidence is not "
                 "proof of absence; inspect the decompiled code for indirect branches._")
        L.append("")

    L.append("## 7. Findings Register")
    L.append("")
    L.append(_table(["ID", "Severity", "Finding", "Confidence", "Summary"],
                    [[f.get("id", ""), f.get("severity", "").upper(), f.get("title", ""),
                      f.get("confidence", ""), f.get("summary", "")] for f in findings], limit=70))
    L.append("")

    rw = r.get("ransomware", {})
    L.append("## 8. Ransomware & Impact Indicators")
    L.append("")
    L.append("**Verdict:** **%s** (heuristic score %s/100). %s" %
             (rw.get("verdict", "none"), rw.get("score", 0), rw.get("note", "")))
    L.append("")
    sig_rows = [[s.get("signal"), s.get("weight"), "; ".join(str(e.get("value") or e.get("context") or "")[:80]
                                                               for e in s.get("evidence", [])[:3])]
                for s in rw.get("signals", [])]
    if sig_rows:
        L.append(_table(["Signal", "Weight", "Evidence"], sig_rows))
    else:
        L.append("_No ransomware-specific signals fired._")
        L.append("")

    L.append("## 9. Indicators of Compromise")
    L.append("")
    indicators = r.get("indicators", {})
    labels = [
        ("urls", "URLs"), ("domains", "Domains"), ("ips", "IPv4 addresses"), ("emails", "Email addresses"),
        ("wallets", "Cryptocurrency wallets"), ("onion", "Onion services"), ("registry", "Registry keys"),
        ("win_paths", "Windows paths"), ("unix_paths", "Unix paths"), ("commands", "Commands"),
        ("telegram_tokens", "Telegram bot tokens"), ("discord_webhooks", "Discord webhooks"),
    ]
    any_ind = False
    for key, label in labels:
        items = indicators.get(key, [])
        if not items:
            continue
        any_ind = True
        L.append("### %s (%d)" % (label, len(items)))
        L.append("")
        rows = []
        for it in items[:50]:
            tags = ""
            if it.get("benign"):
                tags = "reference/benign"
            if it.get("chain"):
                tags = it["chain"]
            rows.append([it.get("value", ""), it.get("where", ""), it.get("count", 1), tags])
        L.append(_table(["Value", "First seen", "Count", "Tag"], rows, limit=50))
    if not any_ind:
        L.append("_No indicators extracted._")
        L.append("")
    decoded = r.get("decoded", [])
    if decoded:
        L.append("### Decoded layers (%d)" % len(decoded))
        L.append("")
        rows = [[d.get("encoding", ""), d.get("source", ""), d.get("text", "")] for d in decoded[:60]]
        L.append(_table(["Encoding", "Source token", "Decoded text"], rows, limit=60))
        L.append("")

    L.append("## 10. YARA Matches")
    L.append("")
    y = r.get("yara", {})
    if y.get("available"):
        matches = y.get("matches", [])
        L.append("Engine: **%s** · rules loaded from %d file(s) · **%d match(es)**" %
                 (y.get("engine"), len(y.get("rule_files", [])), len(matches)))
        L.append("")
        if matches:
            rows = [[m.get("rule"), m.get("severity"), m.get("description"),
                     "; ".join(str(s)[:60] for s in (m.get("strings_matched") or [])[:3])] for m in matches]
            L.append(_table(["Rule", "Severity", "Description", "Matched strings"], rows))
        else:
            L.append("_No YARA rules matched._")
            L.append("")
    else:
        L.append("_YARA was not available: %s_" % y.get("note", "unavailable"))
        L.append("")

    L.append("## 11. Decompilation & Source Recovery")
    L.append("")
    dec = r.get("decompilation", {})
    dec_src = str(source_dir / "source" / dec["source_path"]) if dec.get("source_path") else "—"
    L.append("**Status:** %s · **Engine:** %s · **Functions decompiled:** %s/%s · **Source path:** %s" %
             (dec.get("status"), dec.get("engine") or dec.get("engine_version") or "—",
              dec.get("functions_decompiled", 0), dec.get("functions_total", 0),
              _code(dec_src)))
    L.append("")
    for note in dec.get("notes", []):
        L.append("- " + _cell(note, 400))
    if dec.get("notes"):
        L.append("")
    prog = dec.get("program") if isinstance(dec.get("program"), dict) else None
    if prog:
        pinfo = prog.get("program") or {}
        gs = prog.get("summary") or {}
        gv = prog.get("ghidra_version") or dec.get("engine_version") or "Ghidra"
        eps = pinfo.get("entry_points") or []
        L.append("**Ghidra program analysis** — %s · language %s · compiler %s · image base %s · %d memory block(s)" %
                 (gv, _code(str(pinfo.get("language_id") or "—")),
                  _code(str(pinfo.get("compiler") or pinfo.get("compiler_spec") or "—")),
                  _code(str(pinfo.get("image_base") or "—")), gs.get("memory_blocks", 0)))
        L.append("")
        L.append("- Entry points: %s" % (", ".join(_code(str(x)) for x in eps[:12]) or "—"))
        L.append("- Functions: **%d** total (%d with bodies, %d thunks, %d external) · call relationships: **%d**" %
                 (gs.get("functions", 0), gs.get("functions_with_body", 0), gs.get("thunks", 0),
                  gs.get("external_functions", 0), gs.get("call_relationships", 0)))
        L.append("- Imports: **%d** (%d librar%s) · exports: **%d** · defined strings: **%d** (%d referenced) · "
                 "instructions: **%s** · defined data: **%s**" %
                 (gs.get("imports", 0), gs.get("import_libraries", 0),
                  "y" if gs.get("import_libraries", 0) == 1 else "ies",
                  gs.get("exports", 0), gs.get("strings_reported", 0), gs.get("strings_referenced", 0),
                  gs.get("instructions", "—"), gs.get("defined_data", "—")))
        L.append("- Program intelligence: %s" %
                 _code(str(source_dir / "source" / dec.get("program_path", "ghidra_analysis.json"))))
        L.append("")
        top_called = prog.get("top_called") or []
        if top_called:
            L.append("**Most-called functions (Ghidra call graph)**")
            L.append("")
            rows = [[c.get("name", ""), c.get("count", 0), "yes" if c.get("external") else ""]
                    for c in top_called[:15]]
            L.append(_table(["Function", "Callers", "Imported"], rows, limit=15))
            L.append("")
    top = dec.get("top_functions", [])
    if top:
        L.append("**Functions ranked by interesting logic** (URL/network/crypto/file/persistence/anti-analysis/"
                 "termination/time patterns in decompiled bodies)")
        L.append("")
        if any(f.get("call_count") is not None for f in top):
            rows = [[f.get("addr", ""), f.get("name", ""), f.get("size") or "—",
                     f.get("call_count", "—"), ", ".join(f.get("reasons", []))] for f in top[:24]]
            L.append(_table(["Entry", "Function", "Size", "Calls", "Signals found"], rows, limit=24))
        else:
            rows = [[f.get("addr", ""), f.get("name", ""), f.get("size") or "—",
                     ", ".join(f.get("reasons", []))] for f in top[:24]]
            L.append(_table(["Entry", "Function", "Size", "Signals found"], rows, limit=24))
        L.append("Full decompiled C: %s" % _code(str(source_dir / "source" / "decompiled.c")))
        L.append("")
    dis = r.get("disassembly", {})
    if dis.get("available"):
        L.append("**Disassembly:** %d instructions · %s symbols · %s%s" %
                 (dis.get("instructions", 0), dis.get("function_count", 0), _code(dis.get("path", "")),
                  " · **truncated**" if dis.get("truncated") else ""))
        L.append("")
    elif dis.get("note"):
        L.append("_Disassembly: %s_" % dis.get("note"))
        L.append("")

    src = r.get("source_analysis") or {}
    if src:
        L.append("### Source-code analysis (%s)" % src.get("kind", "source"))
        L.append("")
        src_saved = str(source_dir / "source" / src["source_path"]) if src.get("source_path") else "—"
        L.append("- Source saved at %s (%d lines)" % (_code(src_saved), src.get("lines", 0)))
        for note in src.get("notes", []):
            L.append("- " + _cell(note, 300))
        pats = src.get("suspicious", [])
        if pats:
            L.append("")
            L.append(_table(["Line", "Hits", "Construct", "Snippet"],
                            [[h.get("line"), h.get("hits"), h.get("note"), h.get("snippet", "")] for h in pats],
                            limit=40))
        if src.get("decoded"):
            L.append(_table(["Decoded via", "Source", "Decoded text"],
                            [[d.get("encoding"), d.get("source"), d.get("text")] for d in src["decoded"][:30]],
                            limit=30))
        L.append("")

    arc = r.get("archive") or {}
    nested = r.get("nested") or []
    if arc:
        L.append("### Archive expansion (%s)" % arc.get("container", "archive"))
        L.append("")
        fl = arc.get("flags", {})
        L.append("Listed **%d** member(s), extracted **%d** (%s bytes).%s" % (
            len(arc.get("members", [])), fl.get("extracted_count", 0),
            f"{fl.get('extracted_bytes', 0):,}",
            (" **%d encrypted member(s) could not be extracted.**" % fl["encrypted_members"])
            if fl.get("encrypted_members") else ""))
        L.append("")
        for note in arc.get("notes", []):
            L.append("- " + _cell(note, 300))
        if arc.get("notes"):
            L.append("")
        rows = [[m.get("name"), m.get("size"), "yes" if m.get("encrypted") else "",
                 "yes" if m.get("interesting") else ""] for m in arc.get("members", [])[:60]]
        L.append(_table(["Member", "Size", "Encrypted", "Interesting"], rows, limit=60))
        if nested:
            L.append("### Nested member triage (static, depth 1)")
            L.append("")
            rows = []
            for n in nested:
                rows.append([n.get("name"), n.get("format"), n.get("heuristic_score", "—"),
                             ", ".join("%s (%s)" % (c.get("name"), c.get("confidence")) for c in n.get("capabilities", [])[:4]),
                             ", ".join("%s:%d" % (k, len(v)) for k, v in (n.get("interesting_indicators") or {}).items())[:160]])
            L.append(_table(["Member", "Format", "Heuristic score", "Capabilities", "Indicators"], rows))
            L.append("Extracted members live under `%s/source/extracted/`." % source_dir)
            L.append("")

    cc = r.get("crypto_constants") or []
    if cc:
        L.append("### Cryptographic constants")
        L.append("")
        L.append(_table(["Constant", "Offset"], [[c.get("name"), "0x%x" % c.get("offset", 0)] for c in cc]))
        L.append("")

    L.append("## 12. Artifacts & Reproduction")
    L.append("")
    L.append("**Report directory:** %s" % _code(str(meta.get("report_dir", ""))))
    L.append("")
    arts = r.get("artifacts", [])
    if arts:
        L.append("Artifacts in the report folder:")
        L.append("")
        for a in arts:
            L.append("- `%s`" % a)
        L.append("")
    L.append("**Recovered source directory:** %s" % _code(str(source_dir)))
    L.append("")
    L.append("Re-run:")
    L.append("")
    L.append(_fence(meta.get("repro_command", "reev analyze <sample>"), "bash"))
    L.append("")
    L.append("### Method")
    L.append("")
    L.append("Reev pipeline: intake/hashing → format parse (ELF/PE/Mach-O/archives/scripts) → "
             "string extraction and multi-layer decoding (base64/hex/URL/PowerShell/JS obfuscation) → "
             "indicator extraction → packing detection and UPX unpack → bounded archive expansion and "
             "nested triage → linear disassembly (`objdump`) → Ghidra headless analysis "
             "(decompilation + program intelligence: imports, symbols, functions, call graph, strings) → "
             "YARA → capability / kill-switch / ransomware inference → risk score and findings. "
             "All sample interaction is passive: the sample is never executed. Scoring is heuristic and "
             "explainable — every weighted reason is listed in `report.json` under `score.reasons`.")
    L.append("")
    return "\n".join(L)



HTML_CSS = r"""
:root{
  --bg:#151513; --panel:#1b1b18; --panel2:#171715; --inset:#101010;
  --line:#2b2a25; --line2:#403d35; --text:#ece8dc; --text2:#c9c4b5; --muted:#9d9788; --dim:#736e60;
  --accent:#ff6a3d; --ok:#9ac585; --warn:#dcb264; --bad:#e3705d;
  --mono:"JetBrainsMono NF","JetBrainsMono Nerd Font","Adwaita Mono",ui-monospace,SFMono-Regular,Menlo,monospace;
  --sans:"Adwaita Sans","Noto Sans",ui-sans-serif,system-ui,-apple-system,"Segoe UI",sans-serif;
}
*{box-sizing:border-box}
html{scroll-behavior:smooth}
body{margin:0;background:var(--bg);color:var(--text);font-family:var(--sans);font-size:14px;line-height:1.65;-webkit-font-smoothing:antialiased}
.wrap{max-width:1080px;margin:0 auto;padding:32px 40px 80px}
.report h1{font-size:30px;font-weight:700;letter-spacing:-.02em;line-height:1.15;margin:0 0 16px;color:var(--text)}
.report h2{font-size:19px;margin:42px 0 12px;padding-bottom:8px;border-bottom:1px solid var(--line);letter-spacing:-.01em;color:var(--text)}
.report h3{font-size:14px;margin:26px 0 8px;color:var(--accent);font-weight:650}
.report p{margin:9px 0;color:var(--text2)}
.report strong{color:var(--text)}
.report a{color:var(--accent)}
.report blockquote{margin:16px 0;padding:12px 16px;border-left:2px solid var(--accent);background:var(--panel);color:var(--text2)}
.report blockquote p{margin:0;color:var(--text2)}
.report code{font-family:var(--mono);font-size:11.5px;background:var(--inset);border:1px solid var(--line);padding:1px 5px;border-radius:2px;color:#e7d7c4;word-break:break-word}
.report pre{background:#0c0c0b;border:1px solid var(--line);border-radius:3px;padding:14px 16px;overflow:auto;margin:12px 0}
.report pre code{background:none;border:none;padding:0;color:#b8b3a5;font-size:11.5px;line-height:1.6;word-break:normal}
.report table{width:100%;border-collapse:collapse;margin:14px 0 20px;font-size:12.5px;background:var(--panel2);border:1px solid var(--line);display:table}
.report th{text-align:left;padding:8px 10px;background:#1f1e1a;color:var(--muted);font-weight:600;font-size:10px;text-transform:uppercase;letter-spacing:.08em;border-bottom:1px solid var(--line2);white-space:nowrap}
.report td{padding:8px 10px;border-bottom:1px solid var(--line);vertical-align:top;color:var(--text2);word-break:break-word}
.report tr:last-child td{border-bottom:none}
.report ul,.report ol{padding-left:20px;margin:9px 0;color:var(--text2)}
.report li{margin:4px 0}
.report hr{border:none;border-top:1px solid var(--line);margin:30px 0}
.report em{color:var(--muted)}
.rv-top{display:flex;align-items:center;gap:10px;margin-bottom:26px;padding-bottom:14px;border-bottom:1px solid var(--line);font-family:var(--mono);font-size:10.5px;letter-spacing:.05em;text-transform:uppercase;color:var(--dim)}
.rv-mark{width:24px;height:24px;border-radius:2px;background:transparent;border:1px solid var(--accent);display:flex;align-items:center;justify-content:center;color:var(--accent);font-weight:700;font-size:12px}
.rv-top b{color:var(--text2);font-weight:600}
.rv-foot{margin-top:52px;padding-top:14px;border-top:1px solid var(--line);color:var(--dim);font-family:var(--mono);font-size:10px;letter-spacing:.04em}
@media print{body{background:#fff;color:#111}.wrap{max-width:none;padding:0}.report h1{color:#111;background:none}
  .report h2,.report h3{color:#111}.report td,.report th{color:#111;background:#fff;border-color:#ccc}.report pre{background:#f5f5f5;border-color:#ccc}
  .report pre code,.report code{color:#111;border-color:#ccc}.rv-top,.rv-foot{display:none}}
"""


def _inline_md(text: str) -> str:
    """Inline markdown → HTML (escape first, code spans protected)."""
    codes: list[str] = []

    def stash(m):
        codes.append(m.group(1))
        return "\x00%d\x00" % (len(codes) - 1)

    t = re.sub(r"`([^`]+)`", stash, text)
    t = H.escape(t, quote=False)
    t = re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", t)
    t = re.sub(r"(?<!\*)\*(?!\s)([^*]+?)\*(?!\*)", r"<em>\1</em>", t)
    t = re.sub(r"\[([^\]]+)\]\((https?://[^)\s]+)\)", r'<a href="\2" rel="noreferrer">\1</a>', t)

    def unstash(m):
        idx = int(m.group(1))
        return "<code>%s</code>" % H.escape(codes[idx], quote=False)

    return re.sub(r"\x00(\d+)\x00", unstash, t)


def md_to_html(md: str) -> str:
    lines = md.splitlines()
    out: list[str] = []
    i = 0
    n = len(lines)
    while i < n:
        line = lines[i]
        if line.startswith("```"):
            lang = line[3:].strip()
            i += 1
            buf = []
            while i < n and not lines[i].startswith("```"):
                buf.append(lines[i])
                i += 1
            i += 1
            out.append('<pre><code class="lang-%s">%s</code></pre>' %
                       (H.escape(lang), H.escape("\n".join(buf))))
            continue
        if not line.strip():
            i += 1
            continue
        m = re.match(r"^(#{1,4})\s+(.*)$", line)
        if m:
            lvl = len(m.group(1))
            out.append("<h%d>%s</h%d>" % (lvl, _inline_md(m.group(2)), lvl))
            i += 1
            continue
        if line.strip() == "---":
            out.append("<hr>")
            i += 1
            continue
        if line.startswith("> "):
            buf = []
            while i < n and lines[i].startswith("> "):
                buf.append(lines[i][2:])
                i += 1
            out.append("<blockquote><p>%s</p></blockquote>" % _inline_md(" ".join(buf)))
            continue
        if "|" in line and i + 1 < n and re.match(r"^\s*\|?\s*:?-{2,}", lines[i + 1]):
            def cells(row):
                row = row.strip()
                if row.startswith("|"):
                    row = row[1:]
                if row.endswith("|"):
                    row = row[:-1]
                return [c.strip() for c in re.split(r"(?<!\\)\|", row)]
            head = cells(lines[i])
            i += 2
            body = []
            while i < n and "|" in lines[i] and lines[i].strip():
                body.append(cells(lines[i]))
                i += 1
            h = "<table><thead><tr>" + "".join("<th>%s</th>" % _inline_md(c) for c in head) + "</tr></thead><tbody>"
            for row in body:
                row = (row + [""] * len(head))[:len(head)]
                h += "<tr>" + "".join("<td>%s</td>" % _inline_md(c.replace("\\|", "|")) for c in row) + "</tr>"
            h += "</tbody></table>"
            out.append(h)
            continue
        if re.match(r"^\s*[-*]\s+", line):
            out.append("<ul>")
            while i < n and re.match(r"^\s*[-*]\s+", lines[i]):
                out.append("<li>%s</li>" % _inline_md(re.sub(r"^\s*[-*]\s+", "", lines[i])))
                i += 1
            out.append("</ul>")
            continue
        if re.match(r"^\s*\d+\.\s+", line):
            out.append("<ol>")
            while i < n and re.match(r"^\s*\d+\.\s+", lines[i]):
                out.append("<li>%s</li>" % _inline_md(re.sub(r"^\s*\d+\.\s+", "", lines[i])))
                i += 1
            out.append("</ol>")
            continue
        buf = [line]
        i += 1
        while i < n and lines[i].strip() and not re.match(r"^(#{1,4}\s|```|> |\s*[-*]\s|\s*\d+\.\s|---)", lines[i]) \
                and "|" not in lines[i][:1]:
            buf.append(lines[i])
            i += 1
        text = " ".join(x.rstrip() for x in buf)
        text = re.sub(r"  $", "", text)
        out.append("<p>%s</p>" % _inline_md(text))
    return "\n".join(out)


def render_html(meta: dict, markdown: str, title: str) -> str:
    body = md_to_html(markdown)
    return """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Reev Report — %s</title>
<style>%s</style></head>
<body><div class="wrap">
<div class="rv-top"><span class="rv-mark">R</span><span><b>Reev</b> · analysis report</span>
<span style="margin-left:auto">%s</span></div>
<article class="report">
%s
</article>
<div class="rv-foot">Generated by Reev %s · static analysis inside a passive sandbox · sample never executed</div>
</div></body></html>
""" % (H.escape(title), HTML_CSS, H.escape(meta.get("timestamp", "")), body, H.escape(meta.get("version", "1.0.0")))


def build_reports(meta: dict, results: dict, report_dir: Path, source_dir: Path) -> dict:
    """Write report.md / report.html / report.json into report_dir."""
    report_dir.mkdir(parents=True, exist_ok=True)
    md = render_markdown(meta, results, source_dir)
    html = render_html(meta, md, meta.get("name", "sample"))
    md_path = atomic_write_text(report_dir / "report.md", md)
    html_path = atomic_write_text(report_dir / "report.html", html)
    json_path = atomic_write_text(
        report_dir / "report.json",
        json.dumps({"meta": meta, "results": results}, indent=2, ensure_ascii=False, default=str) + "\n")
    return {"md": str(md_path), "html": str(html_path), "json": str(json_path),
            "md_text": md}
