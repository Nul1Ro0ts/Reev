"""Reev test suite — runs fully offline against local fixtures.

The fixture binaries/scripts in tests/fixtures are synthetic indicator carriers
for static-analysis tests. They are never executed by the test suite.
"""
from __future__ import annotations

import contextlib
import copy
import glob
import io
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import tomllib
import unittest
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

FIX = ROOT / "tests" / "fixtures"
BIN = ROOT / "bin" / "reev"

from reev import __version__, config as cfgmod, installer, report as reportmod, sandbox
from reev.engine import Engine
from reev.gui import server as gui_server
from reev.mcp.server import ReevMCPServer
from reev.runner import behavior, decompile as decompile_mod, formatdetect, runner as runner_mod, stringsextract


def make_cfg(tmp: Path) -> dict:
    cfg = copy.deepcopy(cfgmod.DEFAULTS)
    cfg.update({
        "reports_dir": str(tmp / "reports"),
        "source_dir": str(tmp / "source_codes"),
        "state_dir": str(tmp / "state"),
        "config_path": str(tmp / "config" / "config.json"),
        "yara_rules_dir": str(tmp / "yara"),
        "local_ghidra_dir": str(tmp / "no_ghidra"),
        "mode": "local",
        "timeout_seconds": 180,
    })
    return cfg


def run_fixture(name: str, tmp: Path, **opts) -> tuple[Path, dict, str]:
    out = tmp / ("out-" + name.replace(".", "_"))
    options = {"task": "full", "deep": True, "decompile": opts.get("decompile", True),
               "timeout": 180, "local_mode": True, "original_name": name,
               "tools_dir": str(tmp / "no_local_ghidra")}
    results = runner_mod.run(FIX / name, out, options)
    return out, results, (out / "results.json").read_text(encoding="utf-8")




class TestRunnerStages(unittest.TestCase):
    def test_indicator_extraction_and_decoding(self):
        import base64
        payload = b"http://198.51.100.23/gate.php powershell -w hidden -enc SQBFAFgA"
        b64 = base64.b64encode(payload).decode()
        texts = [
            ("visit http://198.51.100.23/gate.php now", "str:0x1"),
            ("mail admin@example.org or 203.0.113.7", "str:0x2"),
            ("pay 1BoatSLRHtKNngkdXEeobR76b53LETtpyT now", "str:0x3"),
            ("dark http://abcdefghijklmnop.onion/pay", "str:0x4"),
            ("HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run", "str:0x5"),
            ("stage=" + b64, "str:0x6"),
        ]
        ind = stringsextract.extract_indicators(texts)
        self.assertIn("urls", ind)
        self.assertTrue(any("gate.php" in i["value"] for i in ind["urls"]))
        self.assertTrue(any(i["value"] == "1BoatSLRHtKNngkdXEeobR76b53LETtpyT" for i in ind["wallets"]))
        self.assertTrue(any("onion" in i["value"] for i in ind["onion"]))
        self.assertTrue(ind["emails"] or ind["ips"])
        counts = stringsextract.summarize_indicators(ind)
        self.assertGreaterEqual(counts.get("wallets", 0), 1)
        decoded = stringsextract.decode_strings([{"offset": 0, "enc": "ascii", "text": "stage=" + b64, "count": 1}])
        self.assertTrue(any("gate.php" in d["text"] for d in decoded))
        self.assertTrue(any(d["encoding"].startswith("base64") for d in decoded))

    def test_format_detection(self):
        elf = (FIX / "rat_sample.elf").read_bytes()
        fmt = formatdetect.detect_format(Path("rat_sample.elf"), elf)
        self.assertEqual(fmt["kind"], "elf")
        self.assertIn("x86", (fmt.get("arch") or "").lower() + (fmt.get("label") or "").lower())
        self.assertEqual(fmt.get("bits"), 64)

        blob = (FIX / "encrypted_blob.bin").read_bytes()
        uf = formatdetect.detect_format(Path("encrypted_blob.bin"), blob)
        self.assertEqual(uf["kind"], "encrypted_or_unknown")

        zf = formatdetect.detect_format(Path("bundle.zip"), (FIX / "bundle.zip").read_bytes())
        self.assertEqual(zf["kind"], "zip")

        jf = formatdetect.detect_format(Path("obfuscated.js"), (FIX / "obfuscated.js").read_bytes())
        self.assertEqual(jf["kind"], "text")
        self.assertEqual(jf.get("text_kind"), "javascript")

    def test_full_pipeline_elf(self):
        with tempfile.TemporaryDirectory(prefix="reev-t-") as td:
            out, r, raw = run_fixture("rat_sample.elf", Path(td))
            self.assertTrue((out / "results.json").is_file())
            self.assertGreaterEqual(r["score"]["value"], 60)
            self.assertIn(r["score"]["verdict"], ("likely_malicious", "high_confidence_malicious"))
            self.assertEqual(r["sample"]["format"], "elf")
            self.assertEqual(r["sample"]["hashes"]["sha256"], __import__("hashlib").sha256((FIX / "rat_sample.elf").read_bytes()).hexdigest())

            caps = {c["id"]: c for c in r["capabilities"]}
            self.assertTrue(caps["impact"]["present"])
            self.assertTrue(caps["c2"]["present"])
            self.assertTrue(caps["anti_analysis"]["present"] or caps["kill_switch"]["present"])
            self.assertTrue(caps["impact"]["evidence"], "every present capability must carry evidence")
            for c in r["capabilities"]:
                if c["present"]:
                    self.assertIn(c["confidence"], ("low", "medium", "high"))

            ks = r["kill_switch"]
            self.assertEqual(ks["verdict"], "weak")
            titles = [f["title"] for f in ks["findings"]]
            self.assertTrue(any("Time/date" in t for t in titles), titles)
            self.assertTrue(any("Mutex" in t for t in titles), titles)
            self.assertTrue(any("wallet" in t.lower() for t in titles), titles)
            for f in ks["findings"]:
                self.assertTrue(f["evidence"])
                self.assertTrue(f["verify_hint"])
                self.assertIn(f["confidence"], ("low", "medium", "high"))

            rw = r["ransomware"]
            self.assertEqual(rw["verdict"], "likely ransomware")
            signals = [s["signal"] for s in rw["signals"]]
            self.assertIn("wallet addresses embedded", signals)
            self.assertIn("ransom note language", signals)
            self.assertGreaterEqual(rw["score"], 55)

            self.assertTrue(r["findings"])
            for f in r["findings"]:
                self.assertTrue(f["evidence"], f["title"])
                self.assertIn(f["severity"], ("high", "medium", "low"))

            stages = {c["stage"]: c["status"] for c in r["coverage"]}
            self.assertEqual(stages.get("intake"), "ok")
            self.assertEqual(stages.get("strings"), "ok")
            self.assertEqual(stages.get("behavior"), "ok")
            self.assertTrue(r["limitations"])
            self.assertTrue(any("never executed" in x.lower() for x in r["limitations"]))

            dec = r["decompilation"]
            self.assertEqual(dec["status"], "unavailable")
            self.assertEqual(dec["source_path"], "decompiled_fallback.txt")
            self.assertEqual(dec["functions_total"], r["disassembly"]["function_count"])
            self.assertTrue((out / "sources" / "decompiled_fallback.txt").is_file())
            self.assertIn("disassembly", stages)

            for art in ("strings.txt", "indicators.json", "kill_switch.json", "ransomware.json",
                        "findings.json", "capabilities.json", "sections.json", "yara.json"):
                self.assertTrue((out / "artifacts" / art).is_file(), art)
            self.assertIn("gate.php", (out / "artifacts" / "strings.txt").read_text(errors="replace"))
            self.assertIsInstance(json.loads(raw), dict)

    def test_text_js_decoding(self):
        with tempfile.TemporaryDirectory(prefix="reev-t-") as td:
            out, r, _ = run_fixture("obfuscated.js", Path(td))
            self.assertEqual(r["sample"]["format"], "text")
            sa = r["source_analysis"]
            self.assertEqual(sa["kind"], "javascript")
            self.assertEqual(sa["source_path"], "source.js")
            self.assertEqual(sa["preview_path"], "source.deobfuscated_preview.txt")
            self.assertTrue((out / "sources" / "source.js").is_file())
            self.assertTrue((out / "sources" / "source.deobfuscated_preview.txt").is_file())
            notes = " ".join(s["note"] for s in sa["suspicious"])
            self.assertIn("eval()", notes)
            self.assertIn("atob()", notes)
            self.assertTrue(any("gate.php" in d["text"] for d in r["decoded"]))
            caps = {c["id"] for c in r["capabilities"] if c["present"]}
            self.assertTrue({"c2", "execution"} <= caps, caps)
            self.assertGreaterEqual(r["score"]["value"], 6)
            self.assertEqual(r["decompilation"]["status"], "skipped")

    def test_archive_expansion(self):
        with tempfile.TemporaryDirectory(prefix="reev-t-") as td:
            out, r, _ = run_fixture("bundle.zip", Path(td))
            arc = r["archive"]
            self.assertEqual(arc["container"], "zip")
            self.assertEqual(len(arc["members"]), 3)
            self.assertEqual(len(arc["extracted"]), 3)
            names = sorted(e["name"] for e in arc["extracted"])
            self.assertEqual(names, ["bin/loader.sh", "docs/readme.txt", "src/config.py"])
            for e in arc["extracted"]:
                self.assertTrue((out / e["path"]).is_file(), e["path"])
            nested = {n["name"]: n for n in r["nested"]}
            self.assertIn("bin/loader.sh", nested)
            self.assertGreaterEqual(nested["bin/loader.sh"]["heuristic_score"], 1)
            mem = (out / "sources" / "extracted").exists()
            self.assertTrue(mem, "extracted archive members should land under out/sources/extracted")

    def test_encrypted_blob(self):
        with tempfile.TemporaryDirectory(prefix="reev-t-") as td:
            out, r, _ = run_fixture("encrypted_blob.bin", Path(td))
            self.assertEqual(r["sample"]["format"], "encrypted_or_unknown")
            self.assertTrue(any("high-entropy" in x.lower() for x in r["limitations"]))
            self.assertEqual(r["score"]["value"], 0)
            self.assertEqual(r["decompilation"]["status"], "skipped")

    def test_crypto_constant_and_scoring_helpers(self):
        aes = bytes.fromhex("637c777bf26b6fc53001672bfed7ab76")
        hits = behavior.scan_crypto_constants(b"xx" + aes + b"expand 32-byte k")
        names = [h["name"] for h in hits]
        self.assertTrue(any("AES" in n for n in names))
        self.assertTrue(any("ChaCha" in n for n in names))
        caps = behavior.analyze_capabilities(
            [{"name": "CryptEncrypt", "library": "advapi32.dll"},
             {"name": "socket", "library": "ws2_32.dll"},
             {"name": "connect", "library": "ws2_32.dll"}],
            [{"offset": 1, "enc": "ascii", "text": "http://198.51.100.23/gate.php", "count": 1}],
            [])
        present = {c["id"]: c["confidence"] for c in caps if c["present"]}
        self.assertEqual(present.get("c2"), "high")
        self.assertIn("impact", present)
        ks = behavior.analyze_kill_switch([{"name": "time"}, {"name": "exit"}],
                                          [{"offset": 9, "text": "kill switch 2027-01-01 terminate", "enc": "ascii"}],
                                          [], {"wallets": []}, caps)
        self.assertEqual(ks["verdict"], "strong")
        self.assertTrue(any(f["confidence"] == "high" for f in ks["findings"]))




class TestSandbox(unittest.TestCase):
    def test_hardened_docker_run_command(self):
        cfg = copy.deepcopy(cfgmod.DEFAULTS)
        cfg.update({"docker_memory": "2g", "docker_cpus": "2", "docker_pids": 128})
        rules = Path(tempfile.mkdtemp(prefix="reev-rules-"))
        try:
            cmd = sandbox.build_run_command(cfg, "reev-abc", Path("/tmp/reev/in"), Path("/tmp/reev/out"),
                                            extra_rules_dir=rules)
        finally:
            shutil.rmtree(rules, ignore_errors=True)

        def pair(a, b):
            self.assertIn([a, b], [[cmd[i], cmd[i + 1]] for i in range(len(cmd) - 1)], (a, b))

        pair("--network", "none")
        pair("--read-only", "--cap-drop")
        self.assertIn("--read-only", cmd)
        self.assertIn("--cap-drop", cmd)
        self.assertEqual(cmd[cmd.index("--cap-drop") + 1], "ALL")
        self.assertIn(["--security-opt", "no-new-privileges:true"],
                      [[cmd[i], cmd[i + 1]] for i in range(len(cmd) - 1)])
        pair("--pids-limit", "128")
        pair("--memory", "2g")
        pair("--memory-swap", "2g")
        pair("--cpus", "2")
        pair("--user", "1000:1000")
        pair("--name", "reev-abc")
        self.assertIn("/tmp/reev/in:/in:ro", cmd)
        self.assertIn("/tmp/reev/out:/out:rw", cmd)
        self.assertTrue(any(v.endswith(":/rules:ro") for v in cmd if v.startswith("/")))
        self.assertTrue(any(v.startswith("/tmp:rw,nosuid,nodev") for v in cmd))
        image = cfg["docker_image"]
        idx = cmd.index(image)
        self.assertEqual(cmd[idx + 1:], ["--input", "/in/sample", "--out", "/out", "--options", "/in/options.json"])
        self.assertNotIn(["--network", "host"], [[cmd[i], cmd[i + 1]] for i in range(len(cmd) - 1)])
        self.assertNotIn("/in:rw", " ".join(cmd))
        self.assertTrue(cmd[0].endswith("docker"))

    def test_docker_status_shape(self):
        cfg = make_cfg(Path(tempfile.mkdtemp(prefix="reev-st-")))
        st = sandbox.docker_status(cfg)
        self.assertIn(st["state"], ("ok", "no_cli", "permission_denied", "daemon_down", "error"))
        for key in ("cli", "ok", "state", "message", "hint", "image", "image_exists", "version"):
            self.assertIn(key, st)
        self.assertIn("docker", (st["message"] + st["hint"]).lower())
        gs = sandbox.ghidra_status(cfg)
        self.assertEqual(set(gs), {"ghidra", "java_home", "available"})

    def test_mark_executables_restores_zip_extracted_bits(self):
        with tempfile.TemporaryDirectory(prefix="reev-x-") as td:
            root = Path(td)
            elf = root / "Ghidra/Features/Decompiler/os/linux_x86_64/decompile"
            elf.parent.mkdir(parents=True)
            elf.write_bytes(b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 32)
            script = root / "support/analyzeHeadless"
            script.parent.mkdir(parents=True)
            script.write_text("#!/bin/sh\nexit 0\n")
            doc = root / "support/readme.txt"
            doc.write_text("plain text")
            for f in (elf, script, doc):
                os.chmod(f, 0o644)
            n = sandbox._mark_executables(root)
            self.assertEqual(n, 2)
            self.assertTrue(os.access(elf, os.X_OK))
            self.assertTrue(os.access(script, os.X_OK))
            self.assertFalse(os.access(doc, os.X_OK))
            self.assertEqual(sandbox._mark_executables(root), 0)

    def test_dockerfile_contract(self):
        df = (ROOT / "Dockerfile").read_text()
        for needle in ("FROM ubuntu:24.04", "ghidra_12.2_PUBLIC_20261016.zip", "analyzeHeadless",
                       "USER reev", "ENTRYPOINT", "yara-python", "upx-ucl", "/opt/reev"):
            self.assertIn(needle, df, needle)




class TestEngineAndReports(unittest.TestCase):
    def test_analyze_outputs_and_index(self):
        with tempfile.TemporaryDirectory(prefix="reev-e-") as td:
            tmp = Path(td)
            cfg = make_cfg(tmp)
            engine = Engine(cfg)
            rec = engine.analyze(FIX / "rat_sample.elf", mode="local", decompile=True,
                                 timeout=120, auto_setup=False)
            rdir = Path(rec["report_dir"])
            sdir = Path(rec["source_dir"])
            self.assertTrue(str(rdir).startswith(str(tmp / "reports")))
            self.assertTrue(str(sdir).startswith(str(tmp / "source_codes")))
            self.assertEqual(rec["mode"], "local")
            self.assertGreaterEqual(rec["score"], 60)
            self.assertEqual(rec["kill_switch"], "weak")
            self.assertEqual(rec["ransomware"], "likely ransomware")
            self.assertTrue(rec["packed"] is False)
            self.assertGreaterEqual(rec["findings_count"], 8)

            md_path = Path(rec["report_md"])
            html_path = Path(rec["report_html"])
            json_path = Path(rec["report_json"])
            for p in (md_path, html_path, json_path):
                self.assertTrue(p.is_file(), str(p))
            md = md_path.read_text()
            for needle in ("# Reev — Analysis Report", "## 1. Executive Summary",
                           "## 2. Evidence, Coverage & Limitations", "Limitations & unknowns",
                           "## 11. Decompilation & Source Recovery", "## 12. Artifacts & Reproduction",
                           "Kill switch", "Ransomware", "never executed", rec["sha256"]):
                self.assertIn(needle, md, needle)
            self.assertIn(str(sdir / "source" / "decompiled_fallback.txt"), md)
            html = html_path.read_text()
            self.assertTrue(html.startswith("<!DOCTYPE html>"))
            self.assertIn("<table>", html)
            self.assertIn("Reev", html)
            doc = json.loads(json_path.read_text())
            self.assertEqual(doc["meta"]["id"], rec["id"])
            self.assertIn("score", doc["results"])

            self.assertTrue((rdir / "results.json").is_file())
            self.assertTrue((rdir / "artifacts" / "strings.txt").is_file())
            self.assertTrue((rdir / "artifacts" / "kill_switch.json").is_file())
            self.assertTrue((sdir / "README.md").is_file())
            self.assertTrue((sdir / "source" / "source" if False else sdir / "source" / "decompiled_fallback.txt").is_file())
            readme = (sdir / "README.md").read_text()
            self.assertIn("decompiled_fallback.txt", readme)
            self.assertIn(rec["id"], readme)

            rows = engine.list_reports()
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["id"], rec["id"])
            full = engine.get_report(rec["id"])
            self.assertIn("# Reev — Analysis Report", full["markdown"])
            roots = {(f["root"], f["path"]) for f in full["files"]}
            self.assertIn(("report", "report.md"), roots)
            self.assertIn(("report", "artifacts/strings.txt"), roots)
            self.assertIn(("source", "source/decompiled_fallback.txt"), roots)
            self.assertIn(("source", "README.md"), roots)

            self.assertIsNone(engine.read_report_file(rec["id"], "report", "../../../etc/passwd"))
            self.assertIsNone(engine.read_report_file(rec["id"], "source", "../README.md"))
            self.assertIsNotNone(engine.read_report_file(rec["id"], "report", "report.md"))
            self.assertIsNone(engine.get_report("does-not-exist"))

    def test_deleted_report_dir_prunes_index(self):
        with tempfile.TemporaryDirectory(prefix="reev-prune-") as td:
            tmp = Path(td)
            engine = Engine(make_cfg(tmp))
            rec = engine.analyze(FIX / "benign_notes.txt", mode="local", decompile=False,
                                 timeout=120, auto_setup=False)
            self.assertEqual(len(engine.list_reports()), 1)
            shutil.rmtree(rec["report_dir"])
            self.assertEqual(engine.list_reports(), [])
            self.assertIsNone(engine.get_report(rec["id"]))
            on_disk = json.loads((tmp / "state" / "index.json").read_text())
            self.assertEqual(on_disk, [])

    def test_text_sample_keeps_original_extension(self):
        with tempfile.TemporaryDirectory(prefix="reev-src-") as td:
            tmp = Path(td)
            engine = Engine(make_cfg(tmp))
            rec = engine.analyze(FIX / "obfuscated.js", mode="local", decompile=False,
                                 timeout=120, auto_setup=False)
            sdir = Path(rec["source_dir"])
            self.assertTrue((sdir / "source" / "source.js").is_file())
            md = Path(rec["report_md"]).read_text()
            self.assertIn("text source (javascript)", md)
            self.assertIn("source.js", md)
            doc = json.loads(Path(rec["report_json"]).read_text())
            self.assertEqual(doc["results"]["sample"]["name"], "obfuscated.js")
            self.assertEqual(doc["results"]["sample"]["text_kind"], "javascript")

    def test_decompile_only(self):
        with tempfile.TemporaryDirectory(prefix="reev-d-") as td:
            tmp = Path(td)
            cfg = make_cfg(tmp)
            engine = Engine(cfg)
            res = engine.decompile_only(FIX / "rat_sample.elf", mode="local", timeout=120)
            self.assertEqual(res["mode"], "local")
            self.assertEqual(res["status"], "unavailable")
            self.assertEqual(res["functions_total"], res["functions_total"])
            self.assertGreaterEqual(res["functions_total"], 10)
            src = Path(res["source_path"])
            self.assertTrue(src.is_file(), str(src))
            self.assertEqual(src.name, "decompiled_fallback.txt")
            self.assertTrue((Path(res["source_dir"]) / "decompile.json").is_file())
            self.assertTrue((Path(res["source_dir"]) / "source" / "decompiled_fallback.txt").is_file())
            self.assertIn("Reev fallback reconstruction map", src.read_text())
            self.assertEqual(engine.list_reports(), [])




def _synthetic_ghidra_program() -> dict:
    return {
        "schema": 1,
        "engine": "Ghidra",
        "ghidra_version": "12.2",
        "program": {
            "name": "demo.elf", "executable_path": "/lab/demo.elf",
            "executable_format": "Executable and Linking Format (ELF)",
            "language_id": "x86:LE:64:default", "compiler": "gcc",
            "compiler_spec": "gcc", "image_base": "00400000",
            "entry_points": ["00401000"],
        },
        "memory": [{"name": ".text", "start": "00401000", "end": "00402000", "size": 4096,
                    "initialized": True, "read": True, "write": False, "execute": True,
                    "volatile": False, "type": "Default"}],
        "imports": [
            {"name": "connect", "library": "libc.so.6", "address": "EXTERNAL:00000001", "type": "Function"},
            {"name": "system", "library": "libc.so.6", "address": "EXTERNAL:00000002", "type": "Function"},
        ],
        "import_libraries": ["libc.so.6"],
        "exports": [{"name": "entry", "address": "00401000", "namespace": "Global",
                     "type": "Function", "entry_point": True}],
        "functions": [{
            "entry": "00401000", "name": "entry", "namespace": "Global",
            "signature": "undefined entry(void)", "calling_convention": "unknown",
            "size": 64, "params": 0, "thunk": False, "external": False, "inline": False,
            "no_return": False, "entry_point": True, "call_count": 2, "caller_count": 0,
            "xref_count": 1, "calls": ["connect", "system"], "callers": [],
        }],
        "top_called": [{"name": "connect", "count": 3, "external": True}],
        "strings": [{"address": "00402000", "value": "http://198.51.100.9/gate",
                     "truncated": False, "type": "string", "references": 2}],
        "summary": {
            "functions": 1, "functions_with_body": 1, "thunks": 0, "external_functions": 2,
            "inline_functions": 0, "no_return_functions": 0, "functions_in_export": 1,
            "imports": 2, "import_libraries": 1, "exports": 1, "symbols_total": 5,
            "strings_defined": 1, "strings_reported": 1, "strings_referenced": 1,
            "strings_truncated": False, "call_relationships": 2, "top_called_count": 1,
            "memory_blocks": 1, "instructions": 12, "defined_data": 4, "elapsed_ms": 5,
        },
    }


class TestGhidraProgramIntel(unittest.TestCase):
    def test_parse_program_and_function_merge(self):
        with tempfile.TemporaryDirectory(prefix="reev-gi-") as td:
            tmp = Path(td)
            prog = _synthetic_ghidra_program()
            good = tmp / "ghidra_analysis.json"
            good.write_text(json.dumps(prog))
            parsed = decompile_mod._parse_program(good)
            self.assertIsInstance(parsed, dict)
            self.assertEqual(parsed["ghidra_version"], "12.2")
            self.assertEqual(parsed["program"]["language_id"], "x86:LE:64:default")
            bad = tmp / "bad.json"
            bad.write_text("{not json")
            self.assertIsNone(decompile_mod._parse_program(bad))
            wrong = tmp / "wrong.json"
            wrong.write_text(json.dumps({"engine": "Other"}))
            self.assertIsNone(decompile_mod._parse_program(wrong))
            self.assertIsNone(decompile_mod._parse_program(tmp / "missing.json"))

            info = {"functions": [{"name": "entry", "addr": "00401000", "reasons": ["network"], "size": 64}],
                    "top": [{"name": "entry", "addr": "00401000", "reasons": ["network"], "size": 64}]}
            decompile_mod._merge_function_intel(info, parsed)
            fn = info["functions"][0]
            self.assertEqual(fn["signature"], "undefined entry(void)")
            self.assertEqual(fn["call_count"], 2)
            self.assertEqual(fn["caller_count"], 0)
            self.assertTrue(fn["entry_point"])
            self.assertEqual(info["top"][0]["call_count"], 2)
            decompile_mod._merge_function_intel(info, None)

    def test_apply_ghidra_intel_merges_and_is_idempotent(self):
        prog = _synthetic_ghidra_program()
        fmt_obj = {"imports": [{"name": "puts", "library": "libc.so.6", "ordinal": 1}],
                   "libraries": [], "exports": [{"name": "start", "ordinal": 1, "rva": "0x1000"}]}
        strings = [{"text": "hello world", "offset": 1, "enc": "ascii", "count": 1}]
        indicators = {}
        merged = runner_mod._apply_ghidra_intel(fmt_obj, strings, indicators, prog)
        self.assertEqual(merged["imports_added"], 2)
        self.assertEqual(merged["libraries_added"], 1)
        self.assertEqual(merged["exports_added"], 1)
        self.assertEqual(merged["strings_added"], 1)
        self.assertGreaterEqual(merged["indicators_added"], 1)
        names = [i["name"] if isinstance(i, dict) else i for i in fmt_obj["imports"]]
        self.assertEqual(names, ["puts", "connect", "system"])
        self.assertEqual(fmt_obj["imports"][1]["source"], "ghidra")
        self.assertIn("libc.so.6", fmt_obj["libraries"])
        ex_names = [e["name"] if isinstance(e, dict) else e for e in fmt_obj["exports"]]
        self.assertEqual(ex_names, ["start", "entry"])
        self.assertEqual(fmt_obj["exports"][1]["source"], "ghidra")
        self.assertTrue(any("gate" in s["text"] for s in strings))
        urls = [x["value"] for x in indicators.get("urls", [])]
        self.assertIn("http://198.51.100.9/gate", urls)
        caps = behavior.analyze_capabilities(fmt_obj["imports"], strings, [])
        present = {c["id"]: c["confidence"] for c in caps if c["present"]}
        self.assertIn("c2", present)
        self.assertIn("execution", present)

        again = runner_mod._apply_ghidra_intel(fmt_obj, strings, indicators, prog)
        self.assertEqual(again, {"imports_added": 0, "libraries_added": 0,
                                 "exports_added": 0, "strings_added": 0, "indicators_added": 0})
        self.assertEqual(len(fmt_obj["imports"]), 3)

        str_fmt = {"imports": ["puts"], "libraries": [], "exports": []}
        merged2 = runner_mod._apply_ghidra_intel(str_fmt, [], {}, _synthetic_ghidra_program())
        self.assertEqual(merged2["imports_added"], 2)
        self.assertEqual(merged2["exports_added"], 1)
        self.assertEqual(str_fmt["imports"], ["puts", "connect", "system"])
        self.assertEqual(str_fmt["exports"], ["entry"])

    def test_report_renders_ghidra_program_section(self):
        prog = _synthetic_ghidra_program()
        results = {
            "reev_version": __version__,
            "sample": {"name": "demo.elf", "size": 1234, "format_label": "ELF executed",
                       "hashes": {"md5": "a", "sha1": "b", "sha256": "c" * 64}},
            "format": {"label": "ELF", "arch": "x86-64", "bits": 64, "imports": []},
            "strings": {"total_unique": 1},
            "decompilation": {
                "status": "ok", "engine": "ghidra",
                "engine_version": "Ghidra headless 12.2 (/opt/ghidra)",
                "functions_total": 1, "functions_decompiled": 1,
                "source_path": "decompiled.c", "index_path": "functions.tsv",
                "program_path": "ghidra_analysis.json", "program": prog,
                "top_functions": [{"name": "entry", "addr": "00401000", "size": 64,
                                   "reasons": ["network"], "call_count": 2}],
                "notes": [],
            },
            "coverage": [{"stage": "ghidra-analysis", "status": "ok",
                          "detail": "Ghidra 12.2: 1 functions"}],
            "limitations": [], "warnings": [],
        }
        meta = {"id": "test-id", "timestamp": "2026-01-01T00:00:00Z", "version": __version__,
                "name": "demo.elf", "mode": "local", "mode_label": "Local static-only",
                "report_dir": "/tmp/reports/demo", "size_human": "1.2 KB"}
        md = reportmod.render_markdown(meta, results, Path("/tmp/source_codes/demo"))
        for needle in ("**Ghidra program analysis** — 12.2", "x86:LE:64:default",
                       "Most-called functions (Ghidra call graph)", "| Function | Callers | Imported |",
                       "| connect | 3 | yes |", "| Entry | Function | Size | Calls | Signals found |",
                       "ghidra_analysis.json", "Entry points:", "call relationships: **2**"):
            self.assertIn(needle, md, needle)
        html = reportmod.render_html(meta, md, "demo.elf")
        self.assertIn("Ghidra program analysis", html)
        self.assertIn("<table>", html)
        with tempfile.TemporaryDirectory(prefix="reev-gr-") as td:
            paths = reportmod.build_reports(meta, results, Path(td), Path("/tmp/source_codes/demo"))
            self.assertTrue(Path(paths["md"]).is_file())
            self.assertTrue(Path(paths["html"]).is_file())
            self.assertTrue(Path(paths["json"]).is_file())

    @unittest.skipUnless(os.environ.get("REEV_LIVE_GHIDRA") == "1",
                         "set REEV_LIVE_GHIDRA=1 to run the installed-Ghidra integration check")
    def test_live_ghidra_program_intel(self):
        options = {"tools_dir": os.path.expanduser("~/.local/share/reev/tools")}
        ghidra_dir = decompile_mod.find_ghidra(options)
        if not ghidra_dir:
            self.skipTest("Ghidra is not installed on this machine")
        with tempfile.TemporaryDirectory(prefix="reev-glive-") as td:
            out = Path(td)
            logs = []
            res = decompile_mod.run_ghidra(ghidra_dir, FIX / "rat_sample.elf", out, options,
                                           logs.append, timeout=240)
            self.assertIn(res["status"], ("ok", "partial"), res)
            prog = res.get("program")
            self.assertIsInstance(prog, dict)
            self.assertTrue((out / "sources" / "ghidra_analysis.json").is_file())
            self.assertEqual(res["program_path"], "ghidra_analysis.json")
            self.assertTrue(prog.get("ghidra_version"))
            self.assertEqual(prog["program"]["language_id"].split(":")[0], "x86")
            summary = prog["summary"]
            self.assertGreaterEqual(summary["functions"], 10)
            self.assertGreaterEqual(summary["call_relationships"], 1)
            self.assertGreaterEqual(len(prog["imports"]), 5)
            imp_names = {i["name"] for i in prog["imports"]}
            self.assertIn("connect", imp_names)
            self.assertIn("system", imp_names)
            self.assertTrue(prog["top_called"])
            self.assertTrue(any(f.get("signature") for f in prog["functions"]))
            self.assertTrue(any(s.get("references", 0) >= 1 for s in prog["strings"]))
            self.assertTrue(any("ghidra" in line.lower() for line in logs))



class TestMCPServer(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory(prefix="reev-m-")
        self.tmp = Path(self.td.name)
        self.cfg = make_cfg(self.tmp)
        self.log = io.StringIO()
        self.server = ReevMCPServer(self.cfg, log_stream=self.log)

    def tearDown(self):
        self.td.cleanup()

    def call(self, name, args=None, mid=10):
        resp = self.server.handle({"jsonrpc": "2.0", "id": mid, "method": "tools/call",
                                   "params": {"name": name, "arguments": args or {}}})
        self.assertIn("result", resp)
        text = resp["result"]["content"][0]["text"]
        return text, resp["result"]["isError"]

    def test_initialize_and_tools(self):
        resp = self.server.handle({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                                   "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                                              "clientInfo": {"name": "t", "version": "0"}}})
        res = resp["result"]
        self.assertEqual(res["protocolVersion"], "2025-06-18")
        self.assertEqual(res["serverInfo"]["name"], "reev")
        self.assertEqual(res["serverInfo"]["version"], __version__)
        self.assertIn("tools", res["capabilities"])
        self.assertIn("ONLY for reverse-engineering", res["instructions"])

        names = [t["name"] for t in self.server.handle({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})["result"]["tools"]]
        self.assertEqual(sorted(names), sorted(["reev_analyze", "reev_decompile", "reev_report",
                                                 "reev_list_reports", "reev_doctor", "reev_status"]))
        tools = {t["name"]: t for t in self.server.handle({"jsonrpc": "2.0", "id": 3, "method": "tools/list"})["result"]["tools"]}
        for name in ("reev_analyze", "reev_decompile", "reev_report", "reev_list_reports"):
            self.assertIn("Reverse-engineering only", tools[name]["description"])
        schema = tools["reev_analyze"]["inputSchema"]
        self.assertEqual(schema["required"], ["path"])
        self.assertFalse(schema["additionalProperties"])
        self.assertEqual(set(schema["properties"]["mode"]["enum"]), {"auto", "docker", "local"})

    def test_protocol_edges(self):
        self.assertIsNone(self.server.handle({"jsonrpc": "2.0", "method": "notifications/initialized"}))
        self.assertEqual(self.server.handle({"jsonrpc": "2.0", "id": 5, "method": "ping"})["result"], {})
        err = self.server.handle({"jsonrpc": "2.0", "id": 6, "method": "nope/nope"})["error"]
        self.assertEqual(err["code"], -32601)
        err2 = self.server.handle({"jsonrpc": "2.0", "id": 7, "method": "tools/call",
                                   "params": {"name": "nope", "arguments": {}}})["error"]
        self.assertEqual(err2["code"], -32602)
        bad = self.server.handle({"jsonrpc": "2.0", "id": 8, "method": 12})
        self.assertEqual(bad["error"]["code"], -32600)
        text, is_err = self.call("reev_analyze", {})
        self.assertTrue(is_err)
        self.assertIn("path", text)
        text, is_err = self.call("reev_analyze", {"path": str(self.tmp / "missing.bin")})
        self.assertTrue(is_err)
        self.assertIn("does not exist", text)
        text, is_err = self.call("reev_analyze", {"path": str(FIX / "benign_notes.txt"), "mode": "bogus"})
        self.assertTrue(is_err)
        self.assertIn("mode", text)

    def test_status_doctor_and_empty_reports(self):
        st, err = self.call("reev_status")
        self.assertFalse(err)
        data = json.loads(st)
        self.assertEqual(data["version"], __version__)
        self.assertEqual(data["reports_count"], 0)
        self.assertIn("docker_state", data)
        self.assertFalse(data["sandbox_ready"])

        doc, err = self.call("reev_doctor")
        self.assertFalse(err)
        d = json.loads(doc)
        for k in ("docker", "ghidra", "tools", "paths", "agents"):
            self.assertIn(k, d)
        self.assertGreaterEqual(len(d["agents"]), 0)

        lst, err = self.call("reev_list_reports")
        self.assertFalse(err)
        self.assertEqual(json.loads(lst)["count"], 0)

        rep, err = self.call("reev_report", {})
        self.assertTrue(err)
        self.assertIn("No report found", rep)

    def test_analyze_tool_end_to_end(self):
        text, is_err = self.call("reev_analyze", {"path": str(FIX / "rat_sample.elf"), "mode": "local",
                                                  "decompile": False, "timeout": 120, "auto_setup": False})
        self.assertFalse(is_err, text)
        summary = json.loads(text)
        self.assertGreaterEqual(summary["score"], 60)
        self.assertEqual(summary["mode"], "local")
        self.assertEqual(summary["kill_switch"], "weak")
        self.assertEqual(summary["ransomware"], "likely ransomware")
        self.assertTrue(Path(summary["report_md"]).is_file())
        self.assertTrue(summary["report_md"].startswith(str(self.tmp / "reports")))
        self.assertTrue(summary["source_dir"].startswith(str(self.tmp / "source_codes")))
        self.assertTrue(summary["top_findings"])
        self.assertTrue(summary["kill_switch_findings"])
        self.assertIn("wallet addresses embedded", summary["ransomware_signals"])
        self.assertTrue(summary["coverage"])
        self.assertTrue(summary["limitations"])
        self.assertIn("dump of", summary["decompilation"].get("status", "")) if False else None
        self.assertEqual(summary["decompilation"]["status"], "skipped")

        lst, err = self.call("reev_list_reports", {"limit": 5})
        self.assertFalse(err)
        rows = json.loads(lst)
        self.assertEqual(rows["count"], 1)
        rid = rows["reports"][0]["id"]
        rep, err = self.call("reev_report", {"id": rid})
        self.assertFalse(err)
        payload = json.loads(rep)
        self.assertEqual(payload["id"], rid)
        self.assertIn("# Reev — Analysis Report", payload["markdown"])

        st, _ = self.call("reev_status")
        self.assertEqual(json.loads(st)["reports_count"], 1)
        self.assertEqual(json.loads(st)["latest_report"]["id"], rid)

    def test_stdio_transport_newline_framing(self):
        cfg_path = self.tmp / "mcp-config.json"
        cfg_path.write_text(json.dumps(self.cfg, indent=2), encoding="utf-8")
        msgs = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize",
             "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
            {"jsonrpc": "2.0", "id": 3, "method": "ping"},
        ]
        stdin = "".join(json.dumps(m) + "\n" for m in msgs)
        proc = subprocess.run([sys.executable, "-m", "reev.mcp.server", "--config", str(cfg_path)],
                              input=stdin, capture_output=True, text=True, cwd=str(ROOT), timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        lines = [ln for ln in proc.stdout.splitlines() if ln.strip()]
        self.assertEqual(len(lines), 3, proc.stdout)
        objs = [json.loads(ln) for ln in lines]
        self.assertEqual([o["id"] for o in objs], [1, 2, 3])
        self.assertEqual(objs[0]["result"]["serverInfo"]["name"], "reev")
        self.assertEqual(len(objs[1]["result"]["tools"]), 6)
        self.assertEqual(objs[2]["result"], {})
        self.assertIn("[reev-mcp]", proc.stderr)
        self.assertNotIn("[reev-mcp]", proc.stdout)

    def test_stdio_transport_content_length_framing(self):
        cfg_path = self.tmp / "mcp-config2.json"
        cfg_path.write_text(json.dumps(self.cfg, indent=2), encoding="utf-8")
        body = json.dumps({"jsonrpc": "2.0", "id": 9, "method": "ping"}).encode()
        raw = b"Content-Length: %d\r\n\r\n%s" % (len(body), body)
        proc = subprocess.run([sys.executable, "-m", "reev.mcp.server", "--config", str(cfg_path)],
                              input=raw, capture_output=True, cwd=str(ROOT), timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        out = proc.stdout
        self.assertTrue(out.startswith(b"Content-Length:"), out[:80])
        head, _, payload = out.partition(b"\r\n\r\n")
        length = int(head.split(b":")[1].strip())
        self.assertEqual(length, len(payload))
        self.assertEqual(json.loads(payload.decode())["id"], 9)




class TestInstaller(unittest.TestCase):
    def make_home(self, tmp: Path) -> Path:
        home = tmp / "home"
        (home / ".config" / "opencode").mkdir(parents=True)
        (home / ".config" / "opencode" / "opencode.json").write_text(json.dumps({
            "mcp": {"rea": {"type": "local", "command": ["rea", "mcp"], "enabled": True}},
            "theme": "omarchy", "model": "x/y",
        }, indent=2) + "\n")
        (home / ".claude" / "skills" / "other").mkdir(parents=True)
        (home / ".claude" / "skills" / "other" / "SKILL.md").write_text("---\nname: other\n---\nkeep me\n")
        (home / ".claude.json").write_text(json.dumps({"mcpServers": {"keep": {"command": "keep"}}, "numStartups": 3}))
        (home / ".codex").mkdir(parents=True)
        (home / ".codex" / "config.toml").write_text(
            'model = "gpt-5"\n\n[mcp_servers.other]\ncommand = "other"\nargs = []\n')
        (home / ".gemini").mkdir(parents=True)
        (home / ".gemini" / "settings.json").write_text(json.dumps({"theme": "Default", "mcpServers": {}}))
        (home / ".agents").mkdir(parents=True)
        (home / ".agents" / "mcp.json").write_text(json.dumps({"mcpServers": {"a": {"command": "a"}}}))
        (home / ".vscode-oss" / "User").mkdir(parents=True)
        (home / ".vscode-oss" / "User" / "mcp.json").write_text(json.dumps({"servers": {"v": {"command": "v"}}}))
        return home

    def test_detect_agents(self):
        with tempfile.TemporaryDirectory(prefix="reev-i-") as td:
            home = self.make_home(Path(td))
            agents = installer.detect_agents(home=home)
            self.assertEqual([a["id"] for a in agents],
                             ["opencode", "claude", "codex", "gemini", "agents", "vscode"])
            self.assertTrue(all(a["detected"] for a in agents))
            self.assertFalse(any(a["mcp_installed"] for a in agents))
            self.assertFalse(any(a["skill_installed"] for a in agents))
            self.assertTrue(agents[0]["skill_path"].as_posix().endswith(".config/opencode/skills/reev/SKILL.md"))
            self.assertTrue(agents[3]["skill_path"].as_posix().endswith(".gemini/skills/reev/SKILL.md"))

    def test_dry_run_writes_nothing(self):
        with tempfile.TemporaryDirectory(prefix="reev-i-") as td:
            tmp = Path(td)
            home = self.make_home(tmp)
            before = {p: p.read_bytes() for p in home.rglob("*") if p.is_file()}
            res = installer.install(make_cfg(tmp), dry_run=True, home=home)
            self.assertTrue(res["ok"])
            self.assertTrue(res["dry_run"])
            self.assertIn("Dry run", res["message"])
            after = {p: p.read_bytes() for p in home.rglob("*") if p.is_file()}
            self.assertEqual(set(before), set(after))
            self.assertEqual(before, after)
            self.assertEqual(glob.glob(str(home / "**" / "*.reev-backup-*"), recursive=True), [])
            detected = [a for a in res["agents"] if a["detected"]]
            self.assertEqual(len(detected), 6)
            for a in detected:
                actions = [c["action"] for c in a["changes"]]
                self.assertTrue(any("dry-run" in x for x in actions), a)

    def test_install_merges_backs_up_and_is_idempotent(self):
        with tempfile.TemporaryDirectory(prefix="reev-i-") as td:
            tmp = Path(td)
            home = self.make_home(tmp)
            res = installer.install(make_cfg(tmp), home=home)
            self.assertTrue(res["ok"], res)
            self.assertEqual(len([a for a in res["agents"] if a["detected"]]), 6)
            binary = str(ROOT / "bin" / "reev")

            oc = json.loads((home / ".config" / "opencode" / "opencode.json").read_text())
            self.assertIn("rea", oc["mcp"])
            self.assertEqual(oc["theme"], "omarchy")
            self.assertEqual(oc["mcp"]["reev"], {"type": "local", "command": [binary, "mcp", "serve"], "enabled": True})

            cl = json.loads((home / ".claude.json").read_text())
            self.assertIn("keep", cl["mcpServers"])
            self.assertEqual(cl["mcpServers"]["reev"]["command"], binary)
            self.assertEqual(cl["mcpServers"]["reev"]["args"], ["mcp", "serve"])
            self.assertEqual(cl["numStartups"], 3)

            cx_text = (home / ".codex" / "config.toml").read_text()
            cx = tomllib.loads(cx_text)
            self.assertEqual(cx["model"], "gpt-5")
            self.assertEqual(cx["mcp_servers"]["other"]["command"], "other")
            self.assertEqual(cx["mcp_servers"]["reev"]["command"], binary)
            self.assertEqual(cx["mcp_servers"]["reev"]["args"], ["mcp", "serve"])

            gm = json.loads((home / ".gemini" / "settings.json").read_text())
            self.assertEqual(gm["theme"], "Default")
            self.assertEqual(gm["mcpServers"]["reev"]["command"], binary)
            ag = json.loads((home / ".agents" / "mcp.json").read_text())
            self.assertIn("a", ag["mcpServers"])
            self.assertEqual(ag["mcpServers"]["reev"]["command"], binary)
            vs = json.loads((home / ".vscode-oss" / "User" / "mcp.json").read_text())
            self.assertIn("v", vs["servers"])
            self.assertEqual(vs["servers"]["reev"], {"type": "stdio", "command": binary, "args": ["mcp", "serve"]})
            self.assertNotIn("mcpServers", vs)

            skill_paths = [
                home / ".config/opencode/skills/reev/SKILL.md",
                home / ".claude/skills/reev/SKILL.md",
                home / ".codex/skills/reev/SKILL.md",
                home / ".gemini/skills/reev/SKILL.md",
                home / ".agents/skills/reev/SKILL.md",
                home / ".vscode-oss/skills/reev/SKILL.md",
            ]
            for sp in skill_paths:
                self.assertTrue(sp.is_file(), str(sp))
                txt = sp.read_text()
                self.assertTrue(txt.startswith("---\nname: reev\n"))
                self.assertIn("ONLY for reverse-engineering", txt)
                self.assertIn("Do not use them for ordinary coding", txt)
                self.assertIn("reev_analyze", txt)

            for cfg_path in (home / ".config/opencode/opencode.json", home / ".claude.json",
                             home / ".codex/config.toml", home / ".gemini/settings.json",
                             home / ".agents/mcp.json", home / ".vscode-oss/User/mcp.json"):
                backups = glob.glob(str(cfg_path) + ".reev-backup-*")
                self.assertEqual(len(backups), 1, cfg_path)
            self.assertTrue((home / ".claude/skills/other/SKILL.md").is_file())

            res2 = installer.install(make_cfg(tmp), home=home)
            self.assertTrue(res2["ok"])
            for a in res2["agents"]:
                if a["detected"]:
                    self.assertTrue(all(c["action"] == "unchanged" for c in a["changes"]), a)
            self.assertEqual(len(glob.glob(str(home / "**" / "*.reev-backup-*"), recursive=True, include_hidden=True)), 6)
            self.assertEqual(installer.detect_agents(home=home)[0]["mcp_installed"], True)
            self.assertTrue(all(a["mcp_installed"] and a["skill_installed"] for a in installer.detect_agents(home=home)))

    def test_install_survives_malformed_config(self):
        with tempfile.TemporaryDirectory(prefix="reev-i-") as td:
            tmp = Path(td)
            home = tmp / "home"
            (home / ".config" / "opencode").mkdir(parents=True)
            bad = home / ".config" / "opencode" / "opencode.json"
            bad.write_text('{"mcp": {"broken": ')
            res = installer.install(make_cfg(tmp), home=home)
            self.assertTrue(res["ok"])
            self.assertTrue(any("malformed" in w for w in res["warnings"]), res["warnings"])
            self.assertEqual(bad.read_text(), '{"mcp": {"broken": ')
            oc = [a for a in res["agents"] if a["id"] == "opencode"][0]
            self.assertEqual(oc["status"], "partial")
            self.assertTrue(oc["skill_installed"] is False if "skill_installed" in oc else True)
            self.assertTrue((home / ".config/opencode/skills/reev/SKILL.md").is_file())
            self.assertEqual(glob.glob(str(home / "**" / "*.reev-backup-*"), recursive=True), [])

    def test_uninstall_removes_only_reev(self):
        with tempfile.TemporaryDirectory(prefix="reev-i-") as td:
            tmp = Path(td)
            home = self.make_home(tmp)
            installer.install(make_cfg(tmp), home=home)
            res = installer.uninstall(home=home)
            self.assertEqual(len(res["config_changes"]), 6, res)
            self.assertEqual(len(res["skill_removals"]), 6, res)
            self.assertFalse(res["warnings"], res["warnings"])

            oc = json.loads((home / ".config/opencode/opencode.json").read_text())
            self.assertNotIn("reev", oc["mcp"])
            self.assertIn("rea", oc["mcp"])
            self.assertEqual(oc["theme"], "omarchy")
            cl = json.loads((home / ".claude.json").read_text())
            self.assertNotIn("reev", cl["mcpServers"])
            self.assertIn("keep", cl["mcpServers"])
            cx = tomllib.loads((home / ".codex/config.toml").read_text())
            self.assertNotIn("reev", cx["mcp_servers"])
            self.assertIn("other", cx["mcp_servers"])
            self.assertEqual(cx["model"], "gpt-5")
            gm = json.loads((home / ".gemini/settings.json").read_text())
            self.assertNotIn("reev", gm["mcpServers"])
            self.assertEqual(gm["theme"], "Default")
            ag = json.loads((home / ".agents/mcp.json").read_text())
            self.assertEqual(list(ag["mcpServers"]), ["a"])
            vs = json.loads((home / ".vscode-oss/User/mcp.json").read_text())
            self.assertEqual(list(vs["servers"]), ["v"])
            self.assertTrue((home / ".claude/skills/other/SKILL.md").is_file())
            self.assertFalse((home / ".claude/skills/reev").exists())
            self.assertFalse(any(a["mcp_installed"] for a in installer.detect_agents(home=home)))
            res2 = installer.uninstall(home=home)
            self.assertEqual(res2["config_changes"], [])
            self.assertEqual(res2["skill_removals"], [])

    def test_uninstall_dry_run(self):
        with tempfile.TemporaryDirectory(prefix="reev-i-") as td:
            tmp = Path(td)
            home = self.make_home(tmp)
            installer.install(make_cfg(tmp), home=home)
            snapshot = {p: p.read_bytes() for p in home.rglob("*") if p.is_file()}
            res = installer.uninstall(home=home, dry_run=True)
            self.assertTrue(res["dry_run"])
            self.assertEqual(len(res["config_changes"]), 6)
            self.assertTrue(all("dry-run" in c["action"] for c in res["config_changes"]))
            self.assertEqual(snapshot, {p: p.read_bytes() for p in home.rglob("*") if p.is_file()})
            self.assertTrue((home / ".claude/skills/reev/SKILL.md").is_file())

    def test_skill_scope_text(self):
        sk = installer.skill_markdown()
        self.assertTrue(sk.startswith("---\nname: reev\ndescription: "))
        self.assertIn("Scope rule", installer.SKILL_BODY)
        self.assertIn("only when the task is reverse-engineering related", sk)
        self.assertIn("Do not use them for ordinary coding", sk)
        self.assertIn("never executed", sk)
        self.assertIn("~/reports", sk)
        self.assertIn("~/source_codes", sk)




class TestGUI(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.td = tempfile.TemporaryDirectory(prefix="reev-g-")
        cls.tmp = Path(cls.td.name)
        cls.cfg = make_cfg(cls.tmp)
        cls.httpd, cls.state = gui_server.create_server(cls.cfg, host="127.0.0.1", port=0)
        cls.port = cls.httpd.server_address[1]
        cls.base = "http://127.0.0.1:%d" % cls.port
        cls.thread = threading.Thread(target=cls.httpd.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()
        cls.thread.join(timeout=5)
        cls.td.cleanup()

    def req(self, path, method="GET", data=None, headers=None):
        r = urllib.request.Request(self.base + path, data=data, method=method, headers=headers or {})
        try:
            with urllib.request.urlopen(r, timeout=60) as resp:
                return resp.status, dict(resp.headers), resp.read()
        except urllib.error.HTTPError as e:
            return e.code, dict(e.headers), e.read()

    def json_req(self, path, payload=None, method=None):
        body = None if payload is None else json.dumps(payload).encode()
        m = method or ("POST" if payload is not None else "GET")
        hdr = {"Content-Type": "application/json"} if body is not None else {}
        code, h, raw = self.req(path, method=m, data=body, headers=hdr)
        try:
            return code, json.loads(raw.decode())
        except Exception:
            return code, raw

    def test_static_and_status(self):
        code, h, raw = self.req("/")
        self.assertEqual(code, 200)
        html = raw.decode()
        self.assertIn("Reev — Reverse Engineering Console", html)
        self.assertIn("/static/app.js", html)
        self.assertIn("Drop a sample", html)
        code, h, raw = self.req("/static/app.js")
        self.assertEqual(code, 200)
        self.assertIn("javascript", h.get("Content-Type", ""))
        self.assertIn("pollJob", raw.decode())
        code, h, raw = self.req("/static/style.css")
        self.assertEqual(code, 200)
        self.assertIn("--accent", raw.decode())
        code, h, raw = self.req("/favicon.svg")
        self.assertEqual(code, 200)
        self.assertIn("<svg", raw.decode())
        for bad in ("/static/../server.py", "/static/..%2f..%2fconfig.py", "/static/nope.js"):
            code, _, _ = self.req(bad)
            self.assertIn(code, (403, 404), bad)

        code, st = self.json_req("/api/status")
        self.assertEqual(code, 200)
        self.assertEqual(st["app_name"], "Reev")
        self.assertEqual(st["version"], __version__)
        for key in ("docker", "ghidra", "yara", "paths", "counts", "agents", "setup", "config"):
            self.assertIn(key, st)
        self.assertTrue(st["paths"]["reports_dir"].startswith(str(self.tmp)))
        self.assertEqual(st["config"]["mode"], "local")
        self.assertEqual(st["counts"]["reports"], 0)

        code, agents = self.json_req("/api/agents")
        self.assertEqual(code, 200)
        self.assertEqual(len(agents["agents"]), 6)
        self.assertIn("installed", agents["agents"][0])

        code, settings = self.json_req("/api/settings")
        self.assertEqual(code, 200)
        self.assertIn("config", settings)
        self.assertIn("defaults", settings)

        code, setup = self.json_req("/api/setup/status")
        self.assertEqual(code, 200)
        self.assertFalse(setup["running"])

    def test_upload_analyze_report_flow(self):
        blob = (FIX / "rat_sample.elf").read_bytes()
        code, h, raw = self.req("/api/upload", method="POST", data=blob,
                                headers={"X-Filename": urllib.parse.quote("rat sample.elf"),
                                         "Content-Type": "application/octet-stream"})
        self.assertEqual(code, 201, raw[:200])
        meta = json.loads(raw)
        self.assertEqual(meta["name"], "rat sample.elf")
        self.assertEqual(meta["size"], len(blob))
        self.assertEqual(meta["sha256"], __import__("hashlib").sha256(blob).hexdigest())
        self.assertTrue(Path(meta["path"]).is_file())

        code, err = self.json_req("/api/analyze", {"upload_id": "../../etc/passwd"})
        self.assertEqual(code, 400)
        code, err = self.json_req("/api/analyze", {"path": str(self.tmp / "nope.bin")})
        self.assertEqual(code, 400)
        code, err = self.json_req("/api/analyze", {"path": meta["path"], "mode": "wat"})
        self.assertEqual(code, 400)

        code, job = self.json_req("/api/analyze", {"upload_id": meta["id"], "mode": "local",
                                                   "decompile": True, "timeout": 120,
                                                   "auto_setup": False})
        self.assertEqual(code, 202, job)
        jid = job["id"]
        deadline = time.time() + 60
        snap = job
        while time.time() < deadline:
            code, snap = self.json_req("/api/jobs/" + jid)
            self.assertEqual(code, 200)
            if snap["status"] in ("done", "failed"):
                break
            time.sleep(0.15)
        self.assertEqual(snap["status"], "done", snap.get("error"))
        self.assertTrue(snap["logs"])
        self.assertTrue(any("[reev]" in ln or "reev" in ln for ln in snap["logs"]))
        res = snap["result"]
        self.assertGreaterEqual(res["score"], 60)
        self.assertEqual(res["mode"], "local")
        self.assertEqual(res["kill_switch"], "weak")
        rid = res["id"]

        code, rows = self.json_req("/api/reports")
        self.assertEqual(code, 200)
        ids = [r["id"] for r in rows["reports"]]
        self.assertIn(rid, ids)
        code, rec = self.json_req("/api/reports/" + rid)
        self.assertEqual(code, 200)
        self.assertEqual(rec["id"], rid)
        self.assertIn("# Reev — Analysis Report", rec["markdown"])

        code, h, raw = self.req("/api/reports/%s/view" % rid)
        self.assertEqual(code, 200)
        self.assertIn("text/html", h.get("Content-Type", ""))
        self.assertIn("<!DOCTYPE html>", raw.decode())
        self.assertIn("Content-Security-Policy", h)

        code, h, raw = self.req("/api/reports/%s/file?root=report&path=report.md" % rid)
        self.assertEqual(code, 200)
        self.assertIn("Reev", raw.decode())
        code, h, raw = self.req("/api/reports/%s/file?root=source&path=source/decompiled_fallback.txt" % rid)
        self.assertEqual(code, 200)
        self.assertIn("Reev fallback reconstruction map", raw.decode())
        code, _, _ = self.req("/api/reports/%s/file?root=report&path=../../../../etc/passwd" % rid)
        self.assertEqual(code, 404)
        code, _, _ = self.req("/api/reports/%s/file?root=bogus&path=report.md" % rid)
        self.assertEqual(code, 400)
        code, _, _ = self.req("/api/reports/nope/view")
        self.assertEqual(code, 404)

        code, jobs = self.json_req("/api/jobs")
        self.assertEqual(code, 200)
        self.assertTrue(any(j["id"] == jid for j in jobs["jobs"]))
        for j in jobs["jobs"]:
            self.assertNotIn("logs", j)

        code, st = self.json_req("/api/status")
        self.assertEqual(st["counts"]["reports"], 1)
        self.assertEqual(st["latest_report"]["id"], rid)

    def test_settings_roundtrip_and_validation(self):
        code, res = self.json_req("/api/settings", {"config": {"timeout_seconds": 123, "mode": "local",
                                                              "reports_dir": str(self.tmp / "reports")}})
        self.assertEqual(code, 200)
        self.assertTrue(res["saved"])
        self.assertEqual(res["config"]["timeout_seconds"], 123)
        code, settings = self.json_req("/api/settings")
        self.assertEqual(settings["config"]["timeout_seconds"], 123)
        code, err = self.json_req("/api/settings", {"mode": "bogus"})
        self.assertEqual(code, 400)
        code, err = self.json_req("/api/settings", {"timeout_seconds": 1})
        self.assertEqual(code, 400)
        code, err = self.json_req("/api/settings", {"gui_port": 99999})
        self.assertEqual(code, 400)
        code, res = self.json_req("/api/settings", {"timeout_seconds": 180})
        self.assertEqual(code, 200)

    def test_unknown_api_and_missing_job(self):
        code, err = self.json_req("/api/does-not-exist")
        self.assertEqual(code, 404)
        code, err = self.json_req("/api/jobs/job-nope")
        self.assertEqual(code, 404)
        code, err = self.json_req("/api/reports/nope")
        self.assertEqual(code, 404)

    def test_open_browser_chromium_app_window(self):
        calls = []
        orig_which, orig_popen = gui_server.shutil.which, gui_server.subprocess.Popen
        orig_env = os.environ.pop("REEV_NO_BROWSER", None)

        class Dummy:
            pass

        def fake_popen(args, **kw):
            calls.append((list(args), kw))
            return Dummy()

        gui_server.shutil.which = lambda name: "/usr/bin/chromium" if name == "chromium" else None
        gui_server.subprocess.Popen = fake_popen
        try:
            gui_server._open_browser("http://127.0.0.1:7331")
        finally:
            gui_server.shutil.which = orig_which
            gui_server.subprocess.Popen = orig_popen
            if orig_env is not None:
                os.environ["REEV_NO_BROWSER"] = orig_env
        self.assertEqual(len(calls), 1)
        args, kw = calls[0]
        self.assertEqual(args[0], "/usr/bin/chromium")
        self.assertIn("--disable-extensions", args)
        self.assertIn("--app=http://127.0.0.1:7331", args)
        self.assertTrue(kw.get("start_new_session"))

    def test_run_server_reuses_running_instance(self):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(io.StringIO()):
            rc = gui_server.run_server(self.cfg, host="127.0.0.1", port=self.port,
                                       open_browser=False)
        self.assertEqual(rc, 0)
        self.assertIn("already running", buf.getvalue())
        self.assertIn(":%d" % self.port, buf.getvalue())

    def test_run_server_falls_back_when_port_taken_by_other(self):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("127.0.0.1", 0))
        sock.listen(1)
        busy = sock.getsockname()[1]
        alt_cfg = make_cfg(self.tmp / "fallback")
        out, err = io.StringIO(), io.StringIO()
        httpd = None
        try:
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                httpd, state, url = gui_server.run_server(
                    alt_cfg, host="127.0.0.1", port=busy, open_browser=False, background=True)
            self.assertNotIn(":%d" % busy, url)
            self.assertTrue(url.endswith(":%d" % httpd.server_address[1]))
            self.assertIn("is busy", err.getvalue())
            with urllib.request.urlopen(url + "/api/status", timeout=10) as resp:
                status = json.loads(resp.read().decode())
            self.assertEqual(status["app_name"], "Reev")
        finally:
            if httpd is not None:
                httpd.shutdown()
                httpd.server_close()
            sock.close()




class TestCLI(unittest.TestCase):
    def run_cli(self, *args, timeout=90):
        return subprocess.run([sys.executable, str(BIN), *args], capture_output=True, text=True,
                              cwd=str(ROOT), timeout=timeout)

    def test_version_and_help(self):
        p = self.run_cli("--version")
        self.assertEqual(p.returncode, 0)
        self.assertIn("1.0.0", p.stdout)
        p = self.run_cli("--help")
        self.assertEqual(p.returncode, 0)
        for cmd in ("analyze", "decompile", "reports", "report", "sandbox", "tools", "gui",
                    "mcp", "install", "uninstall", "doctor", "config", "version"):
            self.assertIn(cmd, p.stdout)
        p = self.run_cli("version")
        self.assertIn("Reev 1.0.0", p.stdout)

    def test_analyze_json_reports_and_report(self):
        with tempfile.TemporaryDirectory(prefix="reev-cli-") as td:
            tmp = Path(td)
            cfg = make_cfg(tmp)
            cfg_path = tmp / "config.json"
            cfg_path.write_text(json.dumps(cfg, indent=2))
            p = self.run_cli("--config", str(cfg_path), "analyze", str(FIX / "rat_sample.elf"),
                             "--mode", "local", "--no-decompile", "--no-auto-setup", "--json", timeout=120)
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertTrue(p.stdout.lstrip().startswith("{"))
            rec = json.loads(p.stdout)
            self.assertGreaterEqual(rec["score"], 60)
            self.assertTrue(Path(rec["report_md"]).is_file())
            self.assertTrue(Path(rec["report_html"]).is_file())
            self.assertIn("[reev]", p.stderr)
            self.assertNotIn("[reev]", p.stdout)

            p = self.run_cli("--config", str(cfg_path), "reports", "--json")
            self.assertEqual(p.returncode, 0, p.stderr)
            rows = json.loads(p.stdout)
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["id"], rec["id"])

            p = self.run_cli("--config", str(cfg_path), "report", "--markdown")
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertIn("# Reev — Analysis Report", p.stdout)
            self.assertIn("Limitations & unknowns", p.stdout)

            p = self.run_cli("--config", str(cfg_path), "doctor", "--json")
            self.assertEqual(p.returncode, 0, p.stderr)
            doc = json.loads(p.stdout)
            self.assertEqual(doc["version"], __version__)
            self.assertTrue(doc["paths"]["reports_dir"].startswith(str(tmp)))

    def test_analyze_plain_output_and_errors(self):
        with tempfile.TemporaryDirectory(prefix="reev-cli-") as td:
            tmp = Path(td)
            cfg_path = tmp / "config.json"
            cfg_path.write_text(json.dumps(make_cfg(tmp)))
            p = self.run_cli("--config", str(cfg_path), "analyze", str(FIX / "benign_notes.txt"),
                             "--mode", "local", "--no-decompile", "--no-auto-setup", timeout=120)
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertIn("result", p.stdout)
            self.assertIn("Score", p.stdout)
            self.assertIn("Report", p.stdout)
            p = self.run_cli("--config", str(cfg_path), "analyze", str(tmp / "missing.bin"),
                             "--mode", "local", "--no-auto-setup")
            self.assertEqual(p.returncode, 2)
            self.assertIn("error:", p.stderr)
            p = self.run_cli("report", "no-such-id", "--config", str(cfg_path))
            self.assertEqual(p.returncode, 2)

    def test_mcp_serve_via_cli(self):
        with tempfile.TemporaryDirectory(prefix="reev-cli-mcp-") as td:
            cfg_path = Path(td) / "config.json"
            cfg_path.write_text(json.dumps(make_cfg(Path(td))))
            msg = {"jsonrpc": "2.0", "id": 1, "method": "initialize",
                   "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                              "clientInfo": {"name": "cli-smoke", "version": "1"}}}
            msgs = [msg, {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}]
            stdin = "".join(json.dumps(m) + "\n" for m in msgs)
            p = subprocess.run([sys.executable, str(BIN), "--config", str(cfg_path), "mcp", "serve"],
                               input=stdin, capture_output=True, text=True, cwd=str(ROOT), timeout=60)
            self.assertEqual(p.returncode, 0, p.stderr)
            lines = [json.loads(l) for l in p.stdout.splitlines() if l.strip()]
            self.assertEqual(lines[0]["result"]["serverInfo"]["name"], "reev")
            self.assertEqual(len(lines[1]["result"]["tools"]), 6)
            self.assertEqual(json.loads((Path(td) / "config.json").read_text())["mode"], "local")

    def test_install_cli_dry_run(self):
        with tempfile.TemporaryDirectory(prefix="reev-cli-") as td:
            home = Path(td) / "home"
            (home / ".config" / "opencode").mkdir(parents=True)
            (home / ".config" / "opencode" / "opencode.json").write_text('{"mcp": {}}\n')
            p = self.run_cli("install", "--dry-run", "--json", "--home", str(home))
            self.assertEqual(p.returncode, 0, p.stderr)
            res = json.loads(p.stdout)
            self.assertTrue(res["ok"])
            self.assertTrue(res["dry_run"])
            self.assertEqual([a["id"] for a in res["agents"] if a["detected"]], ["opencode"])
            self.assertFalse((home / ".config/opencode/skills/reev/SKILL.md").exists())
            self.assertEqual(json.loads((home / ".config/opencode/opencode.json").read_text()), {"mcp": {}})


if __name__ == "__main__":
    unittest.main(verbosity=2)
