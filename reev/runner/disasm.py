"""Linear disassembly via binutils objdump (passive, no execution)."""
from __future__ import annotations

import re
import shutil
from pathlib import Path

from . import util

INSN_RE = re.compile(r"^\s*[0-9a-f]+:\s+", re.M)
LABEL_RE = re.compile(r"^([0-9a-fA-F]+)\s+<([^>]+)>:\s*$", re.M)


def disassemble(sample_path: Path, out_dir: Path, timeout: int = 240,
                max_chars: int = 32 << 20) -> dict:
    objdump = shutil.which("objdump")
    res = {"engine": "objdump", "available": False, "path": None,
           "instructions": 0, "functions": 0, "truncated": False, "note": None}
    if not objdump:
        res["note"] = "objdump not installed"
        return res
    rc, out, err = util.run_cmd([objdump, "-d", "-M", "intel", str(sample_path)], timeout=timeout)
    if rc != 0 or not out.strip():
        rc2, out2, err2 = util.run_cmd([objdump, "-d", str(sample_path)], timeout=timeout)
        if rc2 == 0 and out2.strip():
            out = out2
            rc = rc2
        else:
            res["note"] = ("objdump failed rc=%d: %s" % (rc, (err or "").strip()[:300])) or "objdump produced no output"
            return res
    if len(out) > max_chars:
        out = out[:max_chars] + "\n... [truncated at %d bytes]\n" % max_chars
        res["truncated"] = True
    art = out_dir / "artifacts"
    art.mkdir(parents=True, exist_ok=True)
    path = art / "disassembly.asm"
    util.write_text(path, out)
    res["available"] = True
    res["path"] = "artifacts/disassembly.asm"
    res["instructions"] = len(INSN_RE.findall(out))
    labels = LABEL_RE.findall(out)
    res["functions"] = [{"addr": a, "name": n} for a, n in labels[:5000]]
    res["function_count"] = len(labels)
    return res
