#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REEV="${REEV:-$ROOT/bin/reev}"

echo "== doctor =="
"$REEV" doctor

echo
echo "== analyze ELF fixture =="
"$REEV" analyze "$ROOT/tests/fixtures/rat_sample.elf"

echo
echo "== analyze obfuscated JS fixture =="
"$REEV" analyze "$ROOT/tests/fixtures/obfuscated.js"

echo
echo "== decompile ELF fixture =="
"$REEV" decompile "$ROOT/tests/fixtures/rat_sample.elf"

echo
echo "== stored reports =="
"$REEV" reports

echo
echo "Open the GUI with: $REEV gui"
