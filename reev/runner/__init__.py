"""Reev analysis runner. Runs inside the Docker sandbox (or static-only locally).

No function in this package executes the analysed sample. The runner only
parses bytes and invokes passive inspection tools (file/readelf/objdump/
strings/Ghidra/upx -d) on copies.
"""
