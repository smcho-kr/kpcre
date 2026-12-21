#!/usr/bin/env python3
"""Build the vendored engine in userspace and compare interpreter/JIT results."""
import os
from pathlib import Path
import re
import shlex
import subprocess
import tempfile

repo = Path(__file__).resolve().parent.parent
source = repo / "pcre2"
objects = re.findall(r"\bpcre2\w*\.o\b", (source / "Makefile").read_text())
assert len(objects) == len(set(objects)) and "pcre2posix.o" in objects
with tempfile.TemporaryDirectory(prefix="kpcre-match-modes-") as work:
    for width in (8, 16, 32):
        binary = Path(work) / f"match-modes-{width}"
        files = [source / name.replace(".o", ".c") for name in objects
                 if width == 8 or name != "pcre2posix.o"]
        cc = shlex.split(os.environ.get("CC", "cc"))
        subprocess.run(cc + ["-std=gnu99", "-O1", "-DHAVE_CONFIG_H",
                             f"-DPCRE2_CODE_UNIT_WIDTH={width}", f"-I{source}",
                             *map(str, files), str(repo / "tests/match_modes_test.c"),
                             "-o", str(binary)], check=True)
        subprocess.run([str(binary)], check=True)
