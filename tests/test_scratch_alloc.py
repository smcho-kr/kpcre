#!/usr/bin/env python3
"""Exercise production scratch allocation branches and JIT FPU boundaries with allocator callbacks."""
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import tempfile

repo = Path(__file__).resolve().parent.parent
with tempfile.TemporaryDirectory(prefix="kpcre-scratch-") as temporary:
    work = Path(temporary)
    source = work / "pcre2"
    shutil.copytree(repo / "pcre2", source,
                    ignore=shutil.ignore_patterns("*.o", "*.ko", ".*.cmd", "*.mod.c"))
    # Exercise the kernel FPU guard while executing real userspace JIT code.
    header = source / "pcre2_jit_match_inc.h"
    guard = "#if defined(__KERNEL__) && defined(CONFIG_X86)"
    text = header.read_text()
    assert text.count(guard) == 1
    header.write_text('#include "scratch_alloc_test.h"\n' + text.replace(guard, "#if 1"))
    header = source / "pcre2_jit_misc_inc.h"
    header.write_text(header.read_text().replace(guard, "#if 1"))
    objects = re.findall(r"\bpcre2\w*\.o\b", (source / "Makefile").read_text())
    sources = [source / (name[:-2] + ".c") for name in objects]
    assert sources and len(sources) == len(set(sources))
    executable = work / "test"
    command = shlex.split(os.environ.get("CC", "cc"))
    command += shlex.split(os.environ.get("CFLAGS", "-O1 -g"))
    command += ["-std=gnu99", "-DHAVE_CONFIG_H", "-DPCRE2_CODE_UNIT_WIDTH=8",
                "-I" + str(source), "-I" + str(work),
                "-I" + str(repo / "tests")]
    command += [str(path) for path in sources]
    command += [str(repo / "tests/scratch_alloc_test.c"), "-o", str(executable)]
    subprocess.run(command, check=True)
    subprocess.run([str(executable)], check=True)
