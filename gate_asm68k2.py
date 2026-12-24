#!/usr/bin/env python3
"""Gate asm68k2.py against every existing asm68k-py golden.

Prints PASS/FAIL per item with size/md5 read back from disk.
Exit 0 only when every gate passes.  Temp files under /tmp.
The old assembler (asm68k.py) is the oracle for the differential
spot-check; nothing here modifies existing files or build pipelines.
"""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
HOME = Path.home()
NEW = HERE / "asm68k2.py"
OLD = HERE / "asm68k.py"
RESULTS = []


def bsd_sum(data: bytes) -> int:
    s = 0
    for b in data:
        s = ((s >> 1) | ((s & 1) << 15)) & 0xFFFF
        s = (s + b) & 0xFFFF
    return s


def md5_of(path: Path) -> str:
    return hashlib.md5(path.read_bytes()).hexdigest()


def report(name, ok, detail):
    RESULTS.append((name, ok))
    print(f"{'PASS' if ok else 'FAIL'}  {name}: {detail}", flush=True)


SKIPPED = []


def report_skip(name, detail):
    # Local-only gates (inputs not in this repo) skip cleanly so the
    # public tree can run the rest standalone.
    SKIPPED.append(name)
    print(f"SKIP  {name}: {detail}", flush=True)


def run(cmd, cwd=None):
    t0 = time.time()
    r = subprocess.run([sys.executable] + [str(c) for c in cmd],
                       capture_output=True, text=True, cwd=cwd)
    return r, time.time() - t0


def differential_source() -> str:
    """Generated instruction snippets: EA modes x sizes for the
    mnemonics the old assembler supports, incl. modes the goldens
    rarely use (PC-relative index, abs.L, reglist both ways)."""
    lines = ["        ORG $1000", "START   NOP"]
    eas = ["D3", "(A2)", "(A2)+", "-(A2)", "16(A2)", "-8(A2)",
           "8(A2,D4.W)", "8(A2,D4.L)", "8(A2,A5.W)",
           "$1234", "$123456", "TARGET", "TARGET(PC)",
           "TARGET(PC,D4.W)", "TARGET(PC,A5.L)"]
    for sz in "BWL":
        for ea in eas:
            lines.append(f"        MOVE.{sz} {ea},D1")
            lines.append(f"        MOVE.{sz} D1,{ea}")
        for mn in ("ADD", "SUB", "AND", "OR", "CMP"):
            for ea in eas:
                lines.append(f"        {mn}.{sz} {ea},D2")
            lines.append(f"        {mn}.{sz} #$5A,D2")
            lines.append(f"        {mn}.{sz} #$5A,(A3)")
        for mn in ("CLR", "NEG", "NOT", "TST"):
            for ea in eas[1:]:
                lines.append(f"        {mn}.{sz} {ea}")
        for mn in ("ORI", "ANDI", "SUBI", "ADDI", "EORI", "CMPI"):
            lines.append(f"        {mn}.{sz} #$A5,D0")
            lines.append(f"        {mn}.{sz} #$A5,4(A6)")
        lines.append(f"        EOR.{sz} D3,D4")
        lines.append(f"        EOR.{sz} D3,(A4)")
        lines.append(f"        ADDQ.{sz} #8,D0")
        lines.append(f"        SUBQ.{sz} #1,(A5)")
        lines.append(f"        ADDA.{sz} (A1),A3" if sz != "B"
                     else "        ADDA.W (A1),A3")
        lines.append(f"        CMPA.{sz} #$100,A3" if sz != "B"
                     else "        CMPA.W #$100,A3")
        lines.append(f"        ADDX.{sz} D1,D2")
        lines.append(f"        SUBX.{sz} -(A1),-(A2)")
        lines.append(f"        CMPM.{sz} (A1)+,(A2)+")
        for mn in ("ASL", "ASR", "LSL", "LSR", "ROL", "ROR",
                   "ROXL", "ROXR"):
            lines.append(f"        {mn}.{sz} #3,D1")
            lines.append(f"        {mn}.{sz} D2,D1")
        lines.append(f"        MOVEA.{sz} $2000,A4" if sz != "B"
                     else "        MOVEA.W $2000,A4")
    for mn in ("ASL", "ASR", "LSL", "LSR", "ROL", "ROR", "ROXL", "ROXR"):
        lines.append(f"        {mn} (A2)")
        lines.append(f"        {mn} $2000")
    for mn in ("BTST", "BCLR", "BSET"):
        lines.append(f"        {mn} #7,D0")
        lines.append(f"        {mn} D1,(A2)")
        lines.append(f"        {mn} #31,$2000")
    for mn in ("MULU", "MULS", "DIVU", "DIVS"):
        for ea in eas:
            lines.append(f"        {mn} {ea},D5")
    for mn in ("LEA", "PEA", "JMP", "JSR"):
        for ea in ("(A2)", "16(A2)", "8(A2,D4.W)", "$1234",
                   "$123456", "TARGET(PC)", "TARGET(PC,D4.W)"):
            if mn == "LEA":
                lines.append(f"        LEA {ea},A0")
            elif mn in ("JMP", "JSR") and ea == "TARGET(PC,D4.W)":
                continue
            else:
                lines.append(f"        {mn} {ea}")
    lines += [
        "        MOVEM.L D0-D7/A0-A6,-(A7)",
        "        MOVEM.L (A7)+,D0-D7/A0-A6",
        "        MOVEM.W D0/D2/A1,(A3)",
        "        MOVEM.W (A3),D0/D2/A1",
        "        EXG D1,D2",
        "        EXG A1,A2",
        "        EXG D1,A2",
        "        EXG A2,D1",
        "        SWAP D0",
        "        EXT.W D0",
        "        EXT.L D0",
        "        MOVEQ #-1,D7",
        "        MOVEQ #$7F,D0",
        "        ABCD D1,D2",
        "        ABCD -(A1),-(A2)",
        "        MOVE SR,D0",
        "        MOVE D0,SR",
        "        MOVE CCR,D0",
        "        MOVE D0,CCR",
        "        MOVE USP,A0",
        "        MOVE A0,USP",
        "        ORI #$0700,SR",
        "        ANDI #$F8FF,SR",
        "        EORI #$0010,CCR",
        "BACK    NOP",
        "        BRA BACK",
        "        BRA.S BACK",
        "        BRA.W BACK",
        "        BSR FWD",
        "        BEQ FWD",
        "        BNE.S FWD",
        "        DBRA D0,BACK",
        "        DBF D0,BACK",
        "        DBNE D1,FWD",
        "        DBMI D2,BACK",
        "FWD     NOP",
        "        DC.B 1,2,'A',\"BC\",$FF",
        "        DC.W 1,$1234,-1,'AB'",
        "        DC.L $12345678,TARGET,-1",
        "        DC.B 'hello',0",
        "        EVEN",
        "        DC.B 9",
        "        ALIGN 4",
        "        DS.B 3",
        "        DS.W 2",
        "        DS.L 1",
        "TARGET  RTS",
        "        END START",
    ]
    return "\n".join(lines) + "\n"


def main() -> int:
    tmp = Path(tempfile.mkdtemp(prefix="gate_asm68k2_"))
    print(f"gate_asm68k2: temp dir {tmp}", flush=True)

    # a. tests/test1..6 vs .c goldens
    for i in range(1, 7):
        r, dt = run([NEW, HERE / f"tests/test{i}.asm",
                     "-o", tmp / f"t{i}.c",
                     "--check", HERE / f"tests/test{i}.c"])
        ok = r.returncode == 0 and "check OK: identical" in r.stdout
        size = re.search(r"identical \((\d+) bytes\)", r.stdout)
        report(f"a. tests/test{i} --check", ok,
               f"{size.group(1) if size else '?'} bytes, {dt:.1f}s")

    # b. EhBASIC v3.54 -> 16,384B identical
    r, dt = run([NEW, HERE / "third_party/ehbasic/basic68k.asm",
                 "-o", tmp / "eh.c", "--bin", tmp / "eh.bin",
                 "--check", HERE / "third_party/ehbasic/EhBASICv354.txt"])
    ok = r.returncode == 0 and "identical (16384 bytes)" in r.stdout
    report("b. EhBASIC v3.54 --check", ok,
           f"check 16384 bytes, bin {len((tmp/'eh.bin').read_bytes())}B "
           f"md5 {md5_of(tmp/'eh.bin')}, {dt:.1f}s")

    # c/d. shaped 3.52 inputs
    for tag, src, exp_size, exp_md5 in (
            ("c. board 3.52 shaped",
             HOME / "workspace/msbasic-68k/asmx/board352/work/BOARD352-SIM.txt",
             13774, "11e3887debe877d627a320ec9937e641"),
            ("d. X68K 3.52 shaped (raw)",
             HOME / "workspace/msbasic-68k/asmx/human/SLOT6.TXT",
             13896, "90c002371e3edaba39a1fa0bbdbf9049")):
        if not src.exists():
            report_skip(tag, f"input not present ({src.name})")
            continue
        out = tmp / (tag.split()[0] + ".bin")
        r, dt = run([NEW, src, "-o", tmp / "x.c", "--bin", out])
        data = out.read_bytes() if out.exists() else b""
        ok = (r.returncode == 0 and len(data) == exp_size
              and hashlib.md5(data).hexdigest() == exp_md5)
        report(tag, ok,
               f"{len(data)}B md5 {hashlib.md5(data).hexdigest()}, {dt:.1f}s")

    # e. MS-BASIC redesign pins (read from build.py on disk)
    build_py_path = HOME / "workspace/msbasic-68k/redesign/build.py"
    if not build_py_path.exists():
        for v in ("rd-c", "rvm", "r28-64k"):
            report_skip(f"e. MS-BASIC {v} pin", "msbasic-68k tree not present")
        pins = None
    else:
        build_py = build_py_path.read_text()
        pins = {}
    for v in (("rd-c", "rvm", "r28-64k") if pins is not None else ()):
        m = re.search(rf'"{v}": \(.*?(\d+),\s*(\d+),\s*None\)',
                      build_py, re.S)
        pins[v] = (int(m.group(1)), int(m.group(2))) if m else None
    for v in (("rd-c", "rvm", "r28-64k") if pins else ()):
        src = HOME / f"workspace/msbasic-68k/redesign/msbasic68k-{v}.asm"
        if not src.exists():
            report_skip(f"e. MS-BASIC {v} pin", "combined source not present")
            continue
        out = tmp / f"{v}.bin"
        r, dt = run([NEW, src, "-o", tmp / f"{v}.c", "--bin", out,
                     "--list", tmp / f"{v}.lst"])
        data = out.read_bytes() if out.exists() else b""
        exp = pins[v]
        ok = (r.returncode == 0 and exp is not None
              and len(data) == exp[0] and bsd_sum(data) == exp[1])
        report(f"e. MS-BASIC {v} pin", ok,
               f"{len(data)}B BSD {bsd_sum(data)} md5 "
               f"{hashlib.md5(data).hexdigest()} "
               f"(pin {exp[0]}/{exp[1]}), {dt:.1f}s")

    # f. differential vs old assembler on generated snippets
    src = tmp / "diff.asm"
    src.write_text(differential_source())
    n_lines = len(src.read_text().splitlines())
    r_old, _ = run([OLD, src, "-o", tmp / "diff-old.c",
                    "--bin", tmp / "diff-old.bin"])
    r_new, dt = run([NEW, src, "-o", tmp / "diff-new.c",
                     "--bin", tmp / "diff-new.bin"])
    old_b = (tmp / "diff-old.bin").read_bytes() \
        if (tmp / "diff-old.bin").exists() else b""
    new_b = (tmp / "diff-new.bin").read_bytes() \
        if (tmp / "diff-new.bin").exists() else b""
    diffs = [i for i in range(min(len(old_b), len(new_b)))
             if old_b[i] != new_b[i]]
    ok = (r_old.returncode == 0 and r_new.returncode == 0
          and old_b == new_b)
    report("f. differential vs old (generated)", ok,
           f"{n_lines} lines, {len(new_b)}B, {len(diffs)} byte diffs"
           + (f" first at ${diffs[0]:X}" if diffs else "")
           + f", {dt:.1f}s")
    if r_old.returncode != 0:
        print("   old stderr:", r_old.stderr.strip()[:300])
    if r_new.returncode != 0:
        print("   new stderr:", r_new.stderr.strip()[:300])

    # f2. .S out-of-range: old truncates silently, new must error
    src = tmp / "strunc.asm"
    src.write_text("        ORG $1000\n"
                   "        BRA.S FAR\n"
                   + "        DS.B 200\n"
                   + "FAR     RTS\n        END\n")
    r_old, _ = run([OLD, src, "-o", tmp / "s-old.c",
                    "--bin", tmp / "s-old.bin"])
    r_new, _ = run([NEW, src, "-o", tmp / "s-new.c",
                    "--bin", tmp / "s-new.bin"])
    ok = (r_new.returncode == 2 and "Traceback" not in r_new.stderr
          and "out of range" in r_new.stderr)
    report("f2. .S out-of-range is an error (new)", ok,
           f"new exit {r_new.returncode}, old exit {r_old.returncode} "
           f"(old truncates: {r_old.returncode == 0})")

    # f3. bad input: graceful error, no traceback
    src = tmp / "garbage.asm"
    src.write_text("* comment\n\tFROBNICATE\tD0,D1\n\tMOVE.\n")
    r_new, _ = run([NEW, src, "-o", tmp / "g.c"])
    ok = r_new.returncode == 2 and "Traceback" not in r_new.stderr
    report("f3. garbage input graceful error", ok,
           f"exit {r_new.returncode}: {r_new.stderr.strip()[:120]}")

    # f4. INCLUDE missing / cycle
    src = tmp / "incmiss.asm"
    src.write_text('        INCLUDE "no-such-file.inc"\n        END\n')
    r_new, _ = run([NEW, src, "-o", tmp / "i.c"])
    ok = r_new.returncode == 2 and "not found" in r_new.stderr
    report("f4. INCLUDE missing is an error", ok,
           f"exit {r_new.returncode}")
    (tmp / "cyc1.inc").write_text('        INCLUDE "cyc2.inc"\n')
    (tmp / "cyc2.inc").write_text('        INCLUDE "cyc1.inc"\n')
    src = tmp / "cyctop.asm"
    src.write_text('        INCLUDE "cyc1.inc"\n        END\n')
    r_new, _ = run([NEW, src, "-o", tmp / "i.c"])
    ok = r_new.returncode == 2 and "cycle" in r_new.stderr
    report("f4b. INCLUDE cycle is an error", ok,
           f"exit {r_new.returncode}")

    # g. Lee 3.52 original direct (no golden; must not traceback)
    lee_asm = (HOME / "workspace/proactivity/ehbasic-lee-original/"
               "lee352-generic-basic68k.asm")
    lee_inc = (HOME / "workspace/proactivity/ehbasic-lee-original/"
               "lee352-generic-basic68k.inc")
    lee_present = lee_asm.exists() and lee_inc.exists()
    if not lee_present:
        report_skip("g. Lee 3.52 original direct",
                    "Lee original not present (user-supplied)")
    else:
        lee_dir = tmp / "lee"
        lee_dir.mkdir()
        shutil.copy(lee_asm, lee_dir / "basic68k.asm")
        shutil.copy(lee_inc, lee_dir / "Basic68k3.41.inc")
        r, dt = run([NEW, lee_dir / "basic68k.asm", "-o", tmp / "lee.c",
                     "--bin", tmp / "lee.bin"])
        data = (tmp / "lee.bin").read_bytes() \
            if (tmp / "lee.bin").exists() else b""
        ok = r.returncode == 0 and "Traceback" not in r.stderr
        report("g. Lee 3.52 original direct", ok,
               f"{len(data)}B md5 {hashlib.md5(data).hexdigest()}, {dt:.1f}s"
               + ("" if ok else f" stderr: {r.stderr.strip()[:200]}"))

    # h. --ehbasic352 single-script mode (front-end absorbed)
    if not lee_present:
        for tag in ("h. ehbasic352 board", "h2. ehbasic352 x68k",
                    "h3. ehbasic352 wrong-format"):
            report_skip(tag, "Lee original not present (user-supplied)")
    else:
        out = tmp / "eh352-board.bin"
        r, dt = run([NEW, "--ehbasic352", "board", lee_asm, lee_inc,
                     "-o", out])
        data = out.read_bytes() if out.exists() else b""
        ok = (r.returncode == 0 and len(data) == 13774
              and hashlib.md5(data).hexdigest()
              == "11e3887debe877d627a320ec9937e641"
              and "golden pin:" in r.stdout and "OK" in r.stdout)
        report("h. ehbasic352 board", ok,
               f"{len(data)}B md5 {hashlib.md5(data).hexdigest()}, "
               f"{dt:.1f}s")
        out = tmp / "eh352-x68k.bin"
        inp = tmp / "eh352-x68k-input.txt"
        r, dt = run([NEW, "--ehbasic352", "x68k", lee_asm, lee_inc,
                     "-o", out, "--keep-input", inp])
        data = out.read_bytes() if out.exists() else b""
        indata = inp.read_bytes() if inp.exists() else b""
        ok = (r.returncode == 0 and len(indata) == 86681
              and hashlib.md5(indata).hexdigest()
              == "5bd0aee9b212e755b988c4b25b693760"
              and len(data) == 13896
              and hashlib.md5(data).hexdigest()
              == "90c002371e3edaba39a1fa0bbdbf9049"
              and "ASMX.BAS" in r.stdout)
        report("h2. ehbasic352 x68k", ok,
               f"input {len(indata)}B md5 "
               f"{hashlib.md5(indata).hexdigest()}, raw {len(data)}B "
               f"md5 {hashlib.md5(data).hexdigest()}, {dt:.1f}s")
        # shaped text fed back as the original must fail gracefully
        r, dt = run([NEW, "--ehbasic352", "board", inp, inp,
                     "-o", tmp / "eh352-wrong.bin"])
        ok = (r.returncode == 2 and "Traceback" not in r.stderr
              and "not the Lee 3.52 generic source" in r.stderr)
        report("h3. ehbasic352 wrong-format", ok,
               f"exit {r.returncode}: {r.stderr.strip()[:100]}")

    n_pass = sum(1 for _, ok in RESULTS if ok)
    print(f"\ngate_asm68k2: {n_pass}/{len(RESULTS)} PASS"
          + (f" ({len(SKIPPED)} skipped)" if SKIPPED else ""))
    return 0 if n_pass == len(RESULTS) else 1


if __name__ == "__main__":
    raise SystemExit(main())
