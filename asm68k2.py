#!/usr/bin/env python3
"""asm68k2 -- single-file 2-pass MC68000 assembler (parallel prototype).

A normal PC-side rewrite of asm68k-py: the old multi-pass pipeline
(pass0 / pass05 / pass12 over a paper-tape simulator) is replaced by
one file with a line parser, an expression evaluator, a sizing pass
run to a fixpoint, and an emission pass.  The instruction encoding
logic is transplanted from pass12.py so the byte output matches the
old assembler on every golden (see gate_asm68k2.py); the old files
stay frozen as the oracle and nothing here is wired into a build
pipeline yet.

Dialects accepted by the parser:
  - AS-dialect subset (the current shaped inputs): ';' comments,
    CPU/SUPMODE no-ops, ALIGN/EVEN, quoted or bare INCLUDE.
  - EASy68k lexical features (Lee Davison generic sources):
    '*' comments, OFFSET layout blocks, ifeq/ifne/endc conditional
    assembly on EQU symbols, size-omitted trailing-dot mnemonics
    (MOVE. = MOVE.W), shift expressions, quoted INCLUDE names.
With --ehbasic352, the EhBASIC 3.52 PC front-end (seikei shaping +
target wrapper selection, formerly seikei_pc.py / wrappers.py /
build352.py) is absorbed into this file as a clearly delimited
section, so Lee 3.52 generic source -> binary is one script.

Deliberate difference from the old assembler: a .S branch whose
displacement does not fit in a signed byte (or is 0) is an assembly
error.  The old version silently truncated the displacement byte.

Usage:
    asm68k2.py SOURCE.asm [-o OUT.c] [--name NAME] [--bin OUT.bin]
               [--list OUT.lst]
    asm68k2.py SOURCE.asm --check TARGET.c [--array NAME] [-o OUT.c]
    asm68k2.py --ehbasic352 board|x68k BASIC.asm BASIC.inc -o OUT.bin
               [--keep-input FILE]

--bin writes the raw binary image (materialised span, gaps $FF).
--list writes address + bytes + original source lines (INCLUDEs
expanded in place) plus a symbol table; '-' for stdout.
Exit status: 0 = ok (and identical, when --check is given),
1 = check mismatch, 2 = assembly error.
Standard library only, Python 3.10+.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import re
import struct
import sys
from dataclasses import dataclass, field

MAX_INCLUDE_DEPTH = 16


class AsmError(Exception):
    """Assembly error with source position."""

    def __init__(self, msg, where=None):
        self.where = where
        super().__init__(f"{msg} ({where})" if where else msg)


# ---- source lines -----------------------------------------------------------

@dataclass
class Line:
    fname: str            # display name
    lineno: int
    raw: str
    label: str | None = None
    mnemonic: str | None = None    # base, uppercased
    suffix: str = ""               # '', 'B', 'W', 'L', 'S'
    operand: str = ""              # normalised: upper outside quotes, no ws
    operand_raw: str = ""
    addr: int | None = None
    data: bytes | None = None
    reserve: int = 0
    dec: dict = field(default_factory=dict)
    prev_br: str | None = None


DIRECTIVES = {"ORG", "END", "EVEN", "ALIGN", "INCLUDE", "EQU", "SET",
              "DC", "DS", "CPU", "SUPMODE", "OFFSET", "IFEQ", "IFNE",
              "ENDC", "ELSE"}
COND = {"BRA": 0, "BSR": 1, "BHI": 2, "BLS": 3, "BCC": 4, "BCS": 5,
        "BNE": 6, "BEQ": 7, "BVC": 8, "BVS": 9, "BPL": 10, "BMI": 11,
        "BGE": 12, "BLT": 13, "BGT": 14, "BLE": 15,
        "BHS": 4, "BLO": 5}
DBCOND = {"DBT": 0, "DBF": 1, "DBRA": 1, "DBHI": 2, "DBLS": 3,
          "DBCC": 4, "DBCS": 5, "DBNE": 6, "DBEQ": 7, "DBVC": 8,
          "DBVS": 9, "DBPL": 10, "DBMI": 11, "DBGE": 12,
          "DBLT": 13, "DBGT": 14, "DBLE": 15}
SCC = {"ST": 0, "SF": 1, "SHI": 2, "SLS": 3, "SCC": 4, "SCS": 5,
       "SNE": 6, "SEQ": 7, "SVC": 8, "SVS": 9, "SPL": 10, "SMI": 11,
       "SGE": 12, "SLT": 13, "SGT": 14, "SLE": 15, "SHS": 4, "SLO": 5}
MNEMONICS = set(COND) | set(DBCOND) | set(SCC) | {
    "MOVE", "MOVEA", "MOVEQ", "MOVEM", "MOVEP", "ADDQ", "SUBQ",
    "ORI", "ANDI", "SUBI", "ADDI", "EORI", "CMPI",
    "BTST", "BCLR", "BSET", "BCHG",
    "ADD", "SUB", "AND", "OR", "CMP", "EOR", "ADDA", "SUBA", "CMPA",
    "ADDX", "SUBX", "ABCD", "SBCD", "CMPM",
    "ASR", "ASL", "LSR", "LSL", "ROXR", "ROXL", "ROR", "ROL",
    "CLR", "NEG", "NEGX", "NOT", "TST", "SWAP", "EXT", "PEA", "LEA",
    "JMP", "JSR", "RTS", "RTE", "RTR", "NOP", "RESET", "ILLEGAL",
    "TRAP", "STOP", "LINK", "UNLK", "CHK", "TAS", "NBCD",
    "MULU", "MULS", "DIVU", "DIVS", "EXG",
}
KNOWN = DIRECTIVES | MNEMONICS
TOKEN_RE = re.compile(r"\S+")


def strip_comment(raw: str) -> str:
    """Remove ';' comment and EASy68k '*' comment (quote-aware).

    A '*' starts a comment when it is at the start of the line or
    preceded by whitespace and followed by whitespace/end/text that
    cannot continue an expression.  'ORG *' (current PC) and glued
    forms like '2*3' / '*-2' are kept.
    """
    in_s = in_d = False
    i = 0
    while i < len(raw):
        ch = raw[i]
        if in_s:
            if ch == "'":
                if i + 1 < len(raw) and raw[i + 1] == "'":
                    i += 1
                else:
                    in_s = False
        elif in_d:
            if ch == '"':
                in_d = False
        elif ch == "'":
            in_s = True
        elif ch == '"':
            in_d = True
        elif ch == ";":
            return raw[:i]
        elif ch == "*" and (i == 0 or raw[i - 1] in " \t"):
            rest = raw[i + 1:]
            code = raw[:i].strip()
            # 'ORG *' / 'EQU *' style current-PC operand at end of line
            if rest.strip() == "" and code:
                toks = code.split()
                last = toks[-1].upper()
                # 'BRA.S *' / 'ORG *': current-PC operand, not a comment
                if last.partition(".")[0] in KNOWN or last.endswith(
                        (",", "(", "#", "+", "-", "=", "<", ">")):
                    return raw
            if rest == "" or rest[0] in " \t" or not (
                    rest[0].isalnum() or rest[0] in "_$(-"):
                return raw[:i]
            # '* comment' where the word after * is not glued to an
            # operator: EASy68k comments are separated by whitespace
            # before the '*', and an expression continuation would
            # have no whitespace before it in this corpus.
            if code and not code.endswith(("#", "(", ",", "+", "-",
                                           "*", "/", "<", ">", "=")):
                return raw[:i]
        i += 1
    return raw


def normalize_operand(raw: str) -> str:
    """Uppercase outside quotes, drop whitespace outside quotes."""
    out = []
    in_s = in_d = False
    for ch in raw:
        if in_s:
            out.append(ch)
            if ch == "'":
                in_s = False
        elif in_d:
            out.append(ch)
            if ch == '"':
                in_d = False
        elif ch == "'":
            in_s = True
            out.append(ch)
        elif ch == '"':
            in_d = True
            out.append(ch)
        elif ch.isspace():
            continue
        else:
            out.append(ch.upper())
    return "".join(out)


def parse_line(fname, lineno, raw):
    """-> Line or None (blank/comment). Column rule first, as the old
    pass 0: a token in column 0 is a label.  Two relaxations for
    EASy68k-style sources: an indented unknown first token followed
    by a known mnemonic is a label, and a column-0 known mnemonic
    whose next token is not a mnemonic is the mnemonic."""
    code = strip_comment(raw)
    if code.strip() == "":
        return None
    spans = list(TOKEN_RE.finditer(code))
    tokens = [m.group(0) for m in spans]
    has_label = not code[0].isspace()
    label = mnemonic = None
    operand_raw = ""
    def base_of(tok):
        return tok.upper().partition(".")[0]
    if has_label:
        t0 = tokens[0][:-1] if tokens[0].endswith(":") else tokens[0]
        if base_of(t0) in KNOWN and (len(tokens) == 1
                                     or base_of(tokens[1]) not in KNOWN):
            mnemonic = tokens[0]
            operand_raw = code[spans[0].end():]
        else:
            label = t0
            if len(tokens) >= 2:
                mnemonic = tokens[1]
                operand_raw = code[spans[1].end():]
    else:
        if (base_of(tokens[0]) not in KNOWN and len(tokens) >= 2
                and base_of(tokens[1]) in KNOWN):
            label = tokens[0][:-1] if tokens[0].endswith(":") else tokens[0]
            mnemonic = tokens[1]
            operand_raw = code[spans[1].end():]
        else:
            mnemonic = tokens[0]
            operand_raw = code[spans[0].end():]
    ln = Line(fname, lineno, raw)
    ln.label = label.upper() if label else None
    if mnemonic:
        base, dot, suffix = mnemonic.upper().partition(".")
        ln.mnemonic = base
        ln.suffix = suffix if dot else ""
        if ln.suffix not in ("", "B", "W", "L", "S"):
            raise AsmError(f"bad size suffix .{ln.suffix} on {base}",
                           f"{fname}:{lineno}")
    ln.operand_raw = operand_raw
    ln.operand = normalize_operand(operand_raw)
    return ln


# ---- expressions --------------------------------------------------------------

TOKEN_SPEC = [
    ("SHIFT", r"<<|>>"),
    ("HEX", r"\$[0-9A-Fa-f]+"),
    ("BIN", r"%[01]+"),
    ("NUM", r"[0-9]+"),
    ("CHAR", r"'(?:[^']|'')*'"),
    ("STR", r'"[^"]*"'),
    ("SYM", r"[A-Za-z_][A-Za-z0-9_.$]*"),
    ("PC", r"\*"),
    ("OP", r"[-+*/%&|^~()]"),
]
TOKENIZER = re.compile("|".join(f"(?P<{n}>{p})" for n, p in TOKEN_SPEC))


def char_value(tok: str) -> int:
    body = tok[1:-1].replace("''", "'") if tok[0] == "'" else tok[1:-1]
    v = 0
    for ch in body:
        v = (v << 8) | (ord(ch) & 0xFF)
    return v


class Expr:
    """Recursive-descent expression over symbols; eval returns None
    when a symbol is not yet known (forward reference)."""

    def __init__(self, text, where):
        self.text = text
        self.where = where
        self.toks = []
        pos = 0
        prev_term = False
        while pos < len(text):
            if text[pos].isspace():
                pos += 1
                continue
            m = TOKENIZER.match(text, pos)
            if not m:
                raise AsmError(f"bad expression {text!r}", where)
            kind = m.lastgroup
            val = m.group()
            # '*' after a term is multiplication, not current PC
            if kind == "PC" and prev_term:
                kind = "OP"
            # '%' after a term is modulo, not a binary literal
            if kind == "BIN" and prev_term:
                self.toks.append(("OP", "%"))
                pos += 1
                prev_term = False
                continue
            self.toks.append((kind, val))
            prev_term = kind in ("HEX", "BIN", "NUM", "CHAR", "STR",
                                 "SYM", "PC") or val == ")"
            pos = m.end()
        self.i = 0

    def peek(self):
        return self.toks[self.i] if self.i < len(self.toks) else (None, None)

    def next(self):
        t = self.peek()
        self.i += 1
        return t

    def eval(self, symbols, pc):
        self.i = 0
        v = self.p_or(symbols, pc)
        if self.i != len(self.toks):
            raise AsmError(f"trailing junk in expression {self.text!r}",
                           self.where)
        return v

    def _bin(self, sub, ops, symbols, pc):
        v = sub(symbols, pc)
        while True:
            kind, val = self.peek()
            if val not in ops or kind not in ("OP", "SHIFT"):
                return v
            self.next()
            r = sub(symbols, pc)
            if v is None or r is None:
                v = None
                continue
            if val == "+":
                v = v + r
            elif val == "-":
                v = v - r
            elif val == "*":
                v = v * r
            elif val == "/":
                if r == 0:
                    raise AsmError("division by zero", self.where)
                v = int(v / r) if (v < 0) != (r < 0) else v // r
            elif val == "%":
                if r == 0:
                    raise AsmError("division by zero", self.where)
                v = v % r
            elif val == "<<":
                v = v << r
            elif val == ">>":
                v = v >> r
            elif val == "&":
                v = v & r
            elif val == "|":
                v = v | r
            elif val == "^":
                v = v ^ r

    def p_or(self, s, pc):
        return self._bin(self.p_and, ("|", "^"), s, pc)

    def p_and(self, s, pc):
        return self._bin(self.p_shift, ("&",), s, pc)

    def p_shift(self, s, pc):
        return self._bin(self.p_add, ("<<", ">>"), s, pc)

    def p_add(self, s, pc):
        return self._bin(self.p_mul, ("+", "-"), s, pc)

    def p_mul(self, s, pc):
        return self._bin(self.p_unary, ("*", "/", "%"), s, pc)

    def p_unary(self, s, pc):
        kind, val = self.peek()
        if val in ("-", "+", "~") and kind == "OP":
            self.next()
            v = self.p_unary(s, pc)
            if v is None:
                return None
            return -v if val == "-" else (~v if val == "~" else v)
        return self.p_atom(s, pc)

    def p_atom(self, s, pc):
        kind, val = self.next()
        if kind == "HEX":
            return int(val[1:], 16)
        if kind == "BIN":
            return int(val[1:], 2)
        if kind == "NUM":
            return int(val, 10)
        if kind in ("CHAR", "STR"):
            return char_value(val)
        if kind == "PC":
            return pc
        if kind == "SYM":
            return s.get(val.upper())
        if val == "(":
            v = self.p_or(s, pc)
            if self.next()[1] != ")":
                raise AsmError(f"missing ) in expression {self.text!r}",
                               self.where)
            return v
        raise AsmError(f"bad expression {self.text!r}", self.where)


_EXPR_CACHE = {}


def eval_expr(text, symbols, pc, where):
    if text == "":
        raise AsmError("missing expression", where)
    expr = _EXPR_CACHE.get(text)
    if expr is None:
        expr = _EXPR_CACHE[text] = Expr(text, where)
    expr.where = where
    return expr.eval(symbols, pc)


# ---- operands -----------------------------------------------------------------

REGTOK = r"(?:[DA][0-7]|SP)"
REGLIST_RE = re.compile(
    r"^[DA][0-7](?:-[DA][0-7])?(?:/[DA][0-7](?:-[DA][0-7])?)*$")


def split_operands(operand: str) -> list[str]:
    parts, depth, in_s, in_d, cur = [], 0, False, False, []
    for ch in operand:
        if in_s:
            cur.append(ch)
            if ch == "'":
                in_s = False
        elif in_d:
            cur.append(ch)
            if ch == '"':
                in_d = False
        elif ch == "'":
            in_s = True
            cur.append(ch)
        elif ch == '"':
            in_d = True
            cur.append(ch)
        elif ch == "(":
            depth += 1
            cur.append(ch)
        elif ch == ")":
            depth -= 1
            cur.append(ch)
        elif ch == "," and depth == 0:
            parts.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
    parts.append("".join(cur))
    return parts


def reg_num(tok: str) -> int:
    return 7 if tok == "SP" else int(tok[1])


@dataclass
class Operand:
    type: str        # REGD REGA IND POSTINC PREDEC DISP INDEX DISPPC
                     # INDEXPC ADDR IMM REGLIST SPECIAL NONE
    reg: int = 0
    expr: str | None = None
    aux: int = 0     # index register encoding bits
    mask: int = 0    # reglist


def parse_operand(op: str, where: str) -> Operand:
    if op == "":
        return Operand("NONE")
    if re.fullmatch(r"[DA][0-7]", op):
        return Operand("REGD" if op[0] == "D" else "REGA", int(op[1]))
    if op == "SP":
        return Operand("REGA", 7)
    if op in ("SR", "CCR", "USP"):
        return Operand("SPECIAL", {"SR": 0, "CCR": 1, "USP": 2}[op])
    if REGLIST_RE.fullmatch(op):
        mask = 0
        for part in op.split("/"):
            if "-" in part:
                a, b = part.split("-")
                bank = 0 if a[0] == "D" else 8
                for r in range(reg_num(a), reg_num(b) + 1):
                    mask |= 1 << (bank + r)
            else:
                bank = 0 if part[0] == "D" else 8
                mask |= 1 << (bank + reg_num(part))
        return Operand("REGLIST", mask=mask)
    if op.startswith("#"):
        return Operand("IMM", expr=op[1:])
    m = re.fullmatch(rf"\(({REGTOK})\)\+", op)
    if m:
        return Operand("POSTINC", reg_num(m.group(1)))
    m = re.fullmatch(rf"-\(({REGTOK})\)", op)
    if m:
        return Operand("PREDEC", reg_num(m.group(1)))
    m = re.fullmatch(rf"\(({REGTOK})\)", op)
    if m:
        return Operand("IND", reg_num(m.group(1)))
    m = re.fullmatch(r"(.*)\(PC,([DA][0-7])(?:\.([WL]))?\)", op)
    if m:
        aux = ((0x8000 if m.group(2)[0] == "A" else 0)
               | (int(m.group(2)[1]) << 12)
               | (0x0800 if m.group(3) == "L" else 0))
        return Operand("INDEXPC", 0, m.group(1) or "0", aux)
    m = re.fullmatch(rf"(.*)\(({REGTOK}),([DA][0-7])(?:\.([WL]))?\)", op)
    if m:
        aux = ((0x8000 if m.group(3)[0] == "A" else 0)
               | (int(m.group(3)[1]) << 12)
               | (0x0800 if m.group(4) == "L" else 0))
        return Operand("INDEX", reg_num(m.group(2)), m.group(1) or "0", aux)
    m = re.fullmatch(r"(.*)\(PC\)", op)
    if m:
        return Operand("DISPPC", 0, m.group(1))
    m = re.fullmatch(rf"(.*)\(({REGTOK})\)", op)
    if m:
        return Operand("DISP", reg_num(m.group(2)), m.group(1))
    return Operand("ADDR", expr=op)


# ---- encoding (transplanted from pass12.py) -----------------------------------

def s16_fits(v: int) -> bool:
    v &= 0xFFFFFFFF
    return v <= 0x7FFF or v >= 0xFFFF8000


def pack(words):
    return b"".join(struct.pack(">H", w & 0xFFFF) for w in words)


def rev16(m: int) -> int:
    return int(f"{m & 0xFFFF:016b}"[::-1], 2)


IMM_GROUP = {"ORI": 0x0000, "ANDI": 0x0200, "SUBI": 0x0400,
             "ADDI": 0x0600, "EORI": 0x0A00, "CMPI": 0x0C00}
BIT_GROUP = {"BTST": (0x0800, 0x0100), "BCLR": (0x0880, 0x0180),
             "BSET": (0x08C0, 0x01C0), "BCHG": (0x0840, 0x0140)}
BIN_BASE = {"OR": 0x8000, "SUB": 0x9000, "AND": 0xC000, "ADD": 0xD000}
SHIFT_TYPE = {"ASR": 0, "ASL": 0, "LSR": 1, "LSL": 1,
              "ROXR": 2, "ROXL": 2, "ROR": 3, "ROL": 3}


class Ctx:
    def __init__(self, asm, ln: Line, phase: int):
        self.asm = asm
        self.ln = ln
        self.phase = phase
        self.pc = ln.addr or 0
        self.where = f"{ln.fname}:{ln.lineno}"

    def value(self, op: Operand):
        if op.expr is None:
            return None
        return eval_expr(op.expr, self.asm.symbols, self.pc, self.where)

    def val0(self, op: Operand):
        v = self.value(op)
        return 0 if v is None else v

    def addr_decision(self, which, op):
        key = f"a{which}"
        if self.phase == 2:
            return self.ln.dec.get(key, "L")
        v = self.value(op)
        d = "L" if v is None or not s16_fits(v) else "W"
        self.ln.dec[key] = d
        return d

    def branch_decision(self, target):
        if self.phase == 2:
            return self.ln.dec.get("br", "W")
        if self.ln.suffix == "S":
            d = "S"
        elif self.ln.suffix == "W":
            d = "W"
        elif target is None:
            d = "W"
        else:
            disp = target - (self.pc + 2)
            # Same shrink-oscillation guard as pass12: judging the
            # shrink on the stale (wide) displacement oscillates
            # W -> disp 2 -> S -> disp 0 -> W.
            if self.ln.prev_br == "W" and target > self.pc:
                disp -= 2
            d = "S" if -128 <= disp <= 127 and disp != 0 else "W"
        self.ln.dec["br"] = d
        return d

    def ea(self, which, op: Operand, size: int):
        """-> (mode, reg, [ext words]). size: 0=B, 1=W, 2=L."""
        t = op.type
        if t == "REGD":
            return 0, op.reg, []
        if t == "REGA":
            return 1, op.reg, []
        if t == "IND":
            return 2, op.reg, []
        if t == "POSTINC":
            return 3, op.reg, []
        if t == "PREDEC":
            return 4, op.reg, []
        if t == "DISP":
            return 5, op.reg, [self.val0(op) & 0xFFFF]
        if t == "INDEX":
            return 6, op.reg, [op.aux | (self.val0(op) & 0xFF)]
        if t == "ADDR":
            v = self.val0(op)
            if self.addr_decision(which, op) == "W":
                return 7, 0, [v & 0xFFFF]
            return 7, 1, [(v >> 16) & 0xFFFF, v & 0xFFFF]
        if t == "DISPPC":
            return 7, 2, [(self.val0(op) - (self.pc + 2)) & 0xFFFF]
        if t == "INDEXPC":
            return 7, 3, [op.aux
                          | ((self.val0(op) - (self.pc + 2)) & 0xFF)]
        if t == "IMM":
            return 7, 4, self.imm_words(op, size)
        raise AsmError(f"operand type {t} not encodable here", self.where)

    def ea_bits(self, which, op, size):
        mode, reg, ext = self.ea(which, op, size)
        return (mode << 3) | reg, ext

    def imm_words(self, op, size):
        v = self.val0(op)
        if size == 0:
            return [v & 0xFF]
        if size == 1:
            return [v & 0xFFFF]
        return [(v >> 16) & 0xFFFF, v & 0xFFFF]


def encode_insn(ctx: Ctx, ln: Line, ops: list[Operand]) -> bytes:
    name = ln.mnemonic
    size = {"B": 0, "W": 1, "L": 2}.get(ln.suffix, 1)
    op1 = ops[0] if len(ops) > 0 else Operand("NONE")
    op2 = ops[1] if len(ops) > 1 else Operand("NONE")
    pc = ctx.pc
    where = ctx.where

    if name in ("MOVE", "MOVEA"):
        if op1.type == "SPECIAL" or op2.type == "SPECIAL":
            if op1.type == "SPECIAL":
                if op1.reg == 2:      # from USP
                    return pack([0x4E68 | op2.reg])
                base = 0x40C0 if op1.reg == 0 else 0x42C0   # SR / CCR
                bits, ext = ctx.ea_bits(2, op2, 1)
                return pack([base | bits] + ext)
            if op2.reg == 2:          # to USP
                return pack([0x4E60 | op1.reg])
            base = 0x46C0 if op2.reg == 0 else 0x44C0
            bits, ext = ctx.ea_bits(1, op1, 1)
            return pack([base | bits] + ext)
        sizebits = {0: 1, 1: 3, 2: 2}[size]
        sm, sr, sext = ctx.ea(1, op1, size)
        dm, dr, dext = ctx.ea(2, op2, size)
        return pack([(sizebits << 12) | (dr << 9) | (dm << 6)
                     | (sm << 3) | sr] + sext + dext)

    if name == "MOVEQ":
        return pack([0x7000 | (op2.reg << 9) | (ctx.val0(op1) & 0xFF)])

    if name in COND:
        target = ctx.value(op1)
        d = ctx.branch_decision(target)
        disp = (target if target is not None else pc + 2) - (pc + 2)
        if d == "S":
            if ctx.phase == 2 and not (-128 <= disp <= 127 and disp != 0):
                raise AsmError(
                    f".S branch displacement {disp} out of range "
                    f"(-128..127, not 0); use the plain or .W form",
                    where)
            return pack([0x6000 | (COND[name] << 8) | (disp & 0xFF)])
        return pack([0x6000 | (COND[name] << 8), disp & 0xFFFF])

    if name in DBCOND:
        target = ctx.value(op2)
        disp = (target if target is not None else pc + 2) - (pc + 2)
        return pack([0x50C8 | (DBCOND[name] << 8) | op1.reg,
                     disp & 0xFFFF])

    if name in SCC:
        bits, ext = ctx.ea_bits(1, op1, 0)
        return pack([0x50C0 | (SCC[name] << 8) | bits] + ext)

    if name in ("ADDQ", "SUBQ"):
        bits, ext = ctx.ea_bits(2, op2, size)
        return pack([(0x5000 if name == "ADDQ" else 0x5100)
                     | ((ctx.val0(op1) & 7) << 9) | (size << 6) | bits]
                    + ext)

    if name in IMM_GROUP:
        if op2.type == "SPECIAL":
            table = {0: {"ORI": 0x007C, "ANDI": 0x027C, "EORI": 0x0A7C},
                     1: {"ORI": 0x003C, "ANDI": 0x023C, "EORI": 0x0A3C}}
            if name not in table.get(op2.reg, {}):
                raise AsmError(f"{name} to SR/CCR not encodable", where)
            return pack([table[op2.reg][name], ctx.val0(op1) & 0xFFFF])
        bits, ext = ctx.ea_bits(2, op2, size)
        return pack([IMM_GROUP[name] | (size << 6) | bits]
                    + ctx.imm_words(op1, size) + ext)

    if name in BIT_GROUP:
        static, dyn = BIT_GROUP[name]
        bits, ext = ctx.ea_bits(2, op2, 0)
        if op1.type == "IMM":
            return pack([static | bits, ctx.val0(op1) & 0xFFFF] + ext)
        return pack([dyn | (op1.reg << 9) | bits] + ext)

    if name in ("ADD", "SUB", "AND", "OR", "CMP", "EOR"):
        if op1.type == "IMM":
            # Macro Assembler quirk (measured against the golden):
            # ALU mnemonic + immediate + Dn destination encodes as
            # the plain opcode with the immediate in the EA field;
            # any other destination uses the immediate-group opcode.
            if op2.type == "REGD" and (name in BIN_BASE or name == "CMP"):
                base = BIN_BASE.get(name, 0xB000)
                return pack([base | (op2.reg << 9) | (size << 6) | 0x3C]
                            + ctx.imm_words(op1, size))
            grp = {"OR": 0x0000, "AND": 0x0200, "SUB": 0x0400,
                   "ADD": 0x0600, "EOR": 0x0A00, "CMP": 0x0C00}[name]
            bits, ext = ctx.ea_bits(2, op2, size)
            return pack([grp | (size << 6) | bits]
                        + ctx.imm_words(op1, size) + ext)
        if op2.type == "REGA":
            if name not in ("ADD", "SUB", "CMP"):
                raise AsmError(f"{name} to An not encodable", where)
            base = {"ADD": 0xD0C0, "SUB": 0x90C0, "CMP": 0xB0C0}[name]
            bits, ext = ctx.ea_bits(1, op1, size)
            return pack([base | (op2.reg << 9)
                         | ((1 if size == 2 else 0) << 8) | bits] + ext)
        if name == "EOR":
            bits, ext = ctx.ea_bits(2, op2, size)
            return pack([0xB100 | (op1.reg << 9) | (size << 6) | bits] + ext)
        if name == "CMP":
            bits, ext = ctx.ea_bits(1, op1, size)
            return pack([0xB000 | (op2.reg << 9) | (size << 6) | bits] + ext)
        if op2.type == "REGD":
            bits, ext = ctx.ea_bits(1, op1, size)
            return pack([BIN_BASE[name] | (op2.reg << 9)
                         | (size << 6) | bits] + ext)
        if op1.type == "REGD":
            bits, ext = ctx.ea_bits(2, op2, size)
            return pack([BIN_BASE[name] | (op1.reg << 9)
                         | ((4 + size) << 6) | bits] + ext)
        raise AsmError(f"{name}: no Dn operand", where)

    if name in ("ADDA", "SUBA", "CMPA"):
        base = {"ADDA": 0xD0C0, "SUBA": 0x90C0, "CMPA": 0xB0C0}[name]
        bits, ext = ctx.ea_bits(1, op1, size)
        return pack([base | (op2.reg << 9)
                     | ((1 if size == 2 else 0) << 8) | bits] + ext)

    if name in ("ADDX", "SUBX", "ABCD", "SBCD"):
        base = {"ADDX": 0xD100, "SUBX": 0x9100,
                "ABCD": 0xC100, "SBCD": 0x8100}[name]
        if name in ("ABCD", "SBCD"):
            size = 0
        rm = 1 if op1.type == "PREDEC" else 0
        return pack([base | (op2.reg << 9) | (size << 6)
                     | (rm << 3) | op1.reg])

    if name == "CMPM":
        return pack([0xB100 | (op2.reg << 9) | (size << 6)
                     | 0x08 | op1.reg])

    if name in SHIFT_TYPE:
        typ = SHIFT_TYPE[name]
        dirc = 1 if name.endswith("L") else 0
        if op2.type == "NONE":            # memory form
            bits, ext = ctx.ea_bits(1, op1, 1)
            return pack([0xE0C0 | (typ << 9) | (dirc << 8) | bits] + ext)
        if op1.type == "IMM":
            cfield, ir = ctx.val0(op1) & 7, 0
        elif op1.type == "REGD":
            cfield, ir = op1.reg, 1
        else:
            raise AsmError(f"{name}: bad count operand", where)
        return pack([0xE000 | (cfield << 9) | (dirc << 8) | (size << 6)
                     | (ir << 5) | (typ << 3) | op2.reg])

    if name in ("CLR", "NEG", "NEGX", "NOT", "TST"):
        base = {"CLR": 0x4200, "NEG": 0x4400, "NEGX": 0x4000,
                "NOT": 0x4600, "TST": 0x4A00}[name]
        bits, ext = ctx.ea_bits(1, op1, size)
        return pack([base | (size << 6) | bits] + ext)

    if name == "SWAP":
        return pack([0x4840 | op1.reg])
    if name == "EXT":
        return pack([(0x4880 if size == 1 else 0x48C0) | op1.reg])
    if name == "PEA":
        bits, ext = ctx.ea_bits(1, op1, 1)
        return pack([0x4840 | bits] + ext)
    if name == "LEA":
        bits, ext = ctx.ea_bits(1, op1, 1)
        return pack([0x41C0 | (op2.reg << 9) | bits] + ext)
    if name == "JMP":
        bits, ext = ctx.ea_bits(1, op1, 1)
        return pack([0x4EC0 | bits] + ext)
    if name == "JSR":
        bits, ext = ctx.ea_bits(1, op1, 1)
        return pack([0x4E80 | bits] + ext)
    if name == "RTS":
        return pack([0x4E75])
    if name == "RTE":
        return pack([0x4E73])
    if name == "RTR":
        return pack([0x4E77])
    if name == "NOP":
        return pack([0x4E71])
    if name == "RESET":
        return pack([0x4E70])
    if name == "ILLEGAL":
        return pack([0x4AFC])
    if name == "TRAP":
        return pack([0x4E40 | (ctx.val0(op1) & 0xF)])
    if name == "STOP":
        return pack([0x4E72, ctx.val0(op1) & 0xFFFF])
    if name == "LINK":
        return pack([0x4E50 | op1.reg, ctx.val0(op2) & 0xFFFF])
    if name == "UNLK":
        return pack([0x4E58 | op1.reg])
    if name == "CHK":
        bits, ext = ctx.ea_bits(1, op1, 1)
        return pack([0x4180 | (op2.reg << 9) | bits] + ext)
    if name == "TAS":
        bits, ext = ctx.ea_bits(1, op1, 0)
        return pack([0x4AC0 | bits] + ext)
    if name == "NBCD":
        bits, ext = ctx.ea_bits(1, op1, 0)
        return pack([0x4800 | bits] + ext)
    if name == "MOVEP":
        # MOVEP.W/L d(An),Dn / Dn,d(An)
        if op1.type == "DISP":
            return pack([0x0108 | (op2.reg << 9)
                         | ((1 if size == 2 else 0) << 6) | op1.reg,
                         ctx.val0(op1) & 0xFFFF])
        return pack([0x0188 | (op1.reg << 9)
                     | ((1 if size == 2 else 0) << 6) | op2.reg,
                     ctx.val0(op2) & 0xFFFF])

    if name == "MOVEM":
        sizebit = 1 if size == 2 else 0
        if op1.type == "REGLIST":
            mask = op1.mask
            bits, ext = ctx.ea_bits(2, op2, size)
            if op2.type == "PREDEC":
                mask = rev16(mask)
            return pack([0x4880 | (sizebit << 6) | bits, mask] + ext)
        bits, ext = ctx.ea_bits(1, op1, size)
        return pack([0x4C80 | (sizebit << 6) | bits, op2.mask] + ext)

    if name in ("MULU", "MULS", "DIVU", "DIVS"):
        base = {"MULU": 0xC0C0, "MULS": 0xC1C0,
                "DIVU": 0x80C0, "DIVS": 0x81C0}[name]
        bits, ext = ctx.ea_bits(1, op1, 1)
        return pack([base | (op2.reg << 9) | bits] + ext)

    if name == "EXG":
        t1, t2 = op1.type, op2.type
        if t1 == "REGD" and t2 == "REGD":
            mm, rx, ry = 0x08, op1.reg, op2.reg
        elif t1 == "REGA" and t2 == "REGA":
            mm, rx, ry = 0x09, op1.reg, op2.reg
        elif t1 == "REGD" and t2 == "REGA":
            mm, rx, ry = 0x11, op1.reg, op2.reg
        elif t1 == "REGA" and t2 == "REGD":
            mm, rx, ry = 0x11, op2.reg, op1.reg
        else:
            raise AsmError("EXG: bad operands", where)
        return pack([0xC100 | (rx << 9) | (mm << 3) | ry])

    raise AsmError(f"unhandled opcode {name}", where)


def suffix_bytes(suffix: str) -> int:
    return {"B": 1, "W": 2, "L": 4}.get(suffix, 2)


def dc_bytes(ctx: Ctx, ln: Line) -> bytes:
    szb = suffix_bytes(ln.suffix)
    mask = (1 << (8 * szb)) - 1
    out = bytearray()
    items = split_operands(ln.operand) if ln.operand else []
    for item in items:
        quoted = (len(item) >= 2 and item[0] == item[-1]
                  and item[0] in "'\"")
        if item.startswith('"') and item.endswith('"') or \
                quoted and len(item[1:-1].replace("''", "'")) > szb:
            body = item[1:-1]
            if item[0] == "'":
                body = body.replace("''", "'")
            out.extend(body.encode("latin-1"))
        else:
            v = eval_expr(item, ctx.asm.symbols, ctx.pc, ctx.where)
            out.extend(((0 if v is None else v) & mask).to_bytes(szb, "big"))
    return bytes(out)


# ---- assembler ----------------------------------------------------------------

class Assembler:
    def __init__(self, root_path=None):
        self.root_path = root_path
        self.root_dir = (os.path.dirname(os.path.realpath(root_path))
                         if root_path else os.getcwd())
        self.lines: list[Line] = []
        self.symbols: dict[str, int | None] = {}
        self.kinds: dict[str, str] = {}
        self.equ_exprs: list[tuple[str, str, str]] = []
        self.errors: list[str] = []
        self.offset_emitted = 0

    # -- loading with INCLUDE + conditional assembly --
    def load(self):
        root = os.path.realpath(self.root_path)
        self._load_file(root, os.path.basename(self.root_path),
                        [(root, os.path.basename(self.root_path))], [True])

    def _resolve_include(self, including_canon, fname, where):
        base = os.path.dirname(including_canon)
        cand = os.path.normpath(os.path.join(base, fname))
        if not os.path.isfile(cand):
            alt = os.path.normpath(os.path.join(self.root_dir, fname))
            if os.path.isfile(alt):
                cand = alt
            else:
                raise AsmError(
                    f"INCLUDE file not found: {fname!r} (tried {cand})",
                    where)
        return os.path.realpath(cand)

    def _load_file(self, canon, display, chain, cond_stack):
        try:
            with open(canon, "rb") as f:
                data = f.read()
        except OSError as e:
            raise AsmError(f"cannot read {canon}: {e.strerror or e}")
        text = data.split(b"\x1a")[0].decode("latin-1")
        self._load_lines(canon, display, text.splitlines(),
                         chain, cond_stack)

    def load_lines(self, raw_lines, display="<input>"):
        """Load source already in memory (used by --ehbasic352)."""
        canon = os.path.join(os.getcwd(), display)
        self._load_lines(canon, display, raw_lines,
                         [(canon, display)], [True])

    def _load_lines(self, canon, display, raw_lines, chain, cond_stack):
        for lineno, raw in enumerate(raw_lines, 1):
            where = f"{display}:{lineno}"
            ln = parse_line(display, lineno, raw)
            if ln is None:
                # keep blank/comment lines for the listing
                self.lines.append(Line(display, lineno, raw))
                continue
            active = all(cond_stack)
            if ln.mnemonic in ("IFEQ", "IFNE"):
                if active:
                    v = eval_expr(ln.operand, self.symbols, 0, where)
                    if v is None:
                        raise AsmError(
                            f"{ln.mnemonic} operand not yet known: "
                            f"{ln.operand!r} (define it with EQU first)",
                            where)
                    cond_stack.append(v == 0 if ln.mnemonic == "IFEQ"
                                      else v != 0)
                else:
                    cond_stack.append(False)
                self.lines.append(ln)
                continue
            if ln.mnemonic == "ELSE":
                if len(cond_stack) <= 1:
                    raise AsmError("ELSE without IFEQ/IFNE", where)
                if all(cond_stack[:-1]):
                    cond_stack[-1] = not cond_stack[-1]
                self.lines.append(ln)
                continue
            if ln.mnemonic == "ENDC":
                if len(cond_stack) <= 1:
                    raise AsmError("ENDC without IFEQ/IFNE", where)
                cond_stack.pop()
                self.lines.append(ln)
                continue
            if not active:
                self.lines.append(Line(display, lineno, raw))
                continue
            if ln.mnemonic == "INCLUDE":
                m = re.search(r'"([^"]*)"', ln.operand_raw)
                if m:
                    fname = m.group(1)
                else:
                    toks = ln.operand_raw.split()
                    fname = toks[0].strip("'") if toks else ""
                if not fname:
                    raise AsmError("INCLUDE with no file name", where)
                if len(chain) > MAX_INCLUDE_DEPTH:
                    raise AsmError(
                        "INCLUDE nested too deep: "
                        + " -> ".join(d for _, d in chain)
                        + f" -> {fname}", where)
                inc = self._resolve_include(canon, fname, where)
                if any(c == inc for c, _ in chain):
                    raise AsmError(
                        "INCLUDE cycle: "
                        + " -> ".join(d for _, d in chain)
                        + f" -> {fname}", where)
                self.lines.append(ln)
                self._load_file(inc, fname, chain + [(inc, fname)],
                                cond_stack)
                continue
            if ln.mnemonic in ("EQU", "SET") and ln.label:
                self.kinds.setdefault(ln.label, "E")
                self.symbols.setdefault(ln.label, None)
                if ln.mnemonic == "SET":
                    v = eval_expr(ln.operand, self.symbols, 0, where)
                    self.symbols[ln.label] = v
                else:
                    self.equ_exprs.append((ln.label, ln.operand, where))
                    self._fixpoint_equ()
            elif ln.label:
                self.kinds.setdefault(ln.label, "L")
                self.symbols.setdefault(ln.label, None)
            self.lines.append(ln)
        if len(cond_stack) > 1 and len(chain) == 1:
            raise AsmError("unterminated IFEQ/IFNE (missing ENDC)")

    def _fixpoint_equ(self):
        progress = True
        while progress:
            progress = False
            for name, expr, where in self.equ_exprs:
                if self.symbols.get(name) is None:
                    v = eval_expr(expr, self.symbols, 0, where)
                    if v is not None:
                        self.symbols[name] = v & 0xFFFFFFFF
                        progress = True

    # -- sizing / emission sweeps --
    def _sweep(self, phase, image=None):
        self._fixpoint_equ()
        LC = 0
        offset_mode = False
        ended = False
        for ln in self.lines:
            name = ln.mnemonic
            if ended:
                ln.addr = None
                ln.data = None
                continue
            if ln.label and phase == 1 and name not in ("EQU", "SET"):
                self.symbols[ln.label] = LC
            if name is None or name in ("EQU", "SET", "CPU", "SUPMODE",
                                        "INCLUDE", "IFEQ", "IFNE",
                                        "ELSE", "ENDC"):
                if phase == 2:
                    ln.addr = None
                    ln.data = None
                continue
            if name == "END":
                ended = True
                if phase == 2:
                    ln.addr = None
                    ln.data = None
                continue
            if name == "ORG":
                v = eval_expr(ln.operand, self.symbols, LC,
                              f"{ln.fname}:{ln.lineno}")
                if v is not None:
                    LC = v & 0xFFFFFFFF
                offset_mode = False
                ln.addr = LC
                if phase == 2:
                    ln.data = b""
                continue
            if name == "OFFSET":
                v = eval_expr(ln.operand, self.symbols, LC,
                              f"{ln.fname}:{ln.lineno}")
                if v is not None:
                    LC = v & 0xFFFFFFFF
                offset_mode = True
                ln.addr = LC
                if phase == 2:
                    ln.data = b""
                continue
            if name in ("ALIGN", "EVEN"):
                b = 2
                if name == "ALIGN" and ln.operand:
                    b = eval_expr(ln.operand, self.symbols, LC,
                                  f"{ln.fname}:{ln.lineno}") or 2
                start = LC
                LC += (-LC) % b
                ln.addr = start
                if phase == 2:
                    ln.data = bytes(LC - start)
                    if not offset_mode:
                        for a in range(start, LC):
                            image[a] = 0x00
                continue
            if name == "DS":
                cnt = eval_expr(ln.operand, self.symbols, LC,
                                f"{ln.fname}:{ln.lineno}")
                if cnt is None:
                    if phase == 2:
                        raise AsmError("DS count unresolved",
                                       f"{ln.fname}:{ln.lineno}")
                    cnt = 0
                ln.addr = LC
                ln.reserve = cnt * suffix_bytes(ln.suffix)
                if phase == 2:
                    ln.data = None
                LC += ln.reserve
                continue
            # instruction or DC
            ln.addr = LC
            ctx = Ctx(self, ln, phase)
            try:
                if name == "DC":
                    data = dc_bytes(ctx, ln)
                else:
                    ops = [parse_operand(o, ctx.where)
                           for o in split_operands(ln.operand)] \
                        if ln.operand else []
                    data = encode_insn(ctx, ln, ops)
            except AsmError:
                if phase == 2:
                    raise
                data = b"\x00\x00"
            if phase == 2:
                ln.data = data
                if offset_mode:
                    self.offset_emitted += len(data)
                else:
                    for i, byte in enumerate(data):
                        image[LC + i] = byte
            LC += len(data)
        self._fixpoint_equ()

    def assemble(self, lines=None, display="<input>"):
        if lines is None:
            self.load()
        else:
            self.load_lines(lines, display)
        prev = None
        # 12 sizing iterations, matching the old assembler's cap:
        # the MS-BASIC pins are the fixpoint it reaches in 12, and
        # running further shrinks more forward branches than the
        # golden images do (measured 2026-12-24).
        for _ in range(12):
            for ln in self.lines:
                ln.prev_br = ln.dec.get("br")
                ln.dec = {}
            self._sweep(1)
            snap = (tuple(sorted((k, v) for k, v in self.symbols.items())),
                    tuple(sorted((id(ln), tuple(sorted(ln.dec.items())))
                                 for ln in self.lines if ln.dec)))
            if snap == prev:
                break
            prev = snap
        image = {}
        self._sweep(2, image)
        unresolved = sorted(k for k, v in self.symbols.items()
                            if v is None)
        # symbols only referenced inside skipped/never-emitted code
        # still count: the old assembler reported them too
        if unresolved:
            raise AsmError("unresolved symbol(s): "
                           + ", ".join(unresolved))
        if not image:
            raise AsmError("no bytes emitted")
        return image


def materialize(image):
    lo, hi = min(image), max(image)
    return lo, bytes(image.get(a, 0xFF) for a in range(lo, hi + 1))


# ---- outputs (same formats as asm68k.py) --------------------------------------

def to_c(name, base, data, srcname):
    size_name = re.sub(r"[^A-Za-z0-9_]", "_", name).lower() + "_size"
    out = [f"// {name} - 68000 program image (generated by asm68k from {srcname})",
           '#include <stdint.h>', "",
           f"const uint8_t {name}[] = {{"]
    for off in range(0, len(data), 16):
        addr = base + off
        if addr % 256 == 0:
            out.append("")
            out.append(f"// 0x{addr:04x}")
        row = data[off:off + 16]
        comma = "," if off + 16 < len(data) else ""
        out.append("  " + ", ".join(f"0x{b:02x}" for b in row) + comma
                   + f"  // {addr & 0xFF:02x}")
    out.append("};")
    out.append(f"const int {size_name} = sizeof({name});")
    return "\n".join(out) + "\n"


def to_listing(srcname, asm: Assembler):
    out = [f"; asm68k listing: {srcname}",
           "; every source line is shown in order (INCLUDEs expanded",
           "; in place); lines that produce no code appear without",
           "; address/bytes. Files are marked with ===== separators.",
           ""]
    cur_file = None
    for ln in asm.lines:
        if ln.fname != cur_file:
            cur_file = ln.fname
            out.append(f"; ===== {cur_file} =====")
        text = ln.raw.rstrip()
        num = f"{ln.lineno:>5}"
        if ln.mnemonic in ("EQU", "SET") and ln.label:
            val = asm.symbols.get(ln.label)
            cell = f"= {val:08X}" if val is not None else "= ?"
            out.append(f"{' ' * 6}  {cell:<24}  {num}  {text}")
        elif ln.data:
            for off in range(0, len(ln.data), 8):
                cell = " ".join(f"{b:02X}" for b in ln.data[off:off + 8])
                row_addr = (f"{ln.addr + off:06X}" if off == 0
                            else " " * 6)
                out.append(f"{row_addr}  {cell:<24}  "
                           f"{num if off == 0 else ' ' * 5}  "
                           f"{text if off == 0 else ''}".rstrip())
        elif ln.reserve:
            cell = f"({ln.reserve} bytes reserved)"
            out.append(f"{ln.addr:06X}  {cell:<24}  {num}  {text}")
        elif ln.addr is not None:
            out.append(f"{ln.addr:06X}  {'':<24}  {num}  {text}".rstrip())
        else:
            out.append(f"{' ' * 6}  {'':<24}  {num}  {text}".rstrip())
    names = sorted(asm.symbols)
    out += ["", f"; symbol table ({len(names)} symbols)", ""]
    kind_name = {"E": "EQU", "L": "label"}
    for name in names:
        v = asm.symbols[name]
        vtxt = f"{v:08X}" if v is not None else "--------"
        out.append(f"{name:<24} {vtxt}  "
                   f"{kind_name.get(asm.kinds.get(name, '?'), '?')}")
    return "\n".join(out) + "\n"


def extract_c_bytes(path, array):
    with open(path) as f:
        text = f.read()
    if array:
        m = re.search(rf"{re.escape(array)}\[\] = \{{(.*?)\}};", text, re.S)
        if not m:
            raise AsmError(f"array {array} not found in {path}")
        text = m.group(1)
    data = []
    for line in text.splitlines():
        code = line.split("//")[0]
        data += [int(x, 16) for x in re.findall(r"0x([0-9a-fA-F]{2})", code)]
    return bytes(data)


# =====================================================================
# EhBASIC 3.52-specific section (--ehbasic352 mode)
# =====================================================================
# Absorbed 2026-12-24 from seikei_pc.py / wrappers.py / build352.py
# (A-plan: single script).  This is the PC counterpart of SEIKEI.BAS /
# SEIKEI-SIM.BAS / SEIKEI-BOARD.BAS: it shapes Lee Davison EhBASIC
# 3.52 generic source (EASy68k format, supplied by the user; no
# EhBASIC code is embedded here) into the ASM.BAS/ASMX.BAS internal
# input format, adds the target wrapper, and assembles in-process.
#
#   board  EMUC board wrapper.  Shaped input is byte-identical to
#          the SEIKEI-BOARD.BAS output (84,802B / 5,522 lines);
#          binary 13,774B, byte-identical to the ASM.BAS (SIM)
#          golden.
#   x68k   Human68k wrapper.  Shaped input is byte-identical to the
#          SEIKEI.BAS output (86,681B / 5,653 lines); raw assembly
#          only -- the .X header and relocation table are
#          ASMX.BAS's job, so this is NOT EHBASIC.X.
#
# The wrapper blocks below are our own fixed DATA (same content as
# the DATA statements embedded in the SEIKEI*.BAS programs), frozen:
# change them only with a golden re-check.  Borrowings (same as
# SEIKEI.BAS): token-difference constant table (9 entries), wrapper
# fixed DATA, one historical BEQ.S LAB_INCT exception line.

EH352_INPUT_PINS = {
    "x68k": (86681, "5bd0aee9b212e755b988c4b25b693760"),
    "board": (84802, "7da431dc32bde8f7d97db4d81566158b"),
}
EH352_PINS = {
    "board": (13774, "11e3887debe877d627a320ec9937e641"),
    "x68k": (13896, "90c002371e3edaba39a1fa0bbdbf9049"),
}

EH352_WRAPPER_X68K = ['VEC_OUT', ' MOVEM.L D0-D2/A0-A1,-(SP)', ' MOVE.W D0,-(SP)', ' DC.W $FF02', ' ADDQ.L #2,SP', ' MOVEM.L (SP)+,D0-D2/A0-A1', ' RTS', 'VEC_IN', ' MOVEM.L D1-D2/A0-A1,-(SP)', ' LEA INMODE,A0', ' TST.B (A0)', ' BNE.S VIN_SCRIPT', ' LEA PBFLAG,A0', ' TST.B (A0)', ' BEQ.S VIN_POLL', ' LEA PBBYTE,A0', ' MOVEQ #$00,D0', ' MOVE.B (A0),D0', ' CMP.B #$03,D0', ' BEQ.S VIN_TAKEPB', ' MOVE.L 16(SP),D2', ' LEA VCC_RET(PC),A1', ' CMP.L A1,D2', ' BEQ.W VIN_NONE', 'VIN_TAKEPB', ' LEA PBFLAG,A0', ' CLR.B (A0)', ' BRA.S VIN_BYTE', 'VIN_POLL', ' MOVE.W #$00FF,-(SP)', ' DC.W $FF06', ' ADDQ.L #2,SP', ' TST.L D0', ' BMI.W VIN_EOF', ' ANDI.L #$FF,D0', ' BEQ.S VIN_NONE', ' CMP.B #$FF,D0', ' BEQ.S VIN_EOF', ' CMP.B #$03,D0', ' BEQ.S VIN_BYTE', ' MOVE.L 16(SP),D2', ' LEA VCC_RET(PC),A1', ' CMP.L A1,D2', ' BNE.S VIN_BYTE', ' LEA PBBYTE,A0', ' MOVE.B D0,(A0)', ' LEA PBFLAG,A0', ' MOVE.B #$01,(A0)', ' BRA.S VIN_NONE', 'VIN_SCRIPT', ' LEA INPOS,A0', ' MOVE.L (A0),D1', ' LEA INLEN,A1', ' CMP.L (A1),D1', ' BCC.S VIN_EOF', ' LEA INBUF,A0', ' MOVEQ #$00,D0', ' MOVE.B (A0,D1.L),D0', ' CMP.B #$03,D0', ' BEQ.S VIN_TAKE', ' MOVE.L 16(SP),D2', ' LEA VCC_RET(PC),A1', ' CMP.L A1,D2', ' BEQ.S VIN_NONE', 'VIN_TAKE', ' ADDQ.L #1,D1', ' LEA INPOS,A0', ' MOVE.L D1,(A0)', 'VIN_BYTE', ' CMP.B #$1A,D0', ' BEQ.S VIN_EXIT', ' ANDI.L #$FF,D0', ' ORI.B #1,CCR', ' MOVEM.L (SP)+,D1-D2/A0-A1', ' RTS', 'VIN_NONE', ' MOVEQ #$00,D0', ' MOVEM.L (SP)+,D1-D2/A0-A1', ' RTS', 'VIN_EOF', ' MOVE.L 16(SP),D1', ' LEA LAB_1359+4(PC),A0', ' CMP.L A0,D1', ' BEQ.S VIN_EXIT', ' MOVEQ #$00,D0', ' MOVEM.L (SP)+,D1-D2/A0-A1', ' RTS', 'VIN_EXIT', ' DC.W $FF00', 'VEC_LD', ' MOVEQ #$08,D7', ' BRA.W LAB_XERR', 'VEC_SV', ' MOVEQ #$08,D7', ' BRA.W LAB_XERR', 'CODE_START', ' MOVEA.L 32(A0),A1', ' MOVEQ #$00,D1', ' MOVE.B (A1)+,D1', 'CS_SCAN', ' SUBQ.L #1,D1', ' BMI.S CS_PROBE', ' MOVE.B (A1)+,D0', " CMP.B #'-',D0", ' BNE.S CS_SCAN', ' SUBQ.L #1,D1', ' BMI.S CS_PROBE', ' MOVE.B (A1)+,D0', " CMP.B #'s',D0", ' BEQ.S CS_SCRIPT', " CMP.B #'S',D0", ' BEQ.S CS_SCRIPT', " CMP.B #'i',D0", ' BEQ.S CS_INTER', " CMP.B #'I',D0", ' BEQ.S CS_INTER', ' BRA.S CS_SCAN', 'CS_PROBE', ' CLR.L -(SP)', ' CLR.W -(SP)', ' DC.W $FF57', ' LEA 6(SP),SP', ' TST.L D0', ' BLE.S CS_INTER', 'CS_SCRIPT', ' LEA INMODE,A0', ' MOVE.B #$01,(A0)', ' LEA INBUF,A2', ' MOVE.L #65536,D2', ' MOVEQ #$00,D3', 'CS_RD', ' MOVE.L D2,-(SP)', ' MOVE.L A2,-(SP)', ' CLR.W -(SP)', ' DC.W $FF3F', ' LEA 10(SP),SP', ' TST.L D0', ' BLE.S CS_DONE', ' ADDA.L D0,A2', ' ADD.L D0,D3', ' SUB.L D0,D2', ' BNE.S CS_RD', 'CS_DONE', ' LEA INLEN,A0', ' MOVE.L D3,(A0)', ' LEA INPOS,A0', ' CLR.L (A0)', 'CS_INTER', ' LEA RAM_BLOCK,A0', ' MOVE.L #RAM_SIZE,D0']
EH352_WRAPPER_BOARD = ['ACIAC EQU $0080E001', 'ACIAD EQU $0080E000', 'VEC_OUT', ' SWAP D0', 'CO0', ' MOVE.B ACIAC,D0', ' AND.B #$02,D0', ' BEQ CO0', ' SWAP D0', ' MOVE.B D0,ACIAD', ' RTS', 'VEC_IN', ' MOVE.B ACIAC,D0', ' AND.B #$01,D0', ' BEQ NOCHR', ' MOVE.B ACIAD,D0', ' ORI.B #$00,D0', ' ORI.B #1,CCR', ' RTS', 'NOCHR', ' ORI.B #$00,D0', ' RTS', 'VEC_LD', ' MOVEQ #$08,D7', ' BRA LAB_XERR', 'VEC_SV', ' MOVEQ #$08,D7', ' BRA LAB_XERR', 'CODE_START', ' MOVEA.L #RAM_ADDR,A0', ' MOVE.L #RAM_SIZE,D0']

EH352_HEADER = ["NOVAR EQU 0", "FLASH_SUPPORT EQU 0", "NOBRK EQU 0",
          " CPU 68000", " SUPMODE ON", " ORG $00000000"]
EH352_TAIL_X68K = ["INPOS", " DC.L 0", "INLEN", " DC.L 0", "INMODE", " DC.B 0",
             "PBFLAG", " DC.B 0", "PBBYTE", " DC.B 0", " DC.B 0",
             "RAM_BLOCK", " DS.B $40000", "INBUF", " DS.B 65536",
             " END CODE_START"]

EH352_TOKEN_TABLE = {
    " CMP.W #(IBUFFE-IBUFFS-1),D1": " CMP.W #255,D1",
    " CMP.B #(TK_DATA-$3A),D0": " CMP.B #73,D0",
    " SUB.B #(TK_REM-$3A),D0": " SUB.B #85,D0",
    " CMP.B #(TK_TAB-$80),D0": " CMP.B #40,D0",
    " ADD.B #(TK_GT-TK_PLUS),D0": " ADD.B #10,D0",
    " MOVEQ #(TK_LT-TK_PLUS)*4,D1": " MOVEQ #48,D1",
    " MOVEQ #(TK_GT-TK_PLUS)*4,D1": " MOVEQ #40,D1",
    " MOVE.W #(TK_EQUAL-TK_PLUS)*4,D1": " MOVE.W #44,D1",
    " ADDQ.W #(SSTRL-SVARL),A0": " ADDQ.W #4,A0",
}
EH352_SPECIAL = {
    " MOVEQ #TK_ELSE,D3": " MOVE.B #TK_ELSE,D3",
    " MOVEQ #TK_IF,D4": " MOVE.B #TK_IF,D4",
    " BCC.S LAB_185E": " BCC LAB_185E",
    " ADD.B #8,D0": " ADDQ.B #8,D0",
    " SUB.B #1,NUMEXP(A3)": " SUBQ.B #1,NUMEXP(A3)",
    " MOVE. D2,D6": " MOVE.W D2,D6",
    "LAB_CN DC.B 'Can''t continue',$00": 'LAB_CN DC.B "Can\'t continue",$00',
}


def eh352_mech(line):
    """Mechanical shaping: strip * comments, uppercase outside quotes,
    collapse whitespace. Return None for empty lines."""
    out = []
    q = None
    i = 0
    prev_ws = True
    lead_ws = line[:1] in (" ", "\t")
    while i < len(line):
        c = line[i]
        if q:
            out.append(c)
            if c == q:
                if q == "'" and i + 1 < len(line) and line[i + 1] == "'":
                    out.append("'")
                    i += 2
                    continue
                q = None
            i += 1
            prev_ws = False
            continue
        if c in "'\"":
            q = c
            out.append(c)
            i += 1
            prev_ws = False
            continue
        if c == "*" and prev_ws:
            break
        if c in " \t":
            if out and out[-1] != " ":
                out.append(" ")
            prev_ws = True
            i += 1
            continue
        out.append(c.upper())
        prev_ws = False
        i += 1
    s = "".join(out).strip()
    if not s:
        return None
    return (" " + s) if lead_ws else s


def eh352_expr(line):
    if line in EH352_TOKEN_TABLE:
        return EH352_TOKEN_TABLE[line]
    if line in EH352_SPECIAL:
        return EH352_SPECIAL[line]
    line = re.sub(r"(?<![\w$])(\d+)<<(\d+)",
                  lambda m: str(int(m.group(1)) << int(m.group(2))), line)
    line = re.sub(r"\$([0-9A-F]+)>>N",
                  lambda m: "$%08X" % (int(m.group(1), 16) >> 2), line)
    line = re.sub(r" MOVEQ #(\$[89A-F][0-9A-F]),", r" MOVE.B #\1,", line)
    return line


def eh352_process_inc(inc_lines, target):
    out = []
    state = 0
    for raw in inc_lines:
        m = eh352_mech(raw)
        if m is None:
            continue
        if m.strip() == "OFFSET 0":
            out.append(" ORG $0000")
            continue
        if m.startswith("FILE_BYTE") or m.startswith("FILE_ID"):
            if state == 0:
                out.append(" ALIGN 2")
                state = 1
            continue
        if m.strip() == "DC.W 0" and state == 1:
            continue
        if m.strip() in ("ORG *", "ORG"):
            continue
        if m.startswith("RAM_ADDR") or m.startswith("RAM_SIZE"):
            if state < 2:
                if target == "board":
                    out.append("RAM_ADDR EQU $08000")
                    out.append("RAM_SIZE EQU $40000")
                else:
                    out.append("RAM_SIZE EQU $40000")
                state = 2
            continue
        out.append(eh352_expr(m))
    return out


def eh352_process_asm(asm_lines, target):
    out = []
    started = False
    skip = False
    vcc = False
    mq5 = 0
    for raw in asm_lines:
        m = eh352_mech(raw)
        if not started:
            if m == "LAB_COLD":
                started = True
                out.append(m)
            continue
        if m is None:
            continue
        t = m.strip()
        if t.startswith("IFEQ ") or t.startswith("IFNE "):
            # novar = nobrk = 0: ifeq is true, ifne is false
            skip = t.startswith("IFNE")
            continue
        if t == "ENDC":
            skip = False
            continue
        if skip and m != " BEQ.S LAB_INCT":
            continue
        if t.startswith("END ") or t == "END":
            break
        if m == " MOVEQ #5,D0" and mq5 == 0:
            mq5 = 1
            out.append(" MOVEQ #$05,D0")
        else:
            out.append(eh352_expr(m))
        if m == "VEC_CC":
            vcc = True
        elif vcc and t == "JSR V_INPT(A3)":
            if target == "x68k":
                out.append("VCC_RET")
            vcc = False
    if not started:
        raise ValueError("LAB_COLD not found: not a Lee 3.52 generic source?")
    return out


def eh352_transform(asm_lines, inc_lines, target):
    """Return the internal-format input lines for target."""
    if target == "x68k":
        out = list(EH352_HEADER)
        out += eh352_process_inc(inc_lines, target)
        out.append(" ORG $00000000")
        out += EH352_WRAPPER_X68K
        out += eh352_process_asm(asm_lines, target)
        out += EH352_TAIL_X68K
        return out
    if target == "board":
        out = list(EH352_HEADER)
        out += ["INIVEC", " DC.L RAM_ADDR+RAM_BASE", " DC.L CODE_START"]
        out += eh352_process_inc(inc_lines, target)
        out.append(" ORG $0000C0")
        out += EH352_WRAPPER_BOARD
        out += eh352_process_asm(asm_lines, target)
        out.append(" END CODE_START")
        return out
    raise ValueError(f"unknown target: {target}")


def eh352_check_source(asm_lines, inc_lines):
    text = "\n".join(asm_lines)
    inc_text = "\n".join(inc_lines)
    if ("Enhanced 68k BASIC Version 3.52" not in text
            or not re.search(r"(?im)^\s*if(eq|ne)\s", text)
            or "OFFSET" not in inc_text):
        raise ValueError(
            "not the Lee 3.52 generic source (EASy68k format): "
            "banner / conditional assembly / OFFSET not found")




def eh352_build(target, asm_path, inc_path, output, keep_input=None):
    """Lee 3.52 generic -> shaping -> in-process assembly -> binary."""
    try:
        with open(asm_path, "rb") as f:
            asm_lines = f.read().decode(errors="replace").splitlines()
        with open(inc_path, "rb") as f:
            inc_lines = f.read().decode(errors="replace").splitlines()
    except OSError as e:
        print(f"asm68k2: error: {e}", file=sys.stderr)
        return 2
    try:
        eh352_check_source(asm_lines, inc_lines)
        lines = eh352_transform(asm_lines, inc_lines, target)
    except ValueError as e:
        print(f"asm68k2: error: {e}", file=sys.stderr)
        return 2

    input_bytes = ("\n".join(lines) + "\n").encode("ascii")
    got = hashlib.md5(input_bytes).hexdigest()
    size, pin = EH352_INPUT_PINS[target]
    status = "OK" if (len(input_bytes), got) == (size, pin) else "MISMATCH"
    print(f"input: {len(input_bytes)} bytes, md5 {got} "
          f"(pin {size} / {pin}) {status}")
    if status != "OK":
        print("asm68k2: warning: input differs from the SEIKEI.BAS "
              "golden; check the source files", file=sys.stderr)
    if keep_input:
        try:
            with open(keep_input, "wb") as f:
                f.write(input_bytes)
        except OSError as e:
            print(f"asm68k2: error: {e}", file=sys.stderr)
            return 2

    asm = Assembler()
    try:
        image = asm.assemble(lines, display="<ehbasic352-input>")
    except AsmError as e:
        print(f"asm68k2: error: {e}", file=sys.stderr)
        return 2
    base, data = materialize(image)
    try:
        with open(output, "wb") as f:
            f.write(data)
    except OSError as e:
        print(f"asm68k2: error: {e}", file=sys.stderr)
        return 2
    got = hashlib.md5(data).hexdigest()
    print(f"output: {output} {len(data)} bytes, md5 {got}")
    size, pin = EH352_PINS[target]
    ok = (len(data), got) == (size, pin)
    print(f"golden pin: {size} / {pin} -> {'OK' if ok else 'MISMATCH'}")
    if target == "x68k":
        print("note: x68k raw assembly only; EHBASIC.X needs ASMX.BAS "
              "(.X header + relocation table)")
    return 0 if ok else 1


def eh352_cli(argv):
    ap = argparse.ArgumentParser(
        prog="asm68k2",
        description="EhBASIC 3.52: Lee generic source -> shaping -> "
                    "assembly -> binary (single script)")
    ap.add_argument("--ehbasic352", choices=["board", "x68k"],
                    required=True, metavar="TARGET",
                    help="board (EMUC) or x68k (Human68k raw)")
    ap.add_argument("asm", help="Lee 3.52 generic .asm file (user-supplied)")
    ap.add_argument("inc", help="Lee 3.52 generic .inc file (user-supplied)")
    ap.add_argument("-o", "--output", required=True,
                    help="output binary")
    ap.add_argument("--keep-input", metavar="FILE",
                    help="also keep the internal-format input text here")
    args = ap.parse_args(argv)
    return eh352_build(args.ehbasic352, args.asm, args.inc,
                       args.output, args.keep_input)


def main(argv=None) -> int:
    if argv is None:
        argv = sys.argv[1:]
    if "--ehbasic352" in argv:
        return eh352_cli(argv)
    ap = argparse.ArgumentParser(prog="asm68k2", description=__doc__)
    ap.add_argument("source", help="assembly source file (.asm)")
    ap.add_argument("-o", "--output",
                    help="output C file (default: <source>.c)")
    ap.add_argument("--name",
                    help="C array name (default: source basename)")
    ap.add_argument("--check", metavar="TARGET.c",
                    help="compare the image against a C array file")
    ap.add_argument("--array", help="array name to compare in --check target")
    ap.add_argument("--bin", metavar="OUT.bin",
                    help="also write the raw binary image "
                         "(same span as the C array)")
    ap.add_argument("--list", metavar="OUT.lst", dest="listing",
                    help="also write an assembly listing; '-' for stdout")
    args = ap.parse_args(argv)

    asm = Assembler(args.source)
    try:
        image = asm.assemble()
    except AsmError as e:
        print(f"asm68k2: error: {e}", file=sys.stderr)
        return 2
    except OSError as e:
        print(f"asm68k2: error: {e}", file=sys.stderr)
        return 2
    base, data = materialize(image)
    name = args.name or re.sub(
        r"[^A-Za-z0-9_]", "_",
        os.path.splitext(os.path.basename(args.source))[0])
    out_path = args.output or (
        os.path.splitext(os.path.basename(args.source))[0] + ".c")
    try:
        with open(out_path, "w") as f:
            f.write(to_c(name, base, data, os.path.basename(args.source)))
        print(f"asm68k2: {args.source} -> {out_path}: {len(data)} bytes "
              f"(${base:04x}-${base + len(data) - 1:04x}), array {name}")
        if args.bin:
            with open(args.bin, "wb") as f:
                f.write(data)
            print(f"asm68k2: binary -> {args.bin}: {len(data)} bytes "
                  f"(load at ${base:04x})")
        if args.listing:
            text = to_listing(os.path.basename(args.source), asm)
            if args.listing == "-":
                print(text, end="")
            else:
                with open(args.listing, "w", encoding="latin-1") as f:
                    f.write(text)
                print(f"asm68k2: listing -> {args.listing}: "
                      f"{len(asm.lines)} lines, "
                      f"{len(asm.symbols)} symbols")
        if args.check:
            target = extract_c_bytes(args.check, args.array)
    except (AsmError, OSError) as e:
        print(f"asm68k2: error: {e}", file=sys.stderr)
        return 2
    if args.check:
        n = max(len(target), len(data))
        mism = [i for i in range(n)
                if (data[i] if i < len(data) else 0x00)
                != (target[i] if i < len(target) else 0x00)]
        if mism:
            print(f"asm68k2: check FAILED: {len(mism)} mismatched bytes "
                  f"(first at ${base + mism[0]:04x})")
            return 1
        print(f"asm68k2: check OK: identical ({len(target)} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
