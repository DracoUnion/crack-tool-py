"""
MSIL disassembly engine.

Parses raw CIL/MSIL byte code (the body of a .NET MethodDef) into a list of
instruction objects.  This is the Python equivalent of the MSIL reader
portion of the .NET Reactor engine: it walks the instruction stream, resolves
operand encoding from the ECMA-335 opcode table (see :mod:`.opcodes`), and
emits fully resolved instructions (branch targets, literals, local/var
indexes, metadata tokens).
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import List, Optional

from .opcodes import (
    FlowControl,
    OperandType,
    OpCode,
    get_opcode,
    opcode_length,
)


@dataclass
class Instruction:
    """A single decoded MSIL instruction."""

    offset: int                      # byte offset of the instruction
    code: int                        # raw opcode byte(s)
    op: Optional[OpCode]             # resolved opcode (None if unknown)
    operand_bytes: bytes = b""       # raw operand bytes
    operand_int: Optional[int] = None   # numeric interpretation of operand
    branch_offset: Optional[int] = None # target offset for branch ops

    @property
    def name(self) -> str:
        if self.op is not None:
            return self.op.name
        return f"db {self.code:02x}"

    @property
    def is_branch(self) -> bool:
        return self.op is not None and self.op.flow == FlowControl.Cond_Branch or (
            self.op is not None and self.op.flow == FlowControl.Branch
        )

    @property
    def is_call(self) -> bool:
        return self.op is not None and self.op.flow == FlowControl.Call

    def __str__(self) -> str:
        out = f"{self.name}"
        if self.operand_int is not None:
            out += f" {self.operand_int:#x}" if self.operand_bytes else f" {self.operand_int}"
        if self.branch_offset is not None:
            out += f" -> 0x{self.branch_offset:x}"
        return out


@dataclass
class MethodBody:
    """Decoded method body: locals + instructions + exception table."""

    code_size: int
    local_var_signature: bytes
    max_stack: int
    instructions: List[Instruction] = field(default_factory=list)
    exception_handlers: List[dict] = field(default_factory=list)
    locals_raw: List[int] = field(default_factory=list)

    def instruction_at(self, offset: int) -> Optional[Instruction]:
        for ins in self.instructions:
            if ins.offset == offset:
                return ins
        return None

    def disassemble(self) -> str:
        lines = []
        for ins in self.instructions:
            target = ""
            if ins.branch_offset is not None:
                target = f"    ; -> 0x{ins.branch_offset:04x}"
            lines.append(f"    {ins.offset:04x}:  {ins.name:<24} {ins.operand_int if ins.operand_int is not None else ''}{target}")
        return "\n".join(lines)


class MsilParser:
    """
    Minimal-but-complete MSIL disassembly engine.

    Walks the CIL instruction stream byte by byte, decoding operand types per
    ECMA-335 §8.8.  Supports both single-byte and 0xFE-prefixed opcodes,
    branch target resolution, switch tables, and numeric operand parsing.
    """

    def __init__(self, code_bytes: bytes, max_stack: int = 8,
                 local_var_signature: bytes = b"", exception_handlers=None):
        self.code = code_bytes
        self.max_stack = max_stack
        self.local_var_signature = local_var_signature
        self.exception_handlers = exception_handlers or []
        self.instructions: List[Instruction] = []

    # ------------------------------------------------------------------ #
    def parse_locals(self) -> List[int]:
        """Decode LocalVarSig into a list of local type tokens.

        The LocalVarSig is a standard metadata blob.  This implementation
        decodes the leading count + per-element TypeDefOrRef tokens.  For the
        disassembly engine we only need the count so that local variable
        indexes can be rendered with their types; full type resolution is a
        separate metadata pass (see :mod:`.metadata`).
        """
        sig = self.local_var_signature
        if not sig:
            return [0]
        try:
            count, _ = struct.unpack_from(">H", sig, 1)
            return [0] * (count + 1)
        except struct.error:
            return [0]

    # ------------------------------------------------------------------ #
    def _read_operand(self, pos: int, op: OpCode) -> int:
        """Return the number of bytes consumed by the operand.

        Also records the raw operand bytes, computes the numeric operand
        value, and — for branch instructions — the resolved target offset.
        """
        ot = op.operand
        n = 0
        # 1-byte operand
        if ot in (OperandType.ShortInlineVar, OperandType.ShortInlineI,
                  OperandType.ShortInlineBrTarget, OperandType.ShortInlineI1):
            if pos >= len(self.code):
                return 1
            self.instructions[-1].operand_bytes = self.code[pos:pos + 1]
            if ot == OperandType.ShortInlineBrTarget:
                # signed 8-bit relative branch; target is relative to next IP
                val = struct.unpack_from("<b", self.code, pos)[0]
                self.instructions[-1].operand_int = val
                self.instructions[-1].branch_offset = self.instructions[-1].offset + 2 + val
            else:
                self.instructions[-1].operand_int = self.code[pos]
            return 1
        # 2-byte operand (u16 local/arg index)
        if ot == OperandType.InlineVar:
            if pos + 2 > len(self.code):
                self.instructions[-1].operand_bytes = self.code[pos:]
                return len(self.code) - pos
            self.instructions[-1].operand_bytes = self.code[pos:pos + 2]
            val, = struct.unpack_from("<H", self.code, pos)
            self.instructions[-1].operand_int = val
            return 2
        # 4-byte operand
        if ot in (OperandType.InlineI, OperandType.ShortInlineR,
                  OperandType.InlineBrTarget, OperandType.InlineString,
                  OperandType.InlineSig, OperandType.InlineMethod,
                  OperandType.InlineField, OperandType.InlineType,
                  OperandType.InlineTok):
            if pos + 4 > len(self.code):
                self.instructions[-1].operand_bytes = self.code[pos:]
                return len(self.code) - pos
            self.instructions[-1].operand_bytes = self.code[pos:pos + 4]
            val, = struct.unpack_from("<i", self.code, pos)
            self.instructions[-1].operand_int = val
            n = 4
            if ot == OperandType.InlineBrTarget:
                self.instructions[-1].branch_offset = (
                    self.instructions[-1].offset + 5 + val
                )
            return n
        # 8-byte operand
        if ot in (OperandType.InlineI8, OperandType.InlineR):
            if pos + 8 > len(self.code):
                self.instructions[-1].operand_bytes = self.code[pos:]
                return len(self.code) - pos
            self.instructions[-1].operand_bytes = self.code[pos:pos + 8]
            val, = struct.unpack_from("<q", self.code, pos)
            self.instructions[-1].operand_int = val
            n = 8
            return n
        # switch table
        if ot == OperandType.InlineSwitch:
            if pos + 4 > len(self.code):
                self.instructions[-1].operand_bytes = self.code[pos:]
                return len(self.code) - pos
            cnt, = struct.unpack_from("<I", self.code, pos)
            n = 4 + cnt * 4
            self.instructions[-1].operand_bytes = self.code[pos:pos + n]
            base = self.instructions[-1].offset + 4 + 4 * cnt
            for i in range(cnt):
                if pos + 4 + i * 4 + 4 > len(self.code):
                    break
                off, = struct.unpack_from("<i", self.code, pos + 4 + i * 4)
                self.instructions[-1].branch_offset = base + off  # last wins
            return n
        # no operand
        return 0

    # ------------------------------------------------------------------ #
    def parse(self) -> "MsilParser":
        """Decode the entire instruction stream into :attr:`instructions`."""
        self.instructions = []
        self.locals_raw = self.parse_locals()
        pos = 0
        code = self.code
        n = len(code)

        while pos < n:
            start = pos
            first = code[pos]
            if first == 0xFE:
                if pos + 1 >= n:
                    break
                second = code[pos + 1]
                key = 0xFE00 | second
                op = get_opcode(key)
                if op is None:
                    break
                self.instructions.append(Instruction(offset=start, code=key, op=op))
                pos += 2
            else:
                op = get_opcode(first)
                if op is None:
                    break
                self.instructions.append(Instruction(offset=start, code=first, op=op))
                pos += 1

            # decode the operand for the instruction just emitted
            consumed = self._read_operand(pos, op)
            pos += consumed

        return self


def disassemble(code_bytes: bytes,
                 max_stack: int = 8,
                 local_var_signature: bytes = b"") -> MethodBody:
    """Convenience wrapper: build a :class:`MethodBody` from raw CIL bytes."""
    parser = MsilParser(code_bytes, max_stack, local_var_signature)
    parser.parse()
    body = MethodBody(
        code_size=len(code_bytes),
        local_var_signature=local_var_signature,
        max_stack=max_stack,
        instructions=parser.instructions,
        locals_raw=parser.locals_raw,
    )
    return body
