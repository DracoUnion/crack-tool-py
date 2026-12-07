"""
MSIL assembler — the counterpart to :mod:`.msil`.

Turns a list of :class:`~.msil.Instruction` objects (or lightweight mnemonic
tuples) back into raw CIL byte code.  This is what the obfuscation transforms
use to write patched method bodies, and mirrors the MSIL writer stage of the
.NET Reactor protection pipeline.
"""

from __future__ import annotations

import struct
from typing import Iterable, List, Sequence, Tuple, Union

from .opcodes import BY_NAME, OperandType, OpCode, operand_size
from .msil import Instruction


class MsilAssembler:
    """Assemble MSIL instructions into a byte stream."""

    def __init__(self):
        self._buf = bytearray()

    # ---- instruction encoders ---------------------------------------
    @staticmethod
    def _encode_operand(op: OpCode, value) -> bytes:
        ot = op.operand
        if ot == OperandType.InlineNone:
            return b""
        if ot in (OperandType.ShortInlineVar, OperandType.ShortInlineI,
                  OperandType.ShortInlineI1):
            return struct.pack("<b", value if isinstance(value, int) else 0)
        if ot in (OperandType.InlineVar,):
            return struct.pack("<H", value or 0)
        if ot == OperandType.InlineI:
            return struct.pack("<i", value or 0)
        if ot == OperandType.InlineI8:
            return struct.pack("<q", value or 0)
        if ot == OperandType.ShortInlineR:
            return struct.pack("<f", float(value or 0))
        if ot == OperandType.InlineR:
            return struct.pack("<d", float(value or 0))
        if ot == OperandType.InlineBrTarget:
            return struct.pack("<i", value or 0)
        if ot == OperandType.ShortInlineBrTarget:
            return struct.pack("<b", value or 0)
        if ot in (OperandType.InlineString, OperandType.InlineSig,
                  OperandType.InlineMethod, OperandType.InlineField,
                  OperandType.InlineType, OperandType.InlineTok):
            return struct.pack("<I", value or 0)
        # fallback (switch handled separately)
        return b""

    # ---- public API -------------------------------------------------
    def emit(self, name: str, operand=None) -> "MsilAssembler":
        """Emit one instruction by mnemonic."""
        op = BY_NAME.get(name)
        if op is None:
            raise ValueError(f"unknown opcode mnemonic: {name!r}")
        if op.value > 0xFF:
            self._buf += bytes([0xFE, op.value & 0xFF])
        else:
            self._buf += bytes([op.value])
        self._buf += self._encode_operand(op, operand)
        return self

    def emit_instruction(self, ins: Instruction) -> "MsilAssembler":
        if ins.op is None:
            self._buf += bytes([ins.code & 0xFF])
            self._buf += ins.operand_bytes
            return self
        if ins.op.value > 0xFF:
            self._buf += bytes([0xFE, ins.op.value & 0xFF])
        else:
            self._buf += bytes([ins.op.value])
        self._buf += ins.operand_bytes
        return self

    def switch(self, targets: Sequence[int]) -> "MsilAssembler":
        """Emit a ``switch`` instruction with the given relative targets."""
        self._buf += bytes([0x45])
        self._buf += struct.pack("<I", len(targets))
        for t in targets:
            self._buf += struct.pack("<i", t)
        return self

    def raw(self, data: bytes) -> "MsilAssembler":
        self._buf += data
        return self

    @property
    def bytes(self) -> bytes:
        return bytes(self._buf)

    def __len__(self) -> int:
        return len(self._buf)


# ---------------------------------------------------------------------------
# Convenience: assemble a sequence of (mnemonic, operand) tuples
# ---------------------------------------------------------------------------
def assemble(instructions: Iterable[Union[Tuple[str, object], str, Instruction]]) -> bytes:
    asm = MsilAssembler()
    for item in instructions:
        if isinstance(item, Instruction):
            asm.emit_instruction(item)
        elif isinstance(item, str):
            asm.emit(item)
        else:
            name, operand = item
            asm.emit(name, operand)
    return asm.bytes


def roundtrip(code_bytes: bytes) -> Tuple[bytes, List[Instruction]]:
    """
    Disassemble then re-assemble; returns (rebuilt_bytes, instructions).
    Used by tests to verify the reader/writer pair is byte-exact for
    operand-only instructions.
    """
    from .msil import MsilParser
    parser = MsilParser(code_bytes).parse()
    asm = MsilAssembler()
    for ins in parser.instructions:
        asm.emit_instruction(ins)
    return asm.bytes, parser.instructions
