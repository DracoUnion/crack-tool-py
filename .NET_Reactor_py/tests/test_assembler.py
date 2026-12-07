"""Tests for the MSIL assembler / round-trip."""

import unittest
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from netreactor.assembler import MsilAssembler, assemble, roundtrip


class TestAssembler(unittest.TestCase):
    def test_emit_nop(self):
        asm = MsilAssembler()
        asm.emit("nop")
        self.assertEqual(asm.bytes, bytes([0x00]))

    def test_emit_ldc_i4(self):
        asm = MsilAssembler()
        asm.emit("ldc.i4", 42)
        self.assertEqual(asm.bytes[:1], bytes([0x20]))
        import struct
        self.assertEqual(struct.unpack("<i", asm.bytes[1:5])[0], 42)

    def test_two_byte(self):
        asm = MsilAssembler()
        asm.emit("ldarg", 0)
        self.assertEqual(asm.bytes[:2], bytes([0xFE, 0x09]))

    def test_assemble_tuples(self):
        data = assemble([("nop", None), ("ldc.i4.5", None), ("ret", None)])
        self.assertEqual(data, bytes([0x00, 0x1B, 0x2A]))

    def test_roundtrip_operand_only(self):
        code = bytes([0x15, 0x16, 0x58, 0x2A])  # ldc.m1, ldc.0, add, ret
        rebuilt, insns = roundtrip(code)
        self.assertEqual(rebuilt, code)

    def test_roundtrip_with_var_operand(self):
        code = bytes([0x20, 0x05, 0, 0, 0, 0x2A])  # ldc.i4 5, ret
        rebuilt, _ = roundtrip(code)
        self.assertEqual(rebuilt, code)


if __name__ == "__main__":
    unittest.main()
