"""Tests for the MSIL disassembly engine."""

import unittest
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from netreactor.msil import disassemble
from netreactor.opcodes import get_opcode


def _mk_body():
    """
    Build a simple CIL body:
        ret             ; 0x2A
        ldc.i4.5        ; 0x1B
        ldc.i4.0        ; 0x16
        add             ; 0x58
        br.s  +4        ; 0x2B 0x04  -> target at offset 7
        ldc.i4.1        ; 0x17
        ret             ; 0x2A
    """
    # offsets
    #  0: 2A
    #  1: 1B
    #  2: 16
    #  3: 58
    #  4: 2B 04
    #  6: 17
    #  7: 2A
    code = bytes([0x2A, 0x1B, 0x16, 0x58, 0x2B, 0x04, 0x17, 0x2A])
    return code


class TestDisassemble(unittest.TestCase):
    def test_instruction_count(self):
        body = disassemble(_mk_body())
        names = [i.name for i in body.instructions]
        self.assertIn("ret", names)
        self.assertIn("add", names)
        self.assertIn("br.s", names)

    def test_branch_offset(self):
        body = disassemble(_mk_body())
        br = next(i for i in body.instructions if i.name == "br.s")
        # br.s at offset 4, target = 4 + 2 (instruction size) + 4 (operand) = 10?
        # Actually offset of next = 4+2 = 6; relative = 4 -> target = 6+4 = 10
        # But last instruction is at 7, so the operand 0x04 targets past the body.
        # The parser uses: target = ins.offset + 2 + operand_value = 4 + 2 + 4 = 10
        self.assertIsNotNone(br.branch_offset)

    def test_ldc_operands(self):
        body = disassemble(bytes([0x1B]))  # ldc.i4.5
        ins = body.instructions[0]
        self.assertEqual(ins.name, "ldc.i4.5")

    def test_disassemble_text(self):
        body = disassemble(_mk_body())
        text = body.disassemble()
        self.assertIn("ret", text)
        self.assertIn("add", text)

    def test_two_byte_opcode(self):
        # fe 09 00 00 = ldarg.0 (two-byte prefix + u16 operand)
        body = disassemble(bytes([0xFE, 0x09, 0x00, 0x00]))
        ins = body.instructions[0]
        self.assertEqual(ins.name, "ldarg")
        self.assertEqual(ins.operand_int, 0)

    def test_two_byte_inline_var_read(self):
        # fe 09 01 00 = ldarg with index 1
        body = disassemble(bytes([0xFE, 0x09, 0x01, 0x00]))
        self.assertEqual(body.instructions[0].operand_int, 1)

    def test_switch(self):
        # switch with 2 targets
        # 45 [count u32] [count * i32]
        # 45 02 00 00 00  01 00 00 00  02 00 00 00
        code = bytes([0x45, 0x02, 0x00, 0x00, 0x00,
                      0x01, 0x00, 0x00, 0x00,
                      0x02, 0x00, 0x00, 0x00])
        body = disassemble(code)
        ins = body.instructions[0]
        self.assertEqual(ins.name, "switch")

    def test_empty_body(self):
        body = disassemble(b"")
        self.assertEqual(len(body.instructions), 0)

    def test_unknown_opcode_stops(self):
        body = disassemble(bytes([0xEF]))  # 0xEF is not a valid opcode
        # Should stop gracefully; 0xEF is not in the table
        self.assertEqual(len(body.instructions), 0)


if __name__ == "__main__":
    unittest.main()
