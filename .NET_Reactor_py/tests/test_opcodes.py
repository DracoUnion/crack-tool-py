"""Tests for the MSIL opcode table."""

import unittest
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from netreactor.opcodes import (
    BY_NAME,
    FlowControl,
    OperandType,
    get_opcode,
    opcode_length,
    all_opcodes,
)


class TestOpcodeTable(unittest.TestCase):
    def test_single_byte_0x00(self):
        op = get_opcode(0x00)
        self.assertIsNotNone(op)
        self.assertEqual(op.name, "nop")
        self.assertEqual(op.operand, OperandType.InlineNone)

    def test_ldc_i4_m1(self):
        op = get_opcode(0x15)
        self.assertEqual(op.name, "ldc.i4.m1")

    def test_call_operand(self):
        op = get_opcode(0x28)
        self.assertEqual(op.name, "call")
        self.assertEqual(op.operand, OperandType.InlineMethod)
        self.assertEqual(op.flow, FlowControl.Call)

    def test_branch_short(self):
        op = get_opcode(0x2B)  # br.s
        self.assertEqual(op.name, "br.s")
        self.assertEqual(op.operand, OperandType.ShortInlineBrTarget)
        self.assertEqual(op.flow, FlowControl.Branch)

    def test_two_byte_prefix(self):
        op = get_opcode(0xFE12)  # unaligned.
        self.assertIsNotNone(op)
        self.assertEqual(op.value, 0xFE12)
        self.assertTrue(op.value > 0xFF)

    def test_ldarg(self):
        op = get_opcode(0xFE09)  # ldarg
        self.assertEqual(op.name, "ldarg")
        self.assertEqual(op.operand, OperandType.InlineVar)

    def test_switch(self):
        op = get_opcode(0x45)
        self.assertEqual(op.name, "switch")
        self.assertEqual(op.operand, OperandType.InlineSwitch)

    def test_unknown(self):
        self.assertIsNone(get_opcode(0xEF + 1 if 0xEF + 1 not in all_opcodes() else 0x00))

    def test_opcode_length_ldc_i4(self):
        self.assertEqual(opcode_length(0, 0x20), 5)  # 1-byte opcode + 4-byte operand

    def test_opcode_length_two_byte(self):
        self.assertEqual(opcode_length(0xFE, 0x09), 2 + 2)  # prefix+code + u16

    def test_all_opcodes_count(self):
        ops = all_opcodes()
        # At least 200 opcodes should be in the table (single + two-byte)
        self.assertGreater(len(ops), 200)

    def test_by_name_lookup(self):
        self.assertIn("ldstr", BY_NAME)
        self.assertIn("callvirt", BY_NAME)
        self.assertIn("newobj", BY_NAME)


if __name__ == "__main__":
    unittest.main()
