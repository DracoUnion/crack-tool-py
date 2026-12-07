"""
MSIL (Microsoft Intermediate Language / CIL) opcode definitions.

The module provides a complete ECMA-335 opcode table: both the single-byte
opcodes (0x00..0xEF) and the two-byte opcodes prefed by 0xFE.

Each entry is an OpCode with:
    name        mnemonic ("ldstr", "call", "ldc.i4.5", ...)
    value       (prefix << 8) | code  — prefix 0 for single-byte opcodes
    operand     OperandType describing the operand encoding
    flow        FlowControl
    stack       StackBehaviour — how many values popped/pushed
    kind        OpCodeType — primitive / macro / internal
    size        total byte length of the instruction (1 or 2 + operand size)
"""

from __future__ import annotations

from enum import IntEnum
from typing import Dict, Optional


class OperandType(IntEnum):
    InlineNone = 0x00
    ShortInlineVar = 0x01          # 1 byte  (u8 / i8 local/arg)
    InlineVar = 0x02               # 2 bytes (u16 local/arg)
    ShortInlineI = 0x03            # 1 byte  signed int
    InlineI = 0x04                 # 4 bytes signed int
    InlineI8 = 0x05                # 8 bytes signed int
    ShortInlineR = 0x06            # 4 bytes float
    InlineR = 0x07                 # 8 bytes float
    ShortInlineBrTarget = 0x08     # 1 byte signed branch offset
    InlineBrTarget = 0x09          # 4 byte signed branch offset
    InlineSwitch = 0x0A            # 4*n + 4 switch table
    InlineString = 0x0B            # metadata token (string)
    InlineSig = 0x0C               # metadata token (standalone sig)
    InlineMethod = 0x0D            # metadata token (method)
    InlineField = 0x0E             # metadata token (field)
    InlineType = 0x0F              # metadata token (type)
    InlineTok = 0x10               # metadata token (any)
    InlineStringTok = 0x11         # metadata token (string)
    InlineMethodTok = 0x12
    InlineFieldTok = 0x13
    InlineTypeTok = 0x14
    ShortInlineI1 = 0x15           # unused, reserved


class FlowControl(IntEnum):
    Branch = 0
    Break = 1
    Call = 2
    Cond_Branch = 3
    Meta = 4
    Next = 5
    Phi = 6
    Return = 7
    Throw = 8


class OpCodeType(IntEnum):
    Primitive = 0
    Macro = 1
    Internal = 2


class StackBehaviour(IntEnum):
    Pop0 = 0
    Pop1 = 1
    Pop1_pop1 = 2
    Popi = 3
    Popi_pop1 = 4
    Popi_popi = 5
    Popi_popi8 = 6
    Popi_popi_popi = 7
    Popi_popr4 = 8
    Popi_popr8 = 9
    Popref = 10
    Popref_pop1 = 11
    Popref_popi = 12
    Popref_popi_popi = 13
    Popref_popi_popi8 = 14
    Popref_popi_popr4 = 15
    Popref_popi_popr8 = 16
    Popref_popi_popref = 17
    Push0 = 18
    Push1 = 19
    Push1_push1 = 20
# fmt: off


class OpCode:
    __slots__ = ("name", "value", "operand", "flow", "stack", "kind", "size")

    def __init__(self, name, value, operand=OperandType.InlineNone,
                 flow=FlowControl.Next, kind=OpCodeType.Primitive, size=None):
        self.name = name
        self.value = value
        self.operand = operand
        self.flow = flow
        self.kind = kind
        self.size = size if size is not None else (2 if value > 0xFF else 1)

    def __repr__(self):
        return f"<OpCode {self.name} 0x{self.value:04X}>"

    @property
    def single_byte(self) -> bool:
        return self.value <= 0xFF


# ---------------------------------------------------------------------------
# Operand byte-size lookup (excluding the opcode prefix byte(s))
# ---------------------------------------------------------------------------
_OPERAND_SIZES = {
    OperandType.InlineNone: 0,
    OperandType.ShortInlineVar: 1,
    OperandType.InlineVar: 2,
    OperandType.ShortInlineI: 1,
    OperandType.InlineI: 4,
    OperandType.InlineI8: 8,
    OperandType.ShortInlineR: 4,
    OperandType.InlineR: 8,
    OperandType.ShortInlineBrTarget: 1,
    OperandType.InlineBrTarget: 4,
    OperandType.InlineSwitch: -1,  # variable
    OperandType.InlineString: 4,
    OperandType.InlineSig: 4,
    OperandType.InlineMethod: 4,
    OperandType.InlineField: 4,
    OperandType.InlineType: 4,
    OperandType.InlineTok: 4,
    OperandType.InlineStringTok: 4,
    OperandType.InlineMethodTok: 4,
    OperandType.InlineFieldTok: 4,
    OperandType.InlineTypeTok: 4,
    OperandType.ShortInlineI1: 1,
}


def operand_size(operand: OperandType) -> int:
    return _OPERAND_SIZES[operand]


# ---------------------------------------------------------------------------
# The complete opcode set (ECMA-335 Partition III / VI).
# ---------------------------------------------------------------------------
_OPCODES: Dict[int, OpCode] = {}


def _add(name, value, operand=OperandType.InlineNone,
         flow=FlowControl.Next, kind=OpCodeType.Primitive):
    op = OpCode(name, value, operand, flow, kind)
    _OPCODES[value] = op


# --- single-byte opcodes 0x00..0xEF ---------------------------------------
_add("nop", 0x00)
_add("break", 0x01, flow=FlowControl.Break)
_add("ldarg.0", 0x02)
_add("ldarg.1", 0x03)
_add("ldarg.2", 0x04)
_add("ldarg.3", 0x05)
_add("ldloc.0", 0x06)
_add("ldloc.1", 0x07)
_add("ldloc.2", 0x08)
_add("ldloc.3", 0x09)
_add("stloc.0", 0x0A)
_add("stloc.1", 0x0B)
_add("stloc.2", 0x0C)
_add("stloc.3", 0x0D)
_add("ldarg.s", 0x0E, OperandType.ShortInlineVar)
_add("ldarga.s", 0x0F, OperandType.ShortInlineVar)
_add("starg.s", 0x10, OperandType.ShortInlineVar)
_add("ldloc.s", 0x11, OperandType.ShortInlineVar)
_add("ldloca.s", 0x12, OperandType.ShortInlineVar)
_add("stloc.s", 0x13, OperandType.ShortInlineVar)
_add("ldnull", 0x14)
_add("ldc.i4.m1", 0x15)
_add("ldc.i4.0", 0x16)
_add("ldc.i4.1", 0x17)
_add("ldc.i4.2", 0x18)
_add("ldc.i4.3", 0x19)
_add("ldc.i4.4", 0x1A)
_add("ldc.i4.5", 0x1B)
_add("ldc.i4.6", 0x1C)
_add("ldc.i4.7", 0x1D)
_add("ldc.i4.8", 0x1E)
_add("ldc.i4.s", 0x1F, OperandType.ShortInlineI)
_add("ldc.i4", 0x20, OperandType.InlineI)
_add("ldc.i8", 0x21, OperandType.InlineI8)
_add("ldc.r4", 0x22, OperandType.ShortInlineR)
_add("ldc.r8", 0x23, OperandType.InlineR)
_add("dup", 0x25)
_add("pop", 0x26)
_add("jmp", 0x27, OperandType.InlineMethod, FlowControl.Call)
_add("call", 0x28, OperandType.InlineMethod, FlowControl.Call)
_add("calli", 0x29, OperandType.InlineSig, FlowControl.Call)
_add("ret", 0x2A, flow=FlowControl.Return)
_add("br.s", 0x2B, OperandType.ShortInlineBrTarget, FlowControl.Branch)
_add("brfalse.s", 0x2C, OperandType.ShortInlineBrTarget, FlowControl.Cond_Branch)
_add("brtrue.s", 0x2D, OperandType.ShortInlineBrTarget, FlowControl.Cond_Branch)
_add("beq.s", 0x2E, OperandType.ShortInlineBrTarget, FlowControl.Cond_Branch)
_add("bge.s", 0x2F, OperandType.ShortInlineBrTarget, FlowControl.Cond_Branch)
_add("bgt.s", 0x30, OperandType.ShortInlineBrTarget, FlowControl.Cond_Branch)
_add("ble.s", 0x31, OperandType.ShortInlineBrTarget, FlowControl.Cond_Branch)
_add("blt.s", 0x32, OperandType.ShortInlineBrTarget, FlowControl.Cond_Branch)
_add("bne.un.s", 0x33, OperandType.ShortInlineBrTarget, FlowControl.Cond_Branch)
_add("bge.un.s", 0x34, OperandType.ShortInlineBrTarget, FlowControl.Cond_Branch)
_add("bgt.un.s", 0x35, OperandType.ShortInlineBrTarget, FlowControl.Cond_Branch)
_add("ble.un.s", 0x36, OperandType.ShortInlineBrTarget, FlowControl.Cond_Branch)
_add("blt.un.s", 0x37, OperandType.ShortInlineBrTarget, FlowControl.Cond_Branch)
_add("br", 0x38, OperandType.InlineBrTarget, FlowControl.Branch)
_add("brfalse", 0x39, OperandType.InlineBrTarget, FlowControl.Cond_Branch)
_add("brtrue", 0x3A, OperandType.InlineBrTarget, FlowControl.Cond_Branch)
_add("beq", 0x3B, OperandType.InlineBrTarget, FlowControl.Cond_Branch)
_add("bge", 0x3C, OperandType.InlineBrTarget, FlowControl.Cond_Branch)
_add("bgt", 0x3D, OperandType.InlineBrTarget, FlowControl.Cond_Branch)
_add("ble", 0x3E, OperandType.InlineBrTarget, FlowControl.Cond_Branch)
_add("blt", 0x3F, OperandType.InlineBrTarget, FlowControl.Cond_Branch)
_add("bne.un", 0x40, OperandType.InlineBrTarget, FlowControl.Cond_Branch)
_add("bge.un", 0x41, OperandType.InlineBrTarget, FlowControl.Cond_Branch)
_add("bgt.un", 0x42, OperandType.InlineBrTarget, FlowControl.Cond_Branch)
_add("ble.un", 0x43, OperandType.InlineBrTarget, FlowControl.Cond_Branch)
_add("blt.un", 0x44, OperandType.InlineBrTarget, FlowControl.Cond_Branch)
_add("switch", 0x45, OperandType.InlineSwitch, FlowControl.Cond_Branch)
_add("ldind.i1", 0x46)
_add("ldind.u1", 0x47)
_add("ldind.i2", 0x48)
_add("ldind.u2", 0x49)
_add("ldind.i4", 0x4A)
_add("ldind.u4", 0x4B)
_add("ldind.i8", 0x4C)
_add("ldind.i", 0x4D)
_add("ldind.r4", 0x4E)
_add("ldind.r8", 0x4F)
_add("ldind.ref", 0x50)
_add("stind.ref", 0x51)
_add("stind.i1", 0x52)
_add("stind.i2", 0x53)
_add("stind.i4", 0x54)
_add("stind.i8", 0x55)
_add("stind.r4", 0x56)
_add("stind.r8", 0x57)
_add("add", 0x58)
_add("sub", 0x59)
_add("mul", 0x5A)
_add("div", 0x5B)
_add("div.un", 0x5C)
_add("rem", 0x5D)
_add("rem.un", 0x5E)
_add("and", 0x5F)
_add("or", 0x60)
_add("xor", 0x61)
_add("shl", 0x62)
_add("shr", 0x63)
_add("shr.un", 0x64)
_add("neg", 0x65)
_add("not", 0x66)
_add("conv.i1", 0x67)
_add("conv.i2", 0x68)
_add("conv.i4", 0x69)
_add("conv.i8", 0x6A)
_add("conv.r4", 0x6B)
_add("conv.r8", 0x6C)
_add("conv.u4", 0x6D)
_add("conv.u8", 0x6E)
_add("callvirt", 0x6F, OperandType.InlineMethod, FlowControl.Call)
_add("cpobj", 0x70, OperandType.InlineType)
_add("ldobj", 0x71, OperandType.InlineType)
_add("ldstr", 0x72, OperandType.InlineString)
_add("newobj", 0x73, OperandType.InlineMethod, FlowControl.Call)
_add("castclass", 0x74, OperandType.InlineType)
_add("isinst", 0x75, OperandType.InlineType)
_add("conv.r.un", 0x76)
_add("unbox", 0x79, OperandType.InlineType)
_add("throw", 0x7A, flow=FlowControl.Throw)
_add("ldfld", 0x7B, OperandType.InlineField)
_add("ldflda", 0x7C, OperandType.InlineField)
_add("stfld", 0x7D, OperandType.InlineField)
_add("ldsfld", 0x7E, OperandType.InlineField)
_add("ldsflda", 0x7F, OperandType.InlineField)
_add("stsfld", 0x80, OperandType.InlineField)
_add("stobj", 0x81, OperandType.InlineType)
_add("conv.ovf.i1.un", 0x82)
_add("conv.ovf.i2.un", 0x83)
_add("conv.ovf.i4.un", 0x84)
_add("conv.ovf.i8.un", 0x85)
_add("conv.ovf.u1.un", 0x86)
_add("conv.ovf.u2.un", 0x87)
_add("conv.ovf.u4.un", 0x88)
_add("conv.ovf.u8.un", 0x89)
_add("conv.ovf.i.un", 0x8A)
_add("conv.ovf.u.un", 0x8B)
_add("box", 0x8C, OperandType.InlineType)
_add("newarr", 0x8D, OperandType.InlineType)
_add("ldlen", 0x8E)
_add("ldelema", 0x8F, OperandType.InlineType)
_add("ldelem.i1", 0x90)
_add("ldelem.u1", 0x91)
_add("ldelem.i2", 0x92)
_add("ldelem.u2", 0x93)
_add("ldelem.i4", 0x94)
_add("ldelem.u4", 0x95)
_add("ldelem.i8", 0x96)
_add("ldelem.i", 0x97)
_add("ldelem.r4", 0x98)
_add("ldelem.r8", 0x99)
_add("ldelem.ref", 0x9A)
_add("stelem.i", 0x9B)
_add("stelem.i1", 0x9C)
_add("stelem.i2", 0x9D)
_add("stelem.i4", 0x9E)
_add("stelem.i8", 0x9F)
_add("stelem.r4", 0xA0)
_add("stelem.r8", 0xA1)
_add("stelem.ref", 0xA2)
_add("conv.ovf.i1", 0xB3)
_add("conv.ovf.u1", 0xB4)
_add("conv.ovf.i2", 0xB5)
_add("conv.ovf.u2", 0xB6)
_add("conv.ovf.i4", 0xB7)
_add("conv.ovf.u4", 0xB8)
_add("conv.ovf.i8", 0xB9)
_add("conv.ovf.u8", 0xBA)
_add("refanyval", 0xC2, OperandType.InlineType)
_add("ckfinite", 0xC3)
_add("mkrefany", 0xC6, OperandType.InlineType)
_add("ldtoken", 0xD0, OperandType.InlineTok)
_add("conv.u2", 0xD1)
_add("conv.u1", 0xD2)
_add("conv.i", 0xD3)
_add("conv.ovf.i", 0xD4)
_add("conv.ovf.u", 0xD5)
_add("add.ovf", 0xD6)
_add("add.ovf.un", 0xD7)
_add("mul.ovf", 0xD8)
_add("mul.ovf.un", 0xD9)
_add("sub.ovf", 0xDA)
_add("sub.ovf.un", 0xDB)
_add("endfinally", 0xDC)
_add("leave", 0xDD, OperandType.InlineBrTarget, FlowControl.Branch)
_add("leave.s", 0xDE, OperandType.ShortInlineBrTarget, FlowControl.Branch)
_add("stind.i", 0xDF)
_add("conv.u", 0xE0)

# --- two-byte opcodes (prefix 0xFE) ---------------------------------------
P = 0xFE
_add("arglist", (P << 8) | 0x00)
_add("ceq", (P << 8) | 0x01)
_add("cgt", (P << 8) | 0x02)
_add("cgt.un", (P << 8) | 0x03)
_add("clt", (P << 8) | 0x04)
_add("clt.un", (P << 8) | 0x05)
_add("ldftn", (P << 8) | 0x06, OperandType.InlineMethod)
_add("ldvirtftn", (P << 8) | 0x07, OperandType.InlineMethod)
_add("ldarg", (P << 8) | 0x09, OperandType.InlineVar)
_add("ldarga", (P << 8) | 0x0A, OperandType.InlineVar)
_add("starg", (P << 8) | 0x0B, OperandType.InlineVar)
_add("ldloc", (P << 8) | 0x0C, OperandType.InlineVar)
_add("ldloca", (P << 8) | 0x0D, OperandType.InlineVar)
_add("stloc", (P << 8) | 0x0E, OperandType.InlineVar)
_add("localloc", (P << 8) | 0x0F)
_add("endfilter", (P << 8) | 0x11, flow=FlowControl.Return)
_add("unaligned.", (P << 8) | 0x12, OperandType.ShortInlineI)
_add("volatile.", (P << 8) | 0x13)
_add("tail.", (P << 8) | 0x14)
_add("initobj", (P << 8) | 0x15, OperandType.InlineType)
_add("constrained.", (P << 8) | 0x16, OperandType.InlineType)
_add("cpblk", (P << 8) | 0x17)
_add("initblk", (P << 8) | 0x18)
_add("no.", (P << 8) | 0x19)
_add("rethrow", (P << 8) | 0x1A, flow=FlowControl.Throw)
_add("sizeof", (P << 8) | 0x1C, OperandType.InlineType)
_add("refanytype", (P << 8) | 0x1D)
_add("readonly.", (P << 8) | 0x1E)


def get_opcode(code: int) -> Optional[OpCode]:
    return _OPCODES.get(code)


def all_opcodes():
    return dict(_OPCODES)


# Convenience: reverse lookup name -> OpCode
BY_NAME: Dict[str, OpCode] = {op.name: op for op in _OPCODES.values()}


def opcode_length(prefix: int, code: int) -> int:
    """Return total instruction length in bytes for the given opcode bytes."""
    if prefix == 0xFE:
        key = (0xFE << 8) | code
    else:
        key = code
    op = _OPCODES.get(key)
    if op is None:
        return 0
    base = 2 if prefix == 0xFE else 1
    osz = operand_size(op.operand)
    if osz < 0:  # switch is variable; caller must handle
        return base
    return base + osz
