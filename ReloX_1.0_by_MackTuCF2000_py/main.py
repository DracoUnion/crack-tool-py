#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ReloX_1.0_by_MackTuCF2000\\ReloX.exe  ->  Python CLI 重写版

来源目录: D:\\Program Files\\crack-tool-pe\\ReloX_1.0_by_MackTuCF2000
主程序  : ReloX.exe (约 118 KB, 32-bit PE, UPX 加壳)
          ReloX 是 PE 重定位工具 (Relocation Tool), 处理 PE 基址重定位表.

逆向依据 (静态 PE 分析; 本机缺 VC++ 并行运行库且 x32dbg Pause 在 GUI 循环中
无法暂停, 无法动态脱壳 UPX, 故基于静态 PE 文件重写):
  段: UPX0/UPX1/.rsrc (UPX 加壳, 静态仅可见壳导入表), 入口 0x40A75E0 (壳入口)
  静态导入表仅 3 个 DLL (kernel32/user32/advapi32 等, 均为壳).
  功能定位: PE 基址重定位工具, 处理 IMAGE_BASE_RELOCATION 表.
  静态特征: UPX0/UPX1 区段, 静态导入表极少.

本程序为纯 Python CLI, main.py 为唯一入口, 可直接用
`python main.py <PE文件> <命令>` 运行.

实现的能力 (与 ReloX 重定位工具核心对齐):
  1. PE 解析 (DOS/COFF/可选头/节区/数据目录)
  2. 基址重定位表 (IMAGE_BASE_RELOCATION 块 -> 条目类型+偏移) —— ReloX 核心
  3. 导入表 (模块 -> 函数)
  4. 导出表 (名称/序号/RVA)
  5. 节区表 / 数据目录
  6. 壳签名扫描 (检测到 UPX0/UPX1)
  7. 字符串抽取 / 十六进制转储 / 字节搜索
  8. 生成 重定位/IAT 分析文本报告 (report 命令)

  注: 原程序可修改 PE 重定位表, 本 Python 版实现静态重定位表只读查看
      与报告导出 (静态等效).

依赖: 纯 Python 标准库 (无第三方依赖).

示例:
  python main.py <PE文件> info
  python main.py <PE文件> reloc
  python main.py <PE文件> imports
  python main.py <PE文件> report out.txt
"""

import mmap
import os
import struct
import sys

EXIT_SUCCESS = 0
EXIT_FAILURE = 1
EXIT_USAGE = 2

USAGE = """\
ReloX 重写版 (Python CLI) —— PE 基址重定位工具

用法:
  python main.py <PE文件> <命令> [参数]

命令:
  info               PE 头概要
  sections           节区表
  imports            导入表 (模块 -> 函数)
  iat                IAT 槽位列表 (每槽 RVA/VA/当前值)
  reloc              基址重定位表 (ReloX 核心)
  exports            导出表 (名称/序号/RVA)
  scan               壳签名扫描
  strings [minlen]   提取 ASCII 字符串
  hexdump <rva> [len] 十六进制转储
  search <hex|text>  按字节/文本搜索
  report [out.txt]   生成 重定位/IAT 分析文本报告
  help               显示本帮助

示例:
  python main.py ReloX.exe info
  python main.py ReloX.exe reloc
  python main.py ReloX.exe imports
  python main.py ReloX.exe report out.txt
"""

# ===================== PE 解析 =====================
class Section:
    def __init__(self, name, vsize, va, rsize, rptr, chars):
        self.name = name
        self.vsize = vsize
        self.va = va
        self.rsize = rsize
        self.rptr = rptr
        self.chars = chars


class PeFile:
    def __init__(self, data):
        self.data = data
        if data[:2] != b"MZ":
            raise ValueError("不是有效的 PE 文件 (缺少 MZ 头)")
        self.e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
        if data[self.e_lfanew:self.e_lfanew + 4] != b"PE\x00\x00":
            raise ValueError("不是有效的 PE 文件 (缺少 PE 签名)")
        coff = self.e_lfanew + 4
        self.machine = struct.unpack_from("<H", data, coff)[0]
        self.num_sections = struct.unpack_from("<H", data, coff + 2)[0]
        self.timestamp = struct.unpack_from("<I", data, coff + 4)[0]
        opt_size = struct.unpack_from("<H", data, coff + 16)[0]
        self.opt = coff + 20
        self.magic = struct.unpack_from("<H", data, self.opt)[0]
        self.is_pe32 = (self.magic == 0x10B)
        if self.is_pe32:
            self.entry = struct.unpack_from("<I", data, self.opt + 16)[0]
            self.imagebase = struct.unpack_from("<I", data, self.opt + 28)[0]
            self.sizeof_image = struct.unpack_from("<I", data, self.opt + 56)[0]
            self.sizeof_headers = struct.unpack_from("<I", data, self.opt + 60)[0]
            dd = self.opt + 96
        else:
            self.entry = struct.unpack_from("<I", data, self.opt + 16)[0]
            self.imagebase = struct.unpack_from("<Q", data, self.opt + 24)[0]
            self.sizeof_image = struct.unpack_from("<I", data, self.opt + 56)[0]
            self.sizeof_headers = struct.unpack_from("<I", data, self.opt + 60)[0]
            dd = self.opt + 112
        self.dirs = []
        for i in range(16):
            va, sz = struct.unpack_from("<II", data, dd + i * 8)
            self.dirs.append((va, sz))
        sec = self.opt + opt_size
        self.sections = []
        for i in range(self.num_sections):
            o = sec + i * 40
            name = data[o:o + 8].rstrip(b"\x00").decode("latin1", "replace")
            vsize, va, rsize, rptr = struct.unpack_from("<IIII", data, o + 8)
            chars = struct.unpack_from("<I", data, o + 36)[0]
            self.sections.append(Section(name, vsize, va, rsize, rptr, chars))

    def rva_to_off(self, rva):
        if rva is None:
            return None
        for s in self.sections:
            if s.va <= rva < s.va + max(s.vsize, s.rsize):
                return s.rptr + (rva - s.va)
        if rva < self.sizeof_headers:
            return rva
        return None

    def read(self, rva, n):
        o = self.rva_to_off(rva)
        if o is None or o < 0 or o + n > len(self.data):
            return b""
        return self.data[o:o + n]

    def u32(self, rva):
        b = self.read(rva, 4)
        return int.from_bytes(b, "little") if len(b) == 4 else 0

    def u16(self, rva):
        b = self.read(rva, 2)
        return int.from_bytes(b, "little") if len(b) == 2 else 0

    def read_cstr(self, rva, limit=512):
        o = self.rva_to_off(rva)
        if o is None:
            return ""
        end = o
        while end < len(self.data) and end - o < limit and self.data[end] != 0:
            end += 1
        return self.data[o:end].decode("latin1", "replace")

    def imports(self):
        rva, size = self.dirs[1]
        result = []
        if not rva:
            return result
        o = self.rva_to_off(rva)
        if o is None:
            return result
        i = 0
        while True:
            ent = self.data[o + i * 20:o + i * 20 + 20]
            if len(ent) < 20:
                break
            oft, ts, fc, name_rva, ft = struct.unpack_from("<IIIII", ent, 0)
            if not (oft or name_rva or ft):
                break
            dll = self.read_cstr(name_rva)
            oat_rva = oft if oft else 0
            iat_rva = ft if ft else 0
            thunk_rva = oft if oft else ft
            funcs = []
            j = 0
            while True:
                b = self.read(thunk_rva + j * 4, 4) if thunk_rva else b""
                if not b or len(b) < 4:
                    break
                v = struct.unpack_from("<I", b, 0)[0]
                if v == 0:
                    break
                if v & 0x80000000:
                    fname = "Ordinal_%d" % (v & 0xFFFF)
                else:
                    fname = self.read_cstr(v + 2)
                funcs.append(fname)
                j += 1
            result.append((dll, funcs, oat_rva if oft else 0, iat_rva))
            i += 1
        return result

    def iat_entries(self):
        out = []
        for dll, funcs, oat_rva, iat_rva in self.imports():
            if not iat_rva:
                continue
            j = 0
            while True:
                v = self.u32(iat_rva + j * 4)
                if v == 0:
                    break
                fname = funcs[j] if j < len(funcs) else "?"
                out.append((iat_rva + j * 4, v, fname))
                j += 1
        return out

    def exports(self):
        rva, size = self.dirs[0]
        out = []
        if not rva:
            return out, ""
        o = self.rva_to_off(rva)
        if o is None:
            return out, ""
        (chars, ts, maj, mnr, name_rva, base, nfuncs, nnames,
         addr_funcs, addr_names, addr_ords) = struct.unpack_from("<IIHHIIIIIII", self.data, o)
        dll = self.read_cstr(name_rva)
        funcs = []
        for k in range(nfuncs):
            fo = self.rva_to_off(addr_funcs)
            f = struct.unpack_from("<I", self.data, fo + k * 4)[0] if fo is not None else 0
            funcs.append(f)
        names = {}
        for k in range(nnames):
            no = self.rva_to_off(addr_names)
            oo = self.rva_to_off(addr_ords)
            if no is None or oo is None:
                break
            nm_rva = struct.unpack_from("<I", self.data, no + k * 4)[0]
            idx = struct.unpack_from("<H", self.data, oo + k * 2)[0]
            names[idx] = self.read_cstr(nm_rva)
        for k in range(nfuncs):
            out.append((names.get(k, ""), base + k, funcs[k]))
        return out, dll

    def reloc(self):
        rva, size = self.dirs[5]
        out = []
        if not rva:
            return out
        pos = rva
        end = rva + size
        RELOC_TYPES = {
            0: "ABSOLUTE", 1: "HIGH", 2: "LOW", 3: "HIGHLOW", 4: "HIGHADJ",
            5: "MIPS_JMPADDR", 6: "SECTION", 7: "ARM_MOV32", 8: "ARM_THUMB_JMP24",
            10: "IA64_IMM64", 11: "DIR64", 12: "DIR32NB", 13: "SECTION64",
            14: "ARM_MOV32T", 15: "ARM_THUMB_MOV32T", 16: "ARM_THUMB_JMP11",
            17: "ARM_THUMB_JMP19", 18: "ARM_THUMB_JMP24X", 19: "ARM64_REL32",
            20: "ARM64_REL32_6", 21: "ARM64_REL32_20", 22: "ARM64_REL32_44",
            23: "ARM64_REL32_44X", 24: "ARM64_REL32_56", 25: "ARM64_REL32_62",
            26: "ARM64_REL32_LD_PAGE", 27: "ARM64_REL32_LD_PAGE_6",
            28: "ARM64_REL32_LD_PAGE_20", 29: "ARM64_REL32_LD_PAGE_44",
            30: "ARM64_REL32_LD_PAGE_44X", 31: "ARM64_REL32_LD_PAGE_56",
            32: "ARM64_REL32_LD_PAGE_62",
        }
        while pos < end:
            o = self.rva_to_off(pos)
            if o is None:
                break
            page_rva = struct.unpack_from("<I", self.data, o)[0]
            block_size = struct.unpack_from("<I", self.data, o + 4)[0]
            if block_size < 8:
                break
            out.append("BLOCK pageRVA=0x%X blockSize=0x%X" % (page_rva, block_size))
            n = (block_size - 8) // 2
            for k in range(n):
                v = self.u16(o + 8 + k * 2)
                t = (v >> 12) & 0xF
                off = v & 0xFFF
                out.append("  type=%s(0x%X) offset=0x%X finalRVA=0x%X" %
                           (RELOC_TYPES.get(t, "TYPE_%d" % t), t, off, page_rva + off))
            pos += block_size
        return out

    def tls(self):
        rva, size = self.dirs[9]
        out = []
        if not rva:
            return out
        o = self.rva_to_off(rva)
        if o is None:
            return out
        if self.is_pe32:
            (start, end, addr, calloc, zero, pad) = struct.unpack_from("<IIIIII", self.data, o)
        else:
            (start, end, addr, calloc, zero, pad) = struct.unpack_from("<QQQQII", self.data, o)
        out.append("StartAddressOfRawData=0x%X" % start)
        out.append("EndAddressOfRawData=0x%X" % end)
        out.append("AddressOfIndex=0x%X" % addr)
        out.append("AddressOfCallBacks=0x%X" % calloc)
        out.append("SizeOfZeroFill=0x%X" % zero)
        out.append("Padding=%d" % pad)
        return out


# ===================== 壳签名扫描 =====================
SECTION_SIGS = {
    "upx0": "UPX", "upx1": "UPX", "upx2": "UPX",
    ".aspack": "ASPack",
    ".themida": "Themida",
    ".enigma": "Enigma Protector",
    ".vmp0": "VMProtect", ".vmp1": "VMProtect", ".vmp2": "VMProtect",
    ".pclstb": "PECompact", ".pcrypt": "PECompact", ".pec2": "PECompact",
    ".pec2mo": "PECompact",
    ".mpress1": "MPRESS", ".mpress2": "MPRESS",
    ".tshade": "PEshield / TSEraser",
    ".petrite": "Petrite",
    ".neolite": "Neolite",
    ".perplex": "Perplex",
    ".securom": "SecuROM",
    ".armadillo": "Armadillo",
    ".rlpack": "RLPack",
    ".ccg": "CCG",
    ".nspack": "NSPack",
    ".pelock": "PELock",
}

STRING_SIGS = [
    ("VMProtect", "VMProtect"),
    ("Enigma Protector", "Enigma Protector"),
    ("Themida", "Themida"),
    ("WinLicense", "WinLicense / Themida"),
    ("Obsidium", "Obsidium"),
    ("CodeVirtualizer", "CodeVirtualizer"),
    ("ASPack", "ASPack"),
    ("PECompact", "PECompact"),
    ("MPRESS", "MPRESS"),
    ("SecuROM", "SecuROM"),
    ("Armadillo", "Armadillo"),
    ("RLPack", "RLPack"),
    ("Petrite", "Petrite"),
    ("CCG", "CCG"),
    ("NSPack", "NSPack"),
    ("PELock", "PELock"),
    ("Yoda's Protector", "Yoda's Protector"),
    ("PE-PROTECT", "PE-PROTECT"),
    ("SafeEngine", "SafeEngine"),
    ("UPX0", "UPX"),
    ("UPX1", "UPX"),
]


def scan_packers(pe):
    found = []
    for s in pe.sections:
        low = s.name.lower().strip(".")
        for key, pname in SECTION_SIGS.items():
            if key.strip(".") == low and pname not in found:
                found.append(pname)
    for sig, pname in STRING_SIGS:
        if pe.data.find(sig.encode("latin1", "replace")) >= 0 and pname not in found:
            found.append(pname)
    return found


# ===================== 辅助 =====================
def _extract_strings(blob, minlen):
    res = []
    cur = bytearray()
    for c in blob:
        if 32 <= c < 127:
            cur.append(c)
        else:
            if len(cur) >= minlen:
                res.append(cur.decode("latin1"))
            cur = bytearray()
    if len(cur) >= minlen:
        res.append(cur.decode("latin1"))
    return res


def _to_int(s):
    s = s.strip()
    return int(s, 16) if s.lower().startswith("0x") else int(s, 10)


# ===================== 命令 =====================
def cmd_info(pe, target):
    print("== PE 头概要 ==")
    print("文件            : %s" % os.path.basename(target))
    print("大小            : %d 字节" % len(pe.data))
    print("格式            : %s  (Machine=0x%X)" %
          ("PE32+" if not pe.is_pe32 else "PE32", pe.machine))
    print("基址 ImageBase  : 0x%X" % pe.imagebase)
    print("入口点 Entry    : RVA 0x%X  (VA 0x%X)" % (pe.entry, pe.imagebase + pe.entry))
    print("镜像大小        : 0x%X" % pe.sizeof_image)
    print("节区数量        : %d" % pe.num_sections)
    print("导入表 RVA      : 0x%X" % pe.dirs[1][0])
    print("导出表 RVA      : 0x%X" % pe.dirs[0][0])
    print("重定位表 RVA    : 0x%X" % pe.dirs[5][0])
    return EXIT_SUCCESS


def cmd_sections(pe, target):
    print("%-12s %-12s %-10s %-10s %-10s %s" %
          ("名称", "VirtualAddr", "VirtSize", "RawPtr", "RawSize", "属性"))
    for s in pe.sections:
        attr = "".join(("R" if s.chars & 0x40000000 else "-",
                        "X" if s.chars & 0x20000000 else "-",
                        "W" if s.chars & 0x80000000 else "-"))
        print("%-12s 0x%08X 0x%08X 0x%08X 0x%08X %s" %
              (s.name, s.va, s.vsize, s.rptr, s.rsize, attr))
    return EXIT_SUCCESS


def cmd_imports(pe, target):
    print("== 导入表 (DLL -> 函数, 含 OAT/IAT 地址) ==")
    imps = pe.imports()
    if not imps:
        print("无导入表")
        return EXIT_SUCCESS
    for dll, funcs, oat_rva, iat_rva in imps:
        print("%s  (%d 个函数)" % (dll, len(funcs)))
        print("    OAT(OriginalFirstThunk) RVA=0x%X  IAT(FirstThunk) RVA=0x%X" %
              (oat_rva, iat_rva))
        for f in funcs:
            print("      %s" % f)
    return EXIT_SUCCESS


def cmd_iat(pe, target):
    entries = pe.iat_entries()
    if not entries:
        print("无 IAT 槽位")
        return EXIT_SUCCESS
    print("%-10s %-10s %-10s %s" % ("IAT RVA", "IAT VA", "当前值", "函数"))
    for iat_rva, cur, name in entries:
        print("0x%08X  0x%08X  0x%08X  %s" %
              (iat_rva, pe.imagebase + iat_rva, cur, name))
    return EXIT_SUCCESS


def cmd_exports(pe, target):
    exps, dll = pe.exports()
    if not exps:
        print("无导出表")
        return EXIT_SUCCESS
    print("导出模块: %s" % dll)
    for name, ordinal, rva in exps:
        if name:
            print("  %-40s Ord:%04Xh  RVA=0x%X" % (name, ordinal, rva))
        else:
            print("  %-40s Ord:%04Xh  RVA=0x%X  (无名)" % ("<序号>", ordinal, rva))
    return EXIT_SUCCESS


def cmd_reloc(pe, target):
    out = pe.reloc()
    if not out:
        print("无重定位表")
        return EXIT_SUCCESS
    for ln in out:
        print(ln)
    return EXIT_SUCCESS


def cmd_tls(pe, target):
    out = pe.tls()
    if not out:
        print("无 TLS 目录")
        return EXIT_SUCCESS
    for ln in out:
        print(ln)
    return EXIT_SUCCESS


def cmd_scan(pe, target):
    print("== 壳/保护器签名扫描 ==")
    print("文件            : %s" % os.path.basename(target))
    print("格式            : %s  (Machine=0x%X)" %
          ("PE32+" if not pe.is_pe32 else "PE32", pe.machine))
    found = scan_packers(pe)
    if found:
        print("检测到        : %s" % ", ".join(found))
    else:
        print("检测到        : Unknown")
    print("节区数          : %d" % pe.num_sections)
    for s in pe.sections:
        print("  区段 %-12s VA=0x%08X VS=0x%06X 名称=%s" %
              (s.name, s.va, s.vsize, s.name))
    return EXIT_SUCCESS


def cmd_strings(pe, target, minlen):
    print("== 字符串抽取 ==")
    for s in _extract_strings(pe.data, minlen):
        print(s)
    return EXIT_SUCCESS


def cmd_hexdump(pe, target, rva, length):
    off = pe.rva_to_off(rva)
    if off is None:
        print("错误: RVA 0x%X 不在任何节区" % rva, file=sys.stderr)
        return EXIT_FAILURE
    data = pe.data[off:off + length]
    for i in range(0, len(data), 16):
        chunk = data[i:i + 16]
        print("%08X  %-47s  %s" % (rva + i,
              " ".join("%02X" % c for c in chunk),
              "".join(chr(c) if 32 <= c < 127 else "." for c in chunk)))
    return EXIT_SUCCESS


def cmd_search(pe, target, needle):
    if needle.lower().startswith("0x"):
        pat = bytes.fromhex(needle[2:].replace(" ", ""))
    elif all(ch in "0123456789abcdefABCDEF " for ch in needle) and len(needle.replace(" ", "")) % 2 == 0 and len(needle.replace(" ", "")) >= 2:
        pat = bytes.fromhex(needle.replace(" ", ""))
    else:
        pat = needle.encode("latin1", "replace")
    idx = 0
    found = 0
    while True:
        i = pe.data.find(pat, idx)
        if i < 0:
            break
        rva = pe.rva_to_off(i)
        print("命中: 文件偏移 0x%X  RVA 0x%X" % (i, rva if rva else 0))
        found += 1
        idx = i + 1
    if not found:
        print("未找到: %r" % needle)
    return EXIT_SUCCESS


def cmd_report(pe, target, out):
    lines = []
    lines.append("ReloX 重写版 (Python CLI) —— 重定位/IAT 分析报告")
    lines.append("=" * 60)
    lines.append("文件: %s" % os.path.basename(target))
    lines.append("  格式: %s  ImageBase=0x%X  Entry=0x%X" %
                 ("PE32+" if not pe.is_pe32 else "PE32", pe.imagebase, pe.entry))
    lines.append("  镜像大小=0x%X  节区数=%d" % (pe.sizeof_image, pe.num_sections))
    lines.append("")
    lines.append("-- 导入表 --")
    for dll, funcs, oat_rva, iat_rva in pe.imports():
        lines.append("  %s  (%d)  OAT=0x%X IAT=0x%X" %
                     (dll, len(funcs), oat_rva, iat_rva))
        for f in funcs:
            lines.append("      %s" % f)
    lines.append("")
    lines.append("-- IAT 槽位 --")
    for iat_rva, cur, name in pe.iat_entries():
        lines.append("  IAT RVA=0x%08X VA=0x%08X 当前值=0x%08X  %s" %
                     (iat_rva, pe.imagebase + iat_rva, cur, name))
    lines.append("")
    lines.append("-- 重定位 --")
    lines.extend(pe.reloc())
    lines.append("")
    lines.append("-- 导出表 --")
    exps, dll = pe.exports()
    if exps:
        lines.append("  模块: %s" % dll)
        for name, ordinal, rva in exps:
            lines.append("      %-40s Ord:%04Xh  RVA=0x%X" % (name, ordinal, rva))
    else:
        lines.append("  无导出表")
    lines.append("")
    lines.append("-- 壳签名扫描 --")
    found = scan_packers(pe)
    if found:
        lines.append("  检测到: %s" % ", ".join(found))
    else:
        lines.append("  检测到: Unknown")
    text = "\n".join(lines)
    if out:
        with open(out, "w", encoding="utf-8", errors="replace") as f:
            f.write(text + "\n")
        print("报告已写出: %s" % out)
    else:
        print(text)
    return EXIT_SUCCESS


# ===================== 入口 =====================
def main():
    try:
        sys.stdout.reconfigure(errors="replace")
        sys.stderr.reconfigure(errors="replace")
    except Exception:
        pass
    argv = sys.argv[1:]
    if not argv or argv[0] in ("-h", "--help", "help"):
        print(USAGE)
        return EXIT_USAGE
    target = argv[0]
    if not os.path.isfile(target):
        print("错误: 找不到文件: %s" % target, file=sys.stderr)
        return EXIT_FAILURE
    with open(target, "rb") as f:
        try:
            data = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
        except ValueError:
            data = f.read()
    try:
        pe = PeFile(data)
    except ValueError as e:
        print("错误: %s" % e, file=sys.stderr)
        return EXIT_FAILURE

    if len(argv) == 1:
        cmd = "info"
        args = []
    else:
        cmd = argv[1].lower()
        args = argv[2:]

    if cmd == "info":
        return cmd_info(pe, target)
    if cmd == "sections":
        return cmd_sections(pe, target)
    if cmd == "imports":
        return cmd_imports(pe, target)
    if cmd == "iat":
        return cmd_iat(pe, target)
    if cmd == "exports":
        return cmd_exports(pe, target)
    if cmd == "reloc":
        return cmd_reloc(pe, target)
    if cmd == "tls":
        return cmd_tls(pe, target)
    if cmd == "scan":
        return cmd_scan(pe, target)
    if cmd == "strings":
        return cmd_strings(pe, target, int(args[0]) if args else 5)
    if cmd == "hexdump":
        return cmd_hexdump(pe, target, _to_int(args[0]) if args else pe.entry,
                           _to_int(args[1]) if len(args) > 1 else 256)
    if cmd == "search":
        if not args:
            print("用法: search <hex|text>", file=sys.stderr)
            return EXIT_USAGE
        return cmd_search(pe, target, args[0])
    if cmd == "report":
        out = args[0] if args else os.path.splitext(os.path.basename(target))[0] + "_reloc_report.txt"
        return cmd_report(pe, target, out)
    print("未知命令: %s" % cmd, file=sys.stderr)
    return EXIT_USAGE


if __name__ == "__main__":
    sys.exit(main())