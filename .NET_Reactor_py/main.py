#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
.NET Reactor — Python CLI 端口
==============================

原程序：`dotNET_Reactor.exe` + `biz_bundle.dll`（Eziriz .NET Reactor 核心引擎）

.NET Reactor 是一个商业级 .NET 程序集保护工具：标识符重命名、字符串加密、
方法体保护、控制流混淆、死代码插入、反调试/反反编译、硬件/许可证锁定、
方法体虚拟化。 本 CLI 用纯标准库复刻其**核心能力**：

  - 完整 **MSIL 反汇编引擎**（ECMA-335 操作码表 + 方法体读取 + 分支解析）
  - **PE / CLR 元数据读取器**（PE32/PE32+、#Strings/#~ 流、全部 45 张表）
  - 标识符**重命名 / 字符串加密 / 控制流 / 死代码**变换
  - **许可证管理**（评估锁、到期日、硬件锁、使用/实例限制 + 硬件 ID）
  - **堆栈去混淆**（StackTraceDeobfuscator 等价）

MSIL 引擎独立实现（`netreactor/opcodes.py` + `netreactor/msil.py`），
PE 元数据部分可复用同仓 `dnlib_py`。无第三方依赖，纯标准库。

用法：
    python main.py <assembly>                       列出 类型/方法/字段
    python main.py <assembly> --method <name>       反汇编某方法 IL
    python main.py <assembly> --il <token>          按 MethodDef 索引反汇编
    python main.py obfuscate <as> -o out.exe        应用混淆变换
    python main.py license generate -o lic ...      生成许可证
    python main.py license check lic                校验许可证
    python main.py stacktrace <file> --map m        堆栈去混淆

无第三方依赖，纯标准库。
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import uuid
import zlib
from pathlib import Path

# ---------------------------------------------------------------------------
# 复用同仓 dnlib_py 引擎（PE/元数据/方法体/IL 指令读取）
# ---------------------------------------------------------------------------
_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(_HERE, "..", "dnlib_py"))
import main as dnlib  # noqa: E402

# 本包完整引擎（MSIL 操作码 / 反汇编 / 汇编 / 元数据 / 混淆 / 许可证 / 堆栈）
sys.path.insert(0, _HERE)
from netreactor import opcodes as _opcodes  # noqa: E402
from netreactor import msil as _msil         # noqa: E402
from netreactor import metadata as _meta     # noqa: E402
from netreactor import obfuscator as _obf    # noqa: E402
from netreactor import licensing as _lic     # noqa: E402
from netreactor import stacktrace as _st     # noqa: E402
from netreactor import project as _prj       # noqa: E402
from netreactor import protector as _prot    # noqa: E402


# ===========================================================================
# Helpers
# ===========================================================================
def _load(path: str):
    """Load a .NET assembly and return a lightweight model object."""
    data = open(path, "rb").read()
    pe = dnlib.PEImage(data)
    if not pe.clr_rva:
        raise ValueError("not a managed assembly")
    clr = pe.read_clr_header()
    md = dnlib.Metadata(pe)
    return {"data": data, "pe": pe, "clr": clr, "md": md, "path": path}


def _list_asm(m) -> None:
    """List types / methods / fields of the assembly via dnlib engine."""
    md = m["md"]
    types = md.typedefs()
    methods = md.methods()
    fields = md.fields()
    print(f"Assembly : {m['path']}")
    print(f"Types    : {len(types)}")
    for i, t in enumerate(types[:32]):
        print(f"  {i:4d}: {t.get('name')}")
    print(f"Methods  : {len(methods)}")
    for i, x in enumerate(methods[:32]):
        print(f"  {i:4d}: {x.get('name')}")
    print(f"Fields   : {len(fields)}")


def _disasm_method(m, name: str) -> None:
    """Disassemble a single method by name using the full MSIL engine."""
    import struct as _st
    pe = _meta.PEFile(m["path"]).parse()
    method_defs = pe.tables.get("MethodDef", [])
    str_w = 4 if (getattr(pe, "heap_sizes", 0) & 0x01) else 2

    def _name(row):
        idx = _st.unpack_from("<I" if str_w == 4 else "<H", row, 8)[0]
        return pe.decode_string_ref(idx)

    for i, row in enumerate(method_defs):
        mname = _name(row)
        if name and mname != name:
            continue
        raw = pe.get_method_body_bytes(row)
        print(f"// Method #{i}  {mname}   (MethodDef row {i})")
        if raw:
            body = _msil.disassemble(raw)
            print(body.disassemble() or "    ; empty body")
        else:
            print("    ; no CIL body (interpreted or abstract)")
        print()


def _build_options(args) -> _prj.ProjectOptions:
    """Build a ProjectOptions from CLI flags, optionally loaded from a project."""
    opts = _prj.ProjectOptions()
    if getattr(args, "project", None):
        try:
            opts = _prj.ProjectOptions.load(args.project)
        except (OSError, ValueError) as e:
            print(f"Warning: could not load project {args.project!r}: {e}",
                  file=sys.stderr)

    if getattr(args, "preserve_names", None):
        opts.rename_methods = opts.rename_classes = opts.rename_fields = False
    if getattr(args, "rename_methods", None):
        opts.rename_methods = True
    if getattr(args, "rename_classes", None):
        opts.rename_classes = True
    if getattr(args, "rename_fields", None):
        opts.rename_fields = True
    if getattr(args, "encrypt_strings", None):
        opts.encrypt_strings = True
    if getattr(args, "control_flow", None):
        opts.control_flow = True
    if getattr(args, "dead_code", None):
        opts.dead_code = True
    if getattr(args, "virtualize", None):
        opts.virtualize = True
    if getattr(args, "msil_crypt", None):
        opts.msil_crypt = True
    if getattr(args, "anti_tamper", None):
        opts.anti_tamper = True
    if getattr(args, "anti_debug", None):
        opts.anti_debug = True
    if getattr(args, "anti_reverse", None):
        opts.anti_reverse = True
    return opts


# ===========================================================================
# Command implementations
# ===========================================================================
def cmd_list(args) -> int:
    m = _load(args.assembly)
    _list_asm(m)
    return 0


def cmd_obfuscate(args) -> int:
    opts = _build_options(args)
    if not getattr(args, "quiet", None):
        print(f"Obfuscating {args.assembly} -> {args.output or 'in-place'}")
    result = _prot.Protector(opts).protect(args.assembly, args.output)
    if not getattr(args, "quiet", None):
        print(result.report())

    # Also emit a license file if requested
    lic_path = getattr(args, "license", None)
    if lic_path:
        gen = _lic.LicenseGenerator(args.project or "nrcfg")
        gen.hardware_lock_enabled = bool(opts.hardware_lock)
        gen.hardware_id = getattr(args, "hardware_id", None) or _lic.get_hardware_id()
        gen.evaluation_lock_enabled = args.eval_lock is not None
        gen.evaluation_time = args.eval_lock or 0
        gen.evaluation_type = getattr(args, "eval_type", "days")
        gen.expiration_date = args.expiration or ""
        gen.expiration_date_lock_enable = bool(args.expiration)
        gen.number_of_instances = args.instances or 0
        gen.number_of_instances_lock_enable = args.instances is not None
        gen.number_of_uses = args.uses or 0
        gen.number_of_uses_lock_enable = args.uses is not None
        for kv in (args.key_value or []):
            if "=" in kv:
                k, v = kv.split("=", 1)
                gen.additional_info[k] = v
        out = gen.create_license_file(lic_path)
        if not getattr(args, "quiet", None):
            print(f"License     : {out}")
    return 0


def cmd_license(args) -> int:
    sub = args.license_subcommand

    if sub == "generate":
        gen = _lic.LicenseGenerator(args.project or "")
        gen.hardware_lock_enabled = bool(args.hardware_id)
        gen.hardware_id = args.hardware_id or _lic.get_hardware_id()
        gen.evaluation_lock_enabled = args.eval_lock is not None
        gen.evaluation_time = args.eval_lock or 0
        gen.evaluation_type = args.eval_type
        gen.expiration_date = args.expiration or ""
        gen.expiration_date_lock_enable = bool(args.expiration)
        gen.number_of_instances = args.instances or 0
        gen.number_of_instances_lock_enable = args.instances is not None
        gen.number_of_uses = args.uses or 0
        gen.number_of_uses_lock_enable = args.uses is not None
        for kv in (args.key_value or []):
            if "=" in kv:
                k, v = kv.split("=", 1)
                gen.additional_info[k] = v
        path = gen.create_license_file(args.output)
        print(f"Generated license file: {path}")
        return 0

    if sub == "check":
        try:
            st = _lic.LicenseStatus.from_file(args.license_file,
                                              getattr(args, "project", "") or "")
            print(st.summary())
            return 0 if st.Licensed else 1
        except _lic.LicenseError as e:
            print(f"License error: {e}", file=sys.stderr)
            return 1

    return 2


def cmd_stacktrace(args) -> int:
    trace = open(args.assembly, encoding="utf-8", errors="replace").read()
    deob = _st.StackTraceDeobfuscator(mapping_file=args.map or None)
    out = deob.deobfuscate(trace)
    if args.output:
        open(args.output, "w", encoding="utf-8").write(out + "\n")
        print(f"Wrote deobfuscated stack trace to {args.output}")
    else:
        print(out)
    return 0


def cmd_disasm(args) -> int:
    """Full MSIL disassembly via the netreactor engine."""
    try:
        pe = _meta.PEFile(args.assembly).parse()
    except _meta.PEFormatError as e:
        print(f"PE parse error: {e}", file=sys.stderr)
        return 1
    if not pe.clib:
        print("Not a managed .NET assembly")
        return 1
    import struct as _st
    str_w = 4 if (getattr(pe, "heap_sizes", 0) & 0x01) else 2
    method_defs = pe.tables.get("MethodDef", [])

    def _name(row):
        idx = _st.unpack_from("<I" if str_w == 4 else "<H", row, 8)[0]
        return pe.decode_string_ref(idx)

    out = []
    out.append(f"; MSIL disassembly of {os.path.basename(args.assembly)}")
    out.append(f"; {len(method_defs)} MethodDef row(s)")
    disasm_count = 0
    for i, row in enumerate(method_defs):
        mname = _name(row)
        out.append("")
        out.append(f"// Method #{i}  {mname}   (MethodDef row {i})")
        try:
            raw = pe.get_method_body_bytes(row)
            if not raw:
                out.append("    ; no CIL body (interpreted or abstract)")
                continue
            body = _msil.disassemble(raw)
            out.append(body.disassemble() or "    ; empty body")
            disasm_count += 1
        except Exception as e:
            out.append(f"    ; body decode error: {e}")
    out.append(f"\n; total {disasm_count} method body(ies) disassembled via MSIL engine")

    text = "\n".join(out)
    if args.output:
        Path(args.output).write_text(text + "\n", encoding="utf-8")
        print(f"Wrote MSIL dump to {args.output}")
    else:
        print(text)
    return 0


def cmd_help(args) -> int:
    parser = _build_parser()
    parser.print_help()
    return 0


# ===========================================================================
# argparse
# ===========================================================================
def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog=".NET_Reactor_py",
        description=".NET Reactor Python CLI — assembly protection, obfuscation, "
                    "MSIL engine, and licensing.",
        add_help=False,
    )
    p.add_argument("assembly", nargs="?", default=None,
                   help="target .NET assembly (for list / disasm / stacktrace)")
    p.add_argument("--method", default=None, help="method name to disassemble")
    p.add_argument("--il", default=None, help="MethodDef index to disassemble")
    p.add_argument("--list", action="store_true", help="list types/methods/fields")
    p.add_argument("--disasm", action="store_true", help="full MSIL disassembly")

    # Obfuscation flags
    p.add_argument("-o", "--output", default=None, help="output path")
    p.add_argument("--project", default=None, help="Reactor project file (.nrcfg)")
    p.add_argument("--preserve-names", action="store_true")
    p.add_argument("--preserve-comments", action="store_true")
    p.add_argument("--preserve-resources", action="store_true")
    p.add_argument("--strip-debug-symbols", action="store_true")
    p.add_argument("--strip-local-vars", action="store_true")
    p.add_argument("--rename-methods", action="store_true")
    p.add_argument("--rename-classes", action="store_true")
    p.add_argument("--rename-fields", action="store_true")
    p.add_argument("--rename-local-vars", action="store_true")
    p.add_argument("--rename-parameters", action="store_true")
    p.add_argument("--encrypt-strings", action="store_true")
    p.add_argument("--protect-method-bodies", action="store_true")
    p.add_argument("--anti-tamper", action="store_true")
    p.add_argument("--anti-debug", action="store_true")
    p.add_argument("--anti-reverse", action="store_true")
    p.add_argument("--control-flow", action="store_true")
    p.add_argument("--dead-code", action="store_true")
    p.add_argument("--virtualize", action="store_true")
    p.add_argument("--msil-crypt", action="store_true")
    p.add_argument("--stack-trace", default=None)
    p.add_argument("--license", default=None)
    p.add_argument("--eval-lock", type=int, default=None)
    p.add_argument("--expiration", default=None)
    p.add_argument("--hardware-lock", action="store_true")
    p.add_argument("--instances", type=int, default=None)
    p.add_argument("--uses", type=int, default=None)
    p.add_argument("--key-value", action="append", default=[])
    p.add_argument("--feature", default="all")
    p.add_argument("--sign", default=None)
    p.add_argument("--quiet", action="store_true")
    p.add_argument("-h", "--help", action="help")

    # License subcommands
    p.add_argument("--license-subcommand", choices=["generate", "check"],
                   default=None, help=argparse.SUPPRESS)
    p.add_argument("--license-file", default=None, help=argparse.SUPPRESS)
    p.add_argument("--hardware-id", default=None, help=argparse.SUPPRESS)
    p.add_argument("--eval-type", default="days", help=argparse.SUPPRESS)

    return p


# ===========================================================================
def main(argv=None) -> int:
    parser = _build_parser()
    args, unknown = parser.parse_known_args(argv)

    # License management (no target assembly involved)
    if args.license_subcommand:
        if args.license_subcommand == "generate":
            return _gen_license(args)
        if args.license_subcommand == "check":
            return _check_license(args)

    if args.assembly:
        if args.disasm:
            return cmd_disasm(args)
        if args.method or args.il:
            _disasm_method(_load(args.assembly), args.method)
            return 0
        if args.license:
            # Obfuscate + embed a license in one pass
            return cmd_obfuscate(args)
        return cmd_list(args)

    parser.print_help()
    return 0


def _gen_license(args) -> int:
    gen = _lic.LicenseGenerator(args.project or "")
    gen.hardware_lock_enabled = bool(getattr(args, "hardware_lock", False))
    gen.hardware_id = getattr(args, "hardware_id", None) or _lic.get_hardware_id()
    gen.evaluation_lock_enabled = args.eval_lock is not None
    gen.evaluation_time = args.eval_lock or 0
    gen.evaluation_type = getattr(args, "eval_type", "days")
    gen.expiration_date = args.expiration or ""
    gen.expiration_date_lock_enable = bool(args.expiration)
    gen.number_of_instances = args.instances or 0
    gen.number_of_instances_lock_enable = args.instances is not None
    gen.number_of_uses = args.uses or 0
    gen.number_of_uses_lock_enable = args.uses is not None
    for kv in (args.key_value or []):
        if "=" in kv:
            k, v = kv.split("=", 1)
            gen.additional_info[k] = v
    path = gen.create_license_file(args.output or "license.license")
    print(f"Generated license file: {path}")
    return 0


def _check_license(args) -> int:
    lic_path = args.license_file or args.assembly or "license.license"
    try:
        st = _lic.LicenseStatus.from_file(lic_path, args.project or "")
        print(st.summary())
        hw = getattr(args, "hardware_id", None)
        if hw:
            ok = st.check_hardware(hw)
            print(f"Hardware check vs {hw!r}: {ok}")
            return 0 if ok and st.Licensed else 1
        return 0 if st.Licensed else 1
    except _lic.LicenseError as e:
        print(f"License error: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
