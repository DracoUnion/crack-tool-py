"""
CLI entry point for .NET Reactor Python port.
"""

import argparse
import sys
from pathlib import Path

from .commands import (
    obfuscate_cmd,
    unobfuscate_cmd,
    license_cmd,
    disasm_cmd,
    inspect_cmd,
    help_cmd,
)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="netreactor",
        description=".NET Reactor Python CLI — assembly protection, obfuscation, MSIL engine, and licensing.",
    )
    sub = p.add_subparsers(dest="command", metavar="<command>")

    # obfuscate
    oc = sub.add_parser("obfuscate", help="Obfuscate a .NET assembly")
    oc.add_argument("assembly", help="Path to input .NET assembly (.exe / .dll)")
    oc.add_argument("-o", "--output", default=None, help="Output path (default: in-place or .reactored)")
    oc.add_argument("-p", "--project", default=None, help="Reactor project file (.nrcfg)")
    oc.add_argument("--preserve-names", action="store_true", help="Do not rename identifiers")
    oc.add_argument("--preserve-comments", action="store_true", help="Preserve doc comments")
    oc.add_argument("--preserve-resources", action="store_true", help="Preserve embedded resources")
    oc.add_argument("--strip-debug-symbols", action="store_true", help="Strip PDB / debug data")
    oc.add_argument("--strip-local-vars", action="store_true", help="Strip local variable names")
    oc.add_argument("--rename-methods", action="store_true")
    oc.add_argument("--rename-classes", action="store_true")
    oc.add_argument("--rename-fields", action="store_true")
    oc.add_argument("--rename-local-vars", action="store_true")
    oc.add_argument("--rename-parameters", action="store_true")
    oc.add_argument("--rename-event-names", action="store_true")
    oc.add_argument("--rename-property-names", action="store_true")
    oc.add_argument("--encrypt-strings", action="store_true")
    oc.add_argument("--protect-method-bodies", action="store_true", help="MSIL body protection")
    oc.add_argument("--anti-tamper", action="store_true", help="Integrity check / anti-tamper guards")
    oc.add_argument("--anti-debug", action="store_true", help="Debug detection and evasion")
    oc.add_argument("--anti-reverse", action="store_true", help="Anti disassembly / decompilation")
    oc.add_argument("--control-flow", action="store_true", help="Control flow obfuscation")
    oc.add_argument("--dead-code", action="store_true", help="Insert dead code")
    oc.add_argument("--virtualize", action="store_true", help="Method body virtualization")
    oc.add_argument("--msil-crypt", action="store_true", help="MSIL bytecode encryption")
    oc.add_argument("--stack-trace", default="", help="Stack trace deobfuscation file")
    oc.add_argument("--license", default=None, help="License file path")
    oc.add_argument("--eval-lock", type=int, default=None, help="Evaluation lock minutes")
    oc.add_argument("--expiration", default=None, help="Expiration date YYYY-MM-DD")
    oc.add_argument("--hardware-lock", action="store_true")
    oc.add_argument("--instances", type=int, default=None, help="Max instances")
    oc.add_argument("--uses", type=int, default=None, help="Max uses")
    oc.add_argument("--key-value", action="append", default=[], help="Extra key=value license fields")
    oc.add_argument("--feature", default="all", help="Feature set to apply (all|standard|strong)")
    oc.add_argument("--sign", default=None, help="Sign output with certificate")
    oc.add_argument("--quiet", action="store_true")
    oc.set_defaults(func=obfuscate_cmd)

    # unobfuscate / disasm
    uc = sub.add_parser("unobfuscate", help="Disassemble / deobfuscate MSIL from a protected assembly")
    uc.add_argument("assembly", help="Protected .NET assembly")
    uc.add_argument("-o", "--output", default=None, help="Output file")
    uc.add_argument("--stack-trace", default=None, help="Stack trace mapping file")
    uc.add_argument("--license", default=None, help="License file")
    uc.add_argument("--strings-only", action="store_true")
    uc.add_argument("--functions-only", action="store_true")
    uc.set_defaults(func=unobfuscate_cmd)

    # license
    lc = sub.add_parser("license", help="Manage license files")
    ls = lc.add_subparsers(dest="subcommand", metavar="<subcommand>")

    lc_gen = ls.add_parser("generate", help="Generate a license file")
    lc_gen.add_argument("--project", default=None, help="Reactor project file")
    lc_gen.add_argument("-o", "--output", default="license.license")
    lc_gen.add_argument("--hardware-id", default=None)
    lc_gen.add_argument("--eval-lock", type=int, default=None)
    lc_gen.add_argument("--eval-type", choices=["days", "minutes"], default="days")
    lc_gen.add_argument("--expiration", default=None)
    lc_gen.add_argument("--instances", type=int, default=None)
    lc_gen.add_argument("--uses", type=int, default=None)
    lc_gen.add_argument("--key-value", action="append", default=[])
    lc_gen.set_defaults(func=lambda a: license_cmd(a, "generate"))

    lc_check = ls.add_parser("check", help="Check license status")
    lc_check.add_argument("license_file")
    lc_check.add_argument("--hardware-id", default=None)
    lc_check.add_argument("--project", default=None,
                          help="project file or name the license was generated against")
    lc_check.set_defaults(func=lambda a: license_cmd(a, "check"))

    # disasm
    dc = sub.add_parser("disasm", help="Disassemble MSIL to readable form")
    dc.add_argument("assembly")
    dc.add_argument("-o", "--output", default=None)
    dc.set_defaults(func=disasm_cmd)

    # inspect
    ic = sub.add_parser("inspect", help="Inspect assembly metadata and protection state")
    ic.add_argument("assembly")
    ic.set_defaults(func=inspect_cmd)

    # help
    hc = sub.add_parser("help", help="Show help for a command")
    hc.add_argument("topic", nargs="?")
    hc.set_defaults(func=help_cmd)

    p.set_defaults(func=help_cmd)
    return p


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    func = getattr(args, "func", None)
    if func is None:
        parser.print_help()
        return 0
    try:
        return func(args)
    except FileNotFoundError as e:
        print(f"Error: file not found: {e}", file=sys.stderr)
        return 1
    except Exception as e:
        print(f"Error: {e}", file=sys.stderr)
        return 2
