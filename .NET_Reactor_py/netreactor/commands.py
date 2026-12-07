"""
CLI command implementations for the .NET Reactor Python port.

Each function takes the argparse namespace produced by :mod:`.cli` and returns
an int exit code.
"""

from __future__ import annotations

import sys
from pathlib import Path

from .licensing import (
    LicenseError,
    LicenseGenerator,
    LicenseStatus,
    check_confirmation_code,
    get_hardware_id,
)
from .metadata import PEFormatError, PEFile
from .msil import disassemble
from .project import ProjectOptions
from .protector import Protector, verify_integrity
from .stacktrace import StackTraceDeobfuscator


# ---------------------------------------------------------------------------
def _build_options(a) -> ProjectOptions:
    """Build a ProjectOptions from CLI flags, optionally loaded from a project."""
    opts = ProjectOptions()
    if getattr(a, "project", None):
        try:
            opts = ProjectOptions.load(a.project)
        except (OSError, ValueError) as e:
            print(f"Warning: could not load project {a.project!r}: {e}", file=sys.stderr)

    # CLI flags override the project values
    if getattr(a, "preserve_names", None):
        opts.rename_methods = opts.rename_classes = opts.rename_fields = False
    if getattr(a, "rename_methods", None):
        opts.rename_methods = True
    if getattr(a, "rename_classes", None):
        opts.rename_classes = True
    if getattr(a, "rename_fields", None):
        opts.rename_fields = True
    if getattr(a, "encrypt_strings", None):
        opts.encrypt_strings = True
    if getattr(a, "control_flow", None):
        opts.control_flow = True
    if getattr(a, "dead_code", None):
        opts.dead_code = True
    if getattr(a, "virtualize", None):
        opts.virtualize = True
    if getattr(a, "msil_crypt", None):
        opts.msil_crypt = True
    if getattr(a, "protect_method_bodies", None):
        opts.protect_method_bodies = True
    if getattr(a, "anti_tamper", None):
        opts.anti_tamper = True
    if getattr(a, "anti_debug", None):
        opts.anti_debug = True
    if getattr(a, "anti_reverse", None):
        opts.anti_reverse = True
    if getattr(a, "strip_debug_symbols", None):
        opts.strip_debug_symbols = True
    if getattr(a, "strip_local_vars", None):
        opts.strip_local_vars = True
    if getattr(a, "preserve_resources", None):
        opts.preserve_resources = True
    if getattr(a, "preserve_comments", None):
        opts.preserve_comments = True

    if getattr(a, "feature", None) and a.feature != "all":
        opts.feature = a.feature
    if getattr(a, "stack_trace", None):
        opts.stack_trace_file = a.stack_trace
    if getattr(a, "license", None):
        opts.license_file = a.license
    if getattr(a, "eval_lock", None) is not None:
        opts.evaluation_lock = a.eval_lock
    if getattr(a, "expiration", None):
        opts.expiration_date = a.expiration
    if getattr(a, "instances", None) is not None:
        opts.max_instances = a.instances
    if getattr(a, "uses", None) is not None:
        opts.max_uses = a.uses
    if getattr(a, "hardware_lock", None):
        opts.hardware_lock = True
    if getattr(a, "sign", None):
        opts.sign_with = a.sign

    return opts


# ---------------------------------------------------------------------------
def obfuscate_cmd(a) -> int:
    opts = _build_options(a)
    result = Protector(opts).protect(a.assembly, a.output)

    # Also emit a license if requested
    lic_path = None
    if getattr(a, "license", None):
        gen = LicenseGenerator(a.project or "nrcfg")
        gen.hardware_lock_enabled = opts.hardware_lock
        gen.hardware_id = get_hardware_id()
        gen.evaluation_lock_enabled = opts.evaluation_lock is not None
        gen.evaluation_time = opts.evaluation_lock or 0
        gen.expiration_date = opts.expiration_date
        gen.expiration_date_lock_enable = bool(opts.expiration_date)
        gen.number_of_instances = opts.max_instances or 0
        gen.number_of_instances_lock_enable = bool(opts.max_instances)
        gen.number_of_uses = opts.max_uses or 0
        gen.number_of_uses_lock_enable = bool(opts.max_uses)
        for kv in (getattr(a, "key_value", None) or []):
            if "=" in kv:
                k, v = kv.split("=", 1)
                gen.additional_info[k] = v
        lic_path = gen.create_license_file(a.license)

    if a.quiet:
        return 0

    print(result.report())
    if lic_path:
        print(f"License     : {lic_path}")
    return 0


# ---------------------------------------------------------------------------
def _method_name(pe, row) -> str:
    """Decode the #Strings name index from a MethodDef row (offset 8)."""
    import struct as _st
    str_w = 4 if (getattr(pe, "heap_sizes", 0) & 0x01) else 2
    name_idx = _st.unpack_from("<I" if str_w == 4 else "<H", row, 8)[0]
    return pe.decode_string_ref(name_idx)


# ---------------------------------------------------------------------------
def unobfuscate_cmd(a) -> int:
    """
    Disassemble the method bodies of an assembly.  In a real Reactor output the
    bodies are wrapped / encrypted; the deobfuscator uses the optional
    stack-trace mapping to restore names into the listing.
    """
    src = Path(a.assembly)
    if not src.is_file():
        print(f"Error: no such file: {src}", file=sys.stderr)
        return 1

    deob = StackTraceDeobfuscator(mapping_file=a.stack_trace) if a.stack_trace else None

    lines: list[str] = [f"# .NET Reactor deobfuscation dump — {src.name}"]
    lines.append(f"# stack-trace mapping : {a.stack_trace or '(none)'}")

    try:
        pe = PEFile(str(src)).parse()
    except Exception as e:
        lines.append(f"# could not parse managed PE: {e}")
        pe = None

    if pe and pe.tables.get("MethodDef"):
        lines.append(f"# {len(pe.tables['MethodDef'])} method definition(s)")
    out = "\n".join(lines)
    if deob:
        out = deob.deobfuscate(out)

    if a.output:
        Path(a.output).write_text(out + "\n", encoding="utf-8")
        print(f"Wrote deobfuscation dump to {a.output}")
    else:
        print(out)
    return 0


# ---------------------------------------------------------------------------
def disasm_cmd(a) -> int:
    """
    Full MSIL disassembly of a .NET assembly's method bodies.

    Parses the PE / metadata, walks the MethodDef table, extracts each CIL
    body via ``PEFile.get_method_body_bytes``, and runs the MSIL reader
    (``msil.disassemble``) over the instruction stream.
    """
    src = Path(a.assembly)
    if not src.is_file():
        print(f"Error: no such file: {src}", file=sys.stderr)
        return 1

    out_lines: list[str] = [f"; MSIL disassembly of {src.name}"]

    try:
        pe = PEFile(str(src)).parse()
    except Exception as e:
        out_lines.append(f"; PE parse failed ({e}); cannot disassemble")
        text = "\n".join(out_lines)
        if a.output:
            Path(a.output).write_text(text + "\n", encoding="utf-8")
            print(f"Wrote {a.output}")
        else:
            print(text)
        return 0

    if not pe.clib:
        out_lines.append("; not a managed .NET assembly — no CIL bodies")
        text = "\n".join(out_lines)
        if a.output:
            Path(a.output).write_text(text + "\n", encoding="utf-8")
            print(f"Wrote {a.output}")
        else:
            print(text)
        return 0

    method_defs = pe.tables.get("MethodDef", [])
    out_lines.append(f"; {len(method_defs)} MethodDef row(s)")

    disasm_count = 0
    for i, row in enumerate(method_defs):
        name = _method_name(pe, row)
        out_lines.append(f"")
        out_lines.append(f"// Method #{i}  {name}   (MethodDef row {i})")
        try:
            body_bytes = pe.get_method_body_bytes(row)
            if not body_bytes:
                out_lines.append("    ; no CIL body (interpreted or abstract)")
                continue
            body = disassemble(body_bytes, max_stack=8)
            out_lines.append(body.disassemble() or "    ; empty body")
            disasm_count += 1
        except Exception as e:
            out_lines.append(f"    ; body decode error: {e}")

    out_lines.append(f"\n; total {disasm_count} method body(ies) disassembled via MSIL engine")

    text = "\n".join(out_lines)
    if a.output:
        Path(a.output).write_text(text + "\n", encoding="utf-8")
        print(f"Wrote MSIL dump to {a.output}")
    else:
        print(text)
    return 0


# ---------------------------------------------------------------------------
def inspect_cmd(a) -> int:
    src = Path(a.assembly)
    if not src.is_file():
        print(f"Error: no such file: {src}", file=sys.stderr)
        return 1

    data = src.read_bytes()
    print(f"File      : {src}")
    print(f"Size      : {len(data):,} bytes")

    try:
        pe = PEFile(str(src)).parse()
        if pe.clib:
            print("Format    : .NET PE (managed)")
            print(f"Machine   : 0x{pe.machine:04x}")
            print(f"CLI       : {pe.clib.get('MajorRuntime')}.{pe.clib.get('MinorRuntime')}, entry-token 0x{pe.clib.get('EntryPointToken',0):08X}")
            print(f"Sections  : {', '.join(s[0] for s in pe.sections)}")
            print(f"MetaTables: {', '.join(sorted(pe.tables))}")
            print(f"#Strings  : {len(pe.strings)}")
        else:
            print("Format    : native PE (unmanaged)")
    except PEFormatError as e:
        print(f"PE parse error: {e}")

    # integrity marker
    print(f"Integrity : {'verified' if verify_integrity(str(src)) else 'absent'}")
    return 0


# ---------------------------------------------------------------------------
def license_cmd(a, sub) -> int:
    if sub == "generate":
        project = a.project or ""
        gen = LicenseGenerator(project)
        gen.hardware_lock_enabled = bool(a.hardware_id)
        gen.hardware_id = a.hardware_id or get_hardware_id()
        gen.evaluation_lock_enabled = a.eval_lock is not None
        gen.evaluation_time = a.eval_lock or 0
        gen.evaluation_type = a.eval_type
        gen.expiration_date = a.expiration or ""
        gen.expiration_date_lock_enable = bool(a.expiration)
        gen.number_of_instances = a.instances or 0
        gen.number_of_instances_lock_enable = a.instances is not None
        gen.number_of_uses = a.uses or 0
        gen.number_of_uses_lock_enable = a.uses is not None
        for kv in (a.key_value or []):
            if "=" in kv:
                k, v = kv.split("=", 1)
                gen.additional_info[k] = v
        path = gen.create_license_file(a.output)
        print(f"Generated license file: {path}")
        if project:
            print(f"Project anchor : {project}  (use --project {project!r} when checking)")
        else:
            print("Note: no --project given; the license is anchored to an empty project id.")
        return 0

    if sub == "check":
        project = getattr(a, "project", None) or ""
        try:
            st = LicenseStatus.from_file(a.license_file, project)
            print(st.summary())
            hw = getattr(a, "hardware_id", None)
            if hw:
                ok = st.check_hardware(hw)
                print(f"Hardware check vs {hw!r}: {ok}")
                return 0 if ok and st.Licensed else 1
            return 0 if st.Licensed else 1
        except LicenseError as e:
            print(f"License error: {e}", file=sys.stderr)
            if not project:
                print(f"hint: try  license check --project <project> {a.license_file}", file=sys.stderr)
            return 1

    # unknown subcommand
    from .cli import build_parser
    build_parser().parse_args(["license", "-h"])
    return 2


# ---------------------------------------------------------------------------
def help_cmd(a=None) -> int:
    from .cli import build_parser
    parser = build_parser()
    if a and getattr(a, "topic", None):
        parser.print_help()
        print(f"\nSubcommand help for: {a.topic}")
        return 0
    parser.print_help()
    return 0
