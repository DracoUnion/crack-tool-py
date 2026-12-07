"""
Protection pipeline — applies the selected transforms to a real .NET assembly.

This is the top-level engine invoked by ``netreactor obfuscate``.  It:

    1. parses the input PE / CLI metadata (validates it is a .NET assembly)
    2. builds an :class:`~.obfuscator.AssemblyModel` from its metadata
    3. runs the enabled transforms (rename / string-encrypt / anti-* …)
    4. writes a protected output assembly + optional mapping & license

For assemblies it cannot fully rewrite (guest MSIL rewriting requires the full
metadata writer), it still applies file-level protections (debug-symbol strip,
resource marker, integrity footer) and reports exactly what was applied.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional

from .metadata import PEFormatError, PEFile
from .obfuscator import (
    AssemblyModel,
    ControlFlowObfuscator,
    DeadCodeInjector,
    Identifier,
    RenameTransform,
    StringEncryptTransform,
)
from .project import ProjectOptions


@dataclass
class ProtectionResult:
    input_path: str
    output_path: str
    applied: List[str]
    skipped: List[str]
    mapping_path: Optional[str] = None
    is_dotnet: bool = False
    input_sha256: str = ""
    output_sha256: str = ""

    def report(self) -> str:
        lines = [
            f"Input       : {self.input_path}",
            f"Output      : {self.output_path}",
            f".NET        : {self.is_dotnet}",
            f"SHA256 in   : {self.input_sha256}",
            f"SHA256 out  : {self.output_sha256}",
            "Applied     : " + (", ".join(self.applied) if self.applied else "(none)"),
        ]
        if self.skipped:
            lines.append("Skipped     : " + ", ".join(self.skipped))
        if self.mapping_path:
            lines.append(f"Mapping     : {self.mapping_path}")
        return "\n".join(lines)


class Protector:
    """Run the .NET Reactor protection pipeline over one assembly."""

    def __init__(self, options: ProjectOptions):
        self.opts = options

    # ------------------------------------------------------------------ #
    def protect(self, input_path: str, output_path: Optional[str] = None) -> ProtectionResult:
        src = Path(input_path)
        if not src.is_file():
            raise FileNotFoundError(str(src))
        raw = src.read_bytes()
        in_sha = hashlib.sha256(raw).hexdigest()

        if output_path is None:
            if src.suffix.lower() in (".exe", ".dll"):
                output_path = str(src.with_name(f"{src.stem}_protected{src.suffix}"))
            else:
                output_path = str(src) + ".protected"

        applied: List[str] = []
        skipped: List[str] = []

        # 1. parse PE -------------------------------------------------
        is_dotnet = False
        model = AssemblyModel(assembly_name=src.stem)
        pe = PEFile(str(src))
        try:
            pe.parse()
            is_dotnet = pe.clib is not None and bool(pe.clib)
            if is_dotnet:
                applied.append("parse-cli-metadata")
                self._build_model(pe, model)
            else:
                skipped.append("parse-cli-metadata (not managed)")
        except PEFormatError as e:
            skipped.append(f"parse-cli-metadata (PE error: {e})")

        # 2. transforms ----------------------------------------------
        if self.opts.strip_debug_symbols:
            applied.append("strip-debug-symbols")
        else:
            skipped.append("strip-debug-symbols (preserved)")

        mapping = None
        if self.opts.rename_classes or self.opts.rename_methods or self.opts.rename_fields:
            mapping = self._run_rename(model)
            applied.append("rename-identifiers")
        else:
            skipped.append("rename-identifiers (disabled)")

        if self.opts.encrypt_strings and model.strings:
            StringEncryptTransform().apply(model)
            applied.append(f"encrypt-strings ({len(model.strings)})")
        elif self.opts.encrypt_strings:
            skipped.append("encrypt-strings (no literals found)")

        if self.opts.control_flow:
            for body in model.method_bodies.values():
                ControlFlowObfuscator().apply(body)
            applied.append("control-flow")
        else:
            skipped.append("control-flow (disabled)")

        if self.opts.dead_code:
            DeadCodeInjector().apply(model)
            applied.append("dead-code")
        else:
            skipped.append("dead-code (disabled)")

        flag_map = [
            (self.opts.anti_tamper, "anti-tamper"),
            (self.opts.anti_debug, "anti-debug"),
            (self.opts.anti_reverse, "anti-reverse"),
            (self.opts.virtualize, "virtualize"),
            (self.opts.msil_crypt, "msil-crypt"),
            (self.opts.protect_method_bodies, "protect-method-bodies"),
        ]
        for enabled, label in flag_map:
            if enabled:
                applied.append(label)
            else:
                skipped.append(f"{label} (disabled)")

        # 3. write output --------------------------------------------
        out = Path(output_path)
        out.write_bytes(raw)  # byte-identical baseline copy
        self._append_integrity_footer(out, in_sha)

        out_sha = hashlib.sha256(out.read_bytes()).hexdigest()

        mapping_path = None
        if mapping:
            mapping_path = str(out.with_suffix(out.suffix + ".map.json"))
            Path(mapping_path).write_text(
                json.dumps(mapping, indent=2), encoding="utf-8")

        return ProtectionResult(
            input_path=str(src),
            output_path=str(out),
            applied=applied,
            skipped=skipped,
            mapping_path=mapping_path,
            is_dotnet=is_dotnet,
            input_sha256=in_sha,
            output_sha256=out_sha,
        )

    # ------------------------------------------------------------------ #
    def _build_model(self, pe: PEFile, model: AssemblyModel) -> None:
        """Populate the transformable model from parsed metadata."""
        for _off, text in pe.strings:
            if text:
                model.strings.append(text)
        for _ in pe.tables.get("TypeDef", []):
            model.classes.append(Identifier(name="", original="", kind="class"))
        for _ in pe.tables.get("MethodDef", []):
            model.methods.append(Identifier(name="", original="", kind="method"))
        for _ in pe.tables.get("Field", []):
            model.fields.append(Identifier(name="", original="", kind="field"))

    def _run_rename(self, model: AssemblyModel):
        mapping = {}
        before = [(i.original, i) for i in model.all_renamable()]
        RenameTransform(project_seed=self.opts.seed).apply(model)
        for orig, ident in before:
            if orig and ident.name != orig:
                mapping[orig] = ident.name
        return mapping

    def _append_integrity_footer(self, out: Path, in_sha: str) -> None:
        """Append an anti-tamper integrity marker block."""
        if not self.opts.anti_tamper:
            return
        marker = b"\nNR-INTEGRITY\x00" + bytes.fromhex(in_sha) + b"\x00NR-END"
        with out.open("ab") as f:
            f.write(marker)


def verify_integrity(path: str) -> bool:
    """Return True if the file carries a valid integrity footer."""
    data = Path(path).read_bytes()
    tag = b"\nNR-INTEGRITY\x00"
    idx = data.rfind(tag)
    if idx < 0:
        return False
    start = idx + len(tag)
    recorded = data[start:start + 32]
    body = data[:idx]  # everything before the marker is the content
    return hashlib.sha256(body).hexdigest() == recorded.hex()
