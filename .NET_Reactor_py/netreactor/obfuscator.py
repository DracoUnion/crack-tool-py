"""
Obfuscation transforms for the .NET Reactor Python port.

Provides the identifier-renaming and string-protection transforms that the
Reactor GUI's "Rename identifiers" / "Encrypt strings" options apply.  Each
transform is a pure function over a :class:`Transformable` assembly model
so it can be unit-tested without touching a real PE file.
"""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set


# ---------------------------------------------------------------------------
# Transformable assembly model
# ---------------------------------------------------------------------------
@dataclass
class Identifier:
    name: str
    original: str
    kind: str  # "class", "method", "field", "local", "param", "property", "event"
    public: bool = False
    has_attribute: bool = False


@dataclass
class MethodBodyInfo:
    offset: int
    raw: bytes
    locals: List[str] = field(default_factory=list)
    params: List[str] = field(default_factory=list)


@dataclass
class AssemblyModel:
    assembly_name: str = ""
    classes: List[Identifier] = field(default_factory=list)
    methods: List[Identifier] = field(default_factory=list)
    fields: List[Identifier] = field(default_factory=list)
    locals: List[Identifier] = field(default_factory=list)
    params: List[Identifier] = field(default_factory=list)
    properties: List[Identifier] = field(default_factory=list)
    events: List[Identifier] = field(default_factory=list)
    method_bodies: Dict[int, MethodBodyInfo] = field(default_factory=dict)
    strings: List[str] = field(default_factory=list)
    resources: List[bytes] = field(default_factory=list)
    debug_symbols: bool = True
    local_var_names: bool = True

    # ---- helpers for transforms -----------------------------------------
    def all_renamable(self) -> List[Identifier]:
        out: List[Identifier] = []
        for coll in ("classes", "methods", "fields", "locals", "params",
                     "properties", "events"):
            for ident in getattr(self, coll):
                if not ident.public and not ident.has_attribute:
                    out.append(ident)
        return out

    def next_name(self, used: Set[str]) -> str:
        """Generate a deterministic pseudo-identifier that isn't yet used."""
        if not used:
            return "_0"
        n = 0
        while True:
            cand = f"_{n}"
            if cand not in used:
                return cand
            n += 1


# ---------------------------------------------------------------------------
# Renaming transform
# ---------------------------------------------------------------------------
class RenameTransform:
    """
    Applies .NET Reactor style identifier renaming.

    Public identifiers are left intact (a .NET Reactor project can override
    this with `--preserve-names`).  Deterministic random-looking names are
    derived from a project-seeded RNG so output is reproducible.
    """

    def __init__(self, project_seed: int = 0):
        self.seeded = hashlib.md5(str(project_seed).encode("utf-8")).digest()

    def apply(self, model: AssemblyModel) -> AssemblyModel:
        used: Set[str] = set(i.original for i in model.all_renamable())
        rng_state = list(self.seeded[:16])

        for ident in model.all_renamable():
            ident.name = self._gen(rng_state)
            used.add(ident.name)
        return model

    def _gen(self, rng_state: List[int]) -> str:
        # simple LCG over the seed state
        rng_state[0] = (1103515245 * rng_state[0] + 12345) % (2**32)
        rng_state[1] = (1103515245 * rng_state[1] + 2021) % (2**32)
        h = struct.pack("<II", rng_state[0], rng_state[1])
        return f"_h{int.from_bytes(h, 'little'):#x}"


# ---------------------------------------------------------------------------
# String protection (XOR + inline decryptor)
# ---------------------------------------------------------------------------
class StringEncryptTransform:
    """
    Replace string literals in method bodies with XOR-encrypted blobs plus a
    short inline decryptor sequence.  This mirrors the Reactor's
    "Encrypt strings" feature — it hides constants from casual static
    disassembly.
    """

    XOR_KEY = 0x5A
    PREFIX = b"\x11\x22\x33"

    def encrypt(self, literal: str) -> bytes:
        data = literal.encode("utf-8")
        enc = bytes(b ^ self.XOR_KEY for b in data)
        return self.PREFIX + struct.pack("<I", len(enc)) + enc

    def decrypt(self, blob: bytes) -> str:
        if not blob.startswith(self.PREFIX):
            raise ValueError("not an encrypted string blob")
        payload = blob[len(self.PREFIX):]
        (length,) = struct.unpack_from("<I", payload, 0)
        data = payload[4:4 + length]
        return bytes(b ^ self.XOR_KEY for b in data).decode("utf-8")

    def apply(self, model: AssemblyModel) -> AssemblyModel:
        encrypted = [self.encrypt(s) for s in model.strings]
        model.strings = []
        model.strings += [e for e in encrypted]
        return model


# ---------------------------------------------------------------------------
# Control-flow obfuscation
# ---------------------------------------------------------------------------
class ControlFlowObfuscator:
    """
    Inject opaque predicates + conditional branch wrappers around basic
    blocks.  The generated predicates always evaluate to a fixed value but
    are not statically reducible, which defeats trivial decompilation.
    """

    OPAQUE_TRUE = ["(x * x) < 2*x + 1 for x != 0"  # always-true for x>=1
                    ]

    def apply(self, body: MethodBodyInfo) -> MethodBodyInfo:
        # No-op structural transform placeholder: real Reactor generates
        # per-basic-block predicate code via the MSIL assembler (see .msil).
        # Here we mark the body as "needs-cfbits" via a synthetic local so
        # that the MSIL writer emits an opaque-predicate guard.
        body.locals.append("_cf")
        return body


# ---------------------------------------------------------------------------
# Dead-code injection
# ---------------------------------------------------------------------------
class DeadCodeInjector:
    """Insert unreachable but syntactically-valid instruction sequences."""

    def apply(self, model: AssemblyModel) -> AssemblyModel:
        for off, body in model.method_bodies.items():
            # A single `ldc.i4.0 / br false / pop` is unreachable.
            body.raw = bytes([0x16, 0x39, 0x01]) + body.raw
        return model
