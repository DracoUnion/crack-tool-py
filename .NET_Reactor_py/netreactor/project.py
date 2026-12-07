"""
Reactor project file (.nrcfg) reader / writer.

The Reactor GUI saves its per-project option set in an ``nrcfg``-style file.
This module models that option set so the CLI can ``--project`` load a
configuration and produce a reproducible obfuscation.
"""

from __future__ import annotations

import json
import hashlib
from dataclasses import dataclass, asdict, field, fields
from pathlib import Path
from typing import Dict, List, Optional


@dataclass
class ProjectOptions:
    """The obfuscation options a .nrcfg project stores."""

    preserve_names: bool = False
    preserve_comments: bool = False
    preserve_resources: bool = False
    strip_debug_symbols: bool = True
    strip_local_vars: bool = True

    rename_methods: bool = True
    rename_classes: bool = True
    rename_fields: bool = True
    rename_local_vars: bool = True
    rename_parameters: bool = True
    rename_event_names: bool = False
    rename_property_names: bool = False

    encrypt_strings: bool = True
    protect_method_bodies: bool = False
    anti_tamper: bool = True
    anti_debug: bool = True
    anti_reverse: bool = True
    control_flow: bool = False
    dead_code: bool = False
    virtualize: bool = False
    msil_crypt: bool = False

    stack_trace_file: str = ""
    license_file: str = ""

    evaluation_lock: Optional[int] = None
    expiration_date: str = ""
    hardware_lock: bool = False
    max_instances: Optional[int] = None
    max_uses: Optional[int] = None
    feature: str = "all"
    sign_with: str = ""

    seed: int = 0

    # ---- persistence ------------------------------------------------
    def to_dict(self) -> Dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: Dict) -> "ProjectOptions":
        valid = {f.name for f in fields(cls)}
        return cls(**{k: v for k, v in d.items() if k in valid})

    def save(self, path: str) -> str:
        Path(path).write_text(json.dumps(self.to_dict(), indent=2), encoding="utf-8")
        return path

    @classmethod
    def load(cls, path: str) -> "ProjectOptions":
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        return cls.from_dict(data)

    # ---- seed derivation (mirrors LicenseGenerator._derive_project_id) --
    @property
    def project_id(self) -> str:
        return hashlib.sha256(json.dumps(self.to_dict(), sort_keys=True).encode()).hexdigest()[:32]
