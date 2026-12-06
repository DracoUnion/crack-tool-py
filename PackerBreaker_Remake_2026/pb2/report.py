"""Verdict report construction.

Mirrors the JSON report and the ``Verdict: reason=... removed=... packer=...
oep_found=...`` line that PB2 prints. The optional ``residual=`` and
``input_packer_name=`` suffixes appear only when those facts are known.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field


@dataclass
class Report:
    input_path: str
    output_path: str | None = None
    log_path: str | None = None
    timeout: float = 10.0
    reason: str = "unknown"
    packer: str = "unknown"
    input_packer_name: str = "unknown"
    residual_packer: str = "unknown"
    oep_found: bool = False
    removed: bool = False
    elapsed: float = 0.0
    unpack_path: str | None = None
    oep_rva: int | None = None
    output_packer: str = "unknown"
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "reason": self.reason,
            "removed": self.removed,
            "packer": self.packer,
            "input_packer_name": self.input_packer_name,
            "residual_packer": self.residual_packer,
            "oep_found": self.oep_found,
            "timeout": self.timeout,
            "unpack_path": self.unpack_path,
            "input": self.input_path,
            "output": self.output_path,
            "elapsed": round(self.elapsed, 3),
            "oep_rva": self.oep_rva,
        }

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent)


def verdict_line(rep: Report) -> str:
    """Build the ``reason=... removed=... packer=... oep_found=...`` string."""
    line = (f"reason={rep.reason} removed={rep.removed} "
            f"packer={rep.packer} oep_found={rep.oep_found}")
    if rep.residual_packer and rep.residual_packer != "unknown":
        line += f" residual={rep.residual_packer}"
    if rep.input_packer_name and rep.input_packer_name != "unknown":
        line += f" input_packer_name={rep.input_packer_name}"
    return line


def build_report(**kwargs) -> Report:
    return Report(**kwargs)