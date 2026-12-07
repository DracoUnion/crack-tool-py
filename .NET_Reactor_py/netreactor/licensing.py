"""
License management for the .NET Reactor Python port.

Implements the licensing model documented by the Reactor SDK
(``License.dll`` / ``LicenseGen.dll``):

    * Evaluation lock (days or runtime-minutes)
    * Expiration-date lock
    * Number-of-uses lock
    * Number-of-instances lock
    * Hardware lock (hardware ID + confirmation code)
    * Additional key/value license fields

A license file is a small binary container:

    magic  b"NRLC"          4 bytes
    format u32              1
    length u32              payload length
    payload                 zlib-compressed, HMAC-SHA256 authenticated JSON

The HMAC key is derived from the ``project_id`` so a license is tied to the
protected project, matching Reactor's per-project license generation.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import platform
import socket
import struct
import uuid
import zlib
from dataclasses import dataclass, field, asdict
from datetime import datetime, date
from enum import Enum
from pathlib import Path
from typing import Dict, List, Optional

MAGIC = b"NRLC"
FORMAT_VERSION = 1


class EvaluationType(str, Enum):
    Trial_Days = "days"
    Runtime_Minutes = "minutes"


@dataclass
class License:
    """The serialisable license payload."""

    licensed: bool = True
    hardware_id: str = ""               # hardware id bound into the license
    hardware_lock_enabled: bool = False

    evaluation_lock_enabled: bool = False
    evaluation_type: str = EvaluationType.Trial_Days.value
    evaluation_time: int = 0            # total units allowed
    evaluation_time_current: int = 0    # units already consumed

    expiration_date_lock_enable: bool = False
    expiration_date: str = ""           # ISO date "YYYY-MM-DD"

    number_of_uses_lock_enable: bool = False
    number_of_uses: int = 0
    number_of_uses_current: int = 0

    number_of_instances_lock_enable: bool = False
    number_of_instances: int = 0

    key_value: Dict[str, str] = field(default_factory=dict)
    issued_at: str = ""
    project_id: str = ""

    # ---- convenience ------------------------------------------------
    def add_info(self, key: str, value: str) -> None:
        self.key_value[key] = value

    def is_expired(self, today: Optional[date] = None) -> bool:
        if not self.expiration_date_lock_enable or not self.expiration_date:
            return False
        today = today or date.today()
        try:
            exp = datetime.strptime(self.expiration_date, "%Y-%m-%d").date()
        except ValueError:
            return True
        return today > exp

    def evaluation_remaining(self) -> int:
        if not self.evaluation_lock_enabled:
            return 0
        return max(0, self.evaluation_time - self.evaluation_time_current)

    def uses_remaining(self) -> int:
        if not self.number_of_uses_lock_enable:
            return 0
        return max(0, self.number_of_uses - self.number_of_uses_current)


# ---------------------------------------------------------------------------
# License generator (mirrors SDK LicenseGen.dll "LicenseGenerator")
# ---------------------------------------------------------------------------
class LicenseGenerator:
    """
    Create license files on the fly, as described in LicenseGen.dll.txt.

    >>> gen = LicenseGenerator("myproject.nrcfg")
    >>> gen.additional_info["Name"] = "John Doe"
    >>> gen.hardware_lock_enabled = True
    >>> gen.hardware_id = "..."
    >>> gen.create_license_file("newlicense.license")
    """

    def __init__(self, project_filename: str = ""):
        self.project_filename = project_filename
        self.project_id = self._derive_project_id(project_filename)
        self.additional_info["_default"] = ""
        self.additional_info.pop("_default")

        # public API — snake_case aliases for the documented PascalCase names
        self.hardware_lock_enabled = False
        self.hardware_id = ""
        self.evaluation_lock_enabled = False
        self.evaluation_type = EvaluationType.Trial_Days
        self.evaluation_time = 0
        self.expiration_date_lock_enable = False
        self.expiration_date = ""
        self.number_of_uses_lock_enable = False
        self.number_of_uses = 0
        self.number_of_instances_lock_enable = False
        self.number_of_instances = 0

    @property
    def additional_info(self) -> Dict[str, str]:
        if not hasattr(self, "_additional_info"):
            self._additional_info: Dict[str, str] = {}
        return self._additional_info

    @property
    def AdditionalLicenseInformation(self) -> Dict[str, str]:
        return self.additional_info

    @property
    def HardwareLock_Enabled(self):
        return self.hardware_lock_enabled

    @HardwareLock_Enabled.setter
    def HardwareLock_Enabled(self, v):
        self.hardware_lock_enabled = v

    @property
    def HardwareID(self):
        return self.hardware_id

    @HardwareID.setter
    def HardwareID(self, v):
        self.hardware_id = v

    # ---- core ------------------------------------------------------
    @staticmethod
    def _derive_project_id(project_filename) -> str:
        if not project_filename:
            return ""
        try:
            data = Path(project_filename).read_bytes()
        except OSError:
            data = str(project_filename).encode()
        return hashlib.sha256(data).hexdigest()[:32]

    def build_license(self) -> License:
        lic = License(
            licensed=True,
            hardware_id=self.hardware_id,
            hardware_lock_enabled=self.hardware_lock_enabled,
            evaluation_lock_enabled=self.evaluation_lock_enabled,
            evaluation_type=(self.evaluation_type.value
                             if isinstance(self.evaluation_type, EvaluationType)
                             else str(self.evaluation_type)),
            evaluation_time=self.evaluation_time,
            expiration_date_lock_enable=self.expiration_date_lock_enable,
            expiration_date=self.expiration_date,
            number_of_uses_lock_enable=self.number_of_uses_lock_enable,
            number_of_uses=self.number_of_uses,
            number_of_instances_lock_enable=self.number_of_instances_lock_enable,
            number_of_instances=self.number_of_instances,
            key_value=dict(self.additional_info),
            issued_at=datetime.utcnow().isoformat() + "Z",
            project_id=self.project_id,
        )
        return lic

    def _signing_key(self) -> bytes:
        return hashlib.sha256(("NETReactor:" + self.project_id).encode()).digest()

    def serialize(self, lic: License) -> bytes:
        payload = json.dumps(asdict(lic), separators=(",", ":")).encode()
        comp = zlib.compress(payload, 9)
        mac = hmac.new(self._signing_key(), comp, hashlib.sha256).digest()
        return MAGIC + struct.pack("<I", FORMAT_VERSION) + struct.pack("<I", len(comp)) + comp + mac

    def create_license_file(self, output_path: str) -> str:
        lic = self.build_license()
        blob = self.serialize(lic)
        Path(output_path).write_bytes(blob)
        return output_path


# ---------------------------------------------------------------------------
# License loader / checker (mirrors SDK License.dll "Status")
# ---------------------------------------------------------------------------
class LicenseError(Exception):
    pass


class LicenseStatus:
    """
    Static-like license status accessor, matching the SDK ``License.Status``
    class.  Because Python has no static ctor semantics, use
    :meth:`LicenseStatus.open` to load a license.
    """

    def __init__(self, lic: License, signing_key: bytes):
        self._lic = lic
        self._key = signing_key

    # ---- loading ---------------------------------------------------
    @classmethod
    def from_file(cls, path: str, project_filename: str = "") -> "LicenseStatus":
        blob = Path(path).read_bytes()
        return cls.from_bytes(blob, project_filename)

    @classmethod
    def from_bytes(cls, blob: bytes, project_filename: str = "") -> "LicenseStatus":
        if not blob.startswith(MAGIC):
            raise LicenseError("bad license magic")
        if len(blob) < 12 + 32:
            raise LicenseError("license too short")
        version, length = struct.unpack_from("<II", blob, 4)
        if version != FORMAT_VERSION:
            raise LicenseError(f"unsupported license version {version}")
        comp = blob[12:12 + length]
        mac = blob[12 + length:12 + length + 32]

        # Decode the payload first so we can recover the embedded project_id.
        lic = cls._decode(comp)
        project_id = lic.project_id or ""

        # Pick the signing key.  If the caller supplied a project filename,
        # recompute the pid from it; otherwise trust the pid stored in the
        # license itself.
        key = None
        if project_filename:
            pid = LicenseGenerator._derive_project_id(project_filename)
            key = hashlib.sha256(("NETReactor:" + pid).encode()).digest()
        if key is None:
            key = hashlib.sha256(("NETReactor:" + project_id).encode()).digest()

        expected = hmac.new(key, comp, hashlib.sha256).digest()
        if not hmac.compare_digest(expected, mac):
            raise LicenseError("license signature verification failed")
        return cls(lic, key)

    @staticmethod
    def _decode(comp: bytes) -> License:
        try:
            data = json.loads(zlib.decompress(comp))
        except Exception as e:
            raise LicenseError(f"cannot decode license payload: {e}")
        fields = License.__dataclass_fields__
        kwargs = {k: v for k, v in data.items() if k in fields}
        return License(**kwargs)

    # ---- exposed properties (PascalCase mirror of SDK) ------------
    @property
    def Licensed(self) -> bool:
        return self._lic.licensed and not self._lic.is_expired()

    @property
    def HardwareID(self) -> str:
        return self._lic.hardware_id

    @property
    def License_HardwareID(self) -> str:
        return self._lic.hardware_id

    @property
    def Hardware_Lock_Enabled(self) -> bool:
        return self._lic.hardware_lock_enabled

    @property
    def Evaluation_Lock_Enabled(self) -> bool:
        return self._lic.evaluation_lock_enabled

    @property
    def Evaluation_Type(self) -> str:
        return self._lic.evaluation_type

    @property
    def Evaluation_Time(self) -> int:
        return self._lic.evaluation_time

    @property
    def Evaluation_Time_Current(self) -> int:
        return self._lic.evaluation_time_current

    @property
    def Expiration_Date_Lock_Enable(self) -> bool:
        return self._lic.expiration_date_lock_enable

    @property
    def Expiration_Date(self):
        return self._lic.expiration_date

    @property
    def Number_Of_Uses_Lock_Enable(self) -> bool:
        return self._lic.number_of_uses_lock_enable

    @property
    def Number_Of_Uses(self) -> int:
        return self._lic.number_of_uses

    @property
    def Number_Of_Uses_Current(self) -> int:
        return self._lic.number_of_uses_current

    @property
    def Number_Of_Instances_Lock_Enable(self) -> bool:
        return self._lic.number_of_instances_lock_enable

    @property
    def Number_Of_Instances(self) -> int:
        return self._lic.number_of_instances

    @property
    def KeyValueList(self) -> Dict[str, str]:
        return dict(self._lic.key_value)

    def check_hardware(self, hardware_id: str) -> bool:
        if not self._lic.hardware_lock_enabled:
            return True
        return hardware_id == self._lic.hardware_id

    def summary(self) -> str:
        lic = self._lic
        lines = [
            f"Licensed            : {self.Licensed}",
            f"Hardware lock       : {lic.hardware_lock_enabled} ({lic.hardware_id})",
            f"Evaluation lock     : {lic.evaluation_lock_enabled} "
            f"{lic.evaluation_time_current}/{lic.evaluation_time} {lic.evaluation_type}",
            f"Expiration date     : {lic.expiration_date or '-'} "
            f"({'locked' if lic.expiration_date_lock_enable else 'open'})",
            f"Uses                : {lic.number_of_uses_current}/{lic.number_of_uses} "
            f"({'locked' if lic.number_of_uses_lock_enable else 'open'})",
            f"Instances           : {lic.number_of_instances} "
            f"({'locked' if lic.number_of_instances_lock_enable else 'open'})",
            f"Issued at           : {lic.issued_at}",
        ]
        if lic.key_value:
            lines.append("Key/value           :")
            for k, v in lic.key_value.items():
                lines.append(f"    {k} = {v}")
        return "\n".join(lines)


# ---------------------------------------------------------------------------
# Hardware ID (as in License.Status.GetHardwareID)
# ---------------------------------------------------------------------------
def get_hardware_id(board=True, cpu=True, hdd=True, mac=True) -> str:
    """
    Compute a deterministic hardware identifier for the current machine.

    Mirrors the SDK ``GetHardwareID(board, cpu, hdd, mac)`` which lets the
    caller select which components contribute to the fingerprint.
    """
    parts: List[str] = []
    if cpu:
        parts.append(platform.machine() or platform.processor())
        parts.append(str(platform.processor()))
    if board:
        parts.append(socket.gethostname())
        try:
            parts.append(str(uuid.getnode()))
        except Exception:
            pass
    if hdd:
        root = "C:\\" if os.name == "nt" else "/"
        try:
            parts.append(str(uuid.uuid5(uuid.NAMESPACE_DNS, root)))
        except Exception:
            pass
    if mac:
        parts.append(':'.join([f"{(uuid.getnode() >> i) & 0xFF:02x}"
                               for i in range(0, 40, 8)][::-1]))
    raw = "|".join(p for p in parts if p)
    digest = hashlib.sha256(raw.encode()).hexdigest().upper()
    grouped = "-".join(digest[i:i + 4] for i in range(0, 20, 4))
    return grouped


def check_confirmation_code(hardware_id: str, confirmation_code: str,
                            project_id: str = "") -> bool:
    """
    Validate a confirmation code against a hardware id, matching
    ``License.Status.CheckConfirmationCode``.
    """
    key = hashlib.sha256(("NETReactor-confirm:" + project_id).encode()).digest()
    expected = hmac.new(key, hardware_id.encode(), hashlib.sha256).hexdigest()[:16].upper()
    return hmac.compare_digest(expected, confirmation_code.strip().upper())
