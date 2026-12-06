"""PE parsing helpers built on :mod:`pefile`.

PackerBreaker needs a handful of facts about a target executable: where the
entry point lives, which section contains it, the raw bytes at the entry
point (for PEiD ``ep_only`` signatures), the first bytes of every section
(for ``section_start_only`` signatures) and the raw file bytes (for
``ep_only = false`` signatures). :class:`PE` wraps ``pefile.PE`` and exposes
exactly those, plus a couple of convenience predicates used by the engine.
"""

from __future__ import annotations

import pefile

# Standard section characteristics we care about.
IMAGE_SCN_MEM_EXECUTE = 0x20000000
IMAGE_SCN_MEM_READ = 0x40000000
IMAGE_SCN_MEM_WRITE = 0x80000000
IMAGE_SCN_CNT_UNINITIALIZED_DATA = 0x00000080


class Section:
    """A lightweight, JSON-friendly view of one PE section."""

    __slots__ = ("name", "virtual_address", "virtual_size", "raw_offset",
                 "raw_size", "characteristics")

    def __init__(self, sec: pefile.SectionStructure):
        self.name = sec.Name.rstrip(b"\x00").decode("latin-1")
        self.virtual_address = sec.VirtualAddress
        self.virtual_size = sec.Misc_VirtualSize
        self.raw_offset = sec.PointerToRawData
        self.raw_size = sec.SizeOfRawData
        self.characteristics = sec.Characteristics

    @property
    def executable(self) -> bool:
        return bool(self.characteristics & IMAGE_SCN_MEM_EXECUTE)

    @property
    def writable(self) -> bool:
        return bool(self.characteristics & IMAGE_SCN_MEM_WRITE)

    @property
    def readable(self) -> bool:
        # Treat anything not explicitly unreadable as readable; most sections
        # set the read flag anyway.
        return bool(self.characteristics & IMAGE_SCN_MEM_READ) or not (
            self.characteristics & IMAGE_SCN_MEM_WRITE
        )

    def contains(self, rva: int) -> bool:
        return self.virtual_address <= rva < self.virtual_address + max(
            self.virtual_size, self.raw_size
        )

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "virtual_address": self.virtual_address,
            "virtual_size": self.virtual_size,
            "raw_offset": self.raw_offset,
            "raw_size": self.raw_size,
            "characteristics": self.characteristics,
        }


class PE:
    """Parsed view of a portable executable."""

    def __init__(self, pe: pefile.PE, data: bytes):
        self._pe = pe
        self.data = data
        self.sections = [Section(s) for s in pe.sections]
        self.image_base = pe.OPTIONAL_HEADER.ImageBase
        self.size_of_image = pe.OPTIONAL_HEADER.SizeOfImage
        self.size_of_headers = pe.OPTIONAL_HEADER.SizeOfHeaders
        self.entry_rva = pe.OPTIONAL_HEADER.AddressOfEntryPoint
        self.is_dll = bool(pe.FILE_HEADER.Characteristics & 0x2000)
        self.subsystem = pe.OPTIONAL_HEADER.Subsystem
        self.machine = pe.FILE_HEADER.Machine

    # -- entry point helpers -------------------------------------------------
    @property
    def entry_section(self) -> Section | None:
        for sec in self.sections:
            if sec.contains(self.entry_rva):
                return sec
        return None

    def entry_bytes(self, length: int = 512) -> bytes:
        """Raw file bytes starting at the entry point (enough for PEiD)."""
        sec = self.entry_section
        if sec is None:
            return b""
        # Translate entry RVA -> file offset.
        delta = self.entry_rva - sec.virtual_address
        start = sec.raw_offset + delta
        return self.data[start:start + length]

    def section_start_bytes(self, length: int = 512) -> dict[str, bytes]:
        out: dict[str, bytes] = {}
        for sec in self.sections:
            out[sec.name] = self.data[sec.raw_offset:sec.raw_offset + length]
        return out

    def section_data(self, sec: Section) -> bytes:
        return self.data[sec.raw_offset:sec.raw_offset + sec.raw_size]

    def rva_to_offset(self, rva: int) -> int | None:
        for sec in self.sections:
            if sec.contains(rva):
                return sec.raw_offset + (rva - sec.virtual_address)
        return None

    def to_dict(self) -> dict:
        return {
            "image_base": self.image_base,
            "size_of_image": self.size_of_image,
            "entry_rva": self.entry_rva,
            "is_dll": self.is_dll,
            "machine": self.machine,
            "sections": [s.to_dict() for s in self.sections],
        }

    def close(self) -> None:
        try:
            self._pe.close()
        except Exception:
            pass


def load_pe(path: str) -> PE:
    """Load *path* into a :class:`PE`, keeping the raw bytes around."""
    with open(path, "rb") as fh:
        data = fh.read()
    pe = pefile.PE(data=data, fast_load=False)
    return PE(pe, data)