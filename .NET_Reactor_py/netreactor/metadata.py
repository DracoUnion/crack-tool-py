"""
PE / CLI metadata reader for .NET assemblies.

This module parses a .NET PE executable's headers (PE32/PE32plus, COR header,
metadata root) and provides structured access to the metadata tables needed
by the disassembly engine: TypeDef, MethodDef, Field, Param, LocalVarSig,
String, and Blob heaps.  It mirrors the metadata-reading portion of the .NET
Reactor MSIL reader.
"""

from __future__ import annotations

import struct
from typing import Dict, List, Optional, Tuple

# No third-party dependencies — pure stdlib.


class PEFormatError(Exception):
    pass


class PEFile:
    """
    Read-only parser for .NET PE files.

    Exposes:
        self.sections   list of (name, rva, size, raw, vsize)
        self.clib      COR CLI header fields
        self.metadata  raw metadata root bytes
        self.tables    parsed metadata tables (dict name -> list of records)
        self.strings   #Strings heap (list of (offset, text))
        self.blobs     #Blob index

    Call parse() first.  Convenience helpers:
        to_offset(rva), to_rva(off)  address translation
    """

    def __init__(self, path: str):
        self.path = path
        with open(path, "rb") as f:
            self.raw = f.read()
        self.sections: List[Tuple[str, int, int, int, int]] = []
        self.image_base = 0
        self.opt_hdr_offset = 0
        self.machine = 0
        self.pe_off = 0
        self.clib = None           # dict of CLI header fields
        self.metadata_root = b""
        self.tables: Dict[str, list] = {}
        self.strings: List[Tuple[int, str]] = []
        self.blobs_raw = b""

    # ---------------------------------------------------------------- #
    def _u16(self, off: int) -> int:
        return struct.unpack_from("<H", self.raw, off)[0]

    def _u32(self, off: int) -> int:
        return struct.unpack_from("<I", self.raw, off)[0]

    # ---------------------------------------------------------------- #
    def parse(self) -> "PEFile":
        sig = self.raw[:4]
        if sig[:2] == b"MZ":
            self.pe_off = self._u32(0x3C)
        elif sig[:4] == b"PE\0\0" or sig[:4] == b"pe\0\0":
            self.pe_off = 0
        else:
            # try as standalone "PE\0\0"
            idx = self.raw.find(b"PE\0\0")
            if idx < 0:
                raise PEFormatError("not a PE file")
            self.pe_off = idx

        if self.raw[self.pe_off:self.pe_off + 4] != b"PE\0\0":
            raise PEFormatError("PE signature missing")

        coff_off = self.pe_off + 4
        self.machine = self._u16(coff_off)
        n_sections = self._u16(coff_off + 2)
        self.opt_hdr_size = self._u16(coff_off + 16)
        opt_off = coff_off + 20
        self.opt_hdr_offset = opt_off

        is_64 = (self.machine == 0x8664)
        if not is_64:
            # PE32 optional header:
            #   NumberOfRvaAndSizes at offset 92, data directories at 96
            entry_rva = self._u32(opt_off + 16)
            image_base = self._u32(opt_off + 28)
            n_data_dirs = self._u32(opt_off + 92)
            data_dir_off = opt_off + 96
        else:
            # PE32+ optional header:
            #   NumberOfRvaAndSizes at offset 108, data directories at 112
            entry_rva = self._u32(opt_off + 16)
            image_base = struct.unpack_from("<Q", self.raw, opt_off + 24)[0]
            n_data_dirs = self._u32(opt_off + 108)
            data_dir_off = opt_off + 112

        self.entry_rva = entry_rva
        self.image_base = image_base

        sections_off = opt_off + self.opt_hdr_size
        for i in range(n_sections):
            so = sections_off + i * 40
            name = self.raw[so:so + 8].rstrip(b"\x00").decode("latin-1")
            vsize = self._u32(so + 8)        # VirtualSize
            rva = self._u32(so + 12)         # VirtualAddress
            raw_size = self._u32(so + 16)    # SizeOfRawData
            raw_ptr = self._u32(so + 20)     # PointerToRawData
            self.sections.append((name, rva, raw_size, raw_ptr, vsize))

        # data directory index 14 = CLI header
        if n_data_dirs >= 15:
            cli_rva, cli_size = struct.unpack_from("<II", self.raw, data_dir_off + 14 * 8)
            if cli_size:
                self.clib = self._parse_cli_header(cli_rva, cli_size)

        # Parse metadata root
        if self.clib and self.clib.get("MetaDataRVA"):
            meta_rva = self.clib["MetaDataRVA"]
            meta_off = self.to_offset(meta_rva)
            self.metadata_root = self.raw[meta_off:meta_off + self.clib.get("MetaDataSize", 0x20000)]
            self._parse_metadata()

        return self

    # ---------------------------------------------------------------- #
    def to_offset(self, rva: int) -> int:
        for name, srva, raw_size, raw_ptr, vsize in self.sections:
            if srva <= rva < srva + max(vsize, raw_size):
                return raw_ptr + (rva - srva)
        # .text fallback
        return rva - self.image_base

    def to_rva(self, off: int) -> int:
        for name, srva, raw_size, raw_ptr, vsize in self.sections:
            if raw_ptr <= off < raw_ptr + raw_size:
                return srva + (off - raw_ptr)
        return off + self.image_base

    # ---------------------------------------------------------------- #
    def _parse_cli_header(self, rva: int, size: int) -> Dict[str, int]:
        """
        Parse the CLI header (IMAGE_COR20_HEADER).

        Layout::
            DWORD cb;                     // +0  (header size)
            WORD  MajorRuntimeVersion;    // +4
            WORD  MinorRuntimeVersion;    // +6
            DWORD MetaDataRVA;            // +8
            DWORD MetaDataSize;           // +12
            DWORD Flags;                  // +16
            DWORD EntryPointToken;        // +20
        """
        off = self.to_offset(rva)
        meta = {}
        try:
            meta["cb"] = self._u32(off)
            meta["MajorRuntime"] = self._u16(off + 4)
            meta["MinorRuntime"] = self._u16(off + 6)
            meta["MetaDataRVA"] = self._u32(off + 8)
            meta["MetaDataSize"] = self._u32(off + 12)
            meta["Flags"] = self._u32(off + 16)
            meta["EntryPointToken"] = self._u32(off + 20)
        except struct.error:
            pass
        return meta

    # ---------------------------------------------------------------- #
    def _parse_metadata(self) -> None:
        """
        Parse the metadata root (ECMA-335 §II.24.2).

        Layout::
            DWORD Signature;     // 0x424A5342 "BSJB"
            WORD  MajorVersion;
            WORD  MinorVersion;
            DWORD Reserved;
            DWORD Length;        // version-string length
            BYTE  Version[Length];
            WORD  Flags;
            WORD  Streams;       // number of stream headers
            StreamHeader StreamHeaders[Streams]
        """
        md = self.metadata_root
        if len(md) < 16:
            return
        sig = struct.unpack_from("<I", md, 0)[0]
        if sig != 0x424A5342:  # "BSJB"
            return
        off = 4
        off += 2  # MajorVersion
        off += 2  # MinorVersion
        off += 4  # Reserved
        version_len = struct.unpack_from("<I", md, off)[0]
        off += 4
        off += version_len                     # version string
        off += 2                               # Flags
        n_streams = struct.unpack_from("<H", md, off)[0]
        off += 2

        streams: Dict[str, Tuple[int, int]] = {}
        for _ in range(n_streams):
            if off + 8 > len(md):
                break
            s_off = struct.unpack_from("<I", md, off)[0]
            s_size = struct.unpack_from("<I", md, off + 4)[0]
            off += 8
            # name: null-terminated, 4-byte aligned
            name_start = off
            while off < len(md) and md[off] != 0:
                off += 1
            name = md[name_start:off].decode("latin-1")
            # advance past 1-3 padding nulls to the next 4-byte boundary
            off += 1
            off = (off + 3) & ~3
            streams[name] = (s_off, s_size)

        # #Strings heap
        if "#Strings" in streams:
            s_off, s_size = streams["#Strings"]
            heap = md[s_off:s_off + s_size]
            self.strings = self._split_strings(heap)
        else:
            self.strings = []

        # #Blob heap
        if "#Blob" in streams:
            b_off, b_size = streams["#Blob"]
            self.blobs_raw = md[b_off:b_off + b_size]
        else:
            self.blobs_raw = b""

        self._parse_tables(md, streams)

    # ---------------------------------------------------------------- #
    @staticmethod
    def _split_strings(heap: bytes) -> List[Tuple[int, str]]:
        out = [(0, "")]
        i = 0
        n = len(heap)
        while i < n:
            j = i
            while j < n and heap[j] != 0:
                j += 1
            text = heap[i:j].decode("utf-8", "replace")
            out.append((i, text))
            i = j + 1
            if j >= n:
                break
        return out

    # ---------------------------------------------------------------- #
    def _get_string(self, index: int) -> str:
        for off, text in self.strings:
            if off == index:
                return text
        return ""

    # ---------------------------------------------------------------- #
    def to_rva_for_string(self, index: int) -> int:
        """Return the string referenced by a #Strings heap index."""
        return self._get_string(index)

    def decode_string_ref(self, index: int) -> str:
        """Decode a #Strings index to its text, falling back to the raw index."""
        text = self._get_string(index)
        return text or (f"(str:{index})" if index else "")

    def method_body_rva(self, method_def_row: bytes) -> int:
        """
        Extract the RVA of the CIL body from a MethodDef row.

        MethodDef layout (ECMA-335 §II.22.26):
            u32  RVA
            u16  ImplFlags
            u16  Flags
            <str index>  Name
            <blob index> Signature
            <Param index> ParamList
        """
        import struct as _st
        rva = _st.unpack_from("<I", method_def_row, 0)[0]
        return rva

    def get_method_body_bytes(self, method_def_row: bytes) -> bytes:
        """
        Return the raw CIL instruction bytes for a MethodDef row.

        The body at ``RVA`` starts with a CORINFO_CODE_INFO header:

        Tiny format (first byte & 0x03 == 0x02)::
            u8  (size << 2) | 0x02
            u8  maxStack
            ... code[size]

        Fat format (first byte & 0x03 == 0x03)::
            u16 flags (low 2 bits = 0x03)
            u16 maxStack
            u32 codeSize
            u32 localVarSigTok
            ... code[codeSize]
        """
        import struct as _st
        rva = self.method_body_rva(method_def_row)
        if rva in (0, 1):        # 0 = reserved, 1 = no body (native/abstract)
            return b""
        off = self.to_offset(rva)
        if off < 0 or off + 1 >= len(self.raw):
            return b""
        b0 = self.raw[off]
        flags = b0 & 0x03
        if flags == 0x02:                       # tiny
            code_size = b0 >> 2
            body_off = off + 2
        elif flags == 0x03:                     # fat
            code_size = _st.unpack_from("<I", self.raw, off + 4)[0]
            body_off = off + 12
        else:
            return b""
        return self.raw[body_off: body_off + code_size]

    # ---------------------------------------------------------------- #
    def _parse_tables(self, md: bytes, streams: dict) -> None:
        """
        Parse the metadata tables stream (#~ / #-), ECMA-335 §II.24.2.6.

        Header::
            DWORD Reserved;        // 4
            BYTE  MajorVersion;    // 1
            BYTE  MinorVersion;    // 1
            BYTE  HeapSizes;       // 1
            BYTE  Reserved2;       // 1
            DWORD Valid;           // 8 (bitmask of present tables)
            DWORD Sorted;          // 8
            DWORD Rows[popcount(Valid)];   // per present table
            ... row data ...
        """
        key = "#~" if "#~" in streams else ("#-" if "#-" in streams else None)
        if key is None:
            return
        t_off, t_size = streams[key]
        t = md[t_off:t_off + t_size]
        if len(t) < 24:
            return
        p = 0
        p += 4  # Reserved
        p += 1  # MajorVersion
        p += 1  # MinorVersion
        self.heap_sizes = t[p]; p += 1
        p += 1  # Reserved2
        valid = struct.unpack_from("<Q", t, p)[0]; p += 8
        p += 8  # Sorted

        counts: Dict[int, int] = {}
        for idx in range(64):
            if valid & (1 << idx):
                c = struct.unpack_from("<I", t, p)[0]; p += 4
                counts[idx] = c

        row_sizes = self._row_sizes(counts)
        for idx in range(64):
            if valid & (1 << idx):
                name = _TABLE_NAMES.get(idx, f"T{idx:02d}")
                n = counts[idx]
                rs = row_sizes.get(idx, 0)
                rows = []
                if rs and n:
                    for _ in range(n):
                        rows.append(t[p:p + rs])
                        p += rs
                self.tables[name] = rows
        self.row_counts = counts

    # ---------------------------------------------------------------- #
    def _idx_size(self, table: int, counts) -> int:
        return 4 if counts.get(table, 0) > 0xFFFF else 2

    def _coded_size(self, tables, tag_bits: int, counts) -> int:
        max_rows = max((counts.get(t, 0) for t in tables), default=0)
        limit = 1 << (16 - tag_bits)
        return 4 if max_rows >= limit else 2

    def _heap_size(self, bit: int) -> int:
        return 4 if (getattr(self, "heap_sizes", 0) & bit) else 2

    def _row_sizes(self, counts: Dict[int, int]) -> Dict[int, int]:
        """Compute the byte width of one row in each metadata table."""
        strW  = self._heap_size(0x01)
        guidW = self._heap_size(0x02)
        blobW = self._heap_size(0x04)

        def i(table):
            return self._idx_size(table, counts)

        def c(tables, bits):
            return self._coded_size(tables, bits, counts)

        TypeDefOrRef   = c([0x02, 0x01, 0x1B], 2)
        HasConstant    = c([0x04, 0x08, 0x17], 2)
        HasCustomAttr  = c([0x06, 0x04, 0x01, 0x02, 0x08, 0x09, 0x0A,
                            0x0B, 0x20, 0x23, 0x26, 0x27, 0x28, 0x2A], 5)
        HasFieldMar    = c([0x04, 0x08], 1)
        HasDeclSec     = c([0x02, 0x06, 0x20], 2)
        MemberRefParent= c([0x02, 0x01, 0x1A, 0x06, 0x1B], 3)
        HasSemantics   = c([0x14, 0x17], 1)
        MethodDefOrRef = c([0x06, 0x0A], 1)
        MemberForwarded= c([0x04, 0x06], 1)
        Implementation = c([0x26, 0x23, 0x27], 2)
        CustomAttrType = c([0x06, 0x0A], 3)
        ResolutionScope= c([0x00, 0x1A, 0x23, 0x01], 2)
        TypeOrMethodDef= c([0x02, 0x06], 1)

        schemas: Dict[int, list] = {
            0x00: [2, strW, guidW, guidW, guidW],
            0x01: [ResolutionScope, strW, strW],
            0x02: [4, strW, strW, TypeDefOrRef, i(0x04), i(0x06)],
            0x03: [i(0x04)],
            0x04: [2, strW, blobW],
            0x05: [i(0x06)],
            0x06: [4, 2, 2, strW, blobW, i(0x08)],
            0x07: [i(0x08)],
            0x08: [2, 2, strW],
            0x09: [i(0x02), TypeDefOrRef],
            0x0A: [MemberRefParent, strW, blobW],
            0x0B: [2, HasConstant, blobW],
            0x0C: [HasCustomAttr, CustomAttrType, blobW],
            0x0D: [i(0x04), blobW],
            0x0E: [2, HasDeclSec, blobW],
            0x0F: [2, 4, i(0x02)],
            0x10: [4, i(0x04)],
            0x11: [blobW],
            0x12: [i(0x02), i(0x14)],
            0x13: [i(0x14)],
            0x14: [2, strW, TypeDefOrRef],
            0x15: [i(0x02), i(0x17)],
            0x16: [i(0x17)],
            0x17: [2, strW, blobW],
            0x18: [2, i(0x06), HasSemantics],
            0x19: [i(0x02), MethodDefOrRef, MethodDefOrRef],
            0x1A: [strW],
            0x1B: [blobW],
            0x1C: [2, MemberForwarded, strW, i(0x1A)],
            0x1D: [4, i(0x04)],
            0x1E: [4, 4],
            0x1F: [4],
            0x20: [4, 2, 2, 2, 2, 4, blobW, strW, strW],
            0x21: [4],
            0x22: [4, 4, 4],
            0x23: [2, 2, 2, 2, 4, blobW, strW, strW, blobW],
            0x24: [4, i(0x23)],
            0x25: [4, 4, i(0x23)],
            0x26: [4, strW, blobW],
            0x27: [4, 4, strW, strW, Implementation],
            0x28: [4, 4, strW, Implementation],
            0x29: [i(0x02), i(0x02)],
            0x2A: [2, 2, TypeOrMethodDef, strW],
            0x2B: [MethodDefOrRef, blobW],
            0x2C: [i(0x2A), TypeDefOrRef],
        }
        return {k: sum(v) for k, v in schemas.items()}


# Metadata table index -> name (ECMA-335 Part II §25.1)
_TABLE_NAMES = {
    0x00: "Module",
    0x01: "TypeRef",
    0x02: "TypeDef",
    0x03: "FieldPtr",
    0x04: "Field",
    0x05: "MethodPtr",
    0x06: "MethodDef",
    0x07: "ParamPtr",
    0x08: "Param",
    0x09: "InterfaceImpl",
    0x0A: "MemberRef",
    0x0B: "Constant",
    0x0C: "CustomAttribute",
    0x0D: "FieldMarshal",
    0x0E: "DeclSecurity",
    0x0F: "ClassLayout",
    0x10: "FieldLayout",
    0x11: "StandAloneSig",
    0x12: "EventMap",
    0x13: "EventPtr",
    0x14: "Event",
    0x15: "PropertyMap",
    0x16: "PropertyPtr",
    0x17: "Property",
    0x18: "MethodSemantics",
    0x19: "MethodImpl",
    0x1A: "ModuleRef",
    0x1B: "TypeSpec",
    0x1C: "ImplMap",
    0x1D: "FieldRVA",
    0x1E: "EncLog",
    0x1F: "EncMap",
    0x20: "Assembly",
    0x21: "AssemblyProcessor",
    0x22: "AssemblyOS",
    0x23: "AssemblyRef",
    0x24: "AssemblyRefProcessor",
    0x25: "AssemblyRefOS",
    0x26: "File",
    0x27: "ExportedType",
    0x28: "ManifestResource",
    0x29: "NestedClass",
    0x2A: "GenericParam",
    0x2B: "MethodSpec",
    0x2C: "GenericParamConstraint",
}
