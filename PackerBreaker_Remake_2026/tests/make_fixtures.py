"""Generate test fixtures for the pegasus engine.

Produces, from a small source PE:

* ``source.exe``       — the pristine copy (used as ground truth).
* ``identity.exe``     — an exact copy (EP is already the OEP).
* ``delta_packed.exe`` — a real minimal packed image: the original ``.text``
  raw bytes are XOR-encoded and a new ``.stub`` section (the entry point)
  decodes ``.text`` in memory and jumps to the original OEP.

The engine must recover the original ``.text`` byte-for-byte from the packed
image, which is a strong, deterministic correctness check that needs no GUI.
"""

from __future__ import annotations

import os
import shutil
import struct

import pefile

HERE = os.path.dirname(os.path.abspath(__file__))
FIX = os.path.join(HERE, "fixtures")

# A tiny, deterministic source with a single obvious code section.
SOURCE_CANDIDATES = [
    r"C:\Windows\System32\hostname.exe",
    r"C:\Windows\System32\whoami.exe",
    r"C:\Windows\System32\where.exe",
]

XOR_KEY = 0xAA
STUB_NAME = b".stub\x00\x00\x00"


def _find_source() -> str:
    for cand in SOURCE_CANDIDATES:
        if os.path.exists(cand):
            return cand
    raise RuntimeError("no suitable source PE found")


def _align(v: int, a: int) -> int:
    return (v + a - 1) & ~(a - 1)


def build_stub(image_base: int, text_va: int, text_size: int, oep_va: int) -> bytes:
    """Hand-assembled x64 stub: decode .text, then jmp to OEP."""
    code = bytearray()
    code += b"\x48\xB8" + struct.pack("<Q", text_va)      # mov rax, text_va
    code += b"\x48\x89\xC7"                                 # mov rdi, rax
    code += b"\x48\xB9" + struct.pack("<Q", text_size)     # mov rcx, text_size
    decode_off = len(code)                                  # <- loop target
    code += b"\x80\x37" + bytes([XOR_KEY])                 # xor byte [rdi], KEY
    code += b"\x48\xFF\xC7"                                 # inc rdi
    loop_off = len(code)
    disp = decode_off - (loop_off + 2)                      # E2 cb, cb rel8
    code += b"\xE2" + struct.pack("<b", disp)              # loop decode
    code += b"\x48\xB8" + struct.pack("<Q", oep_va)        # mov rax, oep_va
    code += b"\xFF\xE0"                                     # jmp rax
    return bytes(code)


def make_delta_packed(src: str, dst: str) -> None:
    with open(src, "rb") as fh:
        data = bytearray(fh.read())

    pe = pefile.PE(data=bytes(data))
    image_base = pe.OPTIONAL_HEADER.ImageBase
    fa = pe.OPTIONAL_HEADER.FileAlignment
    size_of_headers = pe.OPTIONAL_HEADER.SizeOfHeaders
    size_of_image = pe.OPTIONAL_HEADER.SizeOfImage
    e_lfanew = pe.DOS_HEADER.e_lfanew
    num = pe.FILE_HEADER.NumberOfSections
    opt_size = pe.FILE_HEADER.SizeOfOptionalHeader
    sect_off = e_lfanew + 4 + 20 + opt_size
    ep = pe.OPTIONAL_HEADER.AddressOfEntryPoint

    text = None
    for s in pe.sections:
        if s.Name.rstrip(b"\x00") == b".text":
            text = s
            break
    if text is None:
        raise RuntimeError("source has no .text")
    text_va = image_base + text.VirtualAddress
    text_raw_off = text.PointerToRawData
    text_raw_size = text.SizeOfRawData
    oep_va = image_base + ep
    pe.close()

    # 1) XOR-encode the original .text raw bytes in place.
    for i in range(text_raw_size):
        data[text_raw_off + i] ^= XOR_KEY

    # 2) Build the stub and append it as a new section.
    stub = build_stub(image_base, text_va, text_raw_size, oep_va)
    stub_raw_size = _align(len(stub), fa)
    new_raw_ptr = _align(len(data), fa)
    if len(data) < new_raw_ptr:
        data.extend(b"\x00" * (new_raw_ptr - len(data)))
    data.extend(stub)
    data.extend(b"\x00" * (stub_raw_size - len(stub)))

    new_va = _align(size_of_image, 0x1000)
    new_vsize = len(stub)

    # 3) Write the new section header into the (reserved) slot.
    hdr = bytearray()
    hdr += STUB_NAME
    hdr += struct.pack("<I", new_vsize)          # VirtualSize
    hdr += struct.pack("<I", new_va)             # VirtualAddress
    hdr += struct.pack("<I", stub_raw_size)      # SizeOfRawData
    hdr += struct.pack("<I", new_raw_ptr)        # PointerToRawData
    hdr += struct.pack("<I", 0)                  # PointerToRelocations
    hdr += struct.pack("<I", 0)                  # PointerToLinenumbers
    hdr += struct.pack("<H", 0)                  # NumberOfRelocations
    hdr += struct.pack("<H", 0)                  # NumberOfLinenumbers
    hdr += struct.pack("<I", 0x60000020)         # code | exec | read
    assert len(hdr) == 40
    data[sect_off + num * 40: sect_off + num * 40 + 40] = hdr

    # 4) Patch NumberOfSections, AddressOfEntryPoint, SizeOfImage.
    struct.pack_into("<H", data, e_lfanew + 4 + 2, num + 1)      # NumberOfSections
    struct.pack_into("<I", data, e_lfanew + 4 + 20 + 16, new_va)  # AddressOfEntryPoint
    struct.pack_into("<I", data, e_lfanew + 4 + 20 + 56, new_va + _align(new_vsize, 0x1000))  # SizeOfImage

    with open(dst, "wb") as fh:
        fh.write(data)


def main() -> None:
    os.makedirs(FIX, exist_ok=True)
    src = _find_source()
    source = os.path.join(FIX, "source.exe")
    identity = os.path.join(FIX, "identity.exe")
    packed = os.path.join(FIX, "delta_packed.exe")
    shutil.copyfile(src, source)
    shutil.copyfile(src, identity)
    make_delta_packed(source, packed)
    print("source  :", source, os.path.getsize(source))
    print("identity:", identity, os.path.getsize(identity))
    print("packed  :", packed, os.path.getsize(packed))
    # Sanity: the packed file must still parse and its EP must be in .stub.
    pe = pefile.PE(packed)
    ep = pe.OPTIONAL_HEADER.AddressOfEntryPoint
    epsec = "?"
    for s in pe.sections:
        if s.VirtualAddress <= ep < s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData):
            epsec = s.Name.rstrip(b"\x00").decode("latin-1")
            break
    print("packed EP section:", epsec, "nsec:", pe.FILE_HEADER.NumberOfSections)
    pe.close()


if __name__ == "__main__":
    main()