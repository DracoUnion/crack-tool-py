"""pegasus-style unpacking engine built on Unicorn.

The engine maps a target PE into a Unicorn x86/x64 instance, sets up a
minimal TEB/PEB and stack, hooks the import address table with tiny
emulated API stubs, then runs the entry point until control first leaves the
packer section and lands in the original code section. That landing address
is the recovered OEP. The emulator memory image is then dumped and written
back out as a rebuilt ``.unpacked.exe``.

This is a faithful port of the *technique* used by the pegasus engine that
PB2 wraps (Unicorn + pe-parse style emulation + section-transition OEP
detection). It is not a VM devirtualiser: VM-based protectors (Themida VM,
VMProtect) will usually exhaust the instruction budget without a clean OEP,
exactly as the original tool reports "packing layer survived".
"""

from __future__ import annotations

import struct
import time
from dataclasses import dataclass, field

import pefile
from unicorn import (
    Uc,
    UC_ARCH_X86,
    UC_MODE_64,
    UC_HOOK_CODE,
    UC_PROT_ALL,
    UC_PROT_READ,
    UC_PROT_WRITE,
    UC_PROT_EXEC,
    UcError,
)
from unicorn import x86_const as uc

from .pe import PE, Section

# Reserved emulator regions.
STACK_BASE = 0x00010000000
STACK_SIZE = 0x00100000
TEB_BASE = 0x0007FFF000000
PEB_BASE = 0x0007FFF001000
API_BASE = 0x0006000000000
API_SLOT = 0x10
SCRATCH_BASE = 0x0005000000000
SCRATCH_SIZE = 0x00100000


@dataclass
class PegasusOptions:
    timeout: float = 10.0
    max_instructions: int = 50_000_000
    verbose: bool = False
    log: list[str] = field(default_factory=list)


@dataclass
class PegasusResult:
    oep_found: bool
    oep_rva: int | None
    image_base: int
    size_of_image: int
    entry_rva: int
    entry_section: str | None
    oep_section: str | None
    instructions: int
    elapsed: float
    reason: str
    section_images: list[bytes] = field(default_factory=list)
    log: list[str] = field(default_factory=list)

    def note(self, msg: str) -> None:
        self.log.append(msg)


class _Api:
    """A tiny emulated API: fake address + a handler(reason) -> int."""

    __slots__ = ("name", "addr", "handler")

    def __init__(self, name: str, addr: int, handler):
        self.name = name
        self.addr = addr
        self.handler = handler


class Pegasus:
    def __init__(self, pe: PE, options: PegasusOptions | None = None):
        self.pe = pe
        self.opt = options or PegasusOptions()
        self.uc: Uc | None = None
        self._apis: dict[int, _Api] = {}
        self._api_by_name: dict[str, _Api] = {}
        self._next_api_addr = API_BASE
        self._module_base = pe.image_base
        self._scratch_ptr = SCRATCH_BASE
        self._last_error = 0
        self._exit = False
        self._oep: int | None = None
        self._insn_count = 0
        self._stop_reason: str | None = None

    # -- public API ----------------------------------------------------------
    def run(self) -> PegasusResult:
        pe = self.pe
        start = time.time()
        res = PegasusResult(
            oep_found=False,
            oep_rva=None,
            image_base=self._module_base,
            size_of_image=pe.size_of_image,
            entry_rva=pe.entry_rva,
            entry_section=pe.entry_section.name if pe.entry_section else None,
            oep_section=None,
            instructions=0,
            elapsed=0.0,
            reason="no oep",
        )
        try:
            self._map_pe()
            self._setup_stack()
            self._setup_teb_peb()
            self._setup_imports()
            oep = self._emulate(res)
            if oep is not None:
                res.oep_found = True
                res.oep_rva = oep
                sec = self._section_of(oep)
                res.oep_section = sec.name if sec else None
                res.reason = "oep_found"
            else:
                res.reason = self._stop_reason or "no oep"
            res.section_images = self._dump_sections()
        except UcError as exc:
            res.reason = f"emulation error: {exc}"
            res.note(res.reason)
            try:
                res.section_images = self._dump_sections()
            except Exception:
                pass
        except Exception as exc:  # pragma: no cover - defensive
            res.reason = f"error: {exc}"
            res.note(res.reason)
        finally:
            res.instructions = getattr(self, "_insn_count", 0)
            res.elapsed = time.time() - start
            res.log = self.opt.log
            self._teardown()
        return res

    # -- mapping -------------------------------------------------------------
    def _map_pe(self) -> None:
        pe = self.pe
        self.uc = Uc(UC_ARCH_X86, UC_MODE_64)
        base = self._module_base
        # Headers.
        hdr = pe.size_of_headers
        self._map_region(base, hdr, UC_PROT_READ)
        self.uc.mem_write(base, pe.data[:hdr])
        # Sections. Executable sections are mapped RWX so that self-modifying
        # unpacking stubs (which decode/rebuild code in place) can write to
        # them; non-exec sections keep their declared permissions.
        for sec in pe.sections:
            size = max(sec.virtual_size, sec.raw_size)
            if size == 0:
                continue
            if sec.executable:
                prot = UC_PROT_ALL
            else:
                prot = UC_PROT_READ
                if sec.writable:
                    prot |= UC_PROT_WRITE
            self._map_region(base + sec.virtual_address, size, prot)
            raw = pe.section_data(sec)
            if raw:
                self.uc.mem_write(base + sec.virtual_address, raw)

    def _map_region(self, addr: int, size: int, prot: int) -> None:
        page = 0x1000
        aligned = (addr + page - 1) & ~(page - 1)
        end = (addr + size + page - 1) & ~(page - 1)
        self.uc.mem_map(aligned, end - aligned, prot)

    def _setup_stack(self) -> None:
        self._map_region(STACK_BASE, STACK_SIZE, UC_PROT_ALL)
        sp = STACK_BASE + STACK_SIZE - 0x1000
        # A zero return address so a `ret` cleanly ends emulation.
        self.uc.mem_write(sp, struct.pack("<Q", 0))
        self.uc.reg_write(uc.UC_X86_REG_RSP, sp)

    def _setup_teb_peb(self) -> None:
        self._map_region(TEB_BASE, 0x10000, UC_PROT_ALL)
        # GS:[0x30] is the TEB self-pointer; TEB+0x60 holds the PEB.
        self.uc.mem_write(TEB_BASE + 0x30, struct.pack("<Q", TEB_BASE))
        self.uc.mem_write(TEB_BASE + 0x60, struct.pack("<Q", PEB_BASE))
        # Minimal PEB: BeingDebugged = 0, NtGlobalFlag = 0.
        self.uc.mem_write(PEB_BASE + 0x02, b"\x00")
        self.uc.mem_write(PEB_BASE + 0xBC, struct.pack("<I", 0))
        try:
            self.uc.reg_write(uc.UC_X86_REG_GS_BASE, TEB_BASE)
        except Exception:
            pass

    # -- import / API emulation ---------------------------------------------
    def _new_api(self, name: str, handler) -> _Api:
        api = _Api(name, self._next_api_addr, handler)
        self._next_api_addr += API_SLOT
        self._apis[api.addr] = api
        self._api_by_name.setdefault(name, api)
        return api

    def _setup_imports(self) -> None:
        # Register the common API set up-front so calls resolve regardless of
        # whether the packer uses the original IAT or GetProcAddress.
        self._register_common_apis()
        pe = self.pe._pe
        if not hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
            return
        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            for imp in entry.imports:
                if imp.name is None:
                    continue
                name = imp.name.decode("latin-1")
                api = self._api_by_name.get(name) or self._api_by_name.get(
                    name.split("A")[0] + "A"
                )
                if api is None:
                    api = self._new_api(name, self._default_api)
                # Point the IAT slot at our fake address.
                if imp.address:
                    try:
                        self.uc.mem_write(imp.address, struct.pack("<Q", api.addr))
                    except UcError:
                        pass

    def _register_common_apis(self) -> None:
        mk = self._new_api
        mk("GetModuleHandleA", lambda s: s.reg(uc.UC_X86_REG_RCX) and s.module())
        mk("GetModuleHandleW", lambda s: s.module())
        mk("GetModuleHandleExA", lambda s: (s.ret(1), s.module())[1])
        mk("GetModuleHandleExW", lambda s: (s.ret(1), s.module())[1])
        mk("LoadLibraryA", lambda s: s.module())
        mk("LoadLibraryW", lambda s: s.module())
        mk("LoadLibraryExA", lambda s: s.module())
        mk("LoadLibraryExW", lambda s: s.module())
        mk("GetProcAddress", lambda s: s.getproc())
        mk("VirtualAlloc", lambda s: s.alloc())
        mk("VirtualAllocEx", lambda s: s.alloc())
        mk("VirtualProtect", lambda s: s.ret(1))
        mk("VirtualQuery", lambda s: s.ret(0))
        mk("HeapAlloc", lambda s: s.alloc())
        mk("HeapCreate", lambda s: s.scratch())
        mk("HeapFree", lambda s: s.ret(1))
        mk("HeapReAlloc", lambda s: s.alloc())
        mk("GlobalAlloc", lambda s: s.alloc())
        mk("GlobalFree", lambda s: s.ret(0))
        mk("LocalAlloc", lambda s: s.alloc())
        mk("LocalFree", lambda s: s.ret(0))
        mk("RtlAllocateHeap", lambda s: s.alloc())
        mk("RtlReAllocateHeap", lambda s: s.alloc())
        mk("RtlFreeHeap", lambda s: s.ret(1))
        mk("GetCurrentProcess", lambda s: s.ret(0xFFFFFFFFFFFFFFFF))
        mk("GetCurrentProcessId", lambda s: s.ret(1234))
        mk("GetCurrentThread", lambda s: s.ret(0xFFFFFFFFFFFFFFFE))
        mk("GetCurrentThreadId", lambda s: s.ret(4321))
        mk("GetLastError", lambda s: s.ret(s._last_error))
        mk("SetLastError", lambda s: (s.seterr(), s.ret(0))[1])
        mk("GetTickCount", lambda s: s.ret(int(time.time() * 1000) & 0xFFFFFFFF))
        mk("GetTickCount64", lambda s: s.ret(int(time.time() * 1000)))
        mk("QueryPerformanceCounter", lambda s: (s.write(uc.UC_X86_REG_RCX, 1), s.ret(1))[1])
        mk("QueryPerformanceFrequency", lambda s: (s.write(uc.UC_X86_REG_RCX, 1000000), s.ret(1))[1])
        mk("GetSystemInfo", lambda s: s.ret(0))
        mk("GetVersion", lambda s: s.ret(0x0A000000))
        mk("GetVersionExA", lambda s: s.ret(1))
        mk("GetVersionExW", lambda s: s.ret(1))
        mk("IsDebuggerPresent", lambda s: s.ret(0))
        mk("CheckRemoteDebuggerPresent", lambda s: (s.write(uc.UC_X86_REG_RDX, 0), s.ret(1))[1])
        mk("OutputDebugStringA", lambda s: s.ret(0))
        mk("OutputDebugStringW", lambda s: s.ret(0))
        mk("GetModuleFileNameA", lambda s: s.modname_a())
        mk("GetModuleFileNameW", lambda s: s.modname_w())
        mk("GetCommandLineA", lambda s: s.cmdline_a())
        mk("GetCommandLineW", lambda s: s.cmdline_w())
        mk("GetEnvironmentVariableA", lambda s: s.ret(0))
        mk("GetEnvironmentVariableW", lambda s: s.ret(0))
        mk("GetACP", lambda s: s.ret(0))
        mk("GetOEMCP", lambda s: s.ret(0))
        mk("GetCPInfo", lambda s: s.ret(1))
        mk("MultiByteToWideChar", lambda s: s.ret(0))
        mk("WideCharToMultiByte", lambda s: s.ret(0))
        mk("lstrlenA", lambda s: s.ret(0))
        mk("lstrlenW", lambda s: s.ret(0))
        mk("Sleep", lambda s: s.ret(0))
        mk("ExitProcess", lambda s: s.exit())
        mk("TerminateProcess", lambda s: s.exit())
        mk("RaiseException", lambda s: s.exit())
        mk("RtlUnwind", lambda s: s.exit())
        mk("GetStartupInfoA", lambda s: s.ret(0))
        mk("GetStartupInfoW", lambda s: s.ret(0))
        mk("SetHandleCount", lambda s: s.ret(0))
        mk("GetStdHandle", lambda s: s.ret(0))
        mk("SetStdHandle", lambda s: s.ret(0))
        mk("GetFileType", lambda s: s.ret(0))
        mk("GetConsoleMode", lambda s: s.ret(1))
        mk("SetConsoleMode", lambda s: s.ret(1))
        mk("WriteFile", lambda s: s.ret(1))
        mk("ReadFile", lambda s: s.ret(1))
        mk("CloseHandle", lambda s: s.ret(1))
        mk("CreateFileA", lambda s: s.ret(0xFFFFFFFFFFFFFFFF))
        mk("CreateFileW", lambda s: s.ret(0xFFFFFFFFFFFFFFFF))
        mk("CreateMutexA", lambda s: s.ret(1))
        mk("CreateMutexW", lambda s: s.ret(1))
        mk("CreateEventA", lambda s: s.ret(1))
        mk("CreateEventW", lambda s: s.ret(1))
        mk("WaitForSingleObject", lambda s: s.ret(0))
        mk("GetSystemTime", lambda s: s.ret(0))
        mk("GetLocalTime", lambda s: s.ret(0))
        mk("GetSystemTimeAsFileTime", lambda s: s.ret(0))
        mk("QueryPerformanceCounter", lambda s: (s.write(uc.UC_X86_REG_RCX, 1), s.ret(1))[1])
        mk("EncodePointer", lambda s: s.ret(s.reg(uc.UC_X86_REG_RCX)))
        mk("DecodePointer", lambda s: s.ret(s.reg(uc.UC_X86_REG_RCX)))
        mk("EncodeSystemPointer", lambda s: s.ret(s.reg(uc.UC_X86_REG_RCX)))
        mk("DecodeSystemPointer", lambda s: s.ret(s.reg(uc.UC_X86_REG_RCX)))

    def _default_api(self, s: "_State") -> int:
        return s.ret(0)

    # -- emulation -----------------------------------------------------------
    def _emulate(self, res: PegasusResult) -> int | None:
        self._insn_count = 0
        self._stop_reason = None
        entry = self._module_base + self.pe.entry_rva
        entry_sec = self.pe.entry_section
        oep_sec = self._oep_section(entry_sec)
        self._oep_sec_index = oep_sec
        self.uc.hook_add(UC_HOOK_CODE, self._on_code)

        # Emulate in slices so we can honour the wall-clock timeout.
        deadline = time.time() + self.opt.timeout
        current = entry
        while True:
            if self._exit or self._stop_reason is not None:
                break
            if self._insn_count >= self.opt.max_instructions:
                self._stop_reason = "instruction budget exhausted"
                break
            if time.time() > deadline:
                self._stop_reason = "timeout"
                break
            try:
                self.uc.emu_start(current, 0, count=0x20000)
            except UcError as exc:
                self._stop_reason = f"emulation stopped: {exc}"
                break
            current = self.uc.reg_read(uc.UC_X86_REG_RIP)
            if current == 0:
                self._stop_reason = "returned to caller"
                break
            if self._oep is not None:
                return self._oep
        return self._oep

    def _oep_section(self, entry_sec: Section | None) -> int:
        """Return the index of the section we expect the OEP to live in."""
        secs = self.pe.sections
        exec_secs = [i for i, s in enumerate(secs) if s.executable]
        if entry_sec is not None:
            others = [i for i in exec_secs if i != secs.index(entry_sec)]
        else:
            others = exec_secs
        if others:
            # Prefer the lowest-address executable section that is not the
            # packer entry (almost always the original .text).
            return min(others, key=lambda i: secs[i].virtual_address)
        # Single executable section: treat the entry section itself as OEP.
        return secs.index(entry_sec) if entry_sec is not None else 0

    def _on_code(self, uc_: Uc, address: int, size: int, user) -> None:
        self._insn_count += 1
        api = self._apis.get(address)
        if api is not None:
            st = _State(self)
            try:
                ret = api.handler(st)
            except Exception:
                ret = 0
            if self._exit:
                return
            # Simulate `ret`: pop return address, set RAX.
            try:
                rsp = uc_.reg_read(uc.UC_X86_REG_RSP)
                ret_addr = struct.unpack("<Q", uc_.mem_read(rsp, 8))[0]
                uc_.reg_write(uc.UC_X86_REG_RSP, rsp + 8)
                uc_.reg_write(uc.UC_X86_REG_RAX, ret & 0xFFFFFFFFFFFFFFFF)
                uc_.reg_write(uc.UC_X86_REG_RIP, ret_addr)
            except UcError:
                self._exit = True
            return
        # OEP detection: first execution inside the expected OEP section.
        if self._oep is None and self._oep_sec_index is not None:
            sec = self.pe.sections[self._oep_sec_index]
            if sec.contains(address - self._module_base):
                entry_idx = (self.pe.sections.index(self.pe.entry_section)
                             if self.pe.entry_section is not None else -1)
                if entry_idx != self._oep_sec_index:
                    # Real packer: OEP is where execution first lands in the
                    # original code section after leaving the packer stub.
                    self._oep = address - self._module_base
                else:
                    # Entry section already is the OEP section (unpacked or a
                    # single-section image): the entry point is the OEP.
                    self._oep = self.pe.entry_rva

    # -- dump / teardown -----------------------------------------------------
    def _section_of(self, rva: int) -> Section | None:
        for sec in self.pe.sections:
            if sec.contains(rva):
                return sec
        return None

    def _dump_sections(self) -> list[bytes]:
        out: list[bytes] = []
        base = self._module_base
        uc_ = self.uc
        if uc_ is None:
            return [b""] * len(self.pe.sections)
        for sec in self.pe.sections:
            size = sec.virtual_size
            if size == 0:
                out.append(b"")
                continue
            try:
                data = bytes(uc_.mem_read(base + sec.virtual_address, size))
            except UcError:
                data = b"\x00" * size
            out.append(data)
        return out

    def _teardown(self) -> None:
        # Unicorn has no explicit close; dropping the reference frees it.
        self.uc = None


class _State:
    """Helper passed to API handlers (the `s` in lambdas)."""

    def __init__(self, eng: Pegasus):
        self.e = eng
        self.uc = eng.uc

    def reg(self, r) -> int:
        return self.uc.reg_read(r)

    def write(self, r, v) -> None:
        self.uc.reg_write(r, v & 0xFFFFFFFFFFFFFFFF)

    def ret(self, v: int) -> int:
        return v & 0xFFFFFFFFFFFFFFFF

    def module(self) -> int:
        return self.e._module_base

    def seterr(self) -> None:
        self.e._last_error = 0

    def exit(self) -> int:
        self.e._exit = True
        return 0

    def alloc(self) -> int:
        ptr = self.e._scratch_ptr
        self.e._scratch_ptr += 0x10000
        if self.e._scratch_ptr > SCRATCH_BASE + SCRATCH_SIZE:
            self.e._scratch_ptr = SCRATCH_BASE
        return ptr

    def scratch(self) -> int:
        return SCRATCH_BASE

    def getproc(self) -> int:
        # RCX = module handle, RDX = procedure name (ASCII).
        try:
            name_ptr = self.uc.reg_read(uc.UC_X86_REG_RDX)
            raw = self.uc.mem_read(name_ptr, 64)
            name = raw.split(b"\x00")[0].decode("latin-1", "ignore")
        except Exception:
            name = ""
        api = self.e._api_by_name.get(name)
        if api is None:
            api = self.e._new_api(name or "?", self.e._default_api)
        return api.addr

    def modname_a(self) -> int:
        try:
            ptr = self.uc.reg_read(uc.UC_X86_REG_RCX)
            self.uc.mem_write(ptr, b"PB2\x00")
        except Exception:
            pass
        return 4

    def modname_w(self) -> int:
        try:
            ptr = self.uc.reg_read(uc.UC_X86_REG_RCX)
            self.uc.mem_write(ptr, "PB2".encode("utf-16-le") + b"\x00\x00")
        except Exception:
            pass
        return 4

    def cmdline_a(self) -> int:
        return SCRATCH_BASE + 0x80000

    def cmdline_w(self) -> int:
        return SCRATCH_BASE + 0x80000


# ---------------------------------------------------------------------------
# PE rebuild
# ---------------------------------------------------------------------------

def align(value: int, alignment: int) -> int:
    if alignment <= 1:
        return value
    return (value + alignment - 1) & ~(alignment - 1)


def rebuild_pe(original: bytes, section_images: list[bytes], oep_rva: int,
               out_path: str) -> None:
    """Write a rebuilt PE using *section_images* (unpacked memory) and *oep*."""
    pe = pefile.PE(data=original)
    fa = pe.OPTIONAL_HEADER.FileAlignment
    opt_off = pe.DOS_HEADER.e_lfanew + 4 + 20
    sect_off = opt_off + pe.FILE_HEADER.SizeOfOptionalHeader
    num = pe.FILE_HEADER.NumberOfSections
    size_of_headers = pe.OPTIONAL_HEADER.SizeOfHeaders

    headers = bytearray(original[:size_of_headers])
    # Patch AddressOfEntryPoint (optional header + 16).
    struct.pack_into("<I", headers, opt_off + 16, oep_rva)

    body = bytearray()
    raw_ptr = align(size_of_headers, fa)
    for i in range(num):
        sec = pe.sections[i]
        vsize = sec.Misc_VirtualSize
        img = section_images[i] if i < len(section_images) else b""
        img = img[:vsize] if vsize else img
        raw_size = align(len(img), fa)
        # Patch section header: SizeOfRawData (+16), PointerToRawData (+20).
        struct.pack_into("<I", headers, sect_off + i * 40 + 16, raw_size)
        struct.pack_into("<I", headers, sect_off + i * 40 + 20, raw_ptr)
        # Pad the body so the section starts at its absolute raw_ptr.
        cur_abs = size_of_headers + len(body)
        if cur_abs < raw_ptr:
            body.extend(b"\x00" * (raw_ptr - cur_abs))
        body.extend(img)
        body.extend(b"\x00" * (raw_size - len(img)))
        raw_ptr += raw_size

    pe.close()
    with open(out_path, "wb") as fh:
        fh.write(headers)
        fh.write(body)