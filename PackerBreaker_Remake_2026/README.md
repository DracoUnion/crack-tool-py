# PackerBreaker Remake 2026 — Python CLI port

A pure-Python reimplementation of **PackerBreaker Remake 2.0.1**, a packer
detection / unpacking frontend built on the *pegasus* Unicorn-emulation
engine. The original `PB2.exe` is protected with **Themida/WinLicense**
(`.themida` + `.boot` sections, VM-based). This project documents how it was
unpacked and reimplements the tool's behaviour in Python.

Backends: [`pefile`](https://github.com/Ero Carrera/pefile) (PE parsing),
[`unicorn`](https://github.com/unicorn-engine/unicorn) (x86/x64 emulation),
`re` (PEiD signature matching over the authentic `userdb.txt`).

---

## 1. Unpacking PB2.exe (Themida) with x64dbg

`PB2.exe` is a PE32+ GUI app wrapped in Themida. The OEP lives in `.boot`,
the original code is virtualised/compressed into `.themida` (raw size 0,
virtual size ~7 MB). Defeating it in x64dbg:

1. **ScyllaHide** → set the profile to **`Themida x86/x64`** (adds the
   `NtCreateThreadEx`, `NtUserFindWindowEx`, `NtUserGetForegroundWindow`
   hooks Themida fingerprints) and turn **BreakOnTLS off**.
2. Load `PB2.exe`, let the system breakpoint pass, then run. Themida's VM
   throws a storm of first-chance exceptions (int3 padding in AMD
   `atidxx64.dll`, `inputhost.dll`, …). Instead of breaking on each, use the
   **`erun`** command ("run, pass exceptions to the debuggee") to sail
   through them.
3. After the DLL-init storm the debuggee reaches its **Dear ImGui message
   loop** — at that point the original program is fully unpacked in memory.
   Pause, dump the image, and the real strings are readable.

The recovered strings identify the program as a packer-detection/unpacking
tool (not a keygen): `"PackerBreaker Remake v2"`, `"A packer detection /
unpacking frontend built on the pegasus emulation engine"`, backends
`"Unicorn, pe-parse, re2 (PEiD signatures)"`, CLI flags
`--input/--output/--log/--timeout`, the JSON verdict
`reason=… removed=… packer=… oep_found=…`, and the publish rule
`"Nothing was published (packing layer survived or no OEP)."`.

## 2. What the tool does

```
pb2 <file> [--input <file>] [--output <dir>] [--log <file>] [--timeout <sec>]
```

1. **Load** the target PE.
2. **Detect** the packer with **PEiD signatures** (`ep_only` at the entry
   point, `section_start_only` at each section start, else first whole-file
   match).
3. **Unpack** with the pegasus engine: map the image into Unicorn, set up a
   minimal TEB/PEB + stack, hook the IAT with emulated API stubs, run from
   the entry point until execution first lands in the original code section
   → that address is the **OEP**.
4. **Rebuild** a `<name>_unpacked.exe` from the emulator memory image and
   re-scan it for a residual packer.
5. **Verdict** — publish only when the packing layer was actually removed.

## 3. This port

```
pb2/
  pe.py        PE parsing (pefile wrapper)
  peid.py      PEiD userdb.txt signature matching
  pegasus.py   Unicorn unpacking engine + PE rebuild
  report.py    verdict / JSON report
  cli.py       argument parsing + flow + message text
  data/        authentic PEiD userdb.txt (6427 signatures)
tests/
  make_fixtures.py   builds identity.exe + a real delta_packed.exe
  test_pb2.py        unit + engine + CLI tests
```

### Engine fidelity

The Unicorn engine is a faithful port of the pegasus *technique*. It
recovers the OEP and rebuilds the image for ordinary packers (UPX-style,
ASPack-style, and the hand-built delta fixture). **VM-based protectors**
(Themida VM, VMProtect) exhaust the instruction/timeout budget without a
clean OEP and are reported as `oep_found=False` / "packing layer survived" —
the same outcome the original tool produces.

## 4. Usage

```bash
pip install -r requirements.txt        # pefile, unicorn
python -m pb2 <target.exe> --output out --timeout 10
# or, after `pip install -e .`:
pb2 <target.exe>
```

Exit codes: `0` published, `1` failed / nothing published, `2` usage error.

## 5. Tests

```bash
python -m pytest -q
```

The engine is tested for real against generated fixtures: a pristine
`identity.exe` (OEP = entry point) and a `delta_packed.exe` whose `.text` is
XOR-encoded behind a decode-and-jump stub — the engine must recover the
original `.text` byte-for-byte and the correct OEP.

## Credits / legal

For reverse-engineering education. PEiD `userdb.txt` signature database is
bundled for detection compatibility. "pegasus" refers to the Unicorn-based PE
unpacker technique popularised by the unipacker project.