"""Command line interface — the heart of the Python port.

Reproduces PB2's CLI behaviour and message text:

    pb2 <file> [--input <file>] [--output <dir>] [--log <file>] [--timeout <s>]

Flow: parse args -> load PE -> detect packer (PEiD) -> run the pegasus
engine -> print the verdict -> publish ``*_unpacked.exe`` when the packing
layer was actually removed, otherwise report why nothing was published.
"""

from __future__ import annotations

import os
import sys
import time

from . import __version__, __engine_version__
from .pe import load_pe
from .peid import load_db, detect_packer
from .pegasus import Pegasus, PegasusOptions, rebuild_pe
from .report import Report, verdict_line

_DB_PATH = os.path.join(os.path.dirname(__file__), "data", "userdb.txt")
_DB_CACHE = None


def _db():
    global _DB_CACHE
    if _DB_CACHE is None:
        _DB_CACHE = load_db(_DB_PATH)
    return _DB_CACHE


class UsageError(Exception):
    pass


def parse_args(argv: list[str]) -> dict:
    opts = {"input": None, "output": None, "log": None, "timeout": 10,
            "positional": []}
    i = 0
    while i < len(argv):
        arg = argv[i]
        if arg in ("--input", "--output", "--log", "--timeout"):
            if i + 1 >= len(argv):
                raise UsageError(f"{arg} needs a value")
            val = argv[i + 1]
            if arg == "--timeout":
                try:
                    opts["timeout"] = int(val)
                except ValueError:
                    raise UsageError(f"--timeout: '{val}' is not an integer")
            else:
                opts[arg[2:]] = val
            i += 2
            continue
        if arg in ("-h", "--help"):
            opts["help"] = True
            i += 1
            continue
        if arg in ("-V", "--version"):
            opts["version"] = True
            i += 1
            continue
        if arg.startswith("-") and arg != "-":
            raise UsageError(f"unknown flag '{arg}'")
        opts["positional"].append(arg)
        i += 1
    if len(opts["positional"]) > 1:
        raise UsageError(f"too many positional arguments: '{opts['positional'][1]}'")
    if opts["positional"] and opts["input"]:
        raise UsageError("target given both positionally and via --input")
    if opts["positional"]:
        opts["input"] = opts["positional"][0]
    return opts


def _print_log(log_lines, log_fh):
    for line in log_lines:
        if log_fh is not None:
            log_fh.write(line + "\n")


def _resolve_output(input_path: str, output_dir: str | None):
    base = os.path.basename(input_path)
    stem = os.path.splitext(base)[0]
    if output_dir:
        os.makedirs(output_dir, exist_ok=True)
        return os.path.join(output_dir, f"{stem}_unpacked.exe")
    directory_of_input = os.path.dirname(os.path.abspath(input_path))
    return os.path.join(directory_of_input, f"{stem}_unpacked.exe")


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)

    if "--version" in argv or "-V" in argv:
        print(f"PackerBreaker Remake {__version__} (pegasus {__engine_version__})")
        return 0
    if not argv or "--help" in argv or "-h" in argv:
        print(_help_text())
        return 0

    try:
        opts = parse_args(argv)
    except UsageError as exc:
        print(f"Usage error: {exc}", file=sys.stderr)
        print(_usage_text(), file=sys.stderr)
        return 2

    target = opts.get("input")
    if not target:
        print("Usage error: no target file: pass <file> or --input <file>",
              file=sys.stderr)
        print(_usage_text(), file=sys.stderr)
        return 2

    timeout = opts["timeout"]
    log_path = opts.get("log")
    log_fh = None
    if log_path:
        try:
            log_fh = open(log_path, "w", encoding="utf-8")
        except OSError:
            print(f"Cannot open log file: {log_path}", file=sys.stderr)
            return 1

    rep = Report(input_path=target, log_path=log_path, timeout=timeout)
    engine_log: list[str] = []

    def emit(line: str = "") -> None:
        print(line)
        if log_fh is not None:
            log_fh.write(line + "\n")

    try:
        emit(f"Loading {target} ...")
        try:
            pe = load_pe(target)
        except Exception:
            emit(f"Failed to load PE file: {target}!")
            return _finish(rep, log_fh, engine_log, 1)

        hits = detect_packer(_db(), pe)
        input_packer = hits[0] if hits else "unknown"
        rep.input_packer_name = input_packer
        rep.packer = input_packer
        if not hits:
            emit("Packer info is not found!")
        else:
            emit("Possible packers:")
            for name in hits:
                emit(f"  *: {name}")

        out_path = _resolve_output(target, opts.get("output"))
        rep.output_path = out_path

        emit(f"Unpack started: {target} (timeout {timeout} s)")
        engine = Pegasus(pe, PegasusOptions(timeout=timeout, log=engine_log))
        result = engine.run()
        rep.elapsed = result.elapsed
        rep.oep_found = result.oep_found
        rep.oep_rva = result.oep_rva
        rep.reason = result.reason

        published = False
        if result.oep_found and result.section_images:
            try:
                rebuild_pe(pe.data, result.section_images, result.oep_rva, out_path)
                rep.unpack_path = out_path
                published = True
                # Re-scan the rebuilt image for a residual packer.
                try:
                    out_pe = load_pe(out_path)
                    residual = detect_packer(_db(), out_pe)
                    rep.output_packer = residual[0] if residual else "unknown"
                    out_pe.close()
                except Exception:
                    rep.output_packer = "unknown"
                rep.residual_packer = rep.output_packer
                # The packing layer counts as removed when the *input* packer
                # no longer appears in the rebuilt image. (A residual hit on a
                # plain compiler signature such as "MSVC++ x.0" is not the
                # packer, so it must not keep `removed` False.)
                if input_packer == "unknown":
                    rep.removed = result.oep_found
                else:
                    rep.removed = (result.oep_found
                                   and rep.output_packer != input_packer)
            except Exception as exc:
                engine_log.append(f"publish failed: {exc}")
        pe.close()

        if not result.oep_found:
            rep.removed = False
            rep.residual_packer = input_packer

        emit(f"Verdict: {verdict_line(rep)}")

        if published and rep.removed:
            emit(f"Unpack finished in {rep.elapsed:.1f} s: {out_path}")
            return _finish(rep, log_fh, engine_log, 0)
        elif published and not rep.removed:
            emit(f"Unpack finished in {rep.elapsed:.1f} s: packing layer "
                 f"survived (verdict: not removed); nothing published.  "
                 f"Use pegasus-cli if the memory image itself is wanted.")
            return _finish(rep, log_fh, engine_log, 1)
        else:
            if result.oep_found:
                emit(f"Unpack finished in {rep.elapsed:.1f} s: no image "
                     f"produced (packer survived or no OEP); nothing published.")
            else:
                emit(f"Unpack FAILED after {rep.elapsed:.1f} s: "
                     f"{result.reason}")
            emit("Nothing was published (packing layer survived or no OEP).")
            return _finish(rep, log_fh, engine_log, 1)
    finally:
        if log_fh is not None:
            log_fh.close()


def _finish(rep: Report, log_fh, engine_log: list[str], code: int) -> int:
    if log_fh is not None:
        for line in engine_log:
            log_fh.write(line + "\n")
    return code


def _usage_text() -> str:
    return ("usage: pb2 <file> [--input <file>] [--output <dir>] "
            "[--log <file>] [--timeout <sec>")


def _help_text() -> str:
    return (
        f"PackerBreaker Remake {__version__}  (pegasus {__engine_version__})\n"
        "\n"
        "A packer detection / unpacking frontend built on the pegasus\n"
        "emulation engine (Unicorn, pe-parse, PEiD signatures).\n"
        "\n"
        "usage: pb2 <file> [--input <file>] [--output <dir>] "
        "[--log <file>] [--timeout <secs>]\n"
        "\n"
        "positional / --input : target PE file to analyse and unpack\n"
        "--output <dir>       : directory to publish <name>_unpacked.exe\n"
        "--log <file>         : write the engine/verdict log to <file>\n"
        "--timeout <secs>     : emulation timeout in seconds (default 10)\n"
        "\n"
        "exit codes: 0 ok, 1 unpack failed / nothing published, 2 usage error\n"
    )


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())