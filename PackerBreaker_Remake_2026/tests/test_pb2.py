"""Unit + integration tests for the PackerBreaker Remake Python port.

The unpacking engine is exercised for real against the generated fixtures in
``tests/fixtures`` (a pristine ``identity`` copy and a hand-built
``delta_packed`` image). Fixtures are (re)generated on the fly by
:mod:`tests.make_fixtures`.
"""

from __future__ import annotations

import os

import pefile
import pytest

from pb2.pe import load_pe
from pb2.peid import load_db, detect_packer
from pb2.pegasus import Pegasus, PegasusOptions, rebuild_pe
from pb2.report import Report, verdict_line
from pb2 import cli

HERE = os.path.dirname(os.path.abspath(__file__))
FIX = os.path.join(HERE, "fixtures")
USERDB = os.path.join(HERE, "..", "pb2", "data", "userdb.txt")


@pytest.fixture(scope="module")
def fixtures():
    import make_fixtures
    make_fixtures.main()
    return FIX


@pytest.fixture(scope="module")
def db():
    return load_db(USERDB)


# ---------------------------------------------------------------------------
# PE parsing
# ---------------------------------------------------------------------------

def test_load_pe(fixtures):
    pe = load_pe(os.path.join(fixtures, "identity.exe"))
    assert pe.entry_rva != 0
    assert pe.entry_section is not None
    assert len(pe.sections) >= 4
    pe.close()


# ---------------------------------------------------------------------------
# PEiD detection
# ---------------------------------------------------------------------------

def test_db_parses_signatures(db):
    assert len(db.signatures) > 1000
    assert any(s.ep_only for s in db.signatures)


def test_detect_packed_image_reports_something(db, fixtures):
    # The delta-packed image has an unusual entry (in .stub) that no PEiD
    # signature covers, so detection falls back to a whole-file match. We
    # only assert the detector returns a clean list of names.
    pe = load_pe(os.path.join(fixtures, "delta_packed.exe"))
    hits = detect_packer(db, pe)
    assert isinstance(hits, list)
    for name in hits:
        assert isinstance(name, str) and name
    pe.close()


# ---------------------------------------------------------------------------
# pegasus engine
# ---------------------------------------------------------------------------

def test_identity_unpack(fixtures):
    pe = load_pe(os.path.join(fixtures, "identity.exe"))
    res = Pegasus(pe, PegasusOptions(timeout=5)).run()
    assert res.oep_found
    assert res.oep_rva == pe.entry_rva          # entry point is already OEP
    assert res.reason == "oep_found"
    pe.close()


def test_delta_packed_recovering_oep_and_text(fixtures):
    src = load_pe(os.path.join(fixtures, "source.exe"))
    src_text = next(s for s in src.sections if s.name == ".text")
    src_bytes = src.section_data(src_text)
    src.close()

    pe = load_pe(os.path.join(fixtures, "delta_packed.exe"))
    assert pe.entry_section.name == ".stub"     # entry point is in the stub
    original_ep = load_pe(os.path.join(fixtures, "identity.exe")).entry_rva

    res = Pegasus(pe, PegasusOptions(timeout=5)).run()
    assert res.oep_found
    assert res.oep_rva == original_ep           # the real OEP is recovered
    assert res.oep_section == ".text"

    # The decoded .text must equal the original .text.
    text_idx = [s.name for s in pe.sections].index(".text")
    assert res.section_images[text_idx] == src_bytes[:len(res.section_images[text_idx])]
    pe.close()


def test_rebuild_pe_is_valid(fixtures, tmp_path):
    pe = load_pe(os.path.join(fixtures, "delta_packed.exe"))
    res = Pegasus(pe, PegasusOptions(timeout=5)).run()
    assert res.oep_found
    out = tmp_path / "rebuilt.exe"
    rebuild_pe(pe.data, res.section_images, res.oep_rva, str(out))
    # The rebuilt image must still parse and point its EP at the recovered OEP.
    rebuilt = pefile.PE(str(out))
    assert rebuilt.OPTIONAL_HEADER.AddressOfEntryPoint == res.oep_rva
    rebuilt.close()
    pe.close()


# ---------------------------------------------------------------------------
# report / verdict
# ---------------------------------------------------------------------------

def test_verdict_line_format():
    rep = Report(input_path="x.exe", reason="oep_found", removed=True,
                 packer="UPX", input_packer_name="UPX", oep_found=True,
                 residual_packer="unknown")
    v = verdict_line(rep)
    assert v.startswith("reason=oep_found removed=True packer=UPX oep_found=True")
    assert "input_packer_name=UPX" in v
    assert "residual=" not in v                     # unknown residual omitted


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def test_cli_parse_args():
    o = cli.parse_args(["a.exe", "--timeout", "30", "--output", "out"])
    assert o["input"] == "a.exe"
    assert o["timeout"] == 30
    assert o["output"] == "out"


def test_cli_parse_rejects_conflict():
    with pytest.raises(cli.UsageError):
        cli.parse_args(["a.exe", "--input", "b.exe"])


def test_cli_parse_bad_timeout():
    with pytest.raises(cli.UsageError):
        cli.parse_args(["a.exe", "--timeout", "notanint"])


def test_cli_unknown_flag():
    with pytest.raises(cli.UsageError):
        cli.parse_args(["a.exe", "--bogus"])


def test_cli_end_to_end_delta_packed(fixtures, tmp_path):
    out_dir = tmp_path / "out"
    rc = cli.main([os.path.join(fixtures, "delta_packed.exe"),
                   "--output", str(out_dir), "--timeout", "5"])
    assert rc == 0
    produced = list(out_dir.iterdir())
    assert any(p.name.endswith("_unpacked.exe") for p in produced)
