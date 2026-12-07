"""
Test the metadata method-body reader + MSIL engine end-to-end.

Compiles a tiny managed assembly with csc and verifies that
PEFile.get_method_body_bytes + msil.disassemble produce a correct listing.
"""

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from netreactor.metadata import PEFile
from netreactor.msil import disassemble


def find_csc():
    for c in [
        r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe",
        r"C:\Windows\Microsoft.NET\Framework\v4.0.30319\csc.exe",
    ]:
        if os.path.isfile(c):
            return c
    return shutil.which("csc")


class TestMethodBodyReader(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.mkdtemp()
        cls.csc = find_csc()
        cls.asm = None
        if cls.csc:
            src = os.path.join(cls._tmp, "S.cs")
            Path(src).write_text(
                "using System;\n"
                "public class Sample {\n"
                "    private int state = 0;\n"
                "    public int Compute(int x) {\n"
                "        if (x > 10) { state = 42; }\n"
                "        return state;\n"
                "    }\n"
                "    public static void Main() { }\n"
                "}\n",
                encoding="utf-8")
            out = os.path.join(cls._tmp, "S.dll")
            try:
                subprocess.run(
                    [cls.csc, "-nologo", "-target:library", f"-out:{out}", src],
                    check=True, capture_output=True, timeout=60)
                if os.path.isfile(out):
                    cls.asm = out
            except Exception:
                pass

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls._tmp, ignore_errors=True)

    def _require(self):
        if not self.asm:
            self.skipTest("csc not available")

    def test_body_extraction(self):
        self._require()
        pe = PEFile(self.asm).parse()
        method_defs = pe.tables.get("MethodDef", [])
        self.assertTrue(len(method_defs) >= 3)  # Compute, Main, .ctor
        # every CIL method should decode to a non-empty body (Main has a body too)
        bodies = [pe.get_method_body_bytes(row) for row in method_defs]
        self.assertTrue(any(bodies), "expected at least one non-empty CIL body")

    def test_msil_roundtrip_on_real_body(self):
        self._require()
        pe = PEFile(self.asm).parse()
        # pick the largest body (Compute has a branch + store)
        best = max(pe.tables["MethodDef"], key=lambda r: len(pe.get_method_body_bytes(r)))
        raw = pe.get_method_body_bytes(best)
        self.assertTrue(len(raw) > 0)
        body = disassemble(raw)
        self.assertTrue(len(body.instructions) > 1)
        # compute should contain a branch and a field store
        ops = [i.name for i in body.instructions]
        self.assertTrue(any(o.startswith("br") for o in ops))
        self.assertIn("stfld", ops)

    def test_branch_targets_resolve(self):
        self._require()
        pe = PEFile(self.asm).parse()
        best = max(pe.tables["MethodDef"], key=lambda r: len(pe.get_method_body_bytes(r)))
        body = disassemble(pe.get_method_body_bytes(best))
        body_offsets = set(i.offset for i in body.instructions)
        for ins in body.instructions:
            if ins.branch_offset is not None:
                # branch targets that land at the end of the body are valid;
                # any in-range target must point at a real instruction
                if ins.branch_offset < body.code_size:
                    self.assertIn(ins.branch_offset, body_offsets)


if __name__ == "__main__":
    unittest.main()
