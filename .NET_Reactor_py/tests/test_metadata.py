"""Tests for the PE / metadata reader.

Rather than hand-rolling a PE (easy to get subtly wrong), these tests compile a
genuine managed .NET assembly with the .NET Framework ``csc`` compiler when it
is available, then exercise the reader against it.  Tests are skipped on hosts
without csc (e.g. non-Windows CI).
"""

import os
import shutil
import subprocess
import tempfile
import unittest
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from netreactor.metadata import PEFile, PEFormatError

CSC_CANDIDATES = [
    r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe",
    r"C:\Windows\Microsoft.NET\Framework\v4.0.30319\csc.exe",
]

SOURCE = r"""
using System;
public class Sample {
    private string secret = "internal_value";
    public static int Add(int a, int b) {
        string s = "hello world";
        return a + b;
    }
    public static void Main(string[] args) {
        Console.WriteLine(Add(3, 4));
    }
}
"""


def find_csc():
    for c in CSC_CANDIDATES:
        if os.path.isfile(c):
            return c
    return shutil.which("csc")


def build_real_assembly(tmpdir: str):
    csc = find_csc()
    if not csc:
        return None
    src = os.path.join(tmpdir, "Sample.cs")
    out = os.path.join(tmpdir, "Sample.dll")
    Path(src).write_text(SOURCE, encoding="utf-8")
    try:
        subprocess.run([csc, "-nologo", "-target:library", f"-out:{out}", src],
                       check=True, capture_output=True, timeout=60)
    except Exception:
        return None
    return out if os.path.isfile(out) else None


class TestPEParser(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.mkdtemp()
        cls.asm = build_real_assembly(cls._tmp)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls._tmp, ignore_errors=True)

    def _require(self):
        if not self.asm:
            self.skipTest("csc not available to build a managed fixture")

    def test_is_managed(self):
        self._require()
        pe = PEFile(self.asm).parse()
        self.assertIsNotNone(pe.clib)
        self.assertEqual(pe.clib["MajorRuntime"], 2)
        self.assertTrue(len(pe.metadata_root) >= 4)

    def test_sections(self):
        self._require()
        pe = PEFile(self.asm).parse()
        names = [s[0] for s in pe.sections]
        self.assertIn(".text", names)

    def test_strings_heap(self):
        self._require()
        pe = PEFile(self.asm).parse()
        alls = "|".join(t for _o, t in pe.strings)
        self.assertIn("Sample", alls)
        # "internal_value" and "hello world" are user strings (#US heap), not #Strings
        # The #Strings heap has type/field/method names
        self.assertIn("secret", alls)
        self.assertIn("Add", alls)
        self.assertIn("Main", alls)

    def test_tables(self):
        self._require()
        pe = PEFile(self.asm).parse()
        # Module(1) + Sample type = 2 typedefs; Add/Main/.ctor = 3 methods
        self.assertGreaterEqual(len(pe.tables.get("TypeDef", [])), 2)
        self.assertGreaterEqual(len(pe.tables.get("MethodDef", [])), 3)
        self.assertGreaterEqual(len(pe.tables.get("Field", [])), 1)
        self.assertIn("Assembly", pe.tables)

    def test_to_offset_rva(self):
        self._require()
        pe = PEFile(self.asm).parse()
        # roundback: RVA of .text maps to a valid file offset
        text = next(s for s in pe.sections if s[0] == ".text")
        rva = text[1]
        off = pe.to_offset(rva)
        self.assertEqual(pe.to_rva(off), rva)

    def test_not_a_pe(self):
        with tempfile.NamedTemporaryFile("wb", suffix=".bin", delete=False) as f:
            f.write(b"this is not a PE file at all")
            name = f.name
        try:
            with self.assertRaises(PEFormatError):
                PEFile(name).parse()
        finally:
            os.unlink(name)


if __name__ == "__main__":
    unittest.main()
