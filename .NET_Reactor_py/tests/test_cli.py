"""End-to-end CLI tests."""

import io
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from netreactor.cli import main


def capture(fn, *args, **kwargs):
    buf = io.StringIO()
    with redirect_stdout(buf):
        rc = fn(*args, **kwargs)
    return rc, buf.getvalue()


class TestCLI(unittest.TestCase):
    def test_help(self):
        rc, out = capture(main, ["help"])
        self.assertEqual(rc, 0)

    def test_obfuscate_missing_file(self):
        rc, out = capture(main, ["obfuscate", "does-not-exist.exe"])
        # main() maps FileNotFoundError to exit code 1
        self.assertEqual(rc, 1)

    def test_license_generate(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = os.path.join(tmp, "l.license")
            rc, _ = capture(
                main,
                ["license", "generate", "-o", out, "--hardware-id", "ABCD-1234"],
            )
            self.assertEqual(rc, 0)
            self.assertTrue(Path(out).exists())

    def test_license_check(self):
        from netreactor.licensing import LicenseGenerator
        with tempfile.TemporaryDirectory() as tmp:
            gen = LicenseGenerator("")
            lic = os.path.join(tmp, "l.license")
            gen.create_license_file(lic)
            rc, out = capture(main, ["license", "check", lic])
            self.assertEqual(rc, 0)
            self.assertIn("Licensed", out)

    def test_inspect_real_pe(self):
        # use this package's own .py compiled to something, or a system DLL
        candidate = sys.executable + ".config"  # not a PE
        # Find a real PE on the system
        import shutil
        exe = shutil.which("python") or sys.executable
        if os.name != "nt":
            self.skipTest("no Windows PE available")
        rc, out = capture(main, ["inspect", exe])
        self.assertEqual(rc, 0)
        self.assertIn("PE", out)

    def test_disasm(self):
        import shutil
        exe = shutil.which("python") or sys.executable
        if os.name != "nt":
            self.skipTest("no Windows PE available")
        rc, out = capture(main, ["disasm", exe])
        self.assertEqual(rc, 0)

    def test_disasm_real_netassembly(self):
        """Disassemble a real .NET assembly we built with csc if available."""
        import shutil, subprocess, tempfile, os
        csc = r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
        if os.name != "nt" or not os.path.isfile(csc):
            self.skipTest("csc not available")
        tmp = tempfile.mkdtemp()
        try:
            src = os.path.join(tmp, "S.cs")
            out = os.path.join(tmp, "S.dll")
            Path(src).write_text(
                "using System;\npublic class S { public static int Add(int a,int b){return a+b;} }\n",
                encoding="utf-8")
            subprocess.run([csc, "-nologo", "-target:library", f"-out:{out}", src],
                           check=True, capture_output=True, timeout=60)
            rc, text = capture(main, ["disasm", out])
            self.assertEqual(rc, 0)
            self.assertIn("Add", text)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_obfuscate_on_a_pe(self):
        import shutil
        exe = shutil.which("python") or sys.executable
        if os.name != "nt":
            self.skipTest("no Windows PE available")
        with tempfile.TemporaryDirectory() as tmp:
            out = os.path.join(tmp, "out.exe")
            rc, outtext = capture(
                main,
                ["obfuscate", exe, "-o", out,
                 "--rename-classes", "--rename-methods", "--encrypt-strings",
                 "--anti-tamper", "--quiet"],
            )
            self.assertEqual(rc, 0)
            self.assertTrue(Path(out).exists())
            self.assertTrue(Path(out).stat().st_size > 0)


if __name__ == "__main__":
    unittest.main()
