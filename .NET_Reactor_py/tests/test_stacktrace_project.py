"""Tests for the stack-trace deobfuscator and project config."""

import unittest
import sys
import os
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from netreactor.stacktrace import StackTraceDeobfuscator, build_mapping
from netreactor.project import ProjectOptions


class TestStackTrace(unittest.TestCase):
    TRACE = """System.Exception: something went wrong
   at __obf_1f3a2b(System.String)
   at Foo.Bar()
   at __obf_1f3a2b(System.String)
"""

    def test_deobfuscate(self):
        mapping = build_mapping([("__obf_1f3a2b", "MyNamespace.MyMethod")])
        deob = StackTraceDeobfuscator(mapping=mapping)
        result = deob.deobfuscate(self.TRACE)
        self.assertIn("MyNamespace.MyMethod", result)
        self.assertNotIn("__obf_1f3a2b", result)
        self.assertIn("Foo.Bar()", result)  # unchanged frame

    def test_mapping_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            mp = os.path.join(tmp, "map.txt")
            Path(mp).write_text("__obf_1f3a2b\tMyNamespace.MyMethod\n", encoding="utf-8")
            deob = StackTraceDeobfuscator(mapping_file=mp)
            self.assertEqual(deob.mapping["__obf_1f3a2b"], "MyNamespace.MyMethod")
            self.assertIn("MyNamespace.MyMethod", deob.deobfuscate(self.TRACE))

    def test_json_mapping(self):
        with tempfile.TemporaryDirectory() as tmp:
            mp = os.path.join(tmp, "map.json")
            Path(mp).write_text('{"__obf_1f3a2b": "Real.Method"}', encoding="utf-8")
            deob = StackTraceDeobfuscator(mapping_file=mp)
            self.assertIn("Real.Method", deob.deobfuscate(self.TRACE))


class TestProject(unittest.TestCase):
    def test_save_load(self):
        opts = ProjectOptions()
        opts.rename_classes = True
        opts.anti_tamper = True
        opts.seed = 1234
        with tempfile.TemporaryDirectory() as tmp:
            p = os.path.join(tmp, "p.nrcfg.json")
            opts.save(p)
            loaded = ProjectOptions.load(p)
            self.assertEqual(loaded.rename_classes, True)
            self.assertEqual(loaded.anti_tamper, True)
            self.assertEqual(loaded.seed, 1234)
            self.assertEqual(loaded.project_id, opts.project_id)

    def test_unknown_key_ignored(self):
        opts = ProjectOptions.from_dict({"rename_classes": True, "bogus": 1})
        self.assertTrue(opts.rename_classes)
        self.assertFalse(hasattr(opts, "bogus"))


if __name__ == "__main__":
    unittest.main()
