"""Tests for the obfuscation transforms."""

import unittest
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from netreactor.obfuscator import (
    AssemblyModel,
    ControlFlowObfuscator,
    DeadCodeInjector,
    Identifier,
    MethodBodyInfo,
    RenameTransform,
    StringEncryptTransform,
)


class TestRename(unittest.TestCase):
    def test_private_renamed_public_kept(self):
        model = AssemblyModel(assembly_name="t")
        model.classes.append(Identifier(name="Cls", original="Cls", kind="class"))
        model.classes.append(Identifier(name="Pub", original="Pub", kind="class", public=True))
        model.methods.append(Identifier(name="m", original="m", kind="method"))
        RenameTransform(project_seed=1).apply(model)
        # public name untouched
        self.assertEqual(model.classes[1].name, "Pub")
        # private renamed
        self.assertNotEqual(model.classes[0].name, "Cls")
        self.assertNotEqual(model.methods[0].name, "m")

    def test_deterministic(self):
        m1 = AssemblyModel(); m1.methods.append(Identifier("a","a","method"))
        m2 = AssemblyModel(); m2.methods.append(Identifier("a","a","method"))
        RenameTransform(42).apply(m1)
        RenameTransform(42).apply(m2)
        self.assertEqual(m1.methods[0].name, m2.methods[0].name)


class TestStringEncrypt(unittest.TestCase):
    def test_encrypt_decrypt_roundtrip(self):
        t = StringEncryptTransform()
        blob = t.encrypt("hello world")
        self.assertEqual(t.decrypt(blob), "hello world")

    def test_not_plaintext(self):
        t = StringEncryptTransform()
        blob = t.encrypt("secret")
        self.assertNotIn(b"secret", blob)

    def test_apply_clears_strings(self):
        model = AssemblyModel(strings=["a", "b"])
        StringEncryptTransform().apply(model)
        # Strings are now encrypted blobs, not readable plaintext
        for s in model.strings:
            self.assertIsInstance(s, bytes)


class TestControlFlow(unittest.TestCase):
    def test_adds_cf_local(self):
        body = MethodBodyInfo(offset=0, raw=b"\x00")
        ControlFlowObfuscator().apply(body)
        self.assertIn("_cf", body.locals)


class TestDeadCode(unittest.TestCase):
    def test_prefix_dead_instructions(self):
        model = AssemblyModel()
        model.method_bodies[0] = MethodBodyInfo(offset=0, raw=b"\x2A")
        DeadCodeInjector().apply(model)
        self.assertEqual(model.method_bodies[0].raw[:3], bytes([0x16, 0x39, 0x01]))
        self.assertTrue(model.method_bodies[0].raw.endswith(b"\x2A"))


if __name__ == "__main__":
    unittest.main()
