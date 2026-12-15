"""Regression tests use only disposable copies of local fixtures."""

import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
from unittest.mock import patch

import file_integrity_monitor as app

ROOT = Path(__file__).resolve().parents[1]


class OutputSafetyTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory(dir=ROOT / "tests")
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        key = self.root / "key"
        key.write_bytes(bytes(range(32)))
        self.sources = [key]
        self.args = ["baseline", str(self.root), "--key-file", str(key), "--force"]
        self.original = [path.read_bytes() for path in self.sources]

    def invoke(self, dest):
        with redirect_stderr(StringIO()), redirect_stdout(StringIO()):
            return app.main([*self.args, "--baseline", str(dest)])

    def assert_preserved(self):
        self.assertEqual([path.read_bytes() for path in self.sources], self.original)

    def test_direct_and_parent_aliases(self):
        for source in self.sources:
            nested = source.parent / "nested"
            nested.mkdir(exist_ok=True)
            for dest in (source, nested / ".." / source.name):
                with self.subTest(dest=dest):
                    self.assertEqual(self.invoke(dest), 2)
                    self.assert_preserved()

    def test_existing_destination_with_matching_identity(self):
        dest = self.root / "existing.txt"
        dest.write_bytes(b"retained")
        with patch.object(Path, "samefile", return_value=True):
            self.assertEqual(self.invoke(dest), 2)
        self.assertEqual(dest.read_bytes(), b"retained")
        self.assert_preserved()

    def test_hard_link_aliases(self):
        for idx, source in enumerate(self.sources):
            dest = self.root / f"alias-{idx}.txt"
            try:
                dest.hardlink_to(source)
            except PermissionError:
                if os.name != "nt":
                    raise
                self.skipTest("Hard links unavailable on this Windows host")
            self.assertEqual(self.invoke(dest), 2)
            self.assert_preserved()

    def test_symbolic_link(self):
        dest = self.root / "link.txt"
        try:
            dest.symlink_to(self.sources[0])
        except (OSError, NotImplementedError):
            self.skipTest("Symbolic links unavailable")
        self.assertEqual(self.invoke(dest), 2)
        self.assert_preserved()

    def test_separate_destination_and_invalid_parent(self):
        dest = self.root / "out" / "report.txt"
        self.assertEqual(self.invoke(dest), 0)
        self.assertTrue(dest.read_bytes())
        dest.write_bytes(b"stale" * 8192)
        self.assertEqual(self.invoke(dest), 0)
        self.assertNotIn(b"stale" * 100, dest.read_bytes())
        self.assertEqual(self.invoke(dest / "invalid"), 2)
        self.assert_preserved()
