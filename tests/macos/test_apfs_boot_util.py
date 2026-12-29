#!/usr/bin/env python3
"""Host tests for apfs_boot_util."""
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / 'scripts/macos-boot-shims/apfs_boot_util.c'


class ApfsBootUtilTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmpdir = tempfile.TemporaryDirectory()
        cls.exe = Path(cls.tmpdir.name) / 'apfs_boot_util_test'
        subprocess.run(
            ['clang', '-O2', '-Wall', '-Wextra', '-Werror', str(SRC), '-o', str(cls.exe)],
            check=True,
        )

    @classmethod
    def tearDownClass(cls):
        cls.tmpdir.cleanup()

    def test_apfs_boot_util_succeeds_without_dslocal_writes(self):
        res = subprocess.run([str(self.exe), '2'], check=True, capture_output=True, text=True)
        self.assertIn('phase 2', res.stderr)


if __name__ == '__main__':
    unittest.main()
