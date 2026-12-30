#!/usr/bin/env python3
"""Unit tests for parallel macOS 27.3.1 (26C91) OS profile and non-regression guards."""
import importlib.util
import json
import os
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'scripts'))
from unixnu.profiles import resolve_os
from unixnu import patches
from unixnu.util import Error


def _load_native_metal_module(env_overrides):
    saved = {k: os.environ.get(k) for k in env_overrides}
    try:
        for k, v in env_overrides.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        spec = importlib.util.spec_from_file_location('bnmp_test_mod', ROOT / 'scripts/build-native-metal-plugin.py')
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod
    finally:
        for k, v in saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v


class Macos2731ProfileTests(unittest.TestCase):
    def _ctx(self, root=ROOT, device=None):
        return SimpleNamespace(root=root, device=device or (root / 'nonexistent-device'))

    def test_resolve_os_pins_macos27_and_separates_27_3_vs_27_3_1(self):
        ctx = self._ctx()
        self.assertEqual(resolve_os(ctx, 'macos-27'), 'macos-27.3-26C5035r')
        self.assertEqual(resolve_os(ctx, 'macos-27.3'), 'macos-27.3-26C5035r')
        self.assertEqual(resolve_os(ctx, 'macos-27.3.1'), 'macos-27.3.1-26C91')
        self.assertEqual(resolve_os(ctx, 'macos-27.3.1-26C91'), 'macos-27.3.1-26C91')
        self.assertEqual(resolve_os(ctx, '27'), 'ipados-27.0.1-24A446')

    def test_resolve_os_ambiguous_27_3_does_not_leak_27_3_1(self):
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            for name in ('macos-27.3-26C5035r', 'macos-27.3-26C9999z', 'macos-27.3.1-26C91'):
                (base / 'profiles/os' / name).mkdir(parents=True)
            ctx = self._ctx(root=base)
            with self.assertRaises(Error):
                resolve_os(ctx, 'macos-27.3')
            self.assertEqual(resolve_os(ctx, 'macos-27.3.1'), 'macos-27.3.1-26C91')

    def test_native_metal_profile_ignores_ipados_and_honors_26c91(self):
        ipados_p = str(ROOT / 'profiles/os/ipados-27.0.1-24A446/profile.toml')
        mod_ipad = _load_native_metal_module({'UNIXNU_OS_PROFILE': ipados_p})
        self.assertEqual(mod_ipad.MACOS27_PROFILE, ROOT / 'profiles/os/macos-27.3-26C5035r/profile.toml')

        macos_26c91 = str(ROOT / 'profiles/os/macos-27.3.1-26C91/profile.toml')
        mod_26c91 = _load_native_metal_module({'UNIXNU_OS_PROFILE': macos_26c91})
        self.assertEqual(mod_26c91.MACOS27_PROFILE, ROOT / 'profiles/os/macos-27.3.1-26C91/profile.toml')

        with self.assertRaises(SystemExit):
            _load_native_metal_module({'UNIXNU_OS_PROFILE': str(ROOT / 'profiles/os/macos-27.9-missing/profile.toml')})
        # Directory-form missing macos-* path must also fail fast, not silently fall back
        with self.assertRaises(SystemExit):
            _load_native_metal_module({'UNIXNU_OS_PROFILE': str(ROOT / 'profiles/os/macos-27.9-missing')})
        with self.assertRaises(SystemExit):
            _load_native_metal_module({'UNIXNU_OS_PROFILE': 'macos-27.9-missing'})

    def test_26c91_profile_and_ioaccelerator_abi_parity(self):
        p26 = tomllib.loads((ROOT / 'profiles/os/macos-27.3.1-26C91/profile.toml').read_text(encoding='utf-8'))
        p26_old = tomllib.loads((ROOT / 'profiles/os/macos-27.3-26C5035r/profile.toml').read_text(encoding='utf-8'))
        abi = json.loads((ROOT / 'scripts/data/ioaccelerator-base-abi-26C91.json').read_text(encoding='utf-8'))
        self.assertEqual(p26['ipsw']['build'], '26C91')
        self.assertEqual(p26['kernel']['prelink']['kernelcache_sha256'], abi['kernelcache_sha256'])
        self.assertEqual(abi['virtual_entries'], 272)
        self.assertEqual(abi['instance_bytes'], 136)
        self.assertEqual(p26['kernel']['prelink']['roots'], p26_old['kernel']['prelink']['roots'])
        self.assertEqual(p26['os']['xnu_revision'], p26_old['os']['xnu_revision'])
        self.assertEqual(p26['userdata']['windows'], p26_old['userdata']['windows'])
        for window in p26['userdata']['windows']:
            prefix = window['name'].lower()
            for suffix in ('_image_sha256', '_volume_uuid'):
                self.assertNotEqual(p26['root'][prefix + suffix], p26_old['root'][prefix + suffix])
        self.assertEqual(p26['payload']['adt']['root_match_volume_uuid'], p26['root']['os_volume_uuid'])

        def series(profile):
            ctx = self._ctx()
            ctx.profile_roots = {'os': ROOT / 'profiles/os' / profile['os']['name'],
                                 'arch': ROOT / 'profiles/arch' / profile['os']['arch']}
            ctx.board = {'kernel': {'patch_series': ['os:patches/xnu/series']}}
            return patches.plan(ctx, {})

        self.assertEqual(series(p26), series(p26_old))
        # Directory path form of UNIXNU_OS_PROFILE also resolves cleanly
        mod_dir = _load_native_metal_module({'UNIXNU_OS_PROFILE': str(ROOT / 'profiles/os/macos-27.3.1-26C91')})
        self.assertEqual(mod_dir.MACOS27_PROFILE, ROOT / 'profiles/os/macos-27.3.1-26C91/profile.toml')


    def test_resolve_os_device_overlay_exact_preference(self):
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            (base / 'profiles/os/ipados-27.0.1-24A446').mkdir(parents=True)
            dev = base / 'dev'
            for name in ('macos-27.3-custom', 'macos-27.3.1-custom'):
                (dev / 'os-profiles' / name).mkdir(parents=True)
            ctx = self._ctx(root=base, device=dev)
            self.assertEqual(resolve_os(ctx, 'macos-27.3'), 'macos-27.3-custom')
            self.assertEqual(resolve_os(ctx, 'macos-27.3.1'), 'macos-27.3.1-custom')


if __name__ == '__main__':
    unittest.main()
