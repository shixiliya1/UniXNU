#!/usr/bin/env python3
"""Build and inspect the fingerprint addon and its trust hashes without deploying it."""
import argparse
import importlib.util
from pathlib import Path
import struct
import sys
import tempfile
from unittest.mock import patch


SCRIPTS = Path(__file__).resolve().parent
FIRMWARE = ('firmware/qcom/sm8550/sheng/fpcsheng.mbn', 'firmware/qcom/sm8550/sheng/keymint.mbn')
ASSOCIATE = 'unixnu-aks-associate'


def load_script(filename):
    spec = importlib.util.spec_from_file_location(Path(filename).stem, SCRIPTS / filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


runtime = load_script('build-boot-runtime.py')
archive = load_script('addon-add-dir.py')


def build_addon(device, work, target='macos27'):
    work.mkdir()
    base = work / 'empty.bin'
    base.write_bytes(b'NGPUADD2' + struct.pack('<IIQ', 0, 0, 24))
    out = work / 'out'
    out.mkdir()
    return runtime.build_fingerprint_runtime(dict(target=target, device=str(device)), base, work, out)


def check_addon(device, work):
    addon = build_addon(device, work)
    native_daemon = work / 'fingerprint/sheng-biometricd'
    executables = {
        'fingerprint/sheng-biometricd': native_daemon,
        'libexec/biometrickitd': native_daemon,
    }
    has_associate = (device / 'scripts/build-aks-associate.py').is_file()
    if has_associate:
        executables[f'bin/{ASSOCIATE}'] = work / 'aks-associate' / ASSOCIATE

    entries = archive.read(addon)
    files = {name: (mode, body) for name, mode, body in entries}
    assert len(files) == len(entries), 'duplicate addon path'
    assert set(files) == set(executables).union(FIRMWARE), sorted(files)
    for name, source in executables.items():
        assert files[name] == (0o755, source.read_bytes()), name
    for name in FIRMWARE:
        assert files[name][1] and files[name][1] == (work / 'fingerprint-firmware' / name).read_bytes(), name

    expected = {runtime.verified_cdhash(source) for source in executables.values()}
    hashes = runtime.addon_hashes(addon, work / 'verify')
    assert set(hashes) == expected, hashes
    assert len(hashes) == 1 + has_associate, hashes
    return len(hashes)


def expect_failure(device, work, message, target='macos27'):
    try:
        build_addon(device, work, target)
    except ValueError as exc:
        assert message in str(exc), str(exc)
    else:
        raise AssertionError(f'addon build accepted {work.name}')
    assert not (work / 'out/fingerprint-addon.bin').exists()


def check_synthetic(work):
    device = work / 'device'
    scripts = device / 'scripts'
    scripts.mkdir(parents=True)

    def builder(name, code):
        (scripts / name).write_text('import sys\nfrom pathlib import Path\n'
                                    'assert len(sys.argv) == 2\nout = Path(sys.argv[1])\n' + code, encoding='utf-8')

    daemon = b'\xcf\xfa\xed\xfe mock daemon'
    associate = b'\xcf\xfa\xed\xfe mock association binary'
    signatures = {daemon: 'a' * 40, associate: 'b' * 40}

    def verified_fixture(path):
        body = path.read_bytes()
        if body not in signatures:
            raise ValueError('fixture signature verification failed')
        return signatures[body]

    builder('build-fingerprint-app.py', f"out.mkdir()\npath = out / 'sheng-biometricd'\n"
                                        f'path.write_bytes({daemon!r})\npath.chmod(0o755)\n')
    builder('stage-fingerprint-firmware.py', f'for name in {FIRMWARE!r}:\n'
                                            '    path = out / name\n    path.parent.mkdir(parents=True, exist_ok=True)\n'
                                            '    path.write_bytes(name.encode())\n')
    valid_output = f'path = out / {ASSOCIATE!r}\npath.write_bytes({associate!r})\npath.chmod(0o755)\n'
    cases = {
        'missing': ('', 'must produce only'),
        'extra': (valid_output + "(out / 'extra').touch()\n", 'must produce only'),
        'directory': (f'(out / {ASSOCIATE!r}).mkdir()\n', 'regular executable file'),
        'not-mach-o': (valid_output + "path.write_bytes(b'text')\n", 'Mach-O executable'),
        'bad-signature': (valid_output + "path.write_bytes(b'\\xcf\\xfa\\xed\\xfe invalid')\n", 'signature verification failed'),
    }
    if sys.platform != 'win32':
        cases['not-executable'] = (valid_output + 'path.chmod(0o644)\n', 'regular executable file')
        cases['symlink'] = (f'(out / {ASSOCIATE!r}).symlink_to(out.parent / "fingerprint/sheng-biometricd")\n',
                            'regular executable file')
    with patch.object(runtime, 'verified_cdhash', verified_fixture):
        assert check_addon(device, work / 'without-tool') == 1
        builder('build-aks-associate.py', valid_output)
        assert check_addon(device, work / 'with-tool') == 2
        for name, (code, message) in cases.items():
            builder('build-aks-associate.py', code)
            expect_failure(device, work / name, message)
        expect_failure(device, work / 'unsupported', 'requires a macOS runtime addon', 'ios27')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--device', type=Path)
    mode.add_argument('--synthetic', action='store_true', help='exercise the packer with fixture binaries and signature checks')
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='fp-runtime-', dir='/private/tmp' if sys.platform == 'darwin' else None) as td:
        work = Path(td)
        if args.synthetic:
            check_synthetic(work)
            print('PASS fingerprint addon packaging with and without the AKS tool, including invalid builder outputs')
        else:
            device = args.device.resolve()
            count = check_addon(device, work / 'addon')
            for target in ('ios27', 'other'):
                expect_failure(device, work / target, 'requires a macOS runtime addon', target)
            print(f'PASS fingerprint addon: both native daemon copies, firmware, and {count} verified CDHash entries')


if __name__ == '__main__':
    main()
