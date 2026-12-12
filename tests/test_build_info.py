"""No real package, Git repository or installed application is used here."""
import hashlib
import json
from pathlib import Path
import plistlib
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import build_info as build


def pe(machine=0x8664):
    return b'MZ' + bytes(58) + (64).to_bytes(4, 'little') + b'PE\0\0' + machine.to_bytes(2, 'little')


class BuildInfoTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.dist = self.root / 'dist'
        self.dist.mkdir()
        self.patch(build, 'ROOT', self.root)
        self.command = self.patch(build.subprocess, 'check_output')
        self.state = {'git_commit': 'a' * 40, 'workspace': 'clean'}

    def patch(self, obj, key, *args, **kwargs):
        changed = patch.object(obj, key, *args, **kwargs)
        self.addCleanup(changed.stop)
        return changed.start()

    def prepare(self, target='windows'):
        self.patch(build, 'source_state', return_value=self.state)
        if target == 'windows':
            interpreter = self.root / 'interpreter.exe'
            interpreter.write_bytes(pe())
            self.patch(build.sys, 'executable', str(interpreter))
        else:
            self.patch(build.os, 'environ', {'REGIONGUARD_BUILD_ARCH': 'universal2'})
            self.command.return_value = b'x86_64 arm64\n'
        metadata = Path(build.capture(target))
        artifact = self.dist / build.ARTIFACTS[target]
        if target == 'macos':
            contents = self.dist / 'RegionGuard.app' / 'Contents'
            (contents / 'Resources').mkdir(parents=True)
            (contents / 'Resources' / metadata.name).write_bytes(metadata.read_bytes())
            (contents / 'Info.plist').write_bytes(plistlib.dumps({
                'CFBundleShortVersionString': build.VERSION, 'CFBundleVersion': build.BUILD}))
            artifact.write_bytes(b'synthetic dmg')
        else:
            artifact.write_bytes(pe() + b'synthetic exe')
        return artifact

    def test_git_reports_clean_dirty_and_unknown_without_paths(self):
        sha = b'a' * 40
        for status, expected in [(b'', 'clean'), (b'?? PRIVATE-PATH', 'dirty')]:
            self.command.side_effect = [sha, status]
            self.assertEqual(build.source_state(), {'git_commit': sha.decode(), 'workspace': expected})
        for failure in [FileNotFoundError(), subprocess.TimeoutExpired('git', 10), b'invalid']:
            self.command.side_effect = [failure]
            self.assertEqual(build.source_state(), {'git_commit': None, 'workspace': 'unknown'})
        self.command.side_effect = [sha, PermissionError()]
        self.assertEqual(build.source_state(), {'git_commit': sha.decode(), 'workspace': 'unknown'})

    def test_mac_bundle_info_and_streaming_digest_bound_to_image(self):
        image = self.prepare('macos')
        image.write_bytes(b'x' * (2 * 1024 * 1024 + 1))
        result = build.publish_manifest('macos', self.dist)
        self.assertEqual(result['architecture'], 'universal2')
        self.assertEqual(result['version'], build.VERSION)
        self.assertEqual(result['build'], build.BUILD)
        self.assertEqual(result, build.verify_manifest('macos', self.dist))
        self.assertNotIn(str(self.root), json.dumps(result))
        self.assertEqual(result['sha256'], hashlib.sha256(image.read_bytes()).hexdigest())
        self.assertEqual(Path(str(image) + '.sha256').read_text(), result['sha256'] + '  ' + image.name + '\n')

    def test_mac_mismatched_architecture_and_bundle_are_rejected(self):
        image = self.prepare('macos')
        self.command.return_value = b'arm64'
        with self.assertRaises(ValueError):
            build.publish_manifest('macos', self.dist)
        self.command.return_value = b'x86_64 arm64'
        contents = self.dist / 'RegionGuard.app' / 'Contents'
        (contents / 'Resources' / 'build-info.json').write_text('{}')
        with self.assertRaises(ValueError):
            build.publish_manifest('macos', self.dist)
        self.assertFalse(Path(str(image) + '.build.json').exists())

    def test_same_version_different_commit_or_artifact_cannot_reuse_acceptance(self):
        exe = self.prepare()
        first = build.publish_manifest('windows', self.dist)
        self.assertEqual(first['architecture'], 'x86_64')
        self.assertEqual(build.verify_manifest('windows', self.dist), first)
        self.state['git_commit'] = 'b' * 40
        with self.assertRaises(ValueError):
            build.verify_manifest('windows', self.dist)
        with self.assertRaises(ValueError):
            build.publish_manifest('windows', self.dist)
        self.state['git_commit'] = 'a' * 40
        exe.write_bytes(pe() + b'replaced')
        with self.assertRaises(ValueError):
            build.verify_manifest('windows', self.dist)
        build.capture('windows')
        build.publish_manifest('windows', self.dist)
        old = self.dist / 'build-info' / f"{exe.name}.{first['sha256']}.json"
        self.assertEqual(json.loads(old.read_text()), first)

    def test_dirty_and_unverified_states_are_recorded_but_cannot_pass_as_clean(self):
        exe = self.prepare()
        for state in ('dirty', 'unknown'):
            exe.write_bytes(pe() + state.encode('ascii'))
            self.state['workspace'] = state
            if state == 'unknown':
                self.state['git_commit'] = None
            build.capture('windows')
            self.assertEqual(build.publish_manifest('windows', self.dist)['workspace'], state)
            with self.assertRaises(ValueError):
                build.verify_manifest('windows', self.dist)

    def test_existing_artifact_is_not_relabelled_after_source_change(self):
        exe = self.prepare()
        first = build.publish_manifest('windows', self.dist)
        self.state['git_commit'] = 'b' * 40
        build.capture('windows')
        with self.assertRaises(ValueError):
            build.publish_manifest('windows', self.dist)
        self.assertEqual(json.loads(Path(str(exe) + '.build.json').read_text()), first)

    def test_windows_uses_pe_machine_and_rejects_invalid_or_unexpected_architecture(self):
        exe = self.prepare()
        for body in [b'', b'MZ', pe(0x1234), pe(0xAA64), pe(0x014c)]:
            exe.write_bytes(body)
            with self.assertRaises(ValueError):
                build.publish_manifest('windows', self.dist)

    def test_spec_inclusion_and_finalization_order(self):
        for name, target in [('RegionGuard-macOS.spec', 'macos'), ('RegionGuard.spec', 'windows')]:
            source = (ROOT / name).read_text(encoding='utf-8')
            compile(source, name, 'exec')
            self.assertIn(f"release['capture']('{target}')", source)
            self.assertIn("(metadata, '.')", source)
        mac = (ROOT / 'build-macos-app.sh').read_text(encoding='utf-8')
        self.assertLess(mac.index('codesign --verify'), mac.index('hdiutil create'))
        self.assertLess(mac.index('hdiutil create'), mac.index('build_info.py record macos'))
        win = (ROOT / 'build-windows-exe.ps1').read_text(encoding='utf-8')
        record = win.index('"build_info.py", "record", "windows"')
        self.assertLess(win.index('PyInstaller build failed'), record)
        self.assertLess(record, win.index('Build succeeded'))


if __name__ == '__main__':
    unittest.main()
