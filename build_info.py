"""Build provenance embedded by the specs and bound to the final DMG/EXE by SHA-256."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import plistlib
import re
import subprocess
import sys
import tempfile
from datetime import datetime, timezone

ROOT = Path(__file__).resolve().parent
VERSION = '3.6.0'
BUILD = '17'
ARTIFACTS = {'macos': 'RegionGuard-macOS.dmg', 'windows': 'RegionGuard.exe'}
PE_MACHINES = {0x014C: 'x86', 0x8664: 'x86_64', 0xAA64: 'arm64'}


def source_state():
    """Do not copy Git status, paths, remote URLs or user information into a package."""
    def git(*args):
        return subprocess.check_output(
            ['git', '--no-optional-locks', *args], cwd=ROOT, timeout=10,
            stderr=subprocess.DEVNULL,
        ).strip()

    commit = None
    try:
        sha = git('rev-parse', '--verify', 'HEAD').decode('ascii')
        if not re.fullmatch(r'[0-9a-f]{40}(?:[0-9a-f]{24})?', sha):
            raise ValueError('invalid commit')
        commit = sha
        state = 'dirty' if git('status', '--porcelain=v1', '--untracked-files=normal') else 'clean'
    except (OSError, subprocess.SubprocessError, ValueError):
        state = 'unknown'
    return {'git_commit': commit, 'workspace': state}


def digest(path):
    result = hashlib.sha256()
    with path.open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            result.update(chunk)
    return result.hexdigest()


def write_text(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False, mode='w', encoding='utf-8',
                                     newline='\n') as temp:
        temp.write(text)
    try:
        os.replace(temp.name, path)
    finally:
        Path(temp.name).unlink(missing_ok=True)


def pe_arch(path):
    # The interpreter/bootloader can be emulated and differ from the Windows host.
    with path.open('rb') as stream:
        header = stream.read(64)
        if len(header) == 64 and header[:2] == b'MZ':
            stream.seek(int.from_bytes(header[60:64], 'little'))
            if stream.read(4) == b'PE\0\0':
                machine = int.from_bytes(stream.read(2), 'little')
                if machine in PE_MACHINES:
                    return PE_MACHINES[machine]
    raise ValueError('Invalid or unsupported Windows executable')


def snapshot(target):
    return ROOT / 'build' / 'provenance' / target / 'build-info.json'


def capture(target):
    """Called by PyInstaller before its Analysis step. Both targets embed this file."""
    arch = (pe_arch(Path(sys.executable)) if target == 'windows'
            else os.environ.get('REGIONGUARD_BUILD_ARCH') or platform.machine())
    info = dict(version=VERSION, build=BUILD, platform=target, architecture=arch,
                built_at=datetime.now(timezone.utc).isoformat(), **source_state())
    path = snapshot(target)
    write_text(path, json.dumps(info, sort_keys=True) + '\n')
    return str(path)


def validate_source(info, target):
    expected = dict(version=VERSION, build=BUILD, platform=target, **source_state())
    valid_archs = PE_MACHINES.values() if target == 'windows' else ('arm64', 'x86_64', 'universal2')
    if (not isinstance(info, dict) or info.get('architecture') not in valid_archs
            or any(info.get(k) != v for k, v in expected.items())):
        raise ValueError('Build source, version or target mismatch')


def publish_manifest(target, dist):
    artifact = dist / ARTIFACTS[target]
    info = json.loads(snapshot(target).read_text(encoding='utf-8'))
    validate_source(info, target)
    if target == 'macos':
        contents = dist / 'RegionGuard.app' / 'Contents'
        plist = plistlib.loads((contents / 'Info.plist').read_bytes())
        embedded = contents / 'Resources' / 'build-info.json'
        if (plist.get('CFBundleShortVersionString') != VERSION or plist.get('CFBundleVersion') != BUILD
                or json.loads(embedded.read_text(encoding='utf-8')) != info):
            raise ValueError('Bundle metadata mismatch')
        binary = contents / 'MacOS' / 'RegionGuard'
        archs = subprocess.check_output(['/usr/bin/lipo', '-archs', str(binary)], timeout=10).split()
        expected = ['arm64', 'x86_64'] if info['architecture'] == 'universal2' else [info['architecture']]
        if sorted(a.decode('ascii') for a in archs) != expected:
            raise ValueError('Bundle architecture mismatch')
    elif pe_arch(artifact) != info['architecture']:
        raise ValueError('Executable architecture mismatch')

    sha = digest(artifact)
    manifest = dict(info, artifact=artifact.name, sha256=sha)
    record = json.dumps(manifest, indent=2, sort_keys=True) + '\n'
    archive = dist / 'build-info' / f'{artifact.name}.{sha}.json'
    if archive.exists():
        if json.loads(archive.read_text(encoding='utf-8')) != manifest:
            raise ValueError('Refusing to relabel an existing artifact')
    else:
        write_text(archive, record)
    write_text(dist / (artifact.name + '.sha256'), f'{sha}  {artifact.name}\n')
    write_text(dist / (artifact.name + '.build.json'), record)
    return manifest


def verify_manifest(target, dist):
    """Only clean sources may reuse a build record. This does not verify signatures."""
    artifact = dist / ARTIFACTS[target]
    info = json.loads((dist / (artifact.name + '.build.json')).read_text(encoding='utf-8'))
    validate_source(info, target)
    if info.get('workspace') != 'clean' or not info.get('git_commit'):
        raise ValueError('A dirty or unverified source cannot establish a clean build match')
    if info.get('artifact') != artifact.name or info.get('sha256') != digest(artifact):
        raise ValueError('Artifact digest mismatch')
    return info


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['record', 'verify'])
    parser.add_argument('platform', choices=ARTIFACTS)
    parser.add_argument('dist', type=Path)
    args = parser.parse_args()
    action = publish_manifest if args.action == 'record' else verify_manifest
    result = action(args.platform, args.dist)
    print(f"{result['artifact']}: {result['workspace']} | {result['sha256']}")
