"""Verify the built Windows EXE without opening a browser or starting a scan."""
import http.client
import json
import os
from pathlib import Path
import queue
import re
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import build_info


def local_get(port, path):
    connection = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
    try:
        connection.request('GET', path)
        result = connection.getresponse()
        if result.status != 200:
            raise RuntimeError(f'Failed {path} with status {result.status}')
        return result.read()
    finally:
        connection.close()


def check_contents(port, expected_switches):
    for asset in ('index.html', 'app.js', 'style.css'):
        path = '/' if asset == 'index.html' else '/static/' + asset
        if local_get(port, path) != (ROOT / 'static' / asset).read_bytes():
            raise RuntimeError('Packaged static asset differs from the source')
    evidence = json.loads(local_get(port, '/api/privacy/status'))
    if (set(expected_switches) != {'location_services', 'auto_timezone'}
            or not set(expected_switches.values()) <= {'on', 'off', 'unknown'}
            or evidence.get('switches') != expected_switches):
        raise RuntimeError('Packaged Windows switch readings differ from source')
    target = evidence.get('target_permissions', {})
    if target.get('status') != 'missing' or target.get('records') != []:
        raise RuntimeError('The isolated empty application profile was not respected')


def check_process(exe, directory, switches):
    env = dict(os.environ, APPDATA=directory, LOCALAPPDATA=directory,
               REGIONGUARD_DATA_DIR=str(Path(directory) / 'RegionGuard'))
    process = subprocess.Popen(
        [str(exe), '--no-open', '--port', '0'], env=env, cwd=directory,
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        creationflags=subprocess.CREATE_NEW_PROCESS_GROUP)
    ready = queue.Queue()

    def read_output():
        for line in process.stdout:
            match = re.search(rb'running at http://127\.0\.0\.1:(\d+)\s*$', line)
            if match:
                ready.put(int(match[1]))
        ready.put(None)

    reader = threading.Thread(target=read_output, daemon=True)
    reader.start()
    try:
        port = ready.get(timeout=60)
        if not port:
            raise RuntimeError('Packaged application exited before startup')
        check_contents(port, switches)
    finally:
        if process.poll() is None:
            try:
                process.send_signal(signal.CTRL_BREAK_EVENT)
                process.wait(timeout=15)
            except (OSError, subprocess.TimeoutExpired):
                # CI services can lack an interactive console. Restrict fallback
                # cleanup to this test's private bootloader process tree.
                if process.poll() is None:
                    subprocess.run(['taskkill', '/PID', str(process.pid), '/T', '/F'],
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                   timeout=10, check=True)
                    process.wait(timeout=10)
        reader.join(timeout=5)
        if reader.is_alive():
            raise RuntimeError('Packaged subprocess did not close its output')
        process.stdout.close()
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        with socket.socket() as sock:
            sock.settimeout(1)
            if sock.connect_ex(('127.0.0.1', port)) != 0:
                return
        time.sleep(0.1)
    raise RuntimeError('Packaged server still listening after test')


def main():
    if sys.platform != 'win32':
        raise SystemExit('This test requires a native Windows runner')
    from PyInstaller.archive.readers import CArchiveReader
    import win_platform

    dist = ROOT / 'dist'
    manifest = build_info.verify_manifest('windows', dist)
    exe = dist / manifest['artifact']
    embedded = json.loads(CArchiveReader(str(exe)).extract('build-info.json'))
    if embedded != {k: v for k, v in manifest.items() if k not in ('artifact', 'sha256')}:
        raise RuntimeError('Embedded metadata does not match the EXE manifest')
    switches = {item['id']: item['switch_state'] for item in
                win_platform._win_privacy_checks(win_platform._read_reg)}
    with tempfile.TemporaryDirectory(prefix='rg-exe-') as directory:
        check_process(exe, directory, switches)
    result = dict(exe_sha256=manifest['sha256'], git_commit=manifest['git_commit'],
                  embedded_build_matches=True, assets_match=True, loopback_http=True,
                  switch_readings_match=True, empty_profile=True, listener_closed=True)
    build_info.write_text(dist / 'windows-smoke.json', json.dumps(result, indent=2) + '\n')
    print('Windows EXE, source match, isolated loopback UI and privacy status passed')


if __name__ == '__main__':
    main()
