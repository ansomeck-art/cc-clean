"""Exercise verification failures using fixtures and a loopback-only server."""
from pathlib import Path
import sys
import threading
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT)]
from run_unit_tests import offline_only
from smoke_packaged_windows import check_contents
import server


class OfflineTests(unittest.TestCase):
    def test_network_clients_are_blocked(self):
        for command in ('curl', '/usr/bin/curl', 'CURL.EXE', 'dig', 'nslookup', 'whois', 'wget'):
            with self.subTest(command=command), self.assertRaises(PermissionError):
                offline_only('subprocess.Popen', (command,))
        offline_only('subprocess.Popen', ('python',))

    def test_nonlocal_network_is_blocked(self):
        for host in ('192.0.2.10', '2001:db8::20', 'example.invalid'):
            for event, args in [('socket.connect', (None, (host, 443))),
                                ('socket.sendto', (None, (host, 53))),
                                ('socket.getaddrinfo', (host,))]:
                with self.subTest(event=event, host=host), self.assertRaises(PermissionError):
                    offline_only(event, args)
        for host in ('localhost', '127.0.0.1', '::1'):
            offline_only('socket.connect', (None, (host, 1234)))


class WindowsHarnessTests(unittest.TestCase):
    def test_loopback_assets_and_switch_evidence(self):
        switches = {'location_services': 'unknown', 'auto_timezone': 'off'}
        data = dict(switches=switches, target_permissions={'status': 'missing', 'records': []})
        with server.create_http_server(preferred_port=0)[0] as httpd, \
                patch.object(server, 'privacy_status', return_value=data):
            worker = threading.Thread(target=httpd.serve_forever, daemon=True)
            worker.start()
            try:
                check_contents(httpd.server_port, switches)
                with self.assertRaisesRegex(RuntimeError, 'switch readings'):
                    check_contents(httpd.server_port, dict(switches, auto_timezone='on'))
                data['target_permissions']['status'] = 'no_record'
                with self.assertRaisesRegex(RuntimeError, 'profile'):
                    check_contents(httpd.server_port, switches)
            finally:
                httpd.shutdown()
                worker.join(timeout=5)

    def test_stale_assets_are_rejected(self):
        with patch('smoke_packaged_windows.local_get', return_value=b'outdated'):
            with self.assertRaisesRegex(RuntimeError, 'asset'):
                check_contents(1, {})
