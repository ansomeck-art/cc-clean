"""Regression tests for alert/hard_leak kill policy, SSL root trust, log diagnostics, and pre-flight gate."""
import tempfile
import unittest
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import mac_platform
import protection
import server


class _FakeNetwork:
    def __init__(self, safe=True, reasons=()):
        self._safe = safe
        self._reasons = list(reasons)
        self.events = None

    def sample(self):
        return dict(safe=self._safe, reasons=list(self._reasons), interfaces=['utun4'], fingerprint='fp-1')

    def wait(self, timeout):
        return False


class _FakeProcesses:
    def __init__(self):
        self.terminated = []

    def candidates(self):
        return ['claude-pid-1']

    def terminate(self, identity):
        self.terminated.append(identity)
        return 'terminated'


class _FakeTelemetry:
    def __init__(self, state='safe', reason_codes=()):
        self._state = state
        self._codes = list(reason_codes)

    def set_callback(self, cb):
        pass

    def configure(self, interval_ms):
        pass

    def start(self):
        pass

    def stop(self):
        pass

    def sample(self):
        return dict(state=self._state, reason_codes=list(self._codes), field_types=[],
                    last_check_age_ms=1.0, last_scan_ms=1.0, backend='poll',
                    files_checked=1, event_seq=1)

    def acknowledge(self, seq):
        pass


class HardeningTests(unittest.TestCase):
    def _make_protector(self, policy, net_safe=True, net_reasons=(), tel_state='safe', tel_codes=()):
        now = [100.0]
        procs = _FakeProcesses()
        guard = protection.FastProtector(
            network_factory=lambda: _FakeNetwork(net_safe, net_reasons),
            process_factory=lambda: procs,
            telemetry_factory=lambda: _FakeTelemetry(tel_state, tel_codes),
            supported=True,
            clock=lambda: now[0],
            kill_policy=policy,
        )
        guard._network = _FakeNetwork(net_safe, net_reasons)
        guard._processes = procs
        guard._telemetry = _FakeTelemetry(tel_state, tel_codes)
        guard._enabled = True
        guard._state['running'] = True
        guard._state['enabled'] = True
        return guard, procs, now

    def test_alert_policy_never_terminates_even_on_hard_leak(self):
        guard, procs, now = self._make_protector('alert', net_safe=False, net_reasons=['tun_down'])
        guard.observe_pulse(dict(target='US', ok=True, loc='CN', colo='PVG', utun_up=False, changed_ip=False), now[0])
        guard._step()
        self.assertEqual(procs.terminated, [])
        self.assertEqual(guard.status()['status'], 'blocked')
        self.assertEqual(guard.status()['kill_policy'], 'alert')

    def test_hard_leak_policy_ignores_transient_and_unreachable_states(self):
        guard, procs, now = self._make_protector('hard_leak', net_safe=True, net_reasons=[])
        # Pending before first pulse: should NOT terminate
        guard._step()
        self.assertEqual(procs.terminated, [])
        self.assertEqual(guard.status()['status'], 'checking')

        # Transient remote_unreachable (timeout): must NOT terminate Claude!
        guard.observe_pulse(dict(target='US', ok=False, loc='', colo='', utun_up=True, changed_ip=False), now[0])
        guard._step()
        self.assertEqual(procs.terminated, [])
        self.assertIn('remote_unreachable', guard.status()['reason_codes'])
        self.assertEqual(guard.status()['action_reason_codes'], [])

    def test_hard_leak_policy_terminates_on_explicit_restricted_egress_or_tun_down(self):
        guard, procs, now = self._make_protector('hard_leak', net_safe=True, net_reasons=[])
        guard.observe_pulse(dict(target='US', ok=True, loc='CN', colo='PVG', utun_up=True, changed_ip=False), now[0])
        guard._step()
        self.assertEqual(procs.terminated, ['claude-pid-1'])
        self.assertIn('restricted_egress', guard.status()['action_reason_codes'])

    def test_prefs_default_is_alert_and_validates_protection_mode(self):
        self.assertEqual(server.PREFS_DEFAULTS['protection_mode'], 'alert')
        self.assertEqual(server._validate_prefs({'protection_mode': 'hard_leak'})['protection_mode'], 'hard_leak')
        with self.assertRaises(ValueError):
            server._validate_prefs({'protection_mode': 'fail_closed'})

    def test_custom_root_trust_detects_regionguard_and_avoids_corp_false_fail(self):
        rg_dump = (
            "Number of trusted certs = 2\n"
            "Cert 0: RegionGuard Telemetry Filter\n"
            "   Number of trust settings : 1\n"
            "   Trust Setting 0:\n"
            "      Policy OID            : SSL\n"
            "      Result Type           : kSecTrustSettingsResultTrustRoot\n"
            "Cert 1: RegionGuard Restricted HTTPS CA\n"
            "   Number of trust settings : 1\n"
            "   Trust Setting 0:\n"
            "      Policy OID            : SSL\n"
            "      Result Type           : kSecTrustSettingsResultTrustRoot\n"
        )
        res = mac_platform.inspect_custom_root_trust(
            lambda args, timeout=4: (0, rg_dump, '') if '-d' not in args else (1, '', 'No Trust Settings were found.')
        )
        self.assertEqual(res['status'], 'FAIL')
        self.assertEqual(res['severity'], 'critical')
        self.assertIn('RegionGuard Telemetry Filter', res['observed'])

        corp_dump = (
            "Number of trusted certs = 1\n"
            "Cert 0: Acme Internal Dev Root CA\n"
            "   Number of trust settings : 1\n"
            "   Trust Setting 0:\n"
            "      Policy OID            : SSL\n"
            "      Result Type           : kSecTrustSettingsResultTrustRoot\n"
        )
        res_corp = mac_platform.inspect_custom_root_trust(
            lambda args, timeout=4: (0, corp_dump, '') if '-d' not in args else (1, '', 'No Trust Settings were found.')
        )
        self.assertEqual(res_corp['status'], 'WARN')
        self.assertEqual(res_corp['severity'], 'low')

        denied_dump = (
            "Number of trusted certs = 1\n"
            "Cert 0: RegionGuard Telemetry Filter\n"
            "   Number of trust settings : 1\n"
            "   Trust Setting 0:\n"
            "      Policy OID            : SSL\n"
            "      Result Type           : kSecTrustSettingsResultDeny\n"
        )
        res_denied = mac_platform.inspect_custom_root_trust(
            lambda args, timeout=4: (0, denied_dump, '') if '-d' not in args else (1, '', 'No Trust Settings were found.')
        )
        self.assertEqual(res_denied['status'], 'PASS')

    def test_claude_main_log_proxy_and_refusal_classification(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / 'main.log'
            log.write_text(
                "2026-11-29 00:38:40 [info] [bootPreconnect] proxy for https://claude.ai resolved in 305 ms (direct)\n"
                "2026-11-29 00:38:48 [warn] [my-access] API returned 403 (refused)\n"
                "2026-11-29 00:38:48 [error] Failed to fetch skills list: 403 <json error=permission_error code=unknown>\n"
                "2026-11-29 00:38:48 [info] [signin] window 1 at the logout page (involuntary=1: yes; allSessions: no)\n",
                encoding='utf-8',
            )
            proxy_chk, ref_chk = mac_platform.inspect_claude_main_log_checks(log)
            self.assertEqual(proxy_chk['status'], 'PASS')
            self.assertIn('direct', proxy_chk['observed'])
            self.assertEqual(ref_chk['status'], 'WARN')
            self.assertIn('403 refused=1', ref_chk['observed'])
            self.assertIn('强制登出=1', ref_chk['observed'])

            log.write_text(
                "2026-11-29 01:00:00 [info] [bootPreconnect] proxy for https://claude.ai resolved in 12 ms (PROXY 127.0.0.1:8888)\n"
                "2026-11-29 01:00:01 [error] region_blocked\n",
                encoding='utf-8',
            )
            proxy_chk2, ref_chk2 = mac_platform.inspect_claude_main_log_checks(log)
            self.assertEqual(proxy_chk2['status'], 'WARN')
            self.assertNotIn('8888', proxy_chk2['observed'])
            self.assertEqual(ref_chk2['status'], 'FAIL')

    def test_preflight_gate_only_blocks_on_hard_facts(self):
        # Noisy signals only: bare-curl cf_challenge + legacy statsig down + Business weak signal => CAUTION, NOT BLOCK
        cats_noisy = {
            'ip': {'checks': [
                {'id': 'cf_trace', 'status': 'PASS', 'severity': 'low', 'observed': 'US'},
                {'id': 'ip_reputation_signals', 'status': 'INFO', 'severity': 'low', 'observed': 'Business'},
            ]},
            'net': {'checks': [
                {'id': 'killswitch_routes', 'status': 'PASS', 'severity': 'low', 'observed': 'TUN'},
                {'id': 'proxy_latency', 'status': 'WARN', 'severity': 'low', 'observed': '1500ms'},
            ]},
            'os': {'checks': [
                {'id': 'sys_country', 'status': 'PASS', 'severity': 'low', 'observed': 'US'},
                {'id': 'sys_timezone', 'status': 'PASS', 'severity': 'low', 'observed': 'America/New_York'},
                {'id': 'custom_root_trust', 'status': 'PASS', 'severity': 'low', 'observed': 'clean'},
            ]},
        }
        tp_noisy = [
            {'name': 'Claude Login Edge', 'category': 'edge', 'ok': True, 'blocked': False, 'cf_challenge': True},
            {'name': 'Stripe JS', 'category': 'critical', 'ok': True},
            {'name': 'Stripe API', 'category': 'critical', 'ok': True},
            {'name': 'Anthropic Statsig (旧版)', 'category': 'legacy', 'ok': False},
        ]
        gate = server.build_preflight_gate(cats_noisy, {'loc': 'US'}, tp_noisy)
        self.assertEqual(gate['status'], 'CAUTION')
        self.assertEqual(gate['block_reasons'], [])

        # Hard fact: Stripe JS fails OR custom_root_trust FAIL => BLOCK
        tp_bad_stripe = list(tp_noisy)
        tp_bad_stripe[1] = {'name': 'Stripe JS', 'category': 'critical', 'ok': False}
        gate_stripe = server.build_preflight_gate(cats_noisy, {'loc': 'US'}, tp_bad_stripe)
        self.assertEqual(gate_stripe['status'], 'BLOCK')
        self.assertTrue(any('Stripe JS' in r for r in gate_stripe['block_reasons']))

        cats_cert = {**cats_noisy, 'os': {'checks': [
            {'id': 'sys_country', 'status': 'PASS', 'severity': 'low', 'observed': 'US'},
            {'id': 'sys_timezone', 'status': 'PASS', 'severity': 'low', 'observed': 'America/New_York'},
            {'id': 'custom_root_trust', 'status': 'FAIL', 'severity': 'critical', 'observed': 'RegionGuard Telemetry Filter'},
        ]}}
        gate_cert = server.build_preflight_gate(cats_cert, {'loc': 'US'}, [tp_noisy[1], tp_noisy[2]])
        self.assertEqual(gate_cert['status'], 'BLOCK')
        self.assertTrue(any('SSL 根证书' in r for r in gate_cert['block_reasons']))


if __name__ == '__main__':
    unittest.main()
