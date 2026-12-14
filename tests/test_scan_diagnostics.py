"""Pure fixtures: no system commands, private files or network probes."""
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from scan_diagnostics import mac_killswitch_check, power_wake_check, proxy_latency_check


class TunnelDiagnosticsTests(unittest.TestCase):
    def check(self, tun=True, routes=0, dns=0):
        return mac_killswitch_check(tun_up=tun, non_tun_default_count=routes,
                                   scoped_private_dns_count=dns)

    def test_existing_backup_warning_is_retained_without_claiming_a_leak(self):
        row = self.check(routes=1, dns=2)
        self.assertEqual(row['status'], 'WARN')
        self.assertIn('默认路由 1 项', row['observed'])
        self.assertIn('私网 DNS 2 项', row['observed'])
        self.assertIn('不能据此断言正在泄漏', row['detail'])

    def test_no_backup_cannot_prove_a_killswitch(self):
        row = self.check()
        self.assertEqual(row['status'], 'INFO')
        self.assertIn('系统级阻断尚未验证', row['detail'])

    def test_confirmed_no_tun_remains_failure(self):
        row = self.check(tun=False)
        self.assertEqual(row['status'], 'FAIL')
        self.assertEqual(row['severity'], 'high')

    def test_unknown_or_malformed_tun_is_not_confirmed_absence(self):
        for value in (None, 0, 1, '', 'true', [], {}):
            with self.subTest(value=value):
                row = self.check(tun=value)
                self.assertEqual(row['status'], 'INFO')
                self.assertIn('TUN 状态未知', row['observed'])

    def test_unknown_counts_cannot_become_confirmed_zero(self):
        for value in (None, True, False, -1, 0.0, '0', [], {}, 2 ** 63):
            with self.subTest(value=value):
                for field in ('routes', 'dns'):
                    row = self.check(**{field: value})
                    self.assertEqual(row['status'], 'INFO')
                    self.assertIn('未知', row['observed'])

    def test_known_backup_warns_even_if_other_count_unknown(self):
        self.assertEqual(self.check(routes=1, dns=None)['status'], 'WARN')
        self.assertEqual(self.check(routes=None, dns=1)['status'], 'WARN')

    def test_route_dns_inputs_never_echo_values(self):
        row = self.check(routes='PRIVATE-IP-AND-PATH', dns=['PRIVATE-DNS'])
        self.assertNotIn('PRIVATE', json.dumps(row))
        self.assertEqual(row['fix_cmd'], '')

    def test_no_combination_claims_pass(self):
        for tun in (True, False, None):
            for routes in (0, 1, None):
                for dns in (0, 1, None):
                    self.assertNotEqual(self.check(tun, routes, dns)['status'], 'PASS')


class HttpDurationDiagnosticsTests(unittest.TestCase):
    def row(self, milliseconds, **extra):
        return dict(ok=True, latency_ms=milliseconds, **extra)

    def test_fast_complete_samples_only_describe_http_total(self):
        row = proxy_latency_check([self.row(100), self.row(900)])
        self.assertEqual(row['status'], 'PASS')
        self.assertIn('500.0 ms', row['observed'])
        self.assertIn('2/2', row['observed'])
        self.assertIn('并非 RTT', row['detail'])
        self.assertIn('未采集分阶段计时', row['detail'])
        self.assertNotIn('节点响应速度良好', row['detail'])

    def test_warning_thresholds_preserve_existing_boundaries(self):
        for milliseconds, status, severity in ((1200, 'PASS', 'low'),
                                                (1200.1, 'WARN', 'low'),
                                                (2500, 'WARN', 'low'),
                                                (2500.1, 'WARN', 'high')):
            with self.subTest(milliseconds=milliseconds):
                row = proxy_latency_check([self.row(milliseconds)])
                self.assertEqual((row['status'], row['severity']), (status, severity))

    def test_zero_duration_is_a_number_not_missing(self):
        self.assertEqual(proxy_latency_check([self.row(0)])['status'], 'PASS')

    def test_empty_all_failed_and_malformed_inputs_remain_unknown(self):
        for value in (None, [], {}, 'PRIVATE', [None], [{'ok': False, 'latency_ms': 6000}]):
            with self.subTest(value=value):
                self.assertEqual(proxy_latency_check(value)['status'], 'INFO')

    def test_failed_or_missing_rows_do_not_let_fast_subset_pass(self):
        for missing in ({'ok': False, 'latency_ms': 6000}, {}, None):
            with self.subTest(missing=missing):
                row = proxy_latency_check([self.row(20), missing])
                self.assertEqual(row['status'], 'INFO')
                self.assertIn('1/2', row['observed'])

    def test_confirmed_slow_sample_is_not_hidden_by_other_unknown_rows(self):
        row = proxy_latency_check([self.row(3000), {}])
        self.assertEqual((row['status'], row['severity']), ('WARN', 'high'))
        self.assertIn('仅代表有效样本', row['detail'])

    def test_nonfinite_bool_negative_and_string_timings_are_unknown(self):
        for value in (float('nan'), float('inf'), -1, True, False, '20', 10 ** 500):
            with self.subTest(value=type(value).__name__):
                self.assertEqual(proxy_latency_check([self.row(value)])['status'], 'INFO')

    def test_http_without_trace_is_timed_without_claiming_exit_validation(self):
        row = proxy_latency_check([{'ok': False, 'reachable': True, 'latency_ms': 1300}])
        self.assertEqual(row['status'], 'WARN')
        self.assertIn('1/1', row['observed'])

    def test_truthy_completion_flags_are_not_proof(self):
        for value in (1, 'true', [], {}):
            self.assertEqual(proxy_latency_check([{'ok': value, 'latency_ms': 10}])['status'], 'INFO')

    def test_endpoint_payload_and_raw_error_are_not_returned(self):
        row = proxy_latency_check([self.row(3000, domain='PRIVATE-HOST',
                                          ip='PRIVATE-IP', error='PRIVATE-ERROR',
                                          body='PRIVATE-BODY', path='PRIVATE-PATH')])
        self.assertNotIn('PRIVATE', json.dumps(row))
        self.assertEqual(row['fix_cmd'], '')

    def test_sample_limit_is_explicit_unknown(self):
        self.assertEqual(proxy_latency_check([self.row(10)] * 129)['status'], 'INFO')

    def test_numeric_profile_explains_wall_time_without_changing_penalty(self):
        timing = dict(http_code=200, dns_ms=2, connect_ready_ms=1800, tls_ready_ms=2300,
                      ttfb_ms=2700, total_ms=2900, local_overhead_ms=100, redirects=0)
        result = proxy_latency_check([self.row(3000, timing=timing)])
        self.assertEqual((result['status'], result['severity']), ('WARN', 'high'))
        self.assertIn('连接就绪 1800.0 ms', result['detail'])
        self.assertIn('累计时刻', result['detail'])
        self.assertIn('本地启动/调度差额 100.0 ms', result['detail'])
        self.assertNotIn('未采集分阶段', result['detail'])

    def test_bad_or_partial_timing_cannot_supply_fake_zero_phase(self):
        for timing in ({'dns_ms': 'PRIVATE'}, {'dns_ms': 0}, None):
            result = proxy_latency_check([self.row(3000, timing=timing)])
            self.assertIn('未采集分阶段', result['detail'])
            self.assertNotIn('PRIVATE', json.dumps(result))

    def test_longest_interval_requires_complete_ordered_single_request_timings(self):
        profile = dict(http_code=200, dns_ms=2, connect_ready_ms=7.4, tls_ready_ms=2039.5,
                       ttfb_ms=2464.4, total_ms=2464.4, local_overhead_ms=198.7, redirects=0)
        full = self.row(2663.1, timing=profile)
        self.assertIn("连接建立至 TLS 就绪（2032.1 ms）", proxy_latency_check([full])["observed"])
        for change in (dict(redirects=1), dict(connect_ready_ms=0), dict(ttfb_ms=30)):
            result = proxy_latency_check([full, self.row(2663.1, timing={**profile, **change})])
            self.assertNotIn("耗时最长", result["observed"])
            self.assertEqual(result["status"], "WARN")
        self.assertNotIn("耗时最长", proxy_latency_check([full, self.row(3000)])["observed"])

    def test_timing_from_failed_row_does_not_explain_completed_samples(self):
        timing = dict(http_code=0, dns_ms=2, connect_ready_ms=0, tls_ready_ms=0,
                      ttfb_ms=0, total_ms=6000, local_overhead_ms=1, redirects=0)
        result = proxy_latency_check([self.row(3000), {'ok': False, 'latency_ms': 6001, 'timing': timing}])
        self.assertIn('有效耗时 1/2', result['observed'])
        self.assertIn('未采集分阶段', result['detail'])


class PowerWakeDiagnosticsTests(unittest.TestCase):
    def profile(self, name='AC Power', powernap=0, tcpkeepalive=0, womp=0):
        return '%s:\n powernap %s\n tcpkeepalive %s\n womp %s\n' % (
            name, powernap, tcpkeepalive, womp)

    def test_all_checked_flags_explicitly_zero_in_each_profile(self):
        row = power_wake_check(self.profile() + self.profile('Battery Power'))
        self.assertEqual(row['status'], 'PASS')
        self.assertIn('配置 2 组', row['observed'])
        self.assertIn('不修改电源策略', row['detail'])

    def test_any_known_enabled_flag_warns_without_claiming_sent_traffic(self):
        for key in ('powernap', 'tcpkeepalive', 'womp'):
            with self.subTest(key=key):
                row = power_wake_check(self.profile(**{key: 1}))
                self.assertEqual(row['status'], 'WARN')
                self.assertIn('不能据此推断正在发送流量', row['detail'])

    def test_positive_flag_has_priority_over_other_missing_or_bad_fields(self):
        row = power_wake_check('AC Power:\n womp 1\n powernap PRIVATE\n')
        self.assertEqual(row['status'], 'WARN')
        self.assertNotIn('PRIVATE', json.dumps(row))

    def test_empty_foreign_and_incomplete_output_are_not_pass(self):
        for value in ('', 'PRIVATE', 'AC Power:\n womp 0', 'AC Power:',
                      self.profile() + 'Battery Power:\n womp 0',
                      self.profile(name='Unknown Profile'),
                      'powernap 0\n tcpkeepalive 0\n womp 0', None):
            with self.subTest(value=value):
                self.assertEqual(power_wake_check(value)['status'], 'INFO')

    def test_unreadable_or_nonboolean_readability_cannot_prove_configuration(self):
        for readable in (False, None, 1, 'true'):
            with self.subTest(readable=readable):
                self.assertEqual(power_wake_check(self.profile(womp=1), readable=readable)['status'], 'INFO')

    def test_invalid_duplicate_or_nonbinary_known_value_is_unknown(self):
        for suffix in (' womp 0\n', ' womp 2\n', ' womp PRIVATE\n', ' womp 0 trailing\n'):
            with self.subTest(suffix=suffix):
                self.assertEqual(power_wake_check(self.profile() + suffix)['status'], 'INFO')

    def test_wrong_key_name_and_embedded_warning_text_cannot_trigger_flag(self):
        output = self.profile() + ' notwomp 1\n note powernap 1\n PRIVATE womp 1\n'
        self.assertEqual(power_wake_check(output)['status'], 'PASS')

    def test_private_profile_names_paths_and_values_never_leave_parser(self):
        output = self.profile() + '\nPRIVATE-PROFILE:\n hibernatefile /PRIVATE/PATH\n'
        row = power_wake_check(output)
        self.assertEqual(row['status'], 'INFO')
        self.assertNotIn('PRIVATE', json.dumps(row))
        self.assertEqual(row['fix_cmd'], '')

    def test_large_output_is_limited_unknown(self):
        self.assertEqual(power_wake_check(self.profile() + 'X' * 65536)['status'], 'INFO')


if __name__ == '__main__':
    unittest.main()
