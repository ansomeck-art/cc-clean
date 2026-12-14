"""Pure domain-probe fixtures; no commands, network or private data reads."""
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from scan_diagnostics import DOMAIN_CONSISTENCY_DOMAINS, domain_consistency_check


class DomainConsistencyTests(unittest.TestCase):
    def rows(self, ip='8.8.8.8', country='US'):
        return [dict(domain=domain, ok=True, reachable=True, trace_available=True,
                     trace_state='verified', ip=ip, loc=country)
                for domain in DOMAIN_CONSISTENCY_DOMAINS]

    def missing(self, domain):
        return dict(domain=domain, ok=False, reachable=True, trace_available=False,
                    trace_state='missing', ip='', loc='', error='PRIVATE-ERROR')

    def unavailable(self, domain):
        return dict(domain=domain, ok=False, reachable=False, trace_available=False,
                    trace_state='unavailable', ip='', loc='', error='PRIVATE-CURL-STDERR')

    def check(self, rows, target='US'):
        result = domain_consistency_check(rows, target)
        serialized = json.dumps(result)
        self.assertNotIn('PRIVATE', serialized)
        self.assertEqual(result['fix_cmd'], '')
        self.assertEqual(set(result), {'id', 'title', 'status', 'severity', 'observed',
                                       'detail', 'fix_advice', 'fix_cmd'})
        return result

    def test_complete_fixed_eleven_same_exit_pass(self):
        result = self.check(self.rows())
        self.assertEqual(result['status'], 'PASS')
        self.assertIn('11/11', result['observed'])
        self.assertNotIn('8.8.8.8', json.dumps(result))

    def test_legacy_verified_rows_without_added_flags_remain_compatible(self):
        rows = self.rows()
        for row in rows:
            for key in ('trace_state', 'reachable', 'trace_available'):
                row.pop(key)
        self.assertEqual(self.check(rows)['status'], 'PASS')

    def test_ipv6_equivalent_text_is_one_exit(self):
        rows = self.rows(ip='2001:4860:4860::8888')
        rows[0]['ip'] = '2001:4860:4860:0000:0000:0000:0000:8888'
        rows[1]['ip'] = '2001:4860:4860:0:0:0:0:8888'
        self.assertEqual(self.check(rows)['status'], 'PASS')

    def test_ipv4_mapped_equivalent_is_not_a_second_exit(self):
        rows = self.rows()
        rows[0]['ip'] = '::ffff:8.8.8.8'
        self.assertEqual(self.check(rows)['status'], 'PASS')

    def test_single_connection_failure_is_unknown_not_exit_difference(self):
        rows = self.rows()
        rows[1] = self.unavailable(rows[1]['domain'])
        result = self.check(rows)
        self.assertEqual((result['status'], result['severity']), ('WARN', 'high'))
        self.assertIn('10/11', result['observed'])

    def test_failure_moving_between_api_and_download_does_not_create_fail(self):
        for index in (1, 3):
            with self.subTest(index=index):
                rows = self.rows()
                rows[index] = self.unavailable(rows[index]['domain'])
                self.assertEqual(self.check(rows)['status'], 'WARN')

    def test_http_missing_trace_is_info_and_never_partial_pass(self):
        rows = self.rows()
        rows[3] = self.missing(rows[3]['domain'])
        result = self.check(rows)
        self.assertEqual(result['status'], 'INFO')
        self.assertIn('downloads.claude.ai', result['detail'])

    def test_all_http_missing_trace_is_info_not_false_fail(self):
        rows = [self.missing(domain) for domain in DOMAIN_CONSISTENCY_DOMAINS]
        for count in (0, 1):
            result = self.check(self.rows()[:count] + rows[count:])
            self.assertEqual(result['status'], 'INFO')
            self.assertIn('无法比较出口', result['detail'])

    def test_legacy_missing_trace_with_default_fields_is_info(self):
        rows = self.rows()
        rows[3] = self.missing(rows[3]['domain'])
        rows[3].pop('trace_state')
        rows[3].update(colo='', http='', tls='', sni='', warp='off', gateway='off')
        self.assertEqual(self.check(rows)['status'], 'INFO')

    def test_confirmed_country_difference_survives_any_other_unknown(self):
        for kind in ('missing', 'unavailable', 'invalid'):
            with self.subTest(kind=kind):
                rows = self.rows()
                rows[1]['loc'] = 'CN'
                rows[3] = self.missing(rows[3]['domain'])
                rows[3]['trace_state'] = kind
                self.assertEqual((self.check(rows)['status'], self.check(rows)['severity']), ('FAIL', 'high'))

    def test_only_valid_cn_trace_with_missing_rest_still_fails(self):
        row = self.rows(country='CN')[4]
        self.assertEqual(self.check([row])['status'], 'FAIL')

    def test_same_country_distinct_exit_addresses_survive_unknown(self):
        rows = self.rows()
        rows[1]['ip'] = '1.1.1.1'
        rows[3] = self.unavailable(rows[3]['domain'])
        result = self.check(rows)
        self.assertEqual(result['status'], 'FAIL')
        self.assertNotIn('1.1.1.1', json.dumps(result))

    def test_primary_failure_does_not_hide_other_valid_differences(self):
        for country, ip in (('CN', '8.8.8.8'), ('US', '1.1.1.1')):
            with self.subTest(country=country):
                rows = self.rows()
                rows[0] = self.unavailable(rows[0]['domain'])
                rows[1].update(loc=country, ip=ip)
                self.assertEqual(self.check(rows)['status'], 'FAIL')

    def test_primary_failure_alone_does_not_use_any_fallback_egress(self):
        rows = self.rows()
        rows[0] = self.unavailable(rows[0]['domain'])
        rows[0]['fallback_egress'] = 'PRIVATE-FALLBACK'
        self.assertEqual(self.check(rows)['status'], 'WARN')

    def test_xx_zz_invalid_and_lowercase_countries_are_unknown(self):
        for country in ('XX', 'ZZ', 'us', 'U1', '', None, [], True, 'PRIVATE-COUNTRY'):
            with self.subTest(country=country):
                rows = self.rows()
                rows[1]['loc'] = country
                self.assertEqual(self.check(rows)['status'], 'WARN')

    def test_nonpublic_invalid_and_scoped_addresses_are_unknown(self):
        for address in ('127.0.0.1', '10.0.0.1', '198.18.0.1', '224.0.0.1', 'ff02::1',
                        '::', 'fe80::1', '2001:4860::1%PRIVATE', '8.8.8.8/32', '', None,
                        [], True, 'PRIVATE-IP'):
            with self.subTest(address=address):
                rows = self.rows()
                rows[1]['ip'] = address
                self.assertEqual(self.check(rows)['status'], 'WARN')

    def test_truthy_nonboolean_flags_are_not_verified(self):
        for key in ('ok', 'reachable', 'trace_available'):
            for value in (1, 'true', None, [], {}):
                with self.subTest(key=key, value=value):
                    rows = self.rows()
                    rows[1][key] = value
                    rows[1]['loc'] = 'CN'
                    self.assertEqual(self.check(rows)['status'], 'WARN')

    def test_explicit_bad_or_unknown_state_does_not_trust_apparent_country(self):
        for state in ('invalid', 'unavailable', 'PRIVATE-STATE', None, [], {}):
            with self.subTest(state=state):
                rows = self.rows()
                rows[1].update(trace_state=state, loc='CN')
                self.assertEqual(self.check(rows)['status'], 'WARN')

    def test_explicit_invalid_cleared_payload_is_not_treated_as_missing(self):
        rows = self.rows()
        rows[1] = self.missing(rows[1]['domain'])
        rows[1]['trace_state'] = 'invalid'
        self.assertEqual(self.check(rows)['status'], 'WARN')

    def test_missing_state_with_bad_partial_payload_is_unknown(self):
        for extra in ({'ip': '8.8.8.8'}, {'loc': 'CN'}, {'colo': 'SJC'}, {'http': 'h2'},
                      {'warp': 'on'}, {'ip': None}, {'trace_available': True}, {'ok': 0}):
            with self.subTest(extra=extra):
                rows = self.rows()
                rows[1] = self.missing(rows[1]['domain'])
                rows[1].update(extra)
                self.assertEqual(self.check(rows)['status'], 'WARN')

    def test_legacy_partial_trace_is_unknown_not_missing(self):
        rows = self.rows()
        rows[1] = self.missing(rows[1]['domain'])
        rows[1].pop('trace_state')
        rows[1]['loc'] = 'CN'
        self.assertEqual(self.check(rows)['status'], 'WARN')

    def test_missing_duplicate_and_foreign_rows_cannot_pass(self):
        for mode in ('missing', 'duplicate', 'foreign', 'suffix'):
            with self.subTest(mode=mode):
                rows = self.rows()
                if mode == 'missing':
                    rows.pop()
                elif mode == 'duplicate':
                    rows.append(dict(rows[0]))
                else:
                    rows.append(dict(rows[0], domain='PRIVATE-DOMAIN' if mode == 'foreign'
                                     else 'api.anthropic.com.PRIVATE'))
                self.assertEqual(self.check(rows)['status'], 'WARN')

    def test_duplicate_valid_risk_still_fails(self):
        rows = self.rows()
        rows.append(dict(rows[0], loc='CN'))
        self.assertEqual(self.check(rows)['status'], 'FAIL')

    def test_unknowns_and_empty_inputs_do_not_fail_or_pass(self):
        for value in (None, [], {}, 'PRIVATE', [None],
                      [self.unavailable(domain) for domain in DOMAIN_CONSISTENCY_DOMAINS]):
            with self.subTest(kind=type(value).__name__):
                self.assertEqual(self.check(value)['status'], 'WARN')

    def test_bad_target_is_not_echoed_and_cannot_create_country_mismatch(self):
        for target in ('PRIVATE-TARGET', 'XX', 'ZZ', None, [], {}):
            with self.subTest(target=target):
                self.assertEqual(self.check(self.rows(), target)['status'], 'WARN')

    def test_invalid_target_does_not_hide_confirmed_ip_difference(self):
        rows = self.rows()
        rows[1]['ip'] = '1.1.1.1'
        self.assertEqual(self.check(rows, None)['status'], 'FAIL')

    def test_sample_bound_does_not_hide_known_risk_within_checked_window(self):
        rows = self.rows()
        rows[1]['loc'] = 'CN'
        rows.extend([None] * 130)
        self.assertEqual(self.check(rows)['status'], 'FAIL')


if __name__ == '__main__':
    unittest.main()
