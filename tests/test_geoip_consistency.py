"""Synthetic GeoIP votes only; no requests, user addresses or server import."""
import copy
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from scan_diagnostics import geoip_consistency_check


SOURCES = (
    'Cloudflare (claude.ai)', 'IPinfo', 'ip-api.com', 'ipapi.is', 'ipwho.is',
    'ip2location.io', 'api.ip.sb', 'db-ip.com', 'geojs.io', 'ifconfig.co',
    'RIPE MaxMind',
)
RESTRICTED = ('CN', 'HK', 'MO', 'RU', 'BY', 'KP', 'IR', 'CU', 'SY')


class GeoipConsistencyTests(unittest.TestCase):
    def rows(self, address='8.8.8.8', country='US'):
        return [dict(source=source, status='OK', ip=address, country=country,
                     city='PRIVATE-CITY', org='PRIVATE-ORG', error='PRIVATE-ERROR')
                for source in SOURCES]

    def diagnose(self, rows, egress='8.8.8.8', target='US', **kwargs):
        result = geoip_consistency_check(rows, egress, target, **kwargs)
        self.assertEqual(result['id'], 'geoip_consistency')
        self.assertIn(result['status'], ('PASS', 'WARN', 'FAIL', 'INFO'))
        self.assertTrue({'title', 'observed', 'detail', 'severity'} <= result.keys())
        encoded = json.dumps(result, ensure_ascii=False)
        for secret in ('PRIVATE', '8.8.8.8', '8.8.4.4', '1.1.1.1',
                       '2001:4860:4860::8888', '2001:4860:4860:0000:0000:0000:0000:8888'):
            self.assertNotIn(secret, encoded)
        return result

    def test_all_eleven_valid_same_exit_target_votes_pass(self):
        self.assertEqual(self.diagnose(self.rows())['status'], 'PASS')

    def test_another_supported_target_is_not_hardcoded_to_us(self):
        self.assertEqual(self.diagnose(self.rows(country='SG'), target='SG')['status'], 'PASS')

    def test_equivalent_ipv6_spellings_are_the_same_exit(self):
        rows = self.rows(address='2001:4860:4860::8888')
        rows[4]['ip'] = '2001:4860:4860:0000:0000:0000:0000:8888'
        result = self.diagnose(rows, egress='2001:4860:4860:0:0:0:0:8888')
        self.assertEqual(result['status'], 'PASS')

    def test_ipv4_mapped_address_normalizes_to_the_same_ipv4_exit(self):
        rows = self.rows()
        rows[3]['ip'] = '::ffff:8.8.8.8'
        self.assertEqual(self.diagnose(rows)['status'], 'PASS')

    def test_all_nine_restricted_countries_take_priority_over_incomplete_sources(self):
        for country in RESTRICTED:
            with self.subTest(country=country):
                rows = self.rows()
                rows[0]['country'] = country
                rows[1] = dict(source=SOURCES[1], status='ERR', error='PRIVATE-ERROR')
                rows[2]['country'] = 'CA'
                result = self.diagnose(rows)
                self.assertEqual((result['status'], result['severity']), ('FAIL', 'critical'))

    def test_single_trusted_cn_vote_cannot_be_hidden_by_missing_coverage(self):
        result = self.diagnose([dict(source='IPinfo', status='OK', ip='8.8.8.8', country='CN')])
        self.assertEqual((result['status'], result['severity']), ('FAIL', 'critical'))

    def test_restricted_vote_is_not_erased_by_an_invalid_target(self):
        rows = self.rows()
        rows[0]['country'] = 'CN'
        result = self.diagnose(rows, target=None)
        self.assertEqual((result['status'], result['severity']), ('FAIL', 'critical'))

    def test_same_exit_nonrestricted_country_disagreement_warns_high(self):
        rows = self.rows()
        rows[2]['country'] = 'CA'
        rows[8]['country'] = 'AU'
        result = self.diagnose(rows)
        self.assertEqual((result['status'], result['severity']), ('WARN', 'high'))

    def test_valid_other_country_is_not_converted_to_target_confirmation(self):
        result = self.diagnose(self.rows(country='DE'))
        self.assertEqual((result['status'], result['severity']), ('WARN', 'high'))

    def test_another_exit_restricted_result_cannot_vote_on_current_exit(self):
        rows = self.rows()
        rows[9].update(ip='8.8.4.4', country='CN')
        result = self.diagnose(rows)
        self.assertIn(result['status'], ('INFO', 'WARN'))

    def test_another_exit_nonrestricted_result_is_unknown_not_country_conflict_proof(self):
        rows = self.rows()
        rows[9].update(ip='1.1.1.1', country='AU')
        self.assertIn(self.diagnose(rows)['status'], ('INFO', 'WARN'))

    def test_failed_source_cannot_supply_a_restricted_vote(self):
        rows = self.rows()
        rows[3].update(status='ERR', country='CN')
        self.assertIn(self.diagnose(rows)['status'], ('INFO', 'WARN'))

    def test_truthy_or_alternate_success_labels_are_not_ok(self):
        for status in (True, 1, 'ok', 'success', None, [], {}):
            with self.subTest(status=status):
                rows = self.rows()
                rows[3].update(status=status, country='CN')
                self.assertIn(self.diagnose(rows)['status'], ('INFO', 'WARN'))

    def test_missing_source_never_produces_full_pass(self):
        self.assertIn(self.diagnose(self.rows()[:-1])['status'], ('INFO', 'WARN'))

    def test_duplicate_source_is_not_a_second_independent_confirmation(self):
        rows = self.rows()
        rows.append(copy.deepcopy(rows[0]))
        self.assertIn(self.diagnose(rows)['status'], ('INFO', 'WARN'))

    def test_duplicate_cannot_fill_in_for_an_unqueried_source(self):
        rows = self.rows()[:-1]
        rows.append(copy.deepcopy(rows[0]))
        self.assertIn(self.diagnose(rows)['status'], ('INFO', 'WARN'))

    def test_duplicate_cn_evidence_survives_both_row_orders(self):
        for restricted_first in (False, True):
            with self.subTest(restricted_first=restricted_first):
                rows = self.rows()
                duplicate = copy.deepcopy(rows[0])
                duplicate['country'] = 'CN'
                if restricted_first:
                    rows.insert(0, duplicate)
                else:
                    rows.append(duplicate)
                result = self.diagnose(rows)
                self.assertEqual((result['status'], result['severity']), ('FAIL', 'critical'))

    def test_duplicate_same_exit_country_conflict_is_not_silently_first_vote_wins(self):
        rows = self.rows()
        duplicate = copy.deepcopy(rows[0])
        duplicate['country'] = 'CA'
        rows.append(duplicate)
        result = self.diagnose(rows)
        self.assertEqual((result['status'], result['severity']), ('WARN', 'high'))

    def test_duplicate_with_invalid_address_cannot_supply_a_cn_vote(self):
        rows = self.rows()
        duplicate = copy.deepcopy(rows[0])
        duplicate.update(ip='10.0.0.1', country='CN')
        rows.append(duplicate)
        self.assertIn(self.diagnose(rows)['status'], ('INFO', 'WARN'))

    def test_unknown_source_is_never_trusted_or_echoed(self):
        rows = self.rows()
        rows[5].update(source='PRIVATE-UNKNOWN-PROVIDER', country='CN')
        self.assertIn(self.diagnose(rows)['status'], ('INFO', 'WARN'))

    def test_extra_unknown_source_prevents_full_coverage_claim(self):
        rows = self.rows()
        rows.append(dict(source='PRIVATE-UNKNOWN-PROVIDER', status='OK', ip='8.8.8.8', country='CN'))
        self.assertIn(self.diagnose(rows)['status'], ('INFO', 'WARN'))

    def test_country_requires_a_valid_uppercase_iso2_label(self):
        for country in (None, [], {}, True, 1, '', 'us', 'USA', 'CN ', 'XX', 'ZZ'):
            with self.subTest(country=country):
                rows = self.rows()
                rows[2]['country'] = country
                self.assertIn(self.diagnose(rows)['status'], ('INFO', 'WARN'))

    def test_bad_target_cannot_become_a_confirmed_match(self):
        for target in (None, [], {}, True, 'us', 'USA', 'XX', 'ZZ', 'PRIVATE-TARGET'):
            with self.subTest(target=target):
                self.assertIn(self.diagnose(self.rows(), target=target)['status'], ('INFO', 'WARN'))

    def test_matching_non_iso_country_and_target_do_not_create_a_pass(self):
        for invalid_code in ('AA', 'QQ', 'XY'):
            with self.subTest(invalid_code=invalid_code):
                result = self.diagnose(self.rows(country=invalid_code), target=invalid_code)
                self.assertIn(result['status'], ('INFO', 'WARN'))

    def test_invalid_addresses_are_unknown_even_beside_apparent_cn(self):
        for address in (None, [], {}, True, 1, '', 'PRIVATE-IP', '10.0.0.1',
                        '127.0.0.1', '192.0.2.1', '198.18.0.1', '224.0.0.1',
                        '0.0.0.0', '255.255.255.255', '::', '::1', 'fc00::1',
                        'fe80::1', 'ff02::1', '2001:4860::1%PRIVATE'):
            with self.subTest(kind=type(address).__name__, address=str(address)):
                rows = self.rows()
                rows[0].update(ip=address, country='CN')
                self.assertIn(self.diagnose(rows)['status'], ('INFO', 'WARN'))

    def test_invalid_egress_cannot_make_any_source_a_trusted_vote(self):
        for egress in (None, [], True, '', 'PRIVATE-IP', '10.0.0.1', '192.0.2.1'):
            with self.subTest(kind=type(egress).__name__):
                self.assertIn(self.diagnose(self.rows(country='CN'), egress=egress)['status'], ('INFO', 'WARN'))

    def test_missing_and_malformed_rows_remain_unverified_without_exceptions(self):
        for rows in (None, [], {}, 'PRIVATE-ROWS', [None], [True], [[]],
                     [dict(source='IPinfo', country='US')]):
            with self.subTest(kind=type(rows).__name__):
                self.assertIn(self.diagnose(rows)['status'], ('INFO', 'WARN'))

    def test_unknown_row_beside_trusted_restricted_country_cannot_suppress_fail(self):
        rows = self.rows()
        rows[3]['country'] = 'CN'
        rows.extend([None, dict(source='PRIVATE-UNKNOWN-PROVIDER')])
        result = self.diagnose(rows)
        self.assertEqual((result['status'], result['severity']), ('FAIL', 'critical'))

    def test_configured_restricted_country_policy_is_honored(self):
        rows = self.rows()
        rows[1]['country'] = 'CA'
        result = self.diagnose(rows, restricted_countries=frozenset(('CA',)))
        self.assertEqual((result['status'], result['severity']), ('FAIL', 'critical'))

    def test_no_input_mutation_and_no_file_network_or_subprocess_io(self):
        rows = self.rows()
        before = copy.deepcopy(rows)
        with patch('builtins.open', side_effect=AssertionError('unexpected file IO')), \
                patch('socket.socket', side_effect=AssertionError('unexpected network IO')), \
                patch('subprocess.run', side_effect=AssertionError('unexpected subprocess')):
            result = self.diagnose(rows)
        self.assertEqual(result['status'], 'PASS')
        self.assertEqual(rows, before)


if __name__ == '__main__':
    unittest.main()
