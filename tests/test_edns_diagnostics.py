"""Pure EDNS fixtures: no requests, system settings or user data reads."""
import ast
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from scan_diagnostics import edns_check


class EdnsDiagnosticsTests(unittest.TestCase):
    def data(self, address='8.8.8.8', geo='United States, PRIVATE-CITY, PRIVATE-ISP', **extra):
        return {'dns': dict(ip=address, geo=geo, **extra)}

    def check(self, data, ok=True, egress='1.1.1.1', target='US'):
        result = edns_check(ok, data, egress_ip=egress, target_code=target)
        encoded = json.dumps(result)
        self.assertNotIn('PRIVATE', encoded)
        for address in ('8.8.8.8', '1.1.1.1', '2001:4860:4860::8888'):
            self.assertNotIn(address, encoded)
        self.assertEqual(set(result), {'id', 'title', 'status', 'severity', 'observed',
                                       'detail', 'fix_advice', 'fix_cmd'})
        self.assertEqual(result['id'], 'edns_leak')
        self.assertEqual(result['fix_cmd'], '')
        return result

    def test_valid_target_response_only_claims_this_probe(self):
        result = self.check(self.data())
        self.assertEqual(result['status'], 'PASS')
        self.assertIn('本次', result['detail'])
        self.assertNotIn('无本地 DNS 泄漏', result['detail'])
        self.assertNotIn('全局无泄漏', result['detail'])

    def test_all_existing_target_countries_are_supported(self):
        countries = {'US': 'United States', 'SG': 'Singapore', 'JP': 'Japan',
                     'GB': 'United Kingdom', 'TW': 'Taiwan', 'AU': 'Australia',
                     'CA': 'Canada', 'DE': 'Germany'}
        for target, geo in countries.items():
            with self.subTest(target=target):
                self.assertEqual(self.check(self.data(geo=geo + ', PRIVATE-CITY'), target=target)['status'], 'PASS')

    def test_truthy_success_is_not_a_successful_probe(self):
        for ok in (False, None, 0, 1, 'true', [], {}):
            with self.subTest(ok=ok):
                self.assertEqual(self.check(self.data(), ok=ok)['status'], 'WARN')

    def test_failed_probe_does_not_trust_apparent_restricted_fields(self):
        result = self.check(self.data(geo='China, PRIVATE-CITY', country_code='CN'), ok=False)
        self.assertEqual(result['status'], 'WARN')

    def test_malformed_outer_or_dns_objects_are_unknown_not_exceptions(self):
        for data in (None, [], 'PRIVATE-RESPONSE', True, {}, {'dns': None},
                     {'dns': []}, {'dns': 'PRIVATE-DNS'}, {'dns': True}):
            with self.subTest(kind=type(data).__name__):
                self.assertEqual(self.check(data)['status'], 'WARN')

    def test_empty_response_and_empty_egress_never_pass(self):
        self.assertEqual(self.check({'dns': {}}, egress='')['status'], 'WARN')

    def test_target_country_label_cannot_replace_missing_resolver_address(self):
        for data in ({'dns': {'geo': 'United States'}}, self.data(address='')):
            self.assertEqual(self.check(data)['status'], 'WARN')

    def test_bad_address_types_stay_unknown(self):
        for address in (None, [], {}, True, False, 1, 0, 'PRIVATE-ADDRESS'):
            with self.subTest(kind=type(address).__name__):
                self.assertEqual(self.check(self.data(address=address))['status'], 'WARN')

    def test_nonpublic_nonunicast_and_scoped_addresses_stay_unknown(self):
        for address in ('127.0.0.1', '10.0.0.1', '172.16.0.1', '192.168.0.1',
                        '198.18.0.1', '192.0.2.1', '224.0.0.1', '0.0.0.0',
                        '255.255.255.255', '::', '::1', 'fc00::1', 'fe80::1',
                        'ff02::1', '2001:4860::1%PRIVATE', '8.8.8.8/32'):
            with self.subTest(address=address):
                self.assertEqual(self.check(self.data(address=address))['status'], 'WARN')

    def test_invalid_geo_types_and_empty_geo_do_not_crash_or_pass(self):
        for geo in (None, [], {}, True, False, 1, '', '   '):
            with self.subTest(kind=type(geo).__name__):
                self.assertEqual(self.check(self.data(geo=geo))['status'], 'WARN')

    def test_oversize_geo_is_unknown(self):
        self.assertEqual(self.check(self.data(geo='United States, ' + 'PRIVATE' * 4096))['status'], 'WARN')

    def test_geo_control_characters_do_not_become_country_confirmation(self):
        for control in ('\n', '\r', '\t', '\x00', '\x7f'):
            with self.subTest(control=repr(control)):
                self.assertEqual(self.check(self.data(geo='United States,' + control + 'PRIVATE'))['status'], 'WARN')

    def test_failure_and_unknown_extra_fields_do_not_leak_raw_errors(self):
        data = self.data()
        data.update(error='PRIVATE-STDERR', redirect='https://PRIVATE-TOKEN.invalid',
                    path='/PRIVATE/PATH', cookie='PRIVATE-COOKIE')
        self.assertEqual(self.check(data, ok=False)['status'], 'WARN')
        self.assertEqual(self.check(data)['status'], 'PASS')

    def test_restricted_country_name_prefix_keeps_critical_failure(self):
        for geo in ('China, PRIVATE-CITY', 'Hong Kong, PRIVATE-CITY', 'Macao, PRIVATE-CITY',
                    'Macau, PRIVATE-CITY'):
            with self.subTest(country=geo.split(',')[0]):
                result = self.check(self.data(geo=geo))
                self.assertEqual((result['status'], result['severity']), ('FAIL', 'critical'))

    def test_restricted_code_prefix_keeps_critical_failure(self):
        for code in ('CN', 'HK', 'MO'):
            with self.subTest(code=code):
                result = self.check(self.data(geo=code + ', PRIVATE-AREA'))
                self.assertEqual((result['status'], result['severity']), ('FAIL', 'critical'))

    def test_same_egress_does_not_override_restricted_country(self):
        result = self.check(self.data(geo='China, PRIVATE-CITY'), egress='8.8.8.8')
        self.assertEqual((result['status'], result['severity']), ('FAIL', 'critical'))

    def test_all_explicit_country_fields_can_retain_restricted_risk(self):
        for key, value in (('countryCode', 'CN'), ('country_code', 'hk'),
                           ('country', 'MO'), ('country', 'China')):
            with self.subTest(key=key, value=value):
                result = self.check(self.data(**{key: value}), egress='8.8.8.8')
                self.assertEqual((result['status'], result['severity']), ('FAIL', 'critical'))

    def test_explicit_target_country_cannot_override_restricted_geo(self):
        result = self.check(self.data(geo='China, PRIVATE-CITY', country_code='US'), egress='8.8.8.8')
        self.assertEqual((result['status'], result['severity']), ('FAIL', 'critical'))

    def test_restricted_country_has_priority_over_other_country_words(self):
        result = self.check(self.data(geo='China, United States, PRIVATE-CITY'))
        self.assertEqual((result['status'], result['severity']), ('FAIL', 'critical'))

    def test_multiple_explicit_fields_do_not_hide_valid_restricted_evidence(self):
        result = self.check(self.data(country_code='CN', countryCode='US', country='Germany'))
        self.assertEqual((result['status'], result['severity']), ('FAIL', 'critical'))

    def test_restricted_evidence_does_not_turn_invalid_basic_schema_into_fact(self):
        for data in (self.data(address='', country_code='CN'),
                     self.data(geo=None, country_code='CN')):
            self.assertEqual(self.check(data)['status'], 'WARN')

    def test_nonrestricted_country_conflict_is_unknown_not_pass(self):
        result = self.check(self.data(country_code='DE'))
        self.assertEqual(result['status'], 'WARN')
        self.assertNotEqual(result['severity'], 'critical')

    def test_malformed_explicit_country_fields_prevent_partial_pass(self):
        for key in ('country', 'country_code', 'countryCode'):
            for value in (None, [], {}, 1, True, 'PRIVATE-COUNTRY'):
                with self.subTest(key=key, kind=type(value).__name__):
                    self.assertEqual(self.check(self.data(**{key: value}))['status'], 'WARN')

    def test_valid_country_field_can_classify_otherwise_unknown_geo(self):
        for key, value in (('country_code', 'us'), ('countryCode', 'US'), ('country', 'United States')):
            with self.subTest(key=key):
                self.assertEqual(self.check(self.data(geo='PRIVATE-ISP', **{key: value}))['status'], 'PASS')

    def test_mobile_telecom_unicom_are_never_country_evidence(self):
        for geo in ('Telecom Italia', 'Mobile Network Operator', 'Unicom Network',
                    'Germany, Mobile Telecom Unicom'):
            with self.subTest(geo=geo):
                result = self.check(self.data(geo=geo))
                self.assertEqual(result['status'], 'WARN')
                self.assertNotEqual(result['severity'], 'critical')

    def test_target_country_with_generic_operator_words_is_not_restricted(self):
        result = self.check(self.data(geo='United States, Telecom Mobile Unicom'))
        self.assertEqual(result['status'], 'PASS')

    def test_country_words_in_free_text_do_not_classify_location(self):
        for geo in ('Resolver operated in China', 'PRIVATE-ISP United States',
                    'Customers in Hong Kong', 'Network CN', 'Network US'):
            with self.subTest(geo=geo):
                self.assertEqual(self.check(self.data(geo=geo))['status'], 'WARN')

    def test_country_prefix_requires_a_separator_boundary(self):
        for geo in ('ChinaTown Network', 'USNetwork', 'Hong Konger Network', 'CanadaCorp'):
            with self.subTest(geo=geo):
                self.assertEqual(self.check(self.data(geo=geo))['status'], 'WARN')

    def test_same_valid_address_with_unknown_country_is_only_info(self):
        result = self.check(self.data(geo='PRIVATE-ISP'), egress='8.8.8.8')
        self.assertEqual(result['status'], 'INFO')

    def test_ipv6_canonical_same_address_with_unknown_country_is_info(self):
        result = self.check(self.data(address='2001:4860:4860::8888', geo='PRIVATE-ISP'),
                            egress='2001:4860:4860:0000:0000:0000:0000:8888')
        self.assertEqual(result['status'], 'INFO')

    def test_ipv6_valid_target_country_response_is_supported(self):
        self.assertEqual(self.check(self.data(address='2001:4860:4860::8888'))['status'], 'PASS')

    def test_mapped_ipv4_canonical_match_cannot_overclaim_country(self):
        result = self.check(self.data(address='::ffff:8.8.8.8', geo='PRIVATE-ISP'), egress='8.8.8.8')
        self.assertEqual(result['status'], 'INFO')

    def test_other_country_remains_warning_even_when_address_matches(self):
        result = self.check(self.data(geo='Germany, PRIVATE-CITY'), egress='8.8.8.8')
        self.assertEqual(result['status'], 'WARN')

    def test_xx_zz_country_values_cannot_become_target_confirmation(self):
        for value in ('XX', 'ZZ'):
            result = self.check(self.data(geo='PRIVATE-ISP', country_code=value))
            self.assertEqual(result['status'], 'WARN')

    def test_invalid_target_is_not_echoed_or_treated_as_confirmed_match(self):
        for target in (None, [], {}, 'PRIVATE-TARGET', 'XX', 'ZZ'):
            with self.subTest(kind=type(target).__name__):
                self.assertEqual(self.check(self.data(), target=target)['status'], 'WARN')

    def test_explicit_restricted_country_survives_unknown_target(self):
        result = self.check(self.data(geo='China, PRIVATE-CITY'), target=None)
        self.assertEqual((result['status'], result['severity']), ('FAIL', 'critical'))

    def verified_trace(self, **extra):
        return dict(ip='8.8.8.8', loc='US', ok=True, reachable=True,
                    trace_available=True, trace_state='verified', **extra)

    def test_same_verified_http_address_with_foreign_geo_label_is_info(self):
        result = edns_check(True, self.data(geo='Canada, PRIVATE-ISP'),
                            '8.8.8.8', 'US', http_trace=self.verified_trace())
        self.assertEqual(result['status'], 'INFO')
        self.assertIn('同一地址', result['observed'])
        self.assertIn('GeoIP 一致性检查仍保留', result['detail'])
        self.assertNotIn('PRIVATE', json.dumps(result))
        self.assertNotIn('8.8.8.8', json.dumps(result))

    def test_restricted_dns_label_keeps_fail_despite_valid_same_http_exit(self):
        for country in ('China', 'Hong Kong', 'Macao'):
            with self.subTest(country=country):
                result = edns_check(True, self.data(geo=country), '8.8.8.8', 'US',
                                    http_trace=self.verified_trace())
                self.assertEqual((result['status'], result['severity']), ('FAIL', 'critical'))

    def test_invalid_partial_or_truthy_http_proof_cannot_reclassify_dns_country(self):
        for change in ({'ok': False}, {'reachable': 1}, {'trace_available': 'true'},
                       {'trace_state': 'missing'}, {'loc': 'XX'}, {'loc': 'CN'},
                       {'ip': '1.1.1.1'}):
            with self.subTest(change=change):
                trace = {**self.verified_trace(), **change}
                result = edns_check(True, self.data(geo='Canada'), '8.8.8.8', 'US', http_trace=trace)
                self.assertEqual(result['status'], 'WARN')

    def test_country_conflict_or_malformed_fields_still_warn_with_same_http_address(self):
        for values in ({'countryCode': 'US'}, {'country_code': None}):
            with self.subTest(values=values):
                result = edns_check(True, self.data(geo='Canada', **values), '8.8.8.8', 'US',
                                    http_trace=self.verified_trace())
                self.assertEqual(result['status'], 'WARN')

    def test_without_http_evidence_foreign_country_keeps_original_warning(self):
        for trace in (None, {}, [], True, 'PRIVATE'):
            with self.subTest(kind=type(trace).__name__):
                result = edns_check(True, self.data(geo='Canada'), '8.8.8.8', 'US', http_trace=trace)
                self.assertEqual(result['status'], 'WARN')

    def test_equivalent_ipv6_can_match_dns_and_http_without_country_safety_claim(self):
        data = self.data(address='2001:4860:4860::8888', geo='Canada')
        trace = {**self.verified_trace(), 'ip': '2001:4860:4860:0:0:0:0:8888'}
        result = edns_check(True, data, '2001:4860:4860::8888', 'US', http_trace=trace)
        self.assertEqual(result['status'], 'INFO')
        self.assertIn('不作全部 DNS 安全结论', result['detail'])

    def test_same_pure_contract_across_platforms_without_io(self):
        def forbidden(*args, **kwargs):
            raise AssertionError('EDNS classification must not perform I/O')

        with patch('builtins.open', side_effect=forbidden), \
             patch('socket.socket', side_effect=forbidden), \
             patch('subprocess.Popen', side_effect=forbidden):
            for platform in ('darwin', 'win32', 'linux'):
                with self.subTest(platform=platform), patch.object(sys, 'platform', platform):
                    self.assertEqual(self.check(self.data())['status'], 'PASS')
                    result = self.check(self.data(geo='CN, PRIVATE-AREA'))
                    self.assertEqual((result['status'], result['severity']), ('FAIL', 'critical'))

    def test_server_consumer_applies_edns_contract_without_raw_error_bypass(self):
        # Extract only the real consumer's unpack/append pair. Do not import the
        # application lifecycle, perform a scan, or read any user preferences.
        source = ast.parse((Path(__file__).resolve().parents[1] / 'server.py').read_text())
        scan = next(node for node in source.body if isinstance(node, ast.FunctionDef)
                    and node.name == '_run_full_scan')
        index = next(index for index, node in enumerate(scan.body)
                     if isinstance(node, ast.Assign)
                     and isinstance(node.value, ast.Name) and node.value.id == 'edns_res')
        consumer = scan.body[index:index + 2]
        self.assertIsInstance(consumer[1], ast.Expr)
        self.assertTrue(any(isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                            and node.func.id == 'edns_check' for node in ast.walk(consumer[1])))
        code = compile(ast.Module(body=consumer, type_ignores=[]), 'server-edns-consumer', 'exec')
        cases = ((False, None, 'WARN'), (True, {'dns': {'ip': [], 'geo': None}}, 'WARN'),
                 (True, self.data(), 'PASS'), (True, self.data(geo='China, PRIVATE-AREA'), 'FAIL'))
        for ok, data, expected in cases:
            with self.subTest(expected=expected, ok=ok):
                namespace = dict(edns_res=(ok, data, 1, 'PRIVATE-RAW-STDERR'),
                                 leak_checks=[], edns_check=edns_check,
                                 egress_ip='8.8.8.8', target_code='US', primary_trace={})
                exec(code, namespace)
                self.assertEqual(len(namespace['leak_checks']), 1)
                result = namespace['leak_checks'][0]
                self.assertEqual(result['status'], expected)
                self.assertNotIn('PRIVATE', json.dumps(result))
                self.assertNotIn('8.8.8.8', json.dumps(result))
                if expected == 'FAIL':
                    self.assertEqual(result['severity'], 'critical')


if __name__ == '__main__':
    unittest.main()
