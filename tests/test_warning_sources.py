"""Reputation booleans and DNS summaries retain uncertainty without raw values."""
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import server


class WarningSourceTests(unittest.TestCase):
    def test_another_exit_or_unknown_provider_cannot_vote_on_target_reputation(self):
        for row in ({'status': 'OK', 'ip': '192.0.2.2', 'proxy': True},
                    {'status': 'ERR', 'ip': '192.0.2.1', 'proxy': True},
                    {'status': 'OK', 'proxy': True}, None,
                    {'status': 'OK', 'ip': 'PRIVATE-IP'}):
            self.assertEqual(server._reputation_geoip_for_egress(row, '192.0.2.1'), {'status': 'ERR'})

    def test_target_provider_accepts_equivalent_ipv6_spelling(self):
        row = {'status': 'OK', 'ip': '2001:db8::1', 'proxy': True}
        self.assertIs(server._reputation_geoip_for_egress(row, '2001:0db8:0:0:0:0:0:1'), row)

    def test_ipapi_hosting_is_distinct_from_proxy(self):
        data = dict(status='success', countryCode='US', proxy=False, hosting=True, mobile=False)
        with patch.object(server, 'curl_json', return_value=(True, data, 10, '')):
            result = server._query_geoip_ipapi('192.0.2.1')
        self.assertIs(result['proxy'], False)
        self.assertIs(result['hosting'], True)

    def test_ipapi_non_boolean_and_missing_flags_remain_unknown(self):
        for flag in ('false', 'true', 0, 1, [], {}, None):
            with self.subTest(flag=flag):
                data = dict(status='success', proxy=flag, hosting=flag, mobile=flag)
                with patch.object(server, 'curl_json', return_value=(True, data, 10, '')):
                    result = server._query_geoip_ipapi('192.0.2.1')
                self.assertIsNone(result['proxy'])
                self.assertIsNone(result['hosting'])
                self.assertIsNone(result['mobile'])

    def test_ipapi_is_missing_or_malformed_flags_do_not_become_false_or_true(self):
        keys = ('is_datacenter', 'is_vpn', 'is_proxy', 'is_tor', 'is_abuser')
        for value in (None, 'false', 'true', 0, 1, {}, []):
            with self.subTest(value=value):
                data = dict(location={}, **dict.fromkeys(keys, value))
                with patch.object(server, 'curl_json', return_value=(True, data, 10, '')):
                    result = server._query_geoip_ipapi_is('192.0.2.1')
                for key in keys:
                    self.assertIsNone(result[key])
                self.assertIsNone(result['proxy'])

    def test_ipapi_is_proxy_aggregate_does_not_include_datacenter(self):
        data = dict(location={}, is_datacenter=True, is_proxy=False, is_vpn=False,
                    is_tor=False, is_abuser=False)
        with patch.object(server, 'curl_json', return_value=(True, data, 10, '')):
            result = server._query_geoip_ipapi_is('192.0.2.1')
        self.assertIs(result['proxy'], False)
        self.assertIs(result['is_datacenter'], True)
        data['is_vpn'] = True
        with patch.object(server, 'curl_json', return_value=(True, data, 10, '')):
            self.assertIs(server._query_geoip_ipapi_is('192.0.2.1')['proxy'], True)

    def test_scutil_counts_real_private_addresses_and_never_returns_them(self):
        dns = '''resolver #1
  nameserver[0] : 10.0.0.8
  nameserver[1] : 172.31.0.8
  nameserver[2] : 172.32.0.8
  nameserver[3] : fd00::8
  nameserver[4] : 10.0.0.8
  if_index : 7 (en1)
  flags : Scoped, Request A records
resolver #2
  nameserver[0] : 10.0.0.8
  nameserver[1] : invalid-private-fixture
  if_index : 9 (utun2)
  flags : Scoped, Request A records
'''
        proxy = 'HTTPEnable : 1\nHTTPSEnable : 0\nHTTPProxy : PRIVATE-HOST\nProxyAutoConfigEnable : PRIVATE-URL\n'
        with patch.object(server, 'run_cmd', side_effect=[(0, dns, ''), (0, proxy, '')]):
            result = server._check_dns_and_proxy_scutil()
        self.assertTrue(result['dns_readable'])
        self.assertEqual(result['scoped_private_dns_count'], 3)
        self.assertEqual(result['utun_dns_count'], 1)
        self.assertEqual(result['sys_proxies'], {'HTTPEnable': True, 'HTTPSEnable': False})
        summary = json.dumps(result)
        for value in ('10.0.0.8', '172.31.0.8', '172.32.0.8', 'fd00::8', 'PRIVATE', 'en1', 'utun2'):
            self.assertNotIn(value, summary)

    def test_scutil_unreadable_is_explicit_and_cannot_supply_confirmed_zero(self):
        with patch.object(server, 'run_cmd', return_value=(1, '', 'PRIVATE-ERROR')):
            result = server._check_dns_and_proxy_scutil()
        self.assertFalse(result['dns_readable'])
        self.assertFalse(result['proxy_readable'])
        self.assertNotIn('PRIVATE', json.dumps(result))


if __name__ == '__main__':
    unittest.main()
