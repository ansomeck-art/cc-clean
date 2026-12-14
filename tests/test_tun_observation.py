"""TUN observation fixtures only; no system commands or user data reads."""
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import mac_platform


class TunObservationTests(unittest.TestCase):
    interfaces = ('lo0: flags=8049<UP,LOOPBACK,RUNNING>\n'
                  'en0: flags=8863<UP,BROADCAST,RUNNING>\n'
                  'utun2: flags=8051<UP,POINTOPOINT,RUNNING>\n')
    preferred_tun = 'IPv4 network interface information\n utun2 : flags : 0x5 (IPv4,DNS)\n'
    preferred_physical = 'IPv4 network interface information\n en0 : flags : 0x5 (IPv4,DNS)\n'
    tun_routes = ('Routing tables\nInternet:\nDestination Gateway Flags Netif Expire\n'
                  '0/1 PRIVATE-GATEWAY UGSc utun2\n128.0/1 PRIVATE-GATEWAY UGSc utun2\n')
    physical_routes = 'default PRIVATE-GATEWAY UGSc en0\n'

    def collect(self, interfaces=None, preferred=None, routes=None):
        replies = [interfaces if interfaces is not None else (0, self.interfaces, ''),
                   preferred if preferred is not None else (0, self.preferred_tun, ''),
                   routes if routes is not None else (0, self.tun_routes, '')]
        calls = []

        def command(argv, timeout):
            calls.append((argv, timeout))
            return replies[len(calls) - 1]

        result = mac_platform.mac_check_tun_details(command)
        self.assertEqual(calls, [(['/sbin/ifconfig'], 4),
                                 (['/usr/sbin/scutil', '--nwi'], 4),
                                 (['/usr/sbin/netstat', '-rn'], 4)])
        self.assertNotIn('PRIVATE', json.dumps(result))
        return result

    def priority(self, result):
        return next(check for check in result['checks'] if check['id'] == 'mac_nwi_priority')

    def test_existing_positive_and_old_keys_remain_compatible(self):
        result = self.collect()
        self.assertIs(result['tun_up'], True)
        for key in ('tun_readable', 'interfaces_readable', 'routes_readable', 'preferred_route_readable'):
            self.assertIs(result[key], True)
        old_tuple = (result['tun_up'], result['tun_ips'], result['default_routes'], result['global_v6'])
        self.assertIs(type(old_tuple[0]), bool)
        for collection in old_tuple[1:]:
            self.assertIsInstance(collection, list)
        self.assertEqual(self.priority(result)['status'], 'PASS')

    def test_preferred_read_failure_does_not_erase_valid_tun_route(self):
        result = self.collect(preferred=(1, self.preferred_tun, 'PRIVATE-ERROR'))
        self.assertIs(result['tun_up'], True)
        self.assertIs(result['tun_readable'], True)
        self.assertIs(result['preferred_route_readable'], False)
        self.assertEqual(result['primary_interfaces'], {})
        self.assertEqual(self.priority(result)['status'], 'WARN')

    def test_route_read_failure_does_not_erase_valid_preferred_tun(self):
        result = self.collect(routes=(124, self.tun_routes, 'PRIVATE-TIMEOUT'))
        self.assertIs(result['tun_up'], True)
        self.assertIs(result['tun_readable'], True)
        self.assertIs(result['routes_readable'], False)
        self.assertEqual(result['default_routes'], [])
        self.assertEqual(self.priority(result)['status'], 'WARN')

    def test_missing_preferred_cannot_prove_a_negative_from_physical_route(self):
        result = self.collect(preferred=(1, '', 'PRIVATE-ERROR'), routes=(0, self.physical_routes, ''))
        self.assertIs(result['tun_up'], False)
        self.assertIs(result['tun_readable'], False)
        self.assertIs(result['routes_readable'], True)
        self.assertEqual(self.priority(result)['status'], 'WARN')

    def test_missing_route_cannot_prove_a_negative_from_physical_preferred(self):
        result = self.collect(preferred=(0, self.preferred_physical, ''), routes=(1, '', 'PRIVATE-ERROR'))
        self.assertIs(result['tun_up'], False)
        self.assertIs(result['tun_readable'], False)
        self.assertIs(result['preferred_route_readable'], True)
        self.assertEqual(self.priority(result)['status'], 'WARN')

    def test_interface_failure_keeps_route_metadata_but_cannot_confirm_active_tun(self):
        result = self.collect(interfaces=(1, self.interfaces, 'PRIVATE-ERROR'))
        self.assertIs(result['tun_up'], False)
        self.assertIs(result['tun_readable'], False)
        self.assertIs(result['interfaces_readable'], False)
        self.assertTrue(result['default_routes'])
        self.assertEqual(result['tun_ips'], [])
        self.assertEqual(self.priority(result)['status'], 'WARN')

    def test_all_failures_never_make_known_negative_or_pass(self):
        failure = (1, 'PRIVATE-PARTIAL-OUTPUT', 'PRIVATE-ERROR')
        result = self.collect(interfaces=failure, preferred=failure, routes=failure)
        for key in ('tun_up', 'tun_readable', 'interfaces_readable', 'routes_readable', 'preferred_route_readable'):
            self.assertIs(result[key], False)
        self.assertTrue(all(check['status'] != 'PASS' for check in result['checks']))

    def test_all_success_but_empty_or_unrecognized_output_stays_unknown(self):
        for text in ('', 'PRIVATE-UNRECOGNIZED-FORMAT'):
            with self.subTest(text=bool(text)):
                reply = (0, text, '')
                result = self.collect(interfaces=reply, preferred=reply, routes=reply)
                for key in ('tun_readable', 'interfaces_readable', 'routes_readable', 'preferred_route_readable'):
                    self.assertIs(result[key], False)
                self.assertTrue(all(check['status'] != 'PASS' for check in result['checks']))

    def test_known_no_tun_has_a_confirmed_negative(self):
        result = self.collect(interfaces=(0, 'en0: flags=8863<UP,BROADCAST,RUNNING>\n', ''),
                              preferred=(0, self.preferred_physical, ''),
                              routes=(0, self.physical_routes, ''))
        self.assertIs(result['tun_up'], False)
        self.assertIs(result['tun_readable'], True)
        self.assertEqual(self.priority(result)['status'], 'FAIL')

    def test_inactive_utun_is_not_positive_tun_evidence(self):
        result = self.collect(interfaces=(0, self.interfaces.replace('8051<UP,', '8050<'), ''))
        self.assertIs(result['tun_up'], False)
        self.assertIs(result['tun_readable'], True)
        self.assertEqual(result['tun_ips'], [])

    def test_scoped_ipv6_defaults_do_not_identify_a_global_tunnel(self):
        scoped = 'Internet6:\nDestination Gateway Flags Netif Expire\ndefault fe80::%utun2 UGcIg utun2\n'
        routes = self.physical_routes + scoped
        info = self.collect(preferred=(0, self.preferred_physical, ''), routes=(0, routes, ''))
        self.assertFalse(info["tun_up"])
        self.assertTrue(info["tun_readable"])
        self.assertEqual(info["scoped_tun_routes"], 1)
        self.assertEqual(info["default_routes"], ["default -> en0"])
        self.assertTrue(self.collect(routes=(0, routes, ""))["tun_up"])
        for broad in (self.tun_routes, "default PRIVATE-GATEWAY UGSc utun2\n",
                      "::/1 PRIVATE-GATEWAY UGSc utun2\n8000::/1 PRIVATE-GATEWAY UGSc utun2\n"):
            with self.subTest(broad=broad):
                self.assertTrue(self.collect(preferred=(0, self.preferred_physical, ""),
                                routes=(0, routes+broad, ""))["tun_up"])

    def test_an_unrelated_active_interface_does_not_validate_another_tunnel_route(self):
        info = self.collect(preferred=(0, self.preferred_physical, ""),
                            routes=(0, self.tun_routes.replace("utun2", "utun9"), ""))
        self.assertFalse(info["tun_up"])
        self.assertFalse(info["tun_readable"])

    def test_recognized_empty_route_table_is_distinct_from_unknown_command_output(self):
        result = self.collect(routes=(0, 'Routing tables\nInternet:\nDestination Gateway Flags Netif Expire\n', ''))
        self.assertIs(result['routes_readable'], True)
        self.assertEqual(result['default_routes'], [])

    def test_unparsed_broad_route_does_not_claim_a_complete_route_snapshot(self):
        result = self.collect(routes=(0, self.tun_routes + 'default PRIVATE-GATEWAY UGSc ppp0\n', ''))
        self.assertIs(result['tun_up'], True)
        self.assertIs(result['tun_readable'], True)
        self.assertIs(result['routes_readable'], False)
        self.assertEqual(self.priority(result)['status'], 'WARN')

    def test_nonstring_success_outputs_remain_unknown(self):
        for text in (None, b'PRIVATE', [], {}):
            with self.subTest(kind=type(text).__name__):
                reply = (0, text, '')
                result = self.collect(interfaces=reply, preferred=reply, routes=reply)
                self.assertIs(result['tun_readable'], False)


if __name__ == '__main__':
    unittest.main()
