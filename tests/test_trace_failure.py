"""Public-probe failures stay distinct from positive route evidence and raw text."""
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import server


class TraceFailureTests(unittest.TestCase):
    def probe(self, ok, body='', error=''):
        with patch.object(server, 'curl_trace_fetch', return_value=(ok, body, 5123, error, None)) as fetch:
            result = server._trace_domain('api.anthropic.com')
        fetch.assert_called_once_with('https://api.anthropic.com/cdn-cgi/trace', timeout=6)
        self.assertEqual(result['probe_source'], 'regionguard')
        self.assertNotIn('PRIVATE', json.dumps(result))
        return result

    def test_failed_connections_and_timeouts_are_fixed_unavailable_states(self):
        for raw, expected in (
                ('curl: (7) Failed to connect to PRIVATE-HOST port 443', 'network_error'),
                ('curl: (28) Operation timed out PRIVATE-ADDRESS', 'network_timeout'),
                ('curl: (35) PRIVATE TLS handshake', 'tls_error'),
                ('curl: (60) PRIVATE certificate chain', 'certificate_error'),
                ('PRIVATE-UNCLASSIFIED-ERROR', 'unavailable')):
            with self.subTest(expected=expected):
                result = self.probe(False, error=raw)
                self.assertEqual(result['probe_error_kind'], expected)
                self.assertEqual(result['trace_state'], 'unavailable')
                self.assertFalse(result['ok'])
                self.assertFalse(result['reachable'])
                self.assertFalse(result['trace_available'])
                self.assertEqual(result['ip'], '')

    def test_http_html_without_trace_is_missing_not_a_connection_failure(self):
        result = self.probe(True, '<html>PRIVATE-HTML</html>')
        self.assertEqual(result['trace_state'], 'missing')
        self.assertTrue(result['reachable'])
        self.assertFalse(result['trace_available'])
        self.assertFalse(result['ok'])

    def test_missing_trace_path_is_distinct_from_an_unknown_network_result(self):
        rows = []
        for domain in server.DOMAIN_CONSISTENCY_DOMAINS:
            missing = domain in {"assets.claude.ai", "downloads.claude.ai"}
            reply = (True, "<html>not found</html>" if missing else "ip=8.8.8.8\nloc=US\ncolo=IAD",
                     100, "", {"http_code":404 if missing else 200, "redirects":0})
            with patch.object(server, 'curl_trace_fetch', return_value=reply):
                row = server._trace_domain(domain)
                rows.append(row)
            if missing:
                self.assertEqual(row["trace_state"], "missing")
                self.assertFalse(row["ok"])
                self.assertTrue(row["reachable"])
                self.assertIn("404", row["error"])
                self.assertEqual(server.probe_results.outcome(row, ["completed"]), "partial")
        check = server.domain_consistency_check(rows, "US")
        self.assertEqual(check["status"], "INFO")
        self.assertIn("9/11", check["observed"])
        self.assertIn("HTTP 无 trace 2 域", check["observed"])
        self.assertIn("404", check["detail"])
        rows[1]["loc"] = "CN"
        self.assertEqual(server.domain_consistency_check(rows, "US")["status"], "FAIL")

    def test_redirects_errors_and_partial_payloads_are_not_missing_paths(self):
        for code, redirects, body in [(403, 0, ""), (429, 0, ""), (503, 0, ""),
                                      (404, 1, ""), (404, 0, "loc=US"), (404, 0, "ip=8.8.8.8\nloc=US")]:
            with self.subTest(code=code, redirects=redirects, body=body), patch.object(server, 'curl_trace_fetch',
                    return_value=(True, body, 20, '', {"http_code": code, "redirects": redirects})):
                result = server._trace_domain('assets.claude.ai')
                self.assertEqual(result["trace_state"], "unavailable")
                self.assertFalse(result["ok"])
                self.assertFalse(result["ip"])

    def test_bad_partial_private_and_unknown_country_trace_fields_are_not_returned(self):
        for body in ('ip=PRIVATE-ADDRESS\nloc=CN\ncolo=PRIVATE-COLO',
                     'ip=8.8.8.8', 'loc=US', 'warp=off', 'http=http/2',
                     'ip=10.0.0.1\nloc=US', 'ip=224.0.0.1\nloc=US',
                     'ip=8.8.8.8\nloc=XX', 'ip=8.8.8.8\nloc=ZZ'):
            with self.subTest(body=body):
                result = self.probe(True, body)
                self.assertEqual(result['trace_state'], 'invalid')
                self.assertTrue(result['reachable'])
                self.assertEqual(result['ip'], '')
                self.assertEqual(result['loc'], '')
                self.assertEqual(result['colo'], '')
                self.assertFalse(result['trace_available'])

    def test_valid_trace_keeps_verified_country_and_address(self):
        body = 'ip=8.8.8.8\nloc=US\ncolo=IAD\nhttp=http/2\ntls=TLSv1.3\nwarp=off'
        result = self.probe(True, body)
        self.assertEqual(result['trace_state'], 'verified')
        self.assertTrue(result['ok'])
        self.assertTrue(result['trace_available'])
        self.assertEqual(result['ip'], '8.8.8.8')
        self.assertEqual(result['loc'], 'US')
        self.assertEqual(result['warp'], 'off')

    def test_protocol_and_colo_fields_are_projected_without_unknown_raw_values(self):
        body = ('ip=8.8.8.8\nloc=US\ncolo=PRIVATE-COLO\nhttp=PRIVATE-HTTP\n'
                'tls=PRIVATE-TLS\nwarp=PRIVATE-WARP\ngateway=PRIVATE-GATEWAY\nsni=PRIVATE-SNI')
        result = self.probe(True, body)
        self.assertTrue(result['ok'])
        self.assertEqual(result['colo'], '')
        self.assertEqual(result['http'], '')
        self.assertEqual(result['tls'], '')
        self.assertEqual(result['warp'], 'unknown')

    def test_producer_states_agree_with_the_domain_aggregation_contract(self):
        for body, expected in (('<html>PRIVATE-HTML</html>', 'INFO'),
                               ('ip=PRIVATE-IP\nloc=US', 'WARN')):
            with self.subTest(expected=expected):
                with patch.object(server, 'curl_trace_fetch', return_value=(True, body, 123, '', None)):
                    incomplete = server._trace_domain('downloads.claude.ai')
                rows = [dict(domain=domain, ok=True, reachable=True, trace_available=True,
                             trace_state='verified', ip='8.8.8.8', loc='US')
                        for domain in server.DOMAIN_CONSISTENCY_DOMAINS if domain != 'downloads.claude.ai']
                result = server.domain_consistency_check(rows + [incomplete], 'US')
                self.assertEqual(result['status'], expected)
                self.assertNotIn('PRIVATE', json.dumps(result))


if __name__ == '__main__':
    unittest.main()
