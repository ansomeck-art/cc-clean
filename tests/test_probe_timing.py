"""Synthetic stdout only; no curl processes, sockets or user data."""
import ast
import json
import math
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from probe_timing import MAX_REDIRECTS, TIMING_MARKER, parse_curl_timing


class ProbeTimingTests(unittest.TestCase):
    fields = ('200', '0.010000', '0.040000', '0.080000', '0.200000', '0.250000', '2')

    def output(self, fields=None, body='ip=PRIVATE-BODY\nloc=US\n', end=''):
        return body + TIMING_MARKER + '|'.join(self.fields if fields is None else fields) + end

    def reject(self, stdout, wall=300):
        body, timing = parse_curl_timing(stdout, wall)
        self.assertEqual(body, stdout)
        self.assertIsNone(timing)

    def test_https_cumulative_seconds_become_fixed_numeric_milliseconds(self):
        body, timing = parse_curl_timing(self.output(), 300)
        self.assertEqual(body, 'ip=PRIVATE-BODY\nloc=US\n')
        self.assertEqual(timing, dict(http_code=200, dns_ms=10, connect_ready_ms=40,
                                     tls_ready_ms=80, ttfb_ms=200, total_ms=250,
                                     redirects=2, local_overhead_ms=50))

    def test_http_zero_appconnect_is_a_valid_unreached_tls_phase(self):
        fields = ('200', '0.01', '0.02', '0', '0.1', '0.2', '0')
        _, timing = parse_curl_timing(self.output(fields), 250)
        self.assertEqual(timing['tls_ready_ms'], 0)
        self.assertEqual(timing['ttfb_ms'], 100)

    def test_failed_http_code_can_keep_valid_partial_timings(self):
        fields = ('000', '0.02', '0', '0', '0', '6', '0')
        _, timing = parse_curl_timing(self.output(fields), 6010)
        self.assertEqual(timing['http_code'], 0)
        self.assertEqual(timing['dns_ms'], 20)
        self.assertEqual(timing['total_ms'], 6000)
        self.assertEqual(timing['local_overhead_ms'], 10)

    def test_real_zeroes_do_not_become_missing_values(self):
        fields = ('000', '0', '0.0', '0.000000', '0', '0', '0')
        body, timing = parse_curl_timing(self.output(fields, body=''), 0)
        self.assertEqual(body, '')
        self.assertIsNotNone(timing)
        self.assertTrue(all(value == 0 for value in timing.values()))

    def test_valid_http_code_boundaries(self):
        for code in ('000', '100', '200', '599'):
            with self.subTest(code=code):
                fields = (code,) + self.fields[1:]
                self.assertEqual(parse_curl_timing(self.output(fields), 300)[1]['http_code'], int(code))

    def test_bad_http_codes_are_unknown_without_stripping_body(self):
        for code in ('00', '0', '099', '600', '999', '200.0', '+200', 'PRIVATE', ''):
            with self.subTest(code=code):
                self.reject(self.output((code,) + self.fields[1:]))

    def test_redirect_count_is_an_integer_with_a_fixed_bound(self):
        for count in ('0', str(MAX_REDIRECTS)):
            fields = self.fields[:-1] + (count,)
            self.assertEqual(parse_curl_timing(self.output(fields), 300)[1]['redirects'], int(count))
        for count in ('-1', '+1', '1.0', 'PRIVATE', '', str(MAX_REDIRECTS + 1), '9' * 200):
            with self.subTest(count=count[:20]):
                self.reject(self.output(self.fields[:-1] + (count,)))

    def test_exactly_one_day_remains_valid(self):
        fields = ('200', '86400', '86400', '86400', '86400', '86400', '0')
        _, timing = parse_curl_timing(self.output(fields), 86400000)
        self.assertEqual(timing['total_ms'], 86400000)

    def test_nonfinite_negative_oversize_and_tainted_stage_values_are_unknown(self):
        for index in range(1, 6):
            for value in ('NaN', 'nan', 'inf', 'Infinity', '-0.1', '86400.001',
                          '9' * 200, '1e999', 'PRIVATE', '', '0.02ms'):
                with self.subTest(index=index, value=value[:20]):
                    fields = list(self.fields)
                    fields[index] = value
                    self.reject(self.output(fields))

    def test_bad_wall_types_and_values_do_not_create_zero_overhead_evidence(self):
        for wall in (None, True, False, '300', [], {}, -1, float('nan'), float('inf'),
                     86400000.1, 10 ** 500):
            with self.subTest(kind=type(wall).__name__):
                self.reject(self.output(), wall)

    def test_wall_less_than_curl_total_uses_zero_overhead_without_a_fake_hard_bound(self):
        _, timing = parse_curl_timing(self.output(), 245)
        self.assertIsNotNone(timing)
        self.assertEqual(timing['total_ms'], 250)
        self.assertEqual(timing['local_overhead_ms'], 0)

    def test_positive_cumulative_phases_cannot_be_clearly_reversed(self):
        for fields in (('200', '0.2', '0.1', '0.3', '0.4', '0.5', '0'),
                       ('200', '0.01', '0.1', '0.05', '0.2', '0.3', '0'),
                       ('200', '0.01', '0.02', '0.2', '0.1', '0.3', '0'),
                       ('200', '0.01', '0.02', '0.03', '0.2', '0.1', '0')):
            with self.subTest(fields=fields):
                self.reject(self.output(fields))

    def test_submillisecond_rounding_difference_is_not_a_false_reversal(self):
        fields = ('200', '0.0100', '0.0099', '0.0800', '0.2000', '0.2500', '0')
        self.assertIsNotNone(parse_curl_timing(self.output(fields), 300)[1])

    def test_no_marker_or_wrong_marker_preserves_original_stdout(self):
        for stdout in ('', 'PRIVATE-BODY', 'PRIVATE-BODY\nREGIONGUARD_TIMING:' + '|'.join(self.fields),
                       'PRIVATE-BODYREGIONGUARD_TIMINGS:' + '|'.join(self.fields),
                       'PRIVATE-BODY\nregionguard_timings:' + '|'.join(self.fields)):
            with self.subTest(length=len(stdout)):
                self.reject(stdout)

    def test_exact_field_count_is_required(self):
        for fields in (self.fields[:-1], self.fields + ('PRIVATE',), ('PRIVATE',)):
            self.reject(self.output(fields))

    def test_malicious_body_marker_does_not_override_the_real_last_trailer(self):
        original_body = 'PRIVATE-BODY' + TIMING_MARKER + 'PRIVATE|metadata\n' + TIMING_MARKER + '|'.join(self.fields)
        body, timing = parse_curl_timing(self.output(body=original_body), 300)
        self.assertEqual(body, original_body)
        self.assertEqual(timing['http_code'], 200)

    def test_bad_final_marker_never_falls_back_to_an_earlier_body_marker(self):
        stdout = self.output() + TIMING_MARKER + 'PRIVATE'
        self.reject(stdout)

    def test_success_removes_only_the_appended_marker_and_preserves_body_line_endings(self):
        for body in ('body', 'body\n', 'body\r\n', '\n\nPRIVATE\r\n', ''):
            with self.subTest(body=repr(body)):
                parsed_body, timing = parse_curl_timing(self.output(body=body), 300)
                self.assertEqual(parsed_body, body)
                self.assertIsNotNone(timing)

    def test_optional_single_output_newline_is_accepted(self):
        for ending in ('', '\n', '\r\n'):
            body, timing = parse_curl_timing(self.output(end=ending), 300)
            self.assertEqual(body, 'ip=PRIVATE-BODY\nloc=US\n')
            self.assertIsNotNone(timing)

    def test_extra_text_control_characters_or_whitespace_cannot_be_numeric_metadata(self):
        for ending in ('\nPRIVATE', ' ', '\n\n', '\x00', '\t'):
            with self.subTest(ending=repr(ending)):
                self.reject(self.output(end=ending))
        fields = list(self.fields)
        fields[1] = ' 0.010000'
        self.reject(self.output(fields))

    def test_unreasonably_long_trailer_is_unknown(self):
        self.reject('PRIVATE-BODY' + TIMING_MARKER + '0' * 513)

    def test_bad_stdout_types_are_returned_unmodified_without_coercion(self):
        for stdout in (None, b'PRIVATE', [], {}, True, 200):
            with self.subTest(kind=type(stdout).__name__):
                body, timing = parse_curl_timing(stdout, 300)
                self.assertIs(body, stdout)
                self.assertIsNone(timing)

    def test_timing_is_numeric_only_and_never_contains_private_body_or_metadata(self):
        body, timing = parse_curl_timing(self.output(), 300)
        self.assertIn('PRIVATE', body)
        self.assertNotIn('PRIVATE', json.dumps(timing))
        self.assertEqual(set(timing), {'http_code', 'dns_ms', 'connect_ready_ms', 'tls_ready_ms',
                                       'ttfb_ms', 'total_ms', 'redirects', 'local_overhead_ms'})
        self.assertTrue(all(type(value) in (int, float) and math.isfinite(value) for value in timing.values()))
        fields = list(self.fields)
        fields[2] = 'PRIVATE-DESTINATION'
        self.reject(self.output(fields))

    def test_module_imports_only_math_and_re_and_parser_performs_no_io(self):
        path = Path(__file__).resolve().parents[1] / 'probe_timing.py'
        tree = ast.parse(path.read_text())
        imports = {alias.name for node in tree.body if isinstance(node, ast.Import) for alias in node.names}
        self.assertEqual(imports, {'math', 're'})
        self.assertFalse(any(isinstance(node, ast.ImportFrom) for node in tree.body))

        def forbidden(*args, **kwargs):
            raise AssertionError('timing parser must not perform I/O')

        with patch('builtins.open', side_effect=forbidden), \
             patch('socket.socket', side_effect=forbidden), \
             patch('subprocess.Popen', side_effect=forbidden):
            self.assertIsNotNone(parse_curl_timing(self.output(), 300)[1])
            self.reject(self.output(fields=('PRIVATE',)))


if __name__ == '__main__':
    unittest.main()
