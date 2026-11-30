"""Execute the real public-trace command wrapper without importing app state or networking."""
import ast
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import Mock

from probe_timing import TIMING_MARKER, parse_curl_timing


class TraceTimingCommandTests(unittest.TestCase):
    def wrapper(self, returncode, stdout, stderr='', windows=False):
        tree = ast.parse((Path(__file__).resolve().parents[1] / 'server.py').read_text())
        functions = [node for node in tree.body if isinstance(node, ast.FunctionDef)
                     and node.name in {'_curl_base_cmd', 'curl_trace_fetch'}]
        command = Mock(return_value=(returncode, stdout, stderr))
        clock = Mock(side_effect=(100.0, 103.1))
        namespace = dict(List=list, CURL_BIN='curl.exe' if windows else '/usr/bin/curl', IS_WINDOWS=windows,
                         TIMING_MARKER=TIMING_MARKER, parse_curl_timing=parse_curl_timing,
                         time=SimpleNamespace(monotonic=clock), run_cmd=command, _network_env=lambda: {})
        exec(compile(ast.Module(body=functions, type_ignores=[]), 'trace-command-wrapper', 'exec'), namespace)
        result = namespace['curl_trace_fetch']('https://claude.ai/cdn-cgi/trace', timeout=6)
        command.assert_called_once()
        args, kwargs = command.call_args
        self.assertEqual(kwargs, {'timeout': 8, 'env': {}})
        self.assertEqual(args[0][-1], 'https://claude.ai/cdn-cgi/trace')
        self.assertIn('-q', args[0])
        self.assertNotIn('-k', args[0])
        self.assertNotIn('--insecure', args[0])
        self.assertNotIn('--proxy', args[0])
        return result, args[0]

    def test_single_existing_request_returns_phase_timing_and_original_wall_time(self):
        body = 'ip=8.8.8.8\nloc=US\n'
        result, command = self.wrapper(0, body + TIMING_MARKER + '200|0.002|1.8|2.3|2.7|3.0|0')
        ok, output, wall, error, timing = result
        self.assertTrue(ok)
        self.assertEqual((output, wall, error), (body, 3100.0, ''))
        self.assertEqual(timing['connect_ready_ms'], 1800)
        self.assertEqual(timing['local_overhead_ms'], 100)
        self.assertEqual(command.count('--write-out'), 1)

    def test_failed_request_retains_failure_and_never_treats_partial_trace_as_success(self):
        result, _ = self.wrapper(28, 'ip=8.8.8.8\nloc=US' + TIMING_MARKER + '000|0.002|0|0|0|3.0|0',
                                 'curl: (28) request timed out')
        self.assertFalse(result[0])
        self.assertEqual(result[1], '')
        self.assertEqual(result[2], 3100)
        self.assertEqual(result[4]['http_code'], 0)

    def test_unsupported_metrics_remain_unknown_without_modifying_response(self):
        body = 'ip=8.8.8.8\nloc=US' + TIMING_MARKER + '%{unknown}'
        result, _ = self.wrapper(0, body)
        self.assertTrue(result[0])
        self.assertEqual(result[1], body)
        self.assertIsNone(result[4])

    def test_missing_metrics_do_not_become_fast_zeroes(self):
        result, _ = self.wrapper(0, 'loc=US')
        self.assertIsNone(result[4])
        self.assertEqual(result[2], 3100)

    def test_http_error_status_keeps_transport_response_distinct_from_trace_validation(self):
        result, _ = self.wrapper(0, '<html></html>' + TIMING_MARKER + '404|0.002|1.8|2.3|2.7|3.0|0')
        self.assertTrue(result[0])
        self.assertEqual(result[4]['http_code'], 404)

    def test_windows_preserves_native_tls_options_without_a_new_dependency(self):
        result, command = self.wrapper(0, 'loc=US' + TIMING_MARKER + '200|0.002|1.8|2.3|2.7|3.0|0', windows=True)
        self.assertTrue(result[0])
        self.assertEqual(command[0], 'curl.exe')
        self.assertIn('--ssl-no-revoke', command)


if __name__ == '__main__':
    unittest.main()
