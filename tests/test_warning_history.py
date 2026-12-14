"""Warning contracts use only source-isolated functions and private fixtures."""
import ast
import json
import os
from pathlib import Path
import sys
import tempfile
from typing import Dict
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import audit_common
import mac_platform
from service_diagnostics import DIAGNOSTIC_KEYS, DIAGNOSTIC_LABELS


def service_check():
    # Avoid importing the server's application lifecycle or user preferences.
    tree = ast.parse((ROOT / 'server.py').read_text())
    nodes = [node for node in tree.body if isinstance(node, ast.FunctionDef) and
             node.name in {'make_check', 'service_response_check'}]
    namespace = dict(Dict=Dict, DIAGNOSTIC_KEYS=DIAGNOSTIC_KEYS, DIAGNOSTIC_LABELS=DIAGNOSTIC_LABELS)
    exec(compile(ast.Module(body=nodes, type_ignores=[]), 'server-warning-functions', 'exec'), namespace)
    return namespace['service_response_check']


def windows_log_check(directory):
    # Exercise the real Windows log-consumer block without OS/account discovery.
    tree = ast.parse((ROOT / 'win_platform.py').read_text())
    audit = next(node for node in tree.body if isinstance(node, ast.FunctionDef) and
                 node.name == 'win_audit_claude_browser_residue')
    assignments = [node for node in ast.walk(audit) if isinstance(node, ast.Assign) and
                   any(isinstance(target, ast.Name) and target.id == 'log_dir' for target in node.targets)]
    assign = assignments[0]
    block = next(node for node in ast.walk(audit) if isinstance(node, ast.If) and
                 node.lineno == assign.lineno + 1)
    namespace = dict(os=os, count_log_tail=audit_common.count_log_tail, cdir=str(directory), r_label='fixture',
                     log_notes=[], log_st='PASS', desktop_status='PASS', desktop_sev='low')
    exec(compile(ast.Module(body=[assign, block], type_ignores=[]), 'windows-log-consumer', 'exec'), namespace)
    return namespace['log_st'], ' '.join(namespace['log_notes'])


class WarningHistoryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.check = staticmethod(service_check())

    def source(self, **extra):
        return dict(id='claude_logs', state='observed', limited=False,
                    diagnostics=dict.fromkeys(DIAGNOSTIC_KEYS, 0), **extra)

    def test_positive_history_keeps_warning_and_counts_without_current_failure_claim(self):
        source = self.source()
        source['diagnostics'].update(permission_denied=6, network_timeout=18, network_error=12)
        result = self.check({'sources': [source]})
        self.assertEqual(result['status'], 'WARN')
        self.assertEqual(result['severity'], 'low')
        self.assertIn('历史日志窗口', result['title'])
        for value in ('权限拒绝 6', '网络超时 18', '网络连接失败 12'):
            self.assertIn(value, result['observed'])
        self.assertIn('不能判断当前请求仍在失败', result['detail'])
        self.assertIn('不能相加', result['detail'])
        self.assertIn('不清理日志、安装标识或 Cookie', result['fix_advice'])

    def test_missing_or_unreadable_sources_do_not_turn_defaults_into_clean_results(self):
        for telemetry in (None, {}, {'sources': []}, {'sources': None},
                          {'sources': [{'id': 'claude_logs', 'state': 'unknown'}]}):
            with self.subTest(telemetry=telemetry):
                result = self.check(telemetry)
                self.assertEqual(result['status'], 'WARN')
                self.assertIn('未获验证', result['observed'])
                self.assertNotIn('未发现错误', result['observed'])

    def test_unknown_or_stale_keeps_only_valid_historical_counts(self):
        for state in ('unknown', 'checking', 'stopped', 'missing'):
            source = self.source()
            source.update(state=state, limited=True)
            source['diagnostics']['permission_denied'] = 6
            result = self.check({'sources': [source]})
            self.assertIn('未获验证', result['observed'])
            self.assertIn('权限拒绝 6', result['observed'])
            self.assertIn('裁限', result['detail'])
        source = self.source()
        result = self.check({'reason_codes': ['telemetry_file_stale'], 'sources': [source]})
        self.assertIn('未获验证', result['observed'])

    def test_observed_zero_is_informational_not_a_safety_verdict(self):
        result = self.check({'sources': [self.source()]})
        self.assertEqual(result['status'], 'INFO')
        self.assertIn('零计数不证明账号安全', result['detail'])

    def test_confirmed_missing_files_have_no_historical_errors_to_grade(self):
        src = self.source()
        src.update(state="missing", file_count=0, reason_codes=[])
        telemetry = dict(state="missing", sources=[src])
        result = self.check(telemetry)
        self.assertEqual(result["status"], "INFO")
        self.assertIn("未发现日志文件", result["observed"])
        self.assertNotIn("权限拒绝 0", result["observed"])
        for extra in (dict(limited=True), dict(file_count=1), dict(state="unknown"),
                      dict(diagnostics={"permission_denied": 2}), dict(reason_codes=["telemetry_file_stale"])):
            with self.subTest(extra=extra):
                self.assertEqual(self.check(dict(telemetry, sources=[dict(src, **extra)]))["status"], "WARN")

    def test_legacy_partial_counts_remain_supported_and_private_values_never_escape(self):
        result = self.check({'sources': [{'id': 'claude_logs', 'diagnostics': {
            'permission_denied': 2, 'http_forbidden_unknown': 1, 'PRIVATE-ID': 'PRIVATE-TOKEN'}}]})
        self.assertEqual(result['status'], 'WARN')
        self.assertIn('权限拒绝 2', result['observed'])
        self.assertIn('明确地区拒绝 0', result['observed'])
        self.assertNotIn('PRIVATE', json.dumps(result))
        self.assertIn('旧版来源未提供观察状态', result['detail'])

    def test_bad_device_is_device_warning_and_explicit_ban_still_fails(self):
        for raw, expected in ((b'bad_device_id\n', 'WARN'), (b'[device-registry]\n', 'WARN'),
                              (b'account_banned\n', 'FAIL')):
            with self.subTest(raw=raw), tempfile.TemporaryDirectory(prefix='rg-warning-fixture-') as temporary:
                home = Path(temporary)
                directory = home / 'Library/Logs/Claude'
                directory.mkdir(parents=True)
                (directory / 'main.log').write_bytes(raw)
                report = mac_platform.mac_audit_claude_browser_residue(lambda *a, **k: (0, '', ''), home, app_paths=[])
                result = next(item for item in report['checks'] if item['id'] == 'claude_logs')
                self.assertEqual(result['status'], expected)
                self.assertIn('历史日志窗口', result['title'])
                self.assertIn('不表示当前仍在失败', result['detail'])
                if raw.startswith(b'bad_device'):
                    self.assertIn('banned=0', result['observed'])
                    self.assertIn('device=1', result['observed'])
                logs = home / 'windows/logs'
                logs.mkdir(parents=True)
                (logs / 'main.log').write_bytes(raw)
                status, observed = windows_log_check(logs.parent)
                self.assertEqual(status, expected)
                self.assertNotIn('banned/bad_did', observed)
                if raw.startswith(b'bad_device'):
                    self.assertIn('明确封禁=0', observed)
                    self.assertIn('设备错误=1', observed)

    def test_mac_historical_telemetry_and_unreadable_window_preserve_warning(self):
        with tempfile.TemporaryDirectory(prefix='rg-warning-fixture-') as temporary:
            home = Path(temporary)
            directory = home / 'Library/Logs/Claude'
            directory.mkdir(parents=True)
            (directory / 'main.log').write_bytes(b'[EventLogging] POST threw\n' * 8)
            report = mac_platform.mac_audit_claude_browser_residue(lambda *a, **k: (0, '', ''), home, app_paths=[])
            result = next(item for item in report['checks'] if item['id'] == 'claude_logs')
            self.assertEqual(result['status'], 'WARN')
            self.assertIn('telemetry=8', result['observed'])
            with patch.object(mac_platform, 'count_log_tail', side_effect=PermissionError()):
                report = mac_platform.mac_audit_claude_browser_residue(lambda *a, **k: (0, '', ''), home, app_paths=[])
            result = next(item for item in report['checks'] if item['id'] == 'claude_logs')
            self.assertEqual(result['status'], 'WARN')
            self.assertIn('部分不可读', result['observed'])
            self.assertIn('未获验证', result['detail'])


if __name__ == '__main__':
    unittest.main()
