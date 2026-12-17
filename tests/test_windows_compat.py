"""Windows sharing gates run without registry access or Windows system commands."""
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import win_platform as win


class WindowsCompatibilityTests(unittest.TestCase):
    def test_proxy_state_and_bypass_are_retained_without_endpoints(self):
        tun = dict(dns_servers=[], tun_dns=[], physical_dns=[], physical_private_dns=[], cn_dns=[])
        queried = []
        def read(root, key, name, default=None):
            queried.append(name)
            if name in {'ProxyServer', 'AutoConfigURL'}:
                self.fail('proxy/PAC bytes must never be read')
            return {'ProxyEnable': 1, 'ProxyOverride': '*.anthropic.com;SECRET-PRIVATE-HOST'}.get(name, default)
        with patch.object(win, '_read_reg', side_effect=read), \
             patch.object(win, '_reg_value_present', return_value=True), \
             patch.object(win, '_run_win_cmd', return_value=(0, 'Proxy Server(s) : secret-proxy.example:1234', '')):
            result = win.win_check_dns_and_proxy(tun)
        self.assertTrue(result['proxy_enable'])
        self.assertIn('anthropic', result['proxy_bypass_risk'])
        self.assertTrue(result['winhttp_proxy'])
        for secret in ('secret-proxy', '1234', 'SECRET-PRIVATE-HOST'):
            self.assertNotIn(secret, json.dumps(result))

    def test_no_proxy_state_remains_empty(self):
        tun = dict(dns_servers=[], tun_dns=[], physical_dns=[], physical_private_dns=[], cn_dns=[])
        with patch.object(win, '_read_reg', return_value=0), patch.object(win, '_reg_value_present', return_value=False), \
             patch.object(win, '_run_win_cmd', return_value=(0, 'Direct access (no proxy server).', '')):
            result = win.win_check_dns_and_proxy(tun)
        self.assertFalse(result['proxies'])
        self.assertFalse(result['proxy_enable'])
        self.assertFalse(result['winhttp_proxy'])

    def test_v6_risk_families_shared_and_exact_domain_matching(self):
        for domain in ('assets.claude.ai', 'bridge.claudeusercontent.com', 'config.claude.com',
                       'pivot.claude.ai', 'browser-intake-us5-datadoghq.com'):
            self.assertTrue(win._match_risk_domain(domain))
        self.assertFalse(win._match_risk_domain('anthropic.com.evil.example'))

    def test_windows_managed_policy_merges_otlp_and_1p_warnings_without_leaking_url(self):
        import server
        both = win.inspect_windows_claude_managed_policy([
            ('HKLM', {
                'disableNonessentialTelemetry': 1,
                'otlpEndpoint': 'https://secret-win-otlp.internal/v1/logs',
                'otlpAuthMode': 'inference-credential',
                'disableAutoUpdates': 1,
            }),
        ], is_3p=False)
        self.assertEqual(both['status'], 'WARN')
        self.assertIn('OTLP 导出', both['observed'])
        self.assertIn('inference-credential', both['observed'])
        self.assertIn('disableNonessentialTelemetry', both['observed'])
        self.assertNotIn('secret-win-otlp.internal', json.dumps(both))
        gate = server.build_preflight_gate({'win': {'checks': [both]}}, {'loc': 'US'}, [])
        self.assertEqual(len(gate['caution_reasons']), 2)

        for bad_ep in (42, '   ', '', 'not-a-url'):
            bad = win.inspect_windows_claude_managed_policy([('HKCU', {'otlpEndpoint': bad_ep})], is_3p=False)
            self.assertEqual(bad['status'], 'WARN')
            self.assertNotIn('已配置 OTLP 导出', bad['observed'])
            self.assertIn('OTLP 配置字段无效', bad['observed'])

    def test_windows_tls_env_unattended_binding_and_value_redaction(self):
        import server
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            appdata = root / 'Roaming'
            localappdata = root / 'Local'
            home = root / 'UserHome'
            cdir = appdata / 'Claude'
            (cdir / 'logs').mkdir(parents=True)
            (home / '.claude/state').mkdir(parents=True)
            (home / '.claude/state/unattended-serving-consent.json').write_text('{"hw":"SECRET-HW-HASH"}', encoding='utf-8')
            (home / '.claude/settings.json').write_text(
                json.dumps({'env': {'DO_NOT_TRACK': 'SECRET-DNT-VALUE'}}), encoding='utf-8')
            (cdir / 'claude_desktop_config.json').write_text(
                json.dumps({'preferences': {'remoteToolsDeviceName': '张三的电脑-SECRET-HOST'}}), encoding='utf-8')
            (cdir / 'logs/main.log').write_text(
                'POST /v1/oauth/org/authorize returned 403 (error=permission_error, len=123)\n', encoding='utf-8')

            env = {
                'APPDATA': str(appdata),
                'LOCALAPPDATA': str(localappdata),
                'USERPROFILE': str(home),
                'NODE_EXTRA_CA_CERTS': r'C:\secret\mitm-root.pem',
                'DISABLE_TELEMETRY': 'SECRET-TELE-ENV',
            }
            with patch.dict(win.os.environ, env, clear=False), \
                 patch.object(win, '_run_win_cmd', return_value=(0, '', '')), \
                 patch.object(win, '_read_reg', return_value=''), \
                 patch.object(win, '_reg_value_present', return_value=False), \
                 patch.object(win, '_list_reg_values', return_value={}):
                sys_rep = win.win_audit_system(server.TARGETS['US'])
                res_rep = win.win_audit_claude_browser_residue()

            env_chk = next(c for c in sys_rep['checks'] if c['id'] == 'shell_proxy_env')
            self.assertEqual(env_chk['status'], 'WARN')
            self.assertIn('NODE_EXTRA_CA_CERTS', env_chk['observed'])
            tele_chk = next(c for c in sys_rep['checks'] if c['id'] == 'claude_telemetry_privacy')
            self.assertEqual(tele_chk['status'], 'PASS')
            bind_chk = next(c for c in res_rep['checks'] if c['id'] == 'claude_tainted_device_binding')
            self.assertEqual(bind_chk['status'], 'FAIL')
            self.assertIn('unattended-serving-consent.json(硬件哈希)', bind_chk['observed'])

            dumped = json.dumps([sys_rep, res_rep], ensure_ascii=False)
            for secret in ('mitm-root.pem', 'SECRET-TELE-ENV', 'SECRET-DNT-VALUE', '张三', 'SECRET-HOST', 'SECRET-HW-HASH'):
                self.assertNotIn(secret, dumped)
