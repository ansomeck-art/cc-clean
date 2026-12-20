"""Historical macOS observations use synthetic files, never client/user data."""
import json
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import mac_platform as mac


class MacWarningScopeTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='rg-mac-warning-fixture-')
        self.addCleanup(self.temporary.cleanup)
        self.home = Path(self.temporary.name)
        self.log = self.home / 'Library/Logs/Claude/main.log'
        self.log.parent.mkdir(parents=True)

    def inspect(self, raw):
        self.log.write_bytes(raw)
        before = self.log.read_bytes()
        result = mac.inspect_claude_main_log_checks(self.log)
        self.assertEqual(self.log.read_bytes(), before)
        for check in result:
            self.assertEqual(check['evidence_scope'], 'historical')
            self.assertIn('历史日志窗口', check['title'])
        return result

    def test_permission_unknown_403_and_logout_do_not_assert_current_account_fault(self):
        raw = (b'permission_error\n' * 20 + b'HTTP 403 Forbidden\n' * 8 +
               b'[my-access] API returned 403 (refused)\n' +
               b'[signin] at the logout page (involuntary=1: yes; allSessions: no)\n')
        _, result = self.inspect(raw)
        self.assertEqual((result['status'], result['severity']), ('WARN', 'high'))
        for count in ('权限拒绝=20', '403 原因未明=8', '403 refused=1', '强制登出=1'):
            self.assertIn(count, result['observed'])
        self.assertIn('不能单独确定账号/组织根因', result['detail'])
        self.assertIn('不能排除 IP 策略或网络因素', result['detail'])
        self.assertIn('不能据此判断当前请求仍在失败', result['detail'])
        self.assertNotIn('这表明拒绝发生在服务端账号层', result['detail'])
        self.assertIn('不清理日志、Cookie 或安装标识', result['fix_advice'])

    def test_permissions_do_not_hide_concurrent_explicit_ip_restriction(self):
        raw = json.dumps({'error': {'type': 'permission_error',
                                    'message': 'Your IP address is not allowed'}}).encode() + b'\n'
        _, result = self.inspect(raw)
        self.assertIn('权限拒绝=1', result['observed'])
        self.assertIn('IP 访问限制=1', result['observed'])
        self.assertIn('不能排除 IP 策略', result['detail'])
        self.assertIn('不能相加当作故障次数', result['detail'])

    def test_explicit_historical_region_and_ban_evidence_keeps_fail_and_counts(self):
        for marker, label in ((b'region_blocked', '明确地区拒绝'),
                              (b'account_banned', '明确封禁代码')):
            with self.subTest(marker=marker):
                _, result = self.inspect((marker + b'\n') * 2)
                self.assertEqual((result['status'], result['severity']), ('FAIL', 'high'))
                self.assertIn(label + '=2', result['observed'])
                self.assertIn('历史', result['detail'])

    def test_positive_historical_evidence_survives_unknown_format(self):
        _, result = self.inspect(b'{malformed\nregion_blocked\naccount_banned\n')
        self.assertEqual(result['status'], 'FAIL')
        self.assertIn('明确地区拒绝=1', result['observed'])
        self.assertIn('明确封禁代码=1', result['observed'])
        self.assertIn('未获验证', result['observed'])

    def test_clean_historical_window_is_informational_not_current_safety(self):
        _, result = self.inspect(b'ordinary startup\n')
        self.assertEqual(result['status'], 'INFO')
        self.assertIn('历史零计数不能确认当前', result['detail'])

    def test_unknown_limited_or_invalid_encoding_is_never_zero_pass(self):
        for raw in (b'{malformed\n', b'\xff\xfe\n', b'ordinary\n' * 8193):
            with self.subTest(size=len(raw)):
                _, result = self.inspect(raw)
                self.assertEqual(result['status'], 'INFO')
                self.assertIn('未获验证', result['observed'])
                self.assertIn('未获验证', result['detail'])

    def test_missing_and_unreadable_sources_keep_historical_scope_and_unknown(self):
        for source in (self.log, self.log.parent):
            for result in mac.inspect_claude_main_log_checks(source):
                self.assertEqual(result['status'], 'INFO')
                self.assertEqual(result['evidence_scope'], 'historical')
                self.assertIn('未获验证', result['observed'])
        self.log.write_bytes(b'ordinary\n')
        with patch('builtins.open', side_effect=PermissionError('fixture denied')):
            results = mac.inspect_claude_main_log_checks(self.log)
        for result in results:
            self.assertEqual(result['status'], 'INFO')
            self.assertEqual(result['evidence_scope'], 'historical')
            self.assertIn('未获验证', result['observed'])
        with patch.object(mac, '_state', side_effect=PermissionError('fixture denied')):
            results = mac.inspect_claude_main_log_checks(self.log)
        for result in results:
            self.assertEqual(result['status'], 'INFO')
            self.assertEqual(result['evidence_scope'], 'historical')
            self.assertIn('读取状态未知', result['observed'])
            self.assertNotIn('未发现', result['observed'])

    def test_historical_direct_decision_does_not_prove_current_tun_or_no_mitm(self):
        raw = b'[bootPreconnect] proxy for https://claude.ai resolved in 2 ms (direct)\n'
        proxy, _ = self.inspect(raw)
        self.assertEqual(proxy['status'], 'INFO')
        self.assertIn('历史窗口最后一条', proxy['observed'])
        self.assertIn('不能证明当前连接', proxy['detail'])
        raw = b'[bootPreconnect] proxy for https://claude.ai resolved in 2 ms (PROXY localhost:54321)\n'
        proxy, _ = self.inspect(raw)
        self.assertEqual(proxy['status'], 'WARN')
        self.assertNotIn('localhost', json.dumps(proxy))
        self.assertNotIn('54321', json.dumps(proxy))
        self.assertIn('本机代理存在不证明 HTTPS 解密', proxy['detail'])

    def test_cut_json_user_content_is_not_reinterpreted_as_a_service_error(self):
        raw = (b'{"message":"' + b'x' * mac.MAX_LOG_BYTES +
               b' permission_error account_banned region_blocked PRIVATE-CONTENT"}\nordinary\n')
        _, result = self.inspect(raw)
        self.assertEqual(result['status'], 'INFO')
        self.assertIn('未获验证', result['observed'])
        self.assertNotIn('=1', result['observed'])
        self.assertNotIn('PRIVATE-CONTENT', json.dumps(result))

    def test_complete_line_at_tail_boundary_preserves_explicit_evidence(self):
        tail = b'region_blocked\n' + b' ' * (mac.MAX_LOG_BYTES - len(b'region_blocked\n'))
        _, result = self.inspect(b'older\n' + tail)
        self.assertEqual(result['status'], 'FAIL')
        self.assertIn('明确地区拒绝=1', result['observed'])

    def test_legacy_log_counts_and_explicit_fail_are_unchanged_but_historical(self):
        for raw, status, counts in ((b'account_banned\n', 'FAIL', ('banned=1',)),
                                    (b'[EventLogging] POST threw\n', 'WARN', ('telemetry=1', 'banned=0')),
                                    (b'ordinary\n', 'INFO', ('network=0',))):
            with self.subTest(raw=raw):
                self.log.write_bytes(raw)
                report = mac.mac_audit_claude_browser_residue(lambda *args, **kwargs: (0, '', ''),
                                                             self.home, app_paths=[])
                check = next(item for item in report['checks'] if item['id'] == 'claude_logs')
                self.assertEqual((check['status'], check['evidence_scope']), (status, 'historical'))
                for count in counts:
                    self.assertIn(count, check['observed'])

    def test_safari_origin_itp_and_history_are_informational_metadata(self):
        base = self.home / 'Library/Containers/com.apple.Safari/Data/Library/WebKit/WebsiteData/Custom/PRIVATE-PROFILE'
        origin = base / 'LocalStorage/item/origin'
        origin.parent.mkdir(parents=True)
        origin.write_bytes(b'https://claude.ai')
        itp = base / 'ResourceLoadStatistics/observations.db'
        itp.parent.mkdir(parents=True)
        history = self.home / 'Library/Safari/History.db'
        history.parent.mkdir(parents=True)
        with sqlite3.connect(itp) as db:
            db.execute('CREATE TABLE ObservedDomains(registrableDomain TEXT)')
            db.executemany('INSERT INTO ObservedDomains VALUES(?)',
                           [('stripe.com',), ('claude.ai',), ('cloudflare.com',), ('hcaptcha.com',)])
        with sqlite3.connect(history) as db:
            db.execute('CREATE TABLE history_items(url TEXT)')
            db.execute("INSERT INTO history_items VALUES('https://claude.ai/PRIVATE-PATH?token=PRIVATE-TOKEN')")
        before = (origin.read_bytes(), itp.read_bytes(), history.read_bytes())
        result = mac.scan_safari(self.home)
        self.assertEqual(result['status'], 'INFO')
        self.assertEqual(result['website_data_domains'], ['claude.ai'])
        self.assertIn('站点域=1; ITP=4; 历史域=1', result['observed'])
        self.assertIn('不能据此判定账号关联、地区风险或当前网络泄漏', result['detail'])
        self.assertIn('不读取 Cookie 值', result['detail'])
        self.assertNotIn('PRIVATE', json.dumps(result))
        report = mac.mac_audit_claude_browser_residue(lambda *a, **kw: (0, '', ''), self.home, app_paths=[])
        item = next(row for row in report['inventory'] if 'itp_domain_count' in row)
        self.assertEqual(item['itp_domain_count'], 4)
        self.assertFalse(item['incomplete'])
        self.assertNotIn('PRIVATE', json.dumps(item))
        self.assertNotIn('claude.ai', json.dumps(item))
        self.assertEqual(before, (origin.read_bytes(), itp.read_bytes(), history.read_bytes()))

    def test_safari_detects_persona_and_tombstones_and_binarycookies_without_values(self):
        import struct
        origin = self.home / 'Library/Containers/com.apple.Safari/Data/Library/WebKit/WebsiteData/Default/P/origin'
        origin.parent.mkdir(parents=True, exist_ok=True)
        origin.write_bytes(b'\x00https\x00inquiry.withpersona.com\x00')
        history = self.home / 'Library/Safari/History.db'
        history.parent.mkdir(parents=True, exist_ok=True)
        with sqlite3.connect(history) as db:
            db.execute('CREATE TABLE history_items(url TEXT)')
            db.execute('CREATE TABLE history_tombstones(url TEXT)')
            db.execute("INSERT INTO history_tombstones VALUES('https://inquiry.withpersona.com/verify?token=SECRET-TOK')")
        # Build a valid single-cookie Cookies.binarycookies for inquiry.withpersona.com
        url_b = b'inquiry.withpersona.com\x00'
        name_b = b'persona_device_id\x00'
        path_b = b'/\x00'
        val_b = b'SECRET-COOKIE-VALUE\x00'
        hdr = struct.pack('<I', 44) + b'\x00' * 12
        url_off = 44
        name_off = url_off + len(url_b)
        path_off = name_off + len(name_b)
        val_off = path_off + len(path_b)
        body = struct.pack('<IIIIIIIIIII', val_off + len(val_b), 0, 0, 0, url_off, name_off, path_off, val_off, 0, 0, 0)
        rec = body + url_b + name_b + path_b + val_b
        page = b'\x00\x00\x01\x00' + struct.pack('<III', 1, 16, 0) + rec
        ck = sum(page[i] for i in range(0, len(page), 4)) & 0xFFFFFFFF
        raw = b'cook' + struct.pack('>II', 1, len(page)) + page + struct.pack('>I', ck) + b'\x07\x17\x20\x05'
        bc = self.home / 'Library/Containers/com.apple.Safari/Data/Library/Cookies/Cookies.binarycookies'
        bc.parent.mkdir(parents=True, exist_ok=True)
        bc.write_bytes(raw)
        result = mac.scan_safari(self.home)
        self.assertEqual(result['status'], 'INFO')
        self.assertEqual(result['website_data_domains'], ['withpersona.com'])
        self.assertIn('withpersona.com', result['history_domains'])
        self.assertEqual(result['cookie_domains'], ['withpersona.com'])
        self.assertIn('Cookie域=1', result['observed'])
        self.assertNotIn('SECRET-', json.dumps(result))
        self.assertNotIn('persona_device_id', json.dumps(result))

    def test_safari_zero_or_unreadable_scope_never_becomes_green(self):
        self.assertEqual(mac.scan_safari(self.home)['status'], 'INFO')
        for state in ('denied', 'error', 'changed', 'limited'):
            with self.subTest(state=state), patch.object(mac, '_safe_sqlite_query', return_value=(state, [])):
                result = mac.scan_safari(self.home)
                self.assertEqual(result['status'], 'UNVERIFIED')
                self.assertTrue(result['incomplete'])
                self.assertIn('未获验证', result['observed'])
                self.assertIn('未获验证', result['detail'])
                self.assertIn('零计数不证明安全', result['detail'])


if __name__ == '__main__':
    unittest.main()
