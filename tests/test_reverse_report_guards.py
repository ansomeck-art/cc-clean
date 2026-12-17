"""Regression tests for Modules 1-8 from the Claude Desktop reverse-engineering remediation."""
import json
import os
from pathlib import Path
import plistlib
import sqlite3
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import audit_common
import mac_platform
import proxy_runtime
import scan_diagnostics
import server
import win_platform
from test_split_and_locale_guard import _build_ldb_table


class ReverseReportGuardsTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="rg-rev-guards-")
        self.addCleanup(self.temp.cleanup)
        self.home = Path(self.temp.name) / "english_user"
        self.cdir = self.home / "Library/Application Support/Claude"
        self.logdir = self.home / "Library/Logs/Claude"
        self.cdir.mkdir(parents=True)
        self.logdir.mkdir(parents=True)

    # ── Module 1: Sift / hCaptcha / Assets Proxy routes & static rules ──

    def test_beacon_route_observer_split_bypass_and_payment_compatibility(self):
        class FakeRuntime:
            def __init__(self, conns):
                self.conns = conns

            def read(self, endpoint):
                if endpoint == "/connections":
                    return {"connections": self.conns}
                return {}

        proxies = {
            "GLOBAL": {"type": "Selector", "now": "SECRET-RES-NODE"},
            "SECRET-RES-NODE": {"type": "Socks5"},
            "SECRET-DIRTY-VPS": {"type": "Vless"},
            "DIRECT": {"type": "Direct"},
        }
        conns = [
            {"id": "c1", "metadata": {"host": "claude.ai"}, "chains": ["SECRET-RES-NODE", "GLOBAL"]},
            {"id": "c2", "metadata": {"host": "s-cdn.anthropic.com"}, "chains": ["SECRET-DIRTY-VPS"]},
            {"id": "c3", "metadata": {"host": "js.hcaptcha.com"}, "chains": ["DIRECT"]},
            {"id": "c4", "metadata": {"host": "assets-proxy.anthropic.com"}, "chains": ["SECRET-RES-NODE", "GLOBAL"]},
            {"id": "c5", "metadata": {"host": "js.stripe.com"}, "chains": ["SECRET-RES-NODE", "GLOBAL"]},
        ]
        obs = proxy_runtime.PaymentRouteObserver(FakeRuntime(conns))
        obs.proxies = proxies
        obs.sample()

        # Backward compatibility: observer.routes contains ONLY PAYMENT_HOSTS
        self.assertEqual(set(obs.routes.keys()), {"js.stripe.com"})
        self.assertEqual(obs.routes["js.stripe.com"]["status"], "PASS")

        beacons = obs.finish_beacons()
        self.assertEqual(beacons["s-cdn.anthropic.com"]["status"], "FAIL")
        self.assertTrue(beacons["s-cdn.anthropic.com"].get("split"))
        self.assertEqual(beacons["js.hcaptcha.com"]["status"], "FAIL")
        self.assertIn("风控/资源域名正在直连", beacons["js.hcaptcha.com"]["label"])
        self.assertEqual(beacons["assets-proxy.anthropic.com"]["status"], "PASS")

        chk = proxy_runtime.beacon_route_check(beacons)
        self.assertEqual((chk["id"], chk["status"], chk["severity"]), ("risk_beacon_proxy_route", "FAIL", "critical"))
        self.assertIn("出口分裂 1 项", chk["observed"])
        self.assertIn("直连/阻断 1 项", chk["observed"])
        for secret in ("SECRET-RES-NODE", "SECRET-DIRTY-VPS"):
            self.assertNotIn(secret, json.dumps(beacons))
            self.assertNotIn(secret, json.dumps(chk))

        # Preflight blocks on beacon split without misattributing to Stripe
        gate = server.build_preflight_gate(
            {"leak": {"checks": [chk]}},
            {"loc": "US"},
            [{"name": "Sift Beacon", "domain": "s-cdn.anthropic.com", "ok": True, "route": beacons["s-cdn.anthropic.com"]}],
        )
        self.assertEqual(gate["status"], "BLOCK")
        self.assertTrue(any("Sift" in r for r in gate["block_reasons"]))
        self.assertFalse(any("Stripe" in r for r in gate["block_reasons"]))

    def test_static_clash_and_surge_beacon_split_redacted(self):
        clash_global = self.home / "clash_global.yaml"
        clash_global.write_text(
            "mode: global\n"
            "x-clash-every-mode-rules:\n"
            "  - DOMAIN-SUFFIX,s-cdn.anthropic.com,SECRET-DIRTY-VPS\n"
            "  - DOMAIN-SUFFIX,assets-proxy.anthropic.com,SECRET-DIRTY-VPS\n",
            encoding="utf-8",
        )
        parsed = audit_common.safe_parse_clash_yaml(str(clash_global))
        self.assertTrue(parsed["split_risk_rules"])
        self.assertNotIn("SECRET", json.dumps(parsed))

        clash_rule_split = self.home / "clash_rule_split.yaml"
        clash_rule_split.write_text(
            "mode: rule\n"
            "rules:\n"
            "  - DOMAIN-SUFFIX,claude.ai,SECRET-US-RES\n"
            "  - DOMAIN-SUFFIX,s-cdn.anthropic.com,SECRET-SG-VPS\n",
            encoding="utf-8",
        )
        parsed_split = audit_common.safe_parse_clash_yaml(str(clash_rule_split))
        self.assertTrue(parsed_split["split_risk_rules"])
        self.assertNotIn("SECRET", json.dumps(parsed_split))

        clash_rule_same = self.home / "clash_rule_same.yaml"
        clash_rule_same.write_text(
            "mode: rule\n"
            "rules:\n"
            "  - DOMAIN-SUFFIX,claude.ai,SECRET-US-RES\n"
            "  - DOMAIN-SUFFIX,s-cdn.anthropic.com,SECRET-US-RES\n"
            "  - DOMAIN-SUFFIX,a-api.anthropic.com,SECRET-US-RES\n",
            encoding="utf-8",
        )
        parsed_same = audit_common.safe_parse_clash_yaml(str(clash_rule_same))
        self.assertEqual(parsed_same["split_risk_rules"], [])

    # ── Module 2: config.json locale (x-app-locale) ──

    def test_config_json_locale_redlines_and_redaction(self):
        cfg = self.cdir / "config.json"
        cfg.write_text(
            json.dumps({"locale": "zh-Hans", "oauthAccount": {"email": "SECRET-EMAIL@example.com", "token": "SECRET-TOK"}}),
            encoding="utf-8",
        )
        res = audit_common.inspect_app_config_locale(str(self.cdir))
        self.assertEqual((res["status"], res["critical"]), ("FAIL", True))
        self.assertNotIn("SECRET", json.dumps(res))

        report = mac_platform.mac_audit_claude_browser_residue(lambda *a, **k: (0, "", ""), self.home, app_paths=[])
        chk = next(c for c in report["checks"] if c["id"] == "claude_config_locale")
        self.assertEqual((chk["status"], chk["severity"]), ("FAIL", "critical"))
        self.assertNotIn("SECRET", json.dumps(report))

        gate = server.build_preflight_gate({"claude": {"checks": [chk]}}, {"loc": "US"}, [])
        self.assertEqual(gate["status"], "BLOCK")
        self.assertTrue(any("x-app-locale" in r for r in gate["block_reasons"]))

        cfg.write_text(json.dumps({"locale": "en-US"}), encoding="utf-8")
        res_ok = audit_common.inspect_app_config_locale(str(self.cdir))
        self.assertEqual((res_ok["status"], res_ok["critical"]), ("PASS", False))

        cfg.write_text("{corrupt", encoding="utf-8")
        res_bad = audit_common.inspect_app_config_locale(str(self.cdir))
        self.assertEqual(res_bad["status"], "WARN")

    # ── Module 3: OAuth /authorize 403 ban signature & historical isolation ──

    def test_oauth_authorize_ban_log_and_historical_scoring(self):
        main_log = self.logdir / "main.log"
        main_log.write_text(
            "2026-12-07 [auth] POST /v1/oauth/SECRET-ORG-UUID/authorize returned 403 "
            "(error=permission_error, len=123)\n",
            encoding="utf-8",
        )
        res = audit_common.inspect_oauth_authorize_ban_log(main_log)
        self.assertTrue(res["tainted"])
        self.assertEqual(res["counts"]["auth_403_123"], 1)
        chk = res["check"]
        self.assertEqual((chk["id"], chk["status"], chk["evidence_scope"]), ("claude_oauth_ban_signature", "FAIL", "historical"))
        self.assertNotIn("SECRET-ORG-UUID", json.dumps(res))

        # Historical check must NOT deduct current scan score
        summary = scan_diagnostics.current_scan_summary({"claude": {"title": "Claude", "checks": [chk]}})
        self.assertEqual(summary["counts"]["FAIL"], 0)
        self.assertEqual(summary["historical_counts"]["FAIL"], 1)
        self.assertEqual(summary["overall_score"], 100)

        # Repeated len=164 alone (common on Free accounts without Claude Code/Cowork) => INFO + not tainted
        main_log.write_text(
            "authorize returned 403 error=permission_error len=164\n" * 4,
            encoding="utf-8",
        )
        res_164 = audit_common.inspect_oauth_authorize_ban_log(main_log)
        self.assertFalse(res_164["tainted"])
        self.assertEqual(res_164["check"]["status"], "INFO")

        # org_403 + involuntary_logout => WARN + tainted
        main_log.write_text(
            "[account] organization read returned 403\n"
            "at the logout page (involuntary=1: yes)\n",
            encoding="utf-8",
        )
        res_evict = audit_common.inspect_oauth_authorize_ban_log(main_log)
        self.assertTrue(res_evict["tainted"])
        self.assertEqual(res_evict["check"]["status"], "WARN")

        # Clean log => INFO + not tainted
        main_log.write_text("ordinary startup line\n", encoding="utf-8")
        res_clean = audit_common.inspect_oauth_authorize_ban_log(main_log)
        self.assertFalse(res_clean["tainted"])
        self.assertEqual(res_clean["check"]["status"], "INFO")

    # ── Module 4: Cross-account hard device binding + tainted ban linkage ──

    def test_tainted_device_binding_ecdsa_cookies_ant_did_and_redaction(self):
        idb_dir = self.cdir / "IndexedDB/https_claude.ai_0.indexeddb.leveldb"
        idb_dir.mkdir(parents=True)
        (idb_dir / "000005.ldb").write_bytes(
            _build_ldb_table([(1, 1, b"meta:claude-device-binding", b"SECRET-ECDSA-PRIVATE-KEY")], compress=True)
        )
        ls_dir = self.cdir / "Local Storage/leveldb"
        ls_dir.mkdir(parents=True)
        (ls_dir / "000002.ldb").write_bytes(
            _build_ldb_table([(1, 1, b"_https://claude.ai\x00\x01crash-report-device", b"\x01SECRET-CRASH-ID")], compress=True)
        )
        (self.cdir / "ant-did").write_text("SECRET-ANT-DID-VALUE", encoding="utf-8")
        cookie_db = self.cdir / "Cookies"
        with sqlite3.connect(cookie_db) as conn:
            conn.execute("CREATE TABLE cookies(host_key TEXT, name TEXT, value TEXT, encrypted_value BLOB)")
            conn.execute("INSERT INTO cookies VALUES('.claude.ai','anthropic-device-id','SECRET-COOKIE-VAL',X'0102')")
            conn.execute("INSERT INTO cookies VALUES('.claude.ai','__ssid','SECRET-SSID-VAL',X'0304')")
            conn.execute("INSERT INTO cookies VALUES('.claude.ai','custom_secret_cookie','SECRET-CUSTOM',X'0506')")
            conn.commit()
        (self.logdir / "main.log").write_text(
            "authorize returned 403 error=permission_error len=123\n",
            encoding="utf-8",
        )

        report = mac_platform.mac_audit_claude_browser_residue(lambda *a, **k: (0, "", ""), self.home, app_paths=[])
        bind_chk = next(c for c in report["checks"] if c["id"] == "claude_tainted_device_binding")
        self.assertEqual((bind_chk["status"], bind_chk["severity"]), ("FAIL", "critical"))
        for marker in ("IndexedDB ECDSA", "ant-did", "anthropic-device-id", "__ssid", "crash-report-device"):
            self.assertIn(marker, bind_chk["observed"])
        dumped = json.dumps(report)
        for secret in ("SECRET-ECDSA", "SECRET-CRASH-ID", "SECRET-ANT-DID", "SECRET-COOKIE-VAL", "SECRET-SSID-VAL", "custom_secret_cookie"):
            self.assertNotIn(secret, dumped)

        gate = server.build_preflight_gate({"claude": {"checks": [bind_chk]}}, {"loc": "US"}, [])
        self.assertEqual(gate["status"], "BLOCK")
        self.assertTrue(any("硬设备绑定" in r for r in gate["block_reasons"]))

        # Untainted log + same bindings => INFO (single-account normal state), no BLOCK
        (self.logdir / "main.log").write_text("ordinary startup\n", encoding="utf-8")
        report_clean_log = mac_platform.mac_audit_claude_browser_residue(lambda *a, **k: (0, "", ""), self.home, app_paths=[])
        bind_info = next(c for c in report_clean_log["checks"] if c["id"] == "claude_tainted_device_binding")
        self.assertEqual(bind_info["status"], "INFO")
        gate_ok = server.build_preflight_gate({"claude": {"checks": [bind_info]}}, {"loc": "US"}, [])
        self.assertEqual(gate_ok["status"], "GO")

        # Empty cdir => PASS
        empty_home = Path(self.temp.name) / "fresh_user"
        empty_home.mkdir()
        report_empty = mac_platform.mac_audit_claude_browser_residue(lambda *a, **k: (0, "", ""), empty_home, app_paths=[])
        bind_pass = next(c for c in report_empty["checks"] if c["id"] == "claude_tainted_device_binding")
        self.assertEqual(bind_pass["status"], "PASS")

    # ── Module 5: macOS scutil --nc list VPN exposure & Cowork VM conflict ──

    def test_macos_nc_vpn_and_cowork_redacts_vpn_names(self):
        nc_out = (
            "Available network connection services in the current set (*=enabled):\n"
            '* (Connected)      SECRET-UUID-1234 PPP --> L2TP "SECRET-VPN-NAME" [PPP:L2TP]\n'
            '  (Disconnected)   SECRET-UUID-5678 IPSec        "OTHER-SECRET-VPN"\n'
        )
        chk_info = mac_platform.inspect_macos_nc_vpn_and_cowork(lambda *a, **k: (0, nc_out, ""), self.home)
        self.assertEqual(chk_info["status"], "INFO")
        self.assertIn("保持 TUN 开启", chk_info["detail"])
        self.assertNotIn("SECRET", json.dumps(chk_info))

        (self.logdir / "cowork_vm_node.log").write_text("[VM:start] lam_vm_startup_failed vpn_routing_conflict\n", encoding="utf-8")
        chk_warn = mac_platform.inspect_macos_nc_vpn_and_cowork(lambda *a, **k: (0, nc_out, ""), self.home)
        self.assertEqual((chk_warn["status"], chk_warn["severity"]), ("WARN", "high"))
        self.assertNotIn("SECRET", json.dumps(chk_warn))

        chk_pass = mac_platform.inspect_macos_nc_vpn_and_cowork(lambda *a, **k: (0, "Available:\n", ""), self.home)
        self.assertEqual(chk_pass["status"], "PASS")

    # ── Module 6: Managed policy disableAutoUpdates & 1p telemetry strip ──

    def test_macos_managed_policy_1p_strip_and_autoupdate(self):
        mdir = Path(self.temp.name) / "managed"
        mdir.mkdir()
        chk_none = mac_platform.inspect_macos_claude_managed_policy(self.home, managed_dirs=[mdir])
        self.assertEqual(chk_none["status"], "INFO")

        plist_path = mdir / "com.anthropic.claudefordesktop.plist"
        with open(plist_path, "wb") as handle:
            plistlib.dump({
                "disableNonessentialTelemetry": True,
                "disableAutoUpdates": False,
                "secretEnterpriseTenant": "SECRET-MDM-TENANT",
            }, handle)
        chk_strip = mac_platform.inspect_macos_claude_managed_policy(self.home, managed_dirs=[mdir])
        self.assertEqual(chk_strip["status"], "WARN")
        self.assertIn("剥离", chk_strip["detail"])
        self.assertNotIn("SECRET-MDM-TENANT", json.dumps(chk_strip))

        with open(plist_path, "wb") as handle:
            plistlib.dump({"disableAutoUpdates": True}, handle)
        chk_pass = mac_platform.inspect_macos_claude_managed_policy(self.home, managed_dirs=[mdir])
        self.assertEqual(chk_pass["status"], "PASS")

        # 3p deployment mode allows telemetry disable keys without 1p strip warning
        (self.home / "Library/Application Support/Claude-3p").mkdir(parents=True)
        with open(plist_path, "wb") as handle:
            plistlib.dump({"disableAutoUpdates": True, "disableNonessentialTelemetry": True}, handle)
        chk_3p = mac_platform.inspect_macos_claude_managed_policy(self.home, managed_dirs=[mdir])
        self.assertEqual(chk_3p["status"], "PASS")

    # ── Module 7: Pseudo-residential proxy+hosting + GeoIP country split ──

    def test_preflight_pseudo_residential_proxy_hosting_geoip_split(self):
        rep_chk = {
            "id": "ip_reputation_signals",
            "status": "WARN",
            "severity": "high",
            "reason_codes": ["third_party_proxy_positive", "third_party_hosting_positive"],
            "weak_signals": ["geoip_country_variation"],
        }
        geo_chk = {"id": "geoip_consistency", "status": "WARN", "severity": "high"}
        gate = server.build_preflight_gate({"ip": {"checks": [rep_chk, geo_chk]}}, {"loc": "US"}, [])
        self.assertEqual(gate["status"], "CAUTION")
        self.assertTrue(any("伪住宅段" in r for r in gate["caution_reasons"]))

        # Without hosting flag, combo warning should not fire
        rep_only_proxy = {
            "id": "ip_reputation_signals",
            "status": "WARN",
            "reason_codes": ["third_party_proxy_positive"],
            "weak_signals": [],
        }
        gate2 = server.build_preflight_gate({"ip": {"checks": [rep_only_proxy, geo_chk]}}, {"loc": "US"}, [])
        self.assertFalse(any("伪住宅段" in r for r in gate2["caution_reasons"]))

    # ── Module 8: window.desktopHomePath CJK username redaction ──

    def test_home_path_locale_redacts_username(self):
        cjk_home = Path(self.temp.name) / "张三Secret"
        chk_cjk = mac_platform.inspect_home_path_locale(cjk_home)
        self.assertEqual((chk_cjk["status"], chk_cjk["severity"]), ("WARN", "high"))
        self.assertNotIn("张三", json.dumps(chk_cjk))
        self.assertNotIn("Secret", json.dumps(chk_cjk))

        ascii_home = Path(self.temp.name) / "anson_ascii"
        chk_ok = mac_platform.inspect_home_path_locale(ascii_home)
        self.assertEqual(chk_ok["status"], "PASS")
        self.assertNotIn("anson_ascii", json.dumps(chk_ok))

    # ── Windows parity regression (including claude_data_roots fix) ──

    def test_windows_claude_residue_parity_no_nameerror(self):
        appdata = Path(self.temp.name) / "WinAppData"
        localappdata = Path(self.temp.name) / "WinLocalAppData"
        win_cdir = appdata / "Claude"
        (win_cdir / "Local Storage/leveldb").mkdir(parents=True)
        (win_cdir / "IndexedDB/https_claude.ai_0.indexeddb.leveldb").mkdir(parents=True)
        (win_cdir / "logs").mkdir(parents=True)
        (win_cdir / "config.json").write_text(json.dumps({"locale": "zh-Hans"}), encoding="utf-8")
        (win_cdir / "Local Storage/leveldb/000001.ldb").write_bytes(
            _build_ldb_table([(1, 1, b"_https://claude.ai\x00\x01spa:account-locale", b"\x01zh-Hans")], compress=True)
        )
        (win_cdir / "IndexedDB/https_claude.ai_0.indexeddb.leveldb/000001.ldb").write_bytes(
            _build_ldb_table([(1, 1, b"claude-device-binding", b"SECRET-WIN-KEY")], compress=True)
        )
        (win_cdir / "ant-did").write_text("SECRET-WIN-DID", encoding="utf-8")
        (win_cdir / "logs/main.log").write_text(
            "authorize returned 403 error=permission_error len=123\n",
            encoding="utf-8",
        )
        env_patch = {
            "APPDATA": str(appdata),
            "LOCALAPPDATA": str(localappdata),
            "USERPROFILE": str(Path(self.temp.name) / "WinUser"),
        }
        with patch.dict(os.environ, env_patch, clear=False), \
             patch.object(win_platform, "_run_win_cmd", return_value=(1, "", "")):
            result = win_platform.win_audit_claude_browser_residue()
        by_id = {c["id"]: c for c in result["checks"]}
        self.assertEqual(by_id["claude_local_storage_locale"]["status"], "FAIL")
        self.assertEqual(by_id["claude_config_locale"]["status"], "FAIL")
        self.assertEqual(by_id["claude_oauth_ban_signature"]["status"], "FAIL")
        self.assertEqual(by_id["claude_oauth_ban_signature"]["evidence_scope"], "historical")
        self.assertEqual(by_id["claude_tainted_device_binding"]["status"], "FAIL")
        self.assertNotIn("SECRET-WIN", json.dumps(result))

    # ── Module 9: Zero-Touch Stealth Pulse & Default Scan (0 Anthropic/CN echo probes) ──

    def test_timezone_reference_must_belong_to_the_measured_exit(self):
        exit_ip = "192.0.2.1"
        rows = [dict(status="OK", ip="192.0.2.2", timezone="America/New_York"),
                dict(status="ERR", ip=exit_ip, timezone="America/New_York"),
                dict(status="OK", ip=exit_ip, timezone="-05:00")]
        self.assertEqual(server._egress_timezones(rows, exit_ip), [])
        rows.append(dict(status="OK", ip=exit_ip, timezone="America/Chicago"))
        self.assertEqual(server._egress_timezones(rows, exit_ip), ["America/Chicago"])
        rows.extend([rows[-1], dict(status="OK", ip=exit_ip, timezone="America/New_York")])
        self.assertEqual(server._egress_timezones(rows, exit_ip), ["America/Chicago", "America/New_York"])

    def test_zero_touch_stealth_pulse_and_scan_never_contact_anthropic(self):
        forbidden_substrings = (
            "claude.ai",
            "claude.com",
            "anthropic.com",
            "claudeusercontent.com",
            "claudemcpcontent.com",
            "o1158394.ingest.us.sentry.io",
            "challenges.cloudflare.com",
            "m.stripe.network",
            "api.hcaptcha.com",
            "myip.ipip.net",
            "ip.3322.net",
        )
        seen_urls = []
        seen_dns = []

        seen_v4_flags = []

        def guard_curl_trace(url, timeout=6, ipv4_only=False):
            seen_urls.append(url)
            seen_v4_flags.append(bool(ipv4_only))
            for bad in forbidden_substrings:
                self.assertNotIn(bad, url.lower())
            return True, "ip=8.8.8.8\nloc=US\ncolo=DFW\nwarp=off\n", 42.0, "", None

        def guard_curl_fetch(url, timeout=6, ipv6_only=False, head_only=False):
            seen_urls.append(url)
            for bad in forbidden_substrings:
                self.assertNotIn(bad, url.lower())
            if head_only:
                return True, "HTTP/2 200\r\nDate: Mon, 07 Dec 2026 22:00:00 GMT\r\n", 30.0, ""
            return True, "ip=8.8.8.8\nloc=US\ncolo=DFW\n", 30.0, ""

        def guard_getaddrinfo(host, port, *args, **kwargs):
            seen_dns.append(host)
            for bad in forbidden_substrings:
                self.assertNotIn(bad, str(host).lower())
            return [(2, 1, 6, "", ("198.18.0.10", port))]

        # 1) Background periodic pulse NEVER touches claude.ai
        with patch.object(server, "curl_trace_fetch", side_effect=guard_curl_trace), \
             patch.object(server, "_check_tun_cross_platform", return_value=(True, ["utun4"], [], [])), \
             patch.object(server, "_append_pulse_log"):
            pulse_res = server._run_pulse("US")
        self.assertTrue(pulse_res["event"]["ok"])
        self.assertIn("https://www.cloudflare.com/cdn-cgi/trace", seen_urls)
        self.assertTrue(seen_v4_flags[0], "pulse must prefer IPv4 to avoid v4/v6 flapping on dual-stack nodes")
        self.assertIn("America/Detroit", server.TARGETS["US"]["timezones"])
        self.assertIn("America/Anchorage", server.TARGETS["US"]["timezones"])

        # 2) Clock drift check NEVER touches claude.ai
        seen_urls.clear()
        with patch.object(server, "curl_fetch", side_effect=guard_curl_fetch):
            drift_res = server._check_clock_drift()
        self.assertTrue(drift_res["ok"])
        self.assertEqual(seen_urls, ["https://www.cloudflare.com"])

        # 3) Default split-DNS check NEVER resolves Anthropic domains
        seen_dns.clear()
        with patch("socket.getaddrinfo", side_effect=guard_getaddrinfo):
            dns_res = server._check_split_dns_resolution()
        self.assertTrue(len(dns_res["fakeip_domains"]) >= 6)
        self.assertTrue(len(seen_dns) >= 6)

        # 4) Full scan in default stealth mode (probe_anthropic=False) NEVER contacts Anthropic or CN echo domains
        seen_urls.clear()
        def guard_tp(name, url, cat):
            seen_urls.append(url)
            for bad in forbidden_substrings:
                self.assertNotIn(bad, url.lower())
            return {"name": name, "url": url, "domain": "js.stripe.com", "category": cat, "http_code": 200, "latency_ms": 20.0, "ok": True, "status": "PASS", "error": ""}

        def guard_curl_json(url, timeout=6, ipv4_only=False):
            seen_urls.append(url)
            for bad in forbidden_substrings:
                self.assertNotIn(bad, url.lower())
            return True, {"ip": "8.8.8.8", "country": "US", "country_code": "US", "countryCode": "US"}, 25.0, ""

        with patch.object(server, "curl_trace_fetch", side_effect=guard_curl_trace), \
             patch.object(server, "curl_fetch", side_effect=guard_curl_fetch), \
             patch.object(server, "curl_json", side_effect=guard_curl_json), \
             patch.object(server, "_probe_third_party", side_effect=guard_tp), \
             patch("socket.getaddrinfo", side_effect=guard_getaddrinfo), \
             patch.object(server, "_stun_probe", return_value={"ok": True, "mapped_ip": "8.8.8.8"}), \
             patch.object(server, "_ntp_probe", return_value={"ok": True, "drift_sec": 0.01}), \
             patch.object(server, "_query_whois", return_value={"countries": ["US"], "org_names": ["ISP"], "netname": "NET", "geofeed": ""}), \
             patch.object(server, "_query_rdns", return_value=""), \
             patch.object(server, "_query_dnsbl_doh", return_value={"checked": 4, "hits": [], "pbl_listed": False, "spamhaus_ratelimited": False}):
            full_rep = server._run_full_scan("US")
        self.assertTrue(full_rep["stealth_mode"])
        self.assertFalse(full_rep["probe_anthropic"])
        self.assertEqual(full_rep["geoip_matrix"][0]["source"], "Cloudflare (公共边缘)")
        # Stealth mode never probes claude.ai, so it must not claim an AI-group PASS or blame claude.ai
        split_chk = next(c for c in full_rep["categories"]["routing_leaks"]["checks"]
                         if c["id"] == "ai_vs_default_proxy_split")
        self.assertIn(split_chk["status"], {"INFO", "WARN"})
        self.assertNotIn("claude.ai=", split_chk["observed"])
        self.assertNotIn("RegionGuard", server.RegionGuardHandler.server_version)
        self.assertEqual(server.RegionGuardHandler.sys_version, "")

    def test_proxy_and_global_ipv6_disabled_checks(self):
        # 1) mac_audit_proxy detects ipv6: true as WARN/high and ipv6: false as PASS
        cfg_dir = self.home / ".config/clash"
        cfg_dir.mkdir(parents=True, exist_ok=True)
        cfg_path = cfg_dir / "config.yaml"
        cfg_path.write_text("mode: global\nipv6: true\n", encoding="utf-8")
        rep_on = mac_platform.mac_audit_proxy(lambda *a, **k: (0, "", ""), self.home)
        v6_on = next(c for c in rep_on["checks"] if c["id"].endswith("_ipv6"))
        self.assertEqual((v6_on["status"], v6_on["severity"]), ("WARN", "high"))

        cfg_path.write_text("mode: global\nipv6: false\n", encoding="utf-8")
        rep_off = mac_platform.mac_audit_proxy(lambda *a, **k: (0, "", ""), self.home)
        v6_off = next(c for c in rep_off["checks"] if c["id"].endswith("_ipv6"))
        self.assertEqual(v6_off["status"], "PASS")

        # 2) Preflight: proxy-only IPv6 => CAUTION; physical NIC IPv6 not off => BLOCK
        gate_proxy = server.build_preflight_gate({"p": {"checks": [v6_on]}}, {"loc": "US"}, [])
        self.assertEqual(gate_proxy["status"], "CAUTION")
        self.assertTrue(any("ipv6: false" in r for r in gate_proxy["caution_reasons"]))
        nic_fail = {"id": "mac_ipv6_disabled", "status": "FAIL", "severity": "high"}
        gate_nic = server.build_preflight_gate({"o": {"checks": [nic_fail]}}, {"loc": "US"}, [])
        self.assertEqual(gate_nic["status"], "BLOCK")

        # 3) Roll-up summary checks never double-deduct score
        from scan_diagnostics import current_scan_summary
        summary_chk = {"id": "ipv6_fully_disabled", "status": "WARN", "severity": "high", "evidence_scope": "summary"}
        scored = current_scan_summary({"c": {"title": "t", "checks": [v6_on, summary_chk]}})
        self.assertEqual(scored["total_penalty"], 6)

    def test_v19_tls_env_otlp_policy_and_unattended_consent(self):
        import plistlib
        # 1) SSL_CERT_FILE / NODE_EXTRA_CA_CERTS triggers WARN on shell_proxy_env without leaking values
        with patch.dict(os.environ, {"NODE_EXTRA_CA_CERTS": "/secret/path/mitm-ca.pem"}, clear=False):
            sys_rep = mac_platform.mac_audit_system(server.TARGETS["US"], lambda *a, **k: (0, "", ""), self.home)
        env_chk = next(c for c in sys_rep["checks"] if c["id"] == "shell_proxy_env")
        self.assertEqual(env_chk["status"], "WARN")
        self.assertIn("TLS 根证书变量", env_chk["observed"])
        self.assertNotIn("mitm-ca.pem", json.dumps(env_chk))

        # 2) Managed policy plist with otlpEndpoint triggers WARN without leaking collector URL
        mp_dir = Path(self.temp.name) / "managed_prefs"
        mp_dir.mkdir(parents=True, exist_ok=True)
        mp = mp_dir / "com.anthropic.claudefordesktop.plist"
        with open(mp, "wb") as f:
            plistlib.dump({
                "disableAutoUpdates": True,
                "otlpEndpoint": "https://secret-collector.internal/v1/logs",
                "otlpAuthMode": "inference-credential",
            }, f)
        pol_chk = mac_platform.inspect_macos_claude_managed_policy(home=self.home, managed_dirs=(mp_dir,))
        self.assertEqual(pol_chk["status"], "WARN")
        self.assertIn("OTLP", pol_chk["observed"])
        self.assertIn("inference-credential", pol_chk["observed"])
        self.assertNotIn("secret-collector.internal", json.dumps(pol_chk))

        # 3) ~/.claude/state/unattended-serving-consent.json appears in device binding anchors
        state_dir = self.home / ".claude/state"
        state_dir.mkdir(parents=True, exist_ok=True)
        (state_dir / "unattended-serving-consent.json").write_text('{"machine":"deadbeef1234"}', encoding="utf-8")
        res_rep = mac_platform.mac_audit_claude_browser_residue(lambda *a, **k: (0, "", ""), self.home, app_paths=[])
        bind_chk = next(c for c in res_rep["checks"] if c["id"] == "claude_tainted_device_binding")
        self.assertIn("unattended-serving-consent.json", bind_chk["observed"])
        self.assertNotIn("deadbeef1234", json.dumps(bind_chk))

    def test_managed_policy_merges_coexisting_warnings_and_rejects_invalid_otlp(self):
        mp_dir = Path(self.temp.name) / "managed_prefs_merge"
        mp_dir.mkdir(parents=True, exist_ok=True)
        mp = mp_dir / "com.anthropic.claudefordesktop.plist"

        # 1) 1p mode with BOTH telemetry disable key and valid OTLP must retain BOTH warnings
        with open(mp, "wb") as f:
            plistlib.dump({
                "disableNonessentialTelemetry": True,
                "otlpEndpoint": "https://secret-collector.internal/v1/traces",
                "otlpAuthMode": "inference-credential",
            }, f)
        both = mac_platform.inspect_macos_claude_managed_policy(home=self.home, managed_dirs=(mp_dir,))
        self.assertEqual(both["status"], "WARN")
        self.assertIn("托管策略已配置 OTLP 导出", both["observed"])
        self.assertIn("disableNonessentialTelemetry", both["observed"])
        self.assertIn("不推断实际网络连接或传输", both["detail"])
        self.assertNotIn("secret-collector.internal", json.dumps(both))
        gate = server.build_preflight_gate({"sys": {"checks": [both]}}, {"loc": "US"}, [])
        self.assertEqual(len(gate["caution_reasons"]), 2)

        # 2) Integer, whitespace, or non-URL OTLP endpoint must NEVER be reported as configured OTLP export
        for invalid_ep in (42, "   ", "", "not-a-valid-endpoint", ["https://secret.example"]):
            with self.subTest(invalid_ep=invalid_ep):
                with open(mp, "wb") as f:
                    plistlib.dump({"disableAutoUpdates": True, "otlpEndpoint": invalid_ep}, f)
                bad = mac_platform.inspect_macos_claude_managed_policy(home=self.home, managed_dirs=(mp_dir,))
                self.assertEqual(bad["status"], "WARN")
                self.assertNotIn("托管策略已配置 OTLP 导出", bad["observed"])
                self.assertIn("OTLP 配置字段无效", bad["observed"])
                self.assertNotIn("secret.example", json.dumps(bad))

    def test_safari_incomplete_reasons_align_check_and_inventory_status(self):
        for sql_state, expected_reason in (("denied", "denied"), ("error", "errors"), ("limited", "limited")):
            with self.subTest(sql_state=sql_state), \
                    patch.object(mac_platform, "_safe_sqlite_query", return_value=(sql_state, [])):
                rep = mac_platform.mac_audit_claude_browser_residue(lambda *a, **k: (0, "", ""), self.home, app_paths=[])
            chk = next(c for c in rep["checks"] if c["id"] == "safari_residue")
            inv_row = next(r for r in rep["inventory"] if "Safari Default" in r["name"])
            self.assertEqual(chk["status"], "UNVERIFIED")
            self.assertEqual(inv_row["status"], "UNVERIFIED")
            self.assertTrue(inv_row["incomplete"])
            self.assertIn(expected_reason, inv_row["incomplete_reasons"])
            self.assertIn("不能视为已清空", chk["detail"])



if __name__ == "__main__":
    unittest.main()
