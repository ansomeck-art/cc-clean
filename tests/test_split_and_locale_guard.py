"""Regression tests for Claude Local Storage locale detection and Stripe/Claude split-routing redlines."""
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest.mock import Mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import audit_common
import mac_platform
import proxy_runtime
import server


def _varint(value):
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def _snappy_compress_literals(data):
    """Valid Snappy stream using literal runs (and optional copy) for fixture generation."""
    out = bytearray(_varint(len(data)))
    pos = 0
    while pos < len(data):
        chunk = data[pos:pos + 64]
        length = len(chunk)
        if length <= 60:
            out.append((length - 1) << 2)
        else:
            out.append(60 << 2)
            out.append(length - 1)
        out.extend(chunk)
        pos += length
    return bytes(out)


def _build_leveldb_block(entries):
    """Build an uncompressed LevelDB block from sorted (key_bytes, val_bytes) pairs."""
    buf = bytearray()
    for key, val in entries:
        buf.extend(_varint(0))
        buf.extend(_varint(len(key)))
        buf.extend(_varint(len(val)))
        buf.extend(key)
        buf.extend(val)
    buf.extend(struct.pack("<I", 0))  # restart[0] = 0
    buf.extend(struct.pack("<I", 1))  # num_restarts = 1
    return bytes(buf)


def _build_ldb_table(records, compress=False):
    """Build a minimal valid LevelDB .ldb SSTable from (seq, vtype, user_key, val) tuples."""
    internal = []
    for seq, vtype, ukey, val in records:
        ikey = ukey + struct.pack("<Q", (seq << 8) | vtype)
        internal.append((ikey, val))
    internal.sort(key=lambda item: item[0])

    data_blk = _build_leveldb_block(internal)
    payload = _snappy_compress_literals(data_blk) if compress else data_blk
    ctype = 1 if compress else 0

    out = bytearray()
    data_off = len(out)
    out.extend(payload)
    out.append(ctype)
    out.extend(b"\x00\x00\x00\x00")  # crc placeholder (not checked)

    handle = _varint(data_off) + _varint(len(payload))
    index_blk = _build_leveldb_block([(internal[-1][0], handle)])
    idx_off = len(out)
    out.extend(index_blk)
    out.append(0)
    out.extend(b"\x00\x00\x00\x00")

    footer = bytearray()
    footer.extend(_varint(0) + _varint(0))  # metaindex handle
    footer.extend(_varint(idx_off) + _varint(len(index_blk)))  # index handle
    footer.extend(b"\x00" * (40 - len(footer)))
    footer.extend(audit_common._LEVELDB_MAGIC)
    out.extend(footer)
    return bytes(out)


def _build_wal_log(start_seq, ops):
    """Build a minimal LevelDB .log WAL file from (vtype, user_key, val) ops."""
    batch = bytearray(struct.pack("<QI", start_seq, len(ops)))
    for vtype, ukey, val in ops:
        batch.append(vtype)
        batch.extend(_varint(len(ukey)))
        batch.extend(ukey)
        if vtype == 1:
            batch.extend(_varint(len(val)))
            batch.extend(val)
    header = struct.pack("<IHB", 0, len(batch), 1)  # FULL record
    return header + bytes(batch)


class SplitAndLocaleGuardTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.home = Path(self.temp.name)
        self.cdir = self.home / "Library/Application Support/Claude"
        self.lsdir = self.cdir / "Local Storage/leveldb"
        self.lsdir.mkdir(parents=True)

    def test_local_storage_active_zh_hans_is_critical_fail_and_redacts_secrets(self):
        secret_key = b"_https://claude.ai\x00\x01sessionKey"
        secret_val = b"\x01sk-ant-SECRET-COOKIE-TOKEN-VALUE"
        locale_key = b"_https://claude.ai\x00\x01spa:account-locale"
        table = _build_ldb_table([
            (10, 1, secret_key, secret_val),
            (12, 1, locale_key, b"\x01zh-Hans"),
        ], compress=True)
        (self.lsdir / "000010.ldb").write_bytes(table)

        result = audit_common.inspect_local_storage_locale(str(self.cdir))
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(result["critical"])
        self.assertEqual(result["active_restricted"], ["zh-Hans"])
        self.assertNotIn("SECRET", json.dumps(result))

        report = mac_platform.mac_audit_claude_browser_residue(lambda *a, **k: (0, "", ""), self.home, app_paths=[])
        chk = next(c for c in report["checks"] if c["id"] == "claude_local_storage_locale")
        self.assertEqual((chk["status"], chk["severity"]), ("FAIL", "critical"))
        self.assertNotIn("SECRET", json.dumps(report))

    def test_local_storage_tombstoned_zh_hans_is_warn_not_block(self):
        locale_key = b"_https://claude.ai\x00\x01spa:locale"
        (self.lsdir / "000005.ldb").write_bytes(_build_ldb_table([(50, 1, locale_key, b"\x01zh-Hans")], compress=True))
        (self.lsdir / "000009.ldb").write_bytes(_build_ldb_table([(90, 0, locale_key, b"")], compress=False))

        result = audit_common.inspect_local_storage_locale(str(self.cdir))
        self.assertEqual(result["status"], "WARN")
        self.assertFalse(result["critical"])
        self.assertEqual(result["active_restricted"], [])
        self.assertEqual(result["historical_restricted"], ["zh-Hans"])

    def test_local_storage_wal_overrides_sstable_and_handles_utf16_and_json(self):
        k1 = b"_https://claude.ai\x00\x01spa:locale"
        k2 = b"_https://claude.ai\x00\x01LSS-locale"
        (self.lsdir / "000005.ldb").write_bytes(_build_ldb_table([(10, 1, k1, b"\x01en-US")], compress=False))
        wal = _build_wal_log(20, [
            (1, k1, b"\x00" + "zh-CN".encode("utf-16-le")),
            (1, k2, b'\x01{"value":"en-US","timestamp":123}'),
        ])
        (self.lsdir / "000006.log").write_bytes(wal)

        result = audit_common.inspect_local_storage_locale(str(self.cdir))
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(result["critical"])
        self.assertEqual(result["active_restricted"], ["zh-CN"])
        self.assertIn("en-US", result["active_locales"])

    def test_local_storage_clean_en_us_passes(self):
        locale_key = b"_https://claude.ai\x00\x01spa:locale"
        (self.lsdir / "000005.ldb").write_bytes(_build_ldb_table([(10, 1, locale_key, b"\x01en-US")], compress=True))
        result = audit_common.inspect_local_storage_locale(str(self.cdir))
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(result["active_locales"], ["en-US"])
        self.assertEqual(result["active_restricted"], [])

    def test_clash_and_surge_split_routing_detection_and_redaction(self):
        cfg_global_split = self.home / "Library/Group Containers/group.com.hako.network/working/active/config.yaml"
        cfg_global_split.parent.mkdir(parents=True)
        cfg_global_split.write_text(
            "mode: global\n"
            "x-clash-every-mode-rules:\n"
            "  - PROCESS-NAME,AweSun,DIRECT\n"
            "  - DOMAIN-SUFFIX,stripe.com,SECRET-VLESS-443\n"
            "  - DOMAIN-SUFFIX,stripe.network,SECRET-VLESS-443\n"
            "  - DOMAIN-SUFFIX,stripecdn.com,SECRET-VLESS-443\n",
            encoding="utf-8",
        )
        parsed = audit_common.safe_parse_clash_yaml(str(cfg_global_split))
        self.assertTrue(parsed["split_risk_rules"])
        self.assertNotIn("SECRET-VLESS-443", json.dumps(parsed))

        proxy_report = mac_platform.mac_audit_proxy(lambda *a, **k: (0, "", ""), self.home)
        split_chk = next(c for c in proxy_report["checks"] if c["id"].endswith("split_risk_rules"))
        self.assertEqual((split_chk["status"], split_chk["severity"]), ("FAIL", "critical"))
        self.assertNotIn("SECRET-VLESS-443", json.dumps(proxy_report))

        # Rule mode: Claude and Stripe mapped to DIFFERENT policies => split_risk_rules
        rule_split = self.home / "rule_split.yaml"
        rule_split.write_text(
            "mode: rule\n"
            "rules:\n"
            "  - DOMAIN-SUFFIX,claude.ai,SECRET-RES-GROUP\n"
            "  - DOMAIN-SUFFIX,stripe.com,SECRET-VPS-GROUP\n",
            encoding="utf-8",
        )
        parsed_rs = audit_common.safe_parse_clash_yaml(str(rule_split))
        self.assertTrue(parsed_rs["split_risk_rules"])
        self.assertNotIn("SECRET", json.dumps(parsed_rs))

        # Rule mode: Claude and Stripe mapped to SAME policy => no split
        rule_same = self.home / "rule_same.yaml"
        rule_same.write_text(
            "mode: rule\n"
            "rules:\n"
            "  - DOMAIN-SUFFIX,claude.ai,SECRET-RES-GROUP\n"
            "  - DOMAIN-SUFFIX,stripe.com,SECRET-RES-GROUP\n",
            encoding="utf-8",
        )
        parsed_same = audit_common.safe_parse_clash_yaml(str(rule_same))
        self.assertEqual(parsed_same["split_risk_rules"], [])

        # Surge [Rule] mismatch
        surge_split = self.home / "surge_split.conf"
        surge_split.write_text(
            "[Rule]\n"
            "DOMAIN-SUFFIX,claude.ai,SECRET-US-RES\n"
            "DOMAIN-SUFFIX,stripe.network,SECRET-LA-VPS\n",
            encoding="utf-8",
        )
        parsed_surge = audit_common.safe_parse_surge_conf(str(surge_split))
        self.assertTrue(parsed_surge["split_risk_rules"])
        self.assertNotIn("SECRET", json.dumps(parsed_surge))

    def test_payment_route_observer_flags_live_split_from_claude_without_leaking_nodes(self):
        runtime = Mock()
        observer = proxy_runtime.PaymentRouteObserver(runtime)
        observer.proxies = {
            "GLOBAL": {"type": "Selector", "now": "SECRET-RES-NODE"},
            "SECRET-RES-NODE": {"type": "Socks5"},
            "SECRET-VLESS-NODE": {"type": "Vless"},
        }
        observer.existing_ids = set()

        def row(cid, host, chains):
            return {"id": cid, "metadata": {"host": host}, "chains": chains}

        runtime.read.return_value = {"connections": [
            row("c1", "claude.ai", ["SECRET-RES-NODE", "GLOBAL"]),
            row("c2", "js.stripe.com", ["SECRET-VLESS-NODE"]),
            row("c3", "api.stripe.com", ["SECRET-VLESS-NODE"]),
            row("c4", "m.stripe.network", ["SECRET-VLESS-NODE"]),
        ]}
        observer.sample()
        routes = observer.finish()
        for host in proxy_runtime.PAYMENT_HOSTS:
            self.assertEqual(routes[host]["status"], "FAIL")
            self.assertTrue(routes[host].get("split"))
            self.assertIn("VLESS", routes[host]["label"])
            self.assertIn("SOCKS5", routes[host]["label"])
        chk = proxy_runtime.payment_route_check(routes)
        self.assertEqual((chk["status"], chk["severity"]), ("FAIL", "critical"))
        self.assertIn("出口分裂", chk["observed"])
        self.assertNotIn("SECRET", json.dumps(routes))
        self.assertNotIn("SECRET", json.dumps(chk))

    def test_payment_route_observer_same_node_passes_and_global_fallback_catches_split(self):
        # Case A: same node passes
        runtime = Mock()
        observer = proxy_runtime.PaymentRouteObserver(runtime)
        observer.proxies = {
            "GLOBAL": {"type": "Selector", "now": "SECRET-RES-NODE"},
            "SECRET-RES-NODE": {"type": "Socks5"},
            "SECRET-VLESS-NODE": {"type": "Vless"},
        }
        runtime.read.return_value = {"connections": [
            {"id": "1", "metadata": {"host": "claude.ai"}, "chains": ["SECRET-RES-NODE", "GLOBAL"]},
            {"id": "2", "metadata": {"host": "js.stripe.com"}, "chains": ["SECRET-RES-NODE", "GLOBAL"]},
            {"id": "3", "metadata": {"host": "api.stripe.com"}, "chains": ["SECRET-RES-NODE", "GLOBAL"]},
            {"id": "4", "metadata": {"host": "m.stripe.network"}, "chains": ["SECRET-RES-NODE", "GLOBAL"]},
        ]}
        observer.sample()
        self.assertEqual(proxy_runtime.payment_route_check(observer.finish())["status"], "PASS")

        # Case B: global-mode fallback catches split even if claude.ai wasn't in the same snapshot
        observer2 = proxy_runtime.PaymentRouteObserver(runtime)
        observer2.proxies = observer.proxies
        observer2._global_leaf = ("SECRET-RES-NODE", "SOCKS5")
        runtime.read.return_value = {"connections": [
            {"id": "10", "metadata": {"host": "js.stripe.com"}, "chains": ["SECRET-VLESS-NODE"]},
        ]}
        observer2.sample()
        routes2 = observer2.finish()
        self.assertEqual(routes2["js.stripe.com"]["status"], "FAIL")
        self.assertTrue(routes2["js.stripe.com"]["split"])

    def test_preflight_gate_blocks_on_stripe_split_and_local_storage_zh_hans(self):
        base_cats = {
            "ip": {"checks": [{"id": "cf_trace", "status": "PASS", "severity": "low"}]},
            "net": {"checks": [{"id": "killswitch_routes", "status": "PASS", "severity": "low"}]},
            "os": {"checks": [
                {"id": "sys_country", "status": "PASS", "severity": "low"},
                {"id": "sys_timezone", "status": "PASS", "severity": "low"},
            ]},
            "claude": {"checks": []},
            "proxy": {"checks": []},
        }
        ok_tp = [
            {"name": "Stripe JS", "category": "critical", "ok": True},
            {"name": "Stripe API", "category": "critical", "ok": True},
        ]

        # 1. Live payment_proxy_route split => BLOCK
        cats_live_split = {**base_cats, "net": {"checks": [
            {"id": "killswitch_routes", "status": "PASS", "severity": "low"},
            {"id": "payment_proxy_route", "status": "FAIL", "severity": "critical", "observed": "0/3 已观察经代理；与 claude.ai 出口分裂 3 项"},
        ]}}
        gate = server.build_preflight_gate(cats_live_split, {"loc": "US"}, ok_tp)
        self.assertEqual(gate["status"], "BLOCK")
        self.assertTrue(any("出口分裂" in r for r in gate["block_reasons"]))

        # 2. Static proxy_0_split_risk_rules => BLOCK
        cats_static_split = {**base_cats, "proxy": {"checks": [
            {"id": "proxy_0_split_risk_rules", "status": "FAIL", "severity": "critical", "observed": "stripe,全局模式独立分流(与Claude出口分裂)"},
        ]}}
        gate2 = server.build_preflight_gate(cats_static_split, {"loc": "US"}, ok_tp)
        self.assertEqual(gate2["status"], "BLOCK")
        self.assertTrue(any("分流到不同出口节点" in r for r in gate2["block_reasons"]))

        # 3. Active Local Storage zh-Hans => BLOCK
        cats_ls_fail = {**base_cats, "claude": {"checks": [
            {"id": "claude_local_storage_locale", "status": "FAIL", "severity": "critical", "observed": "命中当前生效简体中文：zh-Hans"},
        ]}}
        gate3 = server.build_preflight_gate(cats_ls_fail, {"loc": "US"}, ok_tp)
        self.assertEqual(gate3["status"], "BLOCK")
        self.assertTrue(any("Local Storage" in r and "zh-Hans" in r for r in gate3["block_reasons"]))

        # 4. Historical Local Storage zh-Hans residue => CAUTION (not BLOCK)
        cats_ls_warn = {**base_cats, "claude": {"checks": [
            {"id": "claude_local_storage_locale", "status": "WARN", "severity": "high", "observed": "当前键已登出清除；SSTable 残留历史简中：zh-Hans"},
        ]}}
        gate4 = server.build_preflight_gate(cats_ls_warn, {"loc": "US"}, ok_tp)
        self.assertEqual(gate4["status"], "CAUTION")
        self.assertEqual(gate4["block_reasons"], [])
        self.assertTrue(any("Local Storage" in r for r in gate4["caution_reasons"]))


if __name__ == "__main__":
    unittest.main()
