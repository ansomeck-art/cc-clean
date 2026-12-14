"""Synthetic scans. No live probes, permissions or user data."""
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
import http.client
import json
from pathlib import Path
import sys
import threading
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import scan_report as reports
import server


def raw_scan():
    checks = [dict(id=k, title=k, status="PASS", severity="low", observed="fixture", switch_state="off")
              for k in ("auto_timezone", "location_services", "cf_trace", "network_mode_consistency")]
    return dict(categories={"os_system": dict(title="OS", checks=checks)},
                platform="macos", target=dict(code="US", name="US"), timestamp="2026-12-13T11:22:33",
                egress_summary=dict(ip="192.0.2.13", loc="US"), third_party_matrix=[])


def observations(**overrides):
    samples = dict(browser_ip_match="same", browser_ipv6_direct="consistent",
                   browser_accept_lang="consistent", browser_nav_lang="consistent",
                   browser_timezone="consistent", browser_webrtc="consistent",
                   browser_geolocation="prompt", browser_permissions_matrix="observed")
    return {**samples, **overrides}


def compose(raw, samples=None, end="complete", evidence=()):
    return reports.compose(raw, server.build_preflight_gate, samples if samples is not None else observations(),
                           end, evidence)


def snapshot(store, window="windowAAA", raw=None):
    config = dict(target="US", network_mode="local_tun", revision=0, probe_anthropic=False)
    sid = store.reserve(window, config)
    report = store.attach(sid, raw or raw_scan(), 0, server.build_preflight_gate)
    ident = {k: report[k] for k in ("window_id", "scan_id", "schema_version", "rules_version")}
    return report, ident


class TestReport(unittest.TestCase):
    def test_webrtc_gaps_are_distinct_and_never_count_as_verified(self):
        for reason, description in reports.WEBRTC_GAPS.items():
            with self.subTest(reason=reason):
                result = compose(raw_scan(), observations(browser_webrtc=reason))
                self.check_result(result, 100, "S", "INCOMPLETE")
                self.assertEqual(result["coverage"]["gaps"][0]["reason"], reason)
                rtc = next(c for c in result["browser_live"]["checks"] if c["id"] == "browser_webrtc")
                self.assertEqual((rtc["status"], rtc["observed"]), ("UNVERIFIED", description))
        for invalid in (dict(browser_ip_match="rtc_timeout"), dict(browser_webrtc="rtc_other"),
                        dict(browser_webrtc=["rtc_empty"])):
            with self.assertRaises(ValueError):
                compose(raw_scan(), observations(**invalid))

    def test_mixed_timezone_sources_are_informational_but_clock_and_region_still_score(self):
        for reading, expected in (("mixed_sources", "INFO"), ("difference", "WARN"),
                                  ("clock", "WARN"), ("offset", "FAIL"), ("region", "FAIL")):
            result = compose(raw_scan(), observations(browser_timezone=reading))
            zone = next(c for c in result["browser_live"]["checks"] if c["id"] == "browser_timezone")
            self.assertEqual(zone["status"], expected)
            self.assertEqual(bool(result["deductions"]), expected != "INFO")

    def check_result(self, report, score, grade, gate):
        self.assertEqual((report["overall_score"], report["grade"], report["preflight_gate"]["status"]),
                         (score, grade, gate))
        cov = report["coverage"]
        self.assertEqual(cov["verified"] + len(cov["gaps"]), cov["required"])

    def test_clean_environment_never_implies_target_access(self):
        report = compose(raw_scan())
        self.check_result(report, 100, "S", "GO")
        self.assertFalse(report["provisional"])
        self.assertEqual(set(report["privacy"]["states"].values()), {"unknown"})

    def test_automatic_timezone_is_independent(self):
        raw = raw_scan()
        checks = raw["categories"]["os_system"]["checks"]
        checks[0].update(status="WARN", switch_state="on")
        result = compose(raw)
        self.check_result(result, 70, "D", "BLOCK")
        self.assertEqual(result["deductions"][0]["points"], 30)
        self.assertIn("自动设置时区", str(result["preflight_gate"]["block_reasons"]))
        self.assertFalse(result["preflight_gate"]["caution_reasons"])
        self.assertEqual(len(result["deductions"]), 1)
        checks[0].update(status="PASS", switch_state="unknown")
        self.check_result(compose(raw), 100, "S", "INCOMPLETE")
        checks.pop(0)
        missing = compose(raw)
        self.check_result(missing, 100, "S", "INCOMPLETE")
        self.assertTrue(missing["provisional"])
        self.assertEqual(missing["coverage"]["gaps"][0]["id"], "auto_timezone")

    def test_automatic_timezone_redline_survives_timeout_and_export(self):
        raw = raw_scan()
        zone = raw["categories"]["os_system"]["checks"][0]
        zone.update(status="FAIL", severity="critical", switch_state="on")
        store = reports.Snapshots()
        pending, ident = snapshot(store, raw=raw)
        self.assertEqual(pending["preflight_gate"]["status"], "BLOCK")
        final = store.submit(dict(ident, sample_state="timeout", samples={}), 0, server.build_preflight_gate)
        for report in (final, reports.share(final)):
            self.check_result(report, 70, "D", "BLOCK")
            self.assertTrue(report["provisional"])
            self.assertEqual([(r["id"], r["severity"], r["points"]) for r in report["deductions"]],
                             [("auto_timezone", "critical", 30)])
        self.assertNotIn("IP", final["preflight_gate"]["block_reasons"][0])
        zone.update(switch_state="off")
        self.check_result(compose(raw), 100, "S", "INCOMPLETE")

    def test_local_permission_scored_once_per_rule(self):
        result = compose(raw_scan(), observations(browser_geolocation="granted"))
        self.check_result(result, 68, "D", "BLOCK")
        self.assertEqual(result["privacy"]["states"]["permission"], "unknown")
        self.assertEqual(result["coverage"]["verified"], compose(raw_scan())["coverage"]["verified"])
        self.assertEqual([r["points"] for r in result["deductions"]], [30, 2])
        self.assertNotIn("IP", str(result["verdict"]))
        self.assertIn("本地体检页", str(result["preflight_gate"]))

    def test_reference_missing_or_invalid_does_not_pass(self):
        for ip in ("", "unreadable", None):
            raw = raw_scan()
            raw["egress_summary"]["ip"] = ip
            result = compose(raw)
            self.check_result(result, 100, "S", "INCOMPLETE")
            self.assertEqual(result["browser_live"]["checks"][0]["status"], "UNVERIFIED")

    def test_no_observations_and_interrupted_samples(self):
        result = compose(dict(categories={}), {}, "failed")
        self.check_result(result, None, None, "INCOMPLETE")
        self.assertEqual(result["coverage"]["verified"], 0)
        pending = reports.compose(raw_scan(), server.build_preflight_gate)
        self.check_result(pending, 100, "S", "INCOMPLETE")
        partial = compose(raw_scan(), dict(browser_ipv6_direct="different"), "timeout")
        self.check_result(partial, 70, "D", "BLOCK")
        self.assertTrue(partial["provisional"])
        self.assertEqual(partial["coverage"]["required"], pending["coverage"]["required"])
        self.check_result(compose(raw_scan(), {}, "timeout"), 100, "S", "INCOMPLETE")

    def test_historical_is_separate_from_current_and_mixed(self):
        raw = raw_scan()
        checks = raw["categories"]["os_system"]["checks"]
        checks.append(dict(id="claude_startup_proxy", evidence_scope="historical", status="WARN"))
        self.check_result(compose(raw), 100, "S", "GO")
        self.assertEqual(len(compose(raw)["historical_findings"]), 1)
        checks.append(dict(id="claude_tainted_device_binding", severity="critical", status="FAIL"))
        pending = reports.compose(raw, server.build_preflight_gate)
        self.check_result(pending, 70, "D", "BLOCK")
        self.assertNotIn("IP", str(pending["verdict"]))
        self.assertTrue(pending["provisional"])

    def test_target_evidence_is_independent(self):
        for key, state, risk in (("permission", "allowed", True), ("permission", "denied", False),
                                 ("permission", "record_allowed", True), ("read", "observed", True),
                                 ("transfer", "sent", True), ("transfer", "received", True),
                                 ("original_ip", "match", True), ("original_ip", "no_reference", False)):
            report = compose(raw_scan(), evidence=[{key: state}])
            self.check_result(report, 100, "S", "GO")
            self.assertEqual(report["privacy"]["states"][key], state)
            self.assertEqual(key in report["privacy"]["risks"], risk)
            self.assertEqual(list(report["privacy"]["states"].values()).count("unknown"), 3)
        self.assertEqual(reports.privacy_summary([dict(target_type="web", permission="allowed"),
                                                 dict(current=False, permission="allowed")])["states"]["permission"], "unknown")
        conflict = reports.privacy_summary([dict(permission="allowed"), dict(permission="denied")])
        self.assertEqual(conflict["states"]["permission"], "conflict")
        self.assertIn("permission", conflict["risks"])

    def test_whitelist_removes_dynamic_text_but_preserves_severity(self):
        raw = raw_scan()
        dirty = "192.0.2.44 -> 2001:db8::1 /Users/fixture/node"
        raw.update(pulse_recent=[dirty], future={"record": dirty})
        for key in ("claude_config_locale", dirty, "future_rule"):
            raw["categories"]["os_system"]["checks"].append(
                dict(id=key, status="FAIL", severity="critical", title=dirty, observed=dirty))
        store = reports.Snapshots()
        pending, ident = snapshot(store, raw=raw)
        final = store.submit(dict(ident, samples=observations(), sample_state="complete"), 0, server.build_preflight_gate)
        self.assertIn("x-app-locale", str(final["preflight_gate"]))
        shared = store.submit(ident, 0, server.build_preflight_gate, export=True)
        blob = json.dumps(shared)
        for forbidden in ("192.0.2.", "2001:db8", "/Users", "fixture", "scan_id", "pulse_recent", "future_rule",
                          "window_id", pending["scan_id"], "block_reasons", "historical_findings"):
            self.assertNotIn(forbidden, blob)
        malformed = deepcopy(final)
        malformed["privacy"]["states"]["transfer"] = dirty
        with self.assertRaises(ValueError):
            reports.share(malformed)
        self.assertIn("claude_config_locale", blob)
        self.assertIn(dict(id="unclassified", category="other", severity="critical",
                           status="FAIL", points=30, count=2), shared["deductions"])
        self.assertEqual(shared["preflight_gate"]["status"], "BLOCK")
        for key in ("grade", "overall_score", "provisional", "privacy", "total_penalty"):
            self.assertEqual(shared[key], final[key])


class TestSnapshots(unittest.TestCase):
    def setUp(self):
        self.now = 0
        self.store = reports.Snapshots(lambda: self.now)

    def post(self, body, export=False, revision=0):
        return self.store.submit(body, revision, server.build_preflight_gate, export)

    def test_partial_snapshot_conflicts_and_retries(self):
        pending, ident = snapshot(self.store)
        with self.assertRaises(reports.Conflict):
            self.post(ident, True)
        body = dict(ident, samples=dict(browser_webrtc="different"), sample_state="timeout")
        for bad in (dict(body, overall_score=100), dict(body, samples=None),
                    dict(body, samples={"browser_webrtc": "PASS"}), dict(body, samples={"privacy": "allowed"})):
            with self.assertRaises(ValueError):
                self.post(bad)
        result = self.post(body)
        self.assertEqual(result, self.post(deepcopy(body)))
        self.assertEqual(result["overall_score"], 70)
        for bad in (dict(body, samples={}), dict(body, window_id="other"), dict(body, rules_version="0")):
            with self.assertRaises(reports.Conflict):
                self.post(bad)
        self.assertEqual(self.post(ident, True)["overall_score"], 70)
        self.assertEqual(pending["phase"], "PENDING")
        self.assertTrue(self.post(ident, True)["provisional"])

    def test_eviction_and_deadline(self):
        ids = [snapshot(self.store, "window%02d" % i)[1] for i in range(16)]
        with self.assertRaises(reports.Busy):
            snapshot(self.store, "extra_window")
        for identity in reversed(ids[:2]):
            self.post(dict(identity, samples=observations(), sample_state="complete"))
        snapshot(self.store, "extra_window")
        with self.assertRaises(reports.Conflict):
            self.post(ids[1], True)
        self.now = 1799
        self.assertEqual(self.post(ids[0], True)["overall_score"], 100)
        self.now = 1800
        with self.assertRaises(reports.Conflict):
            self.post(ids[0], True)

    def test_same_window_replaced_others_isolated(self):
        _, first = snapshot(self.store)
        _, second = snapshot(self.store, "windowBBB")
        _, new = snapshot(self.store)
        for ident in (second, new):
            self.post(dict(ident, samples=observations(), sample_state="complete"))
        with self.assertRaises(reports.Conflict):
            self.post(dict(first, samples=observations(), sample_state="complete"))
        with self.assertRaises(reports.Conflict):
            self.post(second, True, revision=2)
        self.store.invalidate()
        with self.assertRaises(reports.Conflict):
            self.post(new, True)

    def test_backend_flights_are_isolated(self):
        barrier = threading.Barrier(4)
        def fake(target, active, *, network_mode):
            barrier.wait(3)
            return target, active, network_mode
        inputs = [(False, "gateway", 0), (False, "local_tun", 0), (True, "local_tun", 0), (False, "gateway", 2)]
        with patch.object(server, "_run_full_scan", side_effect=fake), ThreadPoolExecutor(4) as pool:
            futures = [pool.submit(server.run_full_scan, "US", active, network_mode=mode, scan_revision=revision)
                       for active, mode, revision in inputs]
            self.assertEqual([f.result(4) for f in futures], [("US", a, m) for a, m, _ in inputs])

    def test_loopback_contract_and_revision_roundtrip(self):
        headers = {"X-Scan-Schema": "1", "X-Scan-Rules": reports.RULES, "X-Scan-Window": "windowAAA",
                   "X-Region-Guard": "1", "Content-Type": "application/json"}
        with server.ThreadingHTTPServer(("127.0.0.1", 0), server.RegionGuardHandler) as httpd, \
                patch.object(server, "_SNAPSHOTS", self.store), patch.object(server, "_SCAN_REVISION", 0), \
                patch.object(server, "_PREFS", dict(server.PREFS_DEFAULTS)), patch.object(server, "_atomic_write"), \
                patch.object(server.MONITOR, "configure"), patch.object(server.MONITOR, "_emit"), \
                patch.object(server, "run_full_scan", return_value=raw_scan()) as probe:
            thread = threading.Thread(target=httpd.serve_forever, daemon=True)
            thread.start()
            def request(route, body=None, extra=None):
                conn = http.client.HTTPConnection(*httpd.server_address, timeout=3)
                try:
                    conn.request("POST" if body else "GET", "/api/" + route,
                                 body=json.dumps(body) if body else None, headers={**headers, **(extra or {})})
                    response = conn.getresponse()
                    return response.status, json.loads(response.read())
                finally:
                    conn.close()
            try:
                self.assertEqual(request("scan", extra={"X-Scan-Schema": "0"})[0], 409)
                probe.assert_not_called()
                code, pending = request("scan?target=US")
                self.assertEqual(code, 200)
                self.assertEqual(pending["phase"], "PENDING")
                ident = {k: pending[k] for k in ("window_id", "scan_id", "schema_version", "rules_version")}
                code, result = request("scan/evaluate", dict(ident, sample_state="complete", samples=observations()))
                self.assertEqual(code, 200)
                self.assertEqual(result["preflight_gate"]["status"], "GO")
                self.assertEqual(request("scan/export", ident)[1]["overall_score"], result["overall_score"])
                for mode in ("gateway", "local_tun"):
                    server.update_prefs(dict(network_mode=mode))
                self.assertEqual(server.get_prefs()["scan_revision"], 2)
                self.assertEqual(request("scan/export", ident)[0], 409)
                self.assertEqual(request("scan", extra={"X-Scan-Revision": "0"})[0], 409)
            finally:
                httpd.shutdown()
                thread.join(2)
