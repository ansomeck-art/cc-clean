"""Foreground reference transport, report binding and menu state. No external requests."""
from concurrent.futures import ThreadPoolExecutor
import json
import threading
import unittest
from unittest.mock import call, patch

from test_scan_report import raw_scan, observations, compose, server, reports
import tray_app

TIMEOUT = (False, "", 6001, "curl: (28) Operation timed out PRIVATE", {"http_code": 0})
OK = (True, "ip=8.8.8.8\nloc=US\ncolo=IAD\nwarp=off", 120, "", {"http_code": 200})


def probe(*results):
    with patch.object(server, "curl_trace_fetch", side_effect=results) as fetch, \
            patch.object(server.SHUTDOWN_EVENT, "wait", return_value=False) as wait:
        row = server._trace_active_exit()
    return row, fetch, wait


def active_report(trace):
    raw = raw_scan()
    raw["probe_anthropic"] = True
    raw["probe_scope"] = {"results":[]}
    raw["egress_summary"].update(ip="8.8.8.8", loc=trace["loc"], colo=trace["colo"])
    raw["target"] = server.TARGETS["US"]
    raw["categories"]["os_system"]["checks"].pop(2)
    raw["categories"]["ip_reputation"] = dict(title="IP", checks=[server._exit_check(trace, raw["target"])])
    raw["categories"]["routing_leaks"] = dict(title="HTTP", checks=[])
    raw["geoip_matrix"] = [server._trace_geoip_row(trace, False)]
    raw["domain_matrix"] = [trace]
    return raw


def finalized(store, trace, active=True, window="windowABC"):
    cfg = dict(probe_anthropic=active, target="US", network_mode="gateway", revision=0)
    sid = store.reserve(window, cfg)
    report = store.attach(sid, active_report(trace), 0, server.build_preflight_gate)
    ident = {k:report[k] for k in ("scan_id", "window_id", "rules_version", "schema_version")}
    final = store.submit(dict(ident, samples=observations(), sample_state="complete"), 0, server.build_preflight_gate)
    return ident, final


class ExitTests(unittest.TestCase):
    def test_bounded_same_origin_recovery_and_attempt_history(self):
        result, fetch, wait = probe(TIMEOUT, TIMEOUT, OK)
        self.assertEqual(fetch.call_args_list,
            [call("https://claude.ai/cdn-cgi/trace", timeout=t) for t in [6, 10, 15]])
        self.assertEqual(wait.call_args_list, [call(1), call(2)])
        check = server._exit_check(result, server.TARGETS["US"])
        self.assertEqual(check["status"], "INFO")
        self.assertIn("第3次", check["detail"])
        self.assertTrue(check["recovered"])
        self.assertNotIn("PRIVATE", json.dumps(result))
        self.assertFalse(compose(active_report(result))["deductions"])

    def test_timeout_is_a_required_gap_even_with_a_backup_address(self):
        result, fetch, _ = probe(TIMEOUT, TIMEOUT, TIMEOUT)
        report = compose(active_report(result))
        self.assertEqual(fetch.call_count, 3)
        self.assertEqual(report["coverage"]["gaps"][0]["reason"], "exit_timeout")
        self.assertEqual(report["preflight_gate"]["status"], "INCOMPLETE")
        self.assertTrue(report["provisional"])
        self.assertEqual(report["total_penalty"], 0)
        self.assertNotIn("不一致", str(report["preflight_gate"]))
        self.assertNotIn("8.8.8.8", json.dumps(reports.share(dict(report, created_at=0))))

    def test_http_error_missing_trace_and_certificate_are_not_retried(self):
        for response in ((True, OK[1], 15, "", {"http_code":403}),
                         (True, "html", 15, "", {"http_code":200}),
                         (False, "", 15, "curl: (60) PRIVATE", None),
                         (False, "", 15, "curl: (28) timed out", {"http_code":403})):
            result, fetch, _ = probe(response)
            self.assertEqual(fetch.call_count, 1)
            self.assertFalse(result["ok"])
            self.assertFalse(result["loc"])
            self.assertEqual(server._exit_check(result, server.TARGETS["US"])["status"], "UNVERIFIED")

    def test_shutdown_interrupts_wait(self):
        with patch.object(server, "curl_trace_fetch", return_value=TIMEOUT) as fetch, \
                patch.object(server.SHUTDOWN_EVENT, "wait", return_value=True):
            self.assertFalse(server._trace_active_exit()["ok"])
            self.assertEqual(fetch.call_count, 1)

    def test_explicit_country_or_colo_after_timeout_keeps_failure(self):
        for loc, colo, points in (("CN", "IAD", 30), ("GB", "LHR", 15), ("US", "HKG", 15)):
            body = f"ip=8.8.8.8\nloc={loc}\ncolo={colo}"
            trace, fetch, _ = probe(TIMEOUT, (True, body, 32, "", None))
            report = compose(active_report(trace))
            self.assertEqual(fetch.call_count, 2)
            self.assertEqual(report["deductions"][0]["points"], points)
            self.assertNotEqual(report["preflight_gate"]["status"], "GO")

    def test_reference_request_finishes_before_scan_fanout(self):
        class ReachedNextProbe(Exception):
            pass
        calls = []
        class Ledger:
            def __init__(self, pool):
                self.pool = pool
            def submit(self, name, fn, *args):
                if calls:
                    self_check.assertEqual(calls, ["started", "completed"])
                    raise ReachedNextProbe
                calls.append("started")
                class First:
                    def result(self):
                        calls.append("completed")
                        return {}
                return First()
        self_check = self
        with patch.object(server.probe_results, "Ledger", Ledger), patch.object(server, "PaymentRouteObserver"):
            with self.assertRaises(ReachedNextProbe):
                server._run_full_scan("US", True, network_mode="gateway")

    def test_single_retry_refreshes_coverage_and_invalidates_old_export(self):
        now = [0]
        store = reports.Snapshots(lambda: now[0])
        ident, old = finalized(store, probe(TIMEOUT, TIMEOUT, TIMEOUT)[0])
        self.assertEqual(store.exit_state("US"), "unverified")
        self.assertEqual(store.exit_state("CA"), "")
        with patch.object(server, "curl_trace_fetch", return_value=OK) as fetch:
            new = store.recheck_exit(ident, 0, server._refresh_exit, server.build_preflight_gate)
        self.assertEqual(fetch.call_count, 1)
        self.assertEqual(store.exit_state("US"), "recovered")
        self.assertEqual(new["expires_at"], old["expires_at"])
        self.assertNotEqual(new["scan_id"], old["scan_id"])
        self.assertTrue(old["provisional"])
        self.assertFalse(new["provisional"])
        self.assertEqual(new["preflight_gate"]["status"], "GO")
        with self.assertRaises(reports.Conflict):
            store.submit(ident, 0, server.build_preflight_gate, export=True)
        shared = store.submit(dict(ident, scan_id=new["scan_id"]), 0, server.build_preflight_gate, export=True)
        self.assertEqual(shared["overall_score"], new["overall_score"])
        self.assertNotIn("8.8.8.8", json.dumps(shared))
        now[0] += reports.TTL
        self.assertEqual(store.exit_state("US"), "")

    def test_changed_exit_cannot_validate_old_samples(self):
        store = reports.Snapshots()
        ident, old = finalized(store, probe(TIMEOUT, TIMEOUT, TIMEOUT)[0])
        response = (True, "ip=1.1.1.1\nloc=US\ncolo=IAD", 5, "", None)
        with patch.object(server, "curl_trace_fetch", return_value=response):
            new = store.recheck_exit(ident, 0, server._refresh_exit, server.build_preflight_gate)
        self.assertEqual(new["egress_summary"], old["egress_summary"])
        self.assertEqual(new["coverage"]["gaps"][0]["reason"], "exit_changed")
        self.assertNotEqual(new["preflight_gate"]["status"], "GO")

    def test_default_and_forged_recheck_cannot_send_requests(self):
        store = reports.Snapshots()
        ident, _ = finalized(store, probe(OK)[0], active=False)
        with patch.object(server, "curl_trace_fetch") as fetch:
            for bad in (ident, dict(ident, window_id="windowDEF"), dict(ident, url="PRIVATE")):
                with self.assertRaises((reports.Conflict, ValueError)):
                    store.recheck_exit(bad, 0, server._refresh_exit, server.build_preflight_gate)
            fetch.assert_not_called()

    def test_recheck_does_not_hold_lock_or_outlive_reset(self):
        store = reports.Snapshots()
        ident, _ = finalized(store, probe(OK)[0])
        ready = threading.Event()
        done = threading.Event()
        def refresh(raw):
            ready.set()
            self.assertTrue(done.wait(3))
        with ThreadPoolExecutor(1) as pool:
            future = pool.submit(store.recheck_exit, ident, 0, refresh, server.build_preflight_gate)
            self.assertTrue(ready.wait(2))
            with self.assertRaises(reports.Conflict):
                store.recheck_exit(ident, 0, refresh, server.build_preflight_gate)
            store.invalidate()
            done.set()
            with self.assertRaises(reports.Conflict):
                future.result(timeout=2)

    def test_tray_only_uses_reference_as_display_state(self):
        base = dict(running=True, target="US", latest={"ok":True})
        for value, expected in (("unverified","yellow"), ("review","yellow"), ("recovered","blue"),
                                ("mismatch","red"), ("","green")):
            self.assertEqual(tray_app.status_view(dict(base, scan_exit_state=value))["state"], expected)
        base["latest"] = dict(anomaly=True)
        self.assertEqual(tray_app.status_view(dict(base, scan_exit_state="recovered"))["state"], "red")
        base["latest"]["exit_unverified_only"] = True
        self.assertEqual(tray_app.status_view(base)["state"], "yellow")

    def test_multi_window_expired_recheck_does_not_hide_active_mismatch(self):
        now = [0]
        store = reports.Snapshots(lambda: now[0])
        ok_trace = probe(OK)[0]
        bad_trace = probe((True, "ip=8.8.8.8\nloc=JP\ncolo=NRT\nwarp=off", 50, "", {"http_code": 200}))[0]
        ident_a, _ = finalized(store, ok_trace, window="windowAAA1")
        now[0] = 300
        ident_b, _ = finalized(store, bad_trace, window="windowBBB2")
        self.assertEqual(store.exit_state("US"), "mismatch")
        base = dict(running=True, target="US", latest={"ok": True})
        self.assertEqual(tray_app.status_view(dict(base, scan_exit_state=store.exit_state("US")))["state"], "red")

        now[0] = 1750
        with patch.object(server, "curl_trace_fetch", return_value=OK):
            store.recheck_exit(ident_a, 0, server._refresh_exit, server.build_preflight_gate)
        now[0] = 1810  # Window A expired at 1800s; Window B still valid until 2100s
        self.assertIsNotNone(store.submit(ident_b, 0, server.build_preflight_gate, export=True))
        self.assertEqual(store.exit_state("US"), "mismatch")
        self.assertEqual(tray_app.status_view(dict(base, scan_exit_state=store.exit_state("US")))["state"], "red")

        now[0] = 2110  # Both expired
        self.assertEqual(store.exit_state("US"), "")

        # A newer valid normal report must still override an older active failure
        now[0] = 3000
        finalized(store, bad_trace, window="windowCCC3")
        now[0] = 3100
        finalized(store, ok_trace, window="windowDDD4")
        self.assertEqual(store.exit_state("US"), "")

    def test_recheck_country_change_isolates_old_and_new_countries(self):
        for new_loc, new_colo, expected_gate in (("CN", "SHA", "BLOCK"), ("JP", "NRT", "CAUTION")):
            with self.subTest(new_loc=new_loc):
                store = reports.Snapshots()
                ident, old = finalized(store, probe(OK)[0])
                resp = (True, f"ip=1.1.1.1\nloc={new_loc}\ncolo={new_colo}\nwarp=off", 25, "", {"http_code": 200})
                with patch.object(server, "curl_trace_fetch", return_value=resp):
                    revised = store.recheck_exit(ident, 0, server._refresh_exit, server.build_preflight_gate)
                self.assertEqual(revised["egress_summary"]["loc"], "US")
                self.assertEqual(revised["timestamp"], old["timestamp"])
                gate = revised["preflight_gate"]
                self.assertEqual(gate["status"], expected_gate)
                gate_text = " ".join(gate["block_reasons"] + gate["caution_reasons"])
                self.assertNotIn("受限地区 (US)", gate_text)
                self.assertNotIn("出口国家 (US) 与当前所选目标地区不一致", gate_text)
                self.assertIn(f"({new_loc})", gate_text)
                self.assertIn("原报告出口为 US", gate_text)
                shared = store.submit(dict(ident, scan_id=revised["scan_id"]), 0, server.build_preflight_gate, export=True)
                self.assertEqual(shared["preflight_gate"]["status"], expected_gate)

    def test_recheck_consecutive_timeouts_keep_failure_without_exit_changed(self):
        store = reports.Snapshots()
        fail_trace = probe((True, "ip=8.8.8.8\nloc=JP\ncolo=NRT\nwarp=off", 40, "", {"http_code": 200}))[0]
        ident, _ = finalized(store, fail_trace)
        with patch.object(server, "curl_trace_fetch", side_effect=[TIMEOUT, TIMEOUT, TIMEOUT]), \
                patch.object(server.SHUTDOWN_EVENT, "wait", return_value=False):
            revised = store.recheck_exit(ident, 0, server._refresh_exit, server.build_preflight_gate)
        cf_chk = next(c for c in revised["categories"]["ip_reputation"]["checks"] if c["id"] == "cf_trace")
        self.assertEqual(cf_chk["status"], "FAIL")
        self.assertFalse(cf_chk.get("requires_full_scan"))
        self.assertNotEqual(cf_chk.get("reason_code"), "exit_changed")
        self.assertTrue(cf_chk.get("recheck_unverified"))
        self.assertIn("本次复测超时，未能确认是否变化", cf_chk.get("recheck_observed", ""))
        self.assertEqual(revised["coverage"]["gaps"], [])

    def test_recheck_failure_preserves_verified_pass_and_warn_reports(self):
        store = reports.Snapshots()
        ident, old = finalized(store, probe(OK)[0])
        with patch.object(server, "curl_trace_fetch", side_effect=[TIMEOUT, TIMEOUT, TIMEOUT]), \
                patch.object(server.SHUTDOWN_EVENT, "wait", return_value=False):
            revised = store.recheck_exit(ident, 0, server._refresh_exit, server.build_preflight_gate)
        cf_chk = next(c for c in revised["categories"]["ip_reputation"]["checks"] if c["id"] == "cf_trace")
        self.assertEqual(cf_chk["status"], "PASS")
        self.assertFalse(cf_chk.get("requires_full_scan"))
        self.assertTrue(cf_chk.get("recheck_unverified"))
        self.assertEqual(cf_chk.get("recheck_reason_code"), "exit_timeout")
        self.assertIn("本次复测超时，未能确认是否变化", cf_chk.get("recheck_observed", ""))
        self.assertIn("原结果保留。", cf_chk.get("recheck_observed", ""))
        self.assertNotIn("原异常保留", cf_chk.get("recheck_observed", ""))
        self.assertEqual(revised["egress_summary"]["loc"], "US")
        self.assertEqual(revised["egress_summary"]["colo"], "IAD")
        self.assertEqual(revised["geoip_matrix"][0], old["geoip_matrix"][0])
        self.assertEqual(revised["domain_matrix"][0], old["domain_matrix"][0])
        self.assertEqual(revised["preflight_gate"]["status"], "GO")
        self.assertEqual(revised["coverage"]["gaps"], [])
        self.assertEqual(store.exit_state("US"), "")
        # A subsequent successful recheck clears the unverified recheck marker.
        next_ident = dict(ident, scan_id=revised["scan_id"])
        with patch.object(server, "curl_trace_fetch", return_value=OK):
            recovered = store.recheck_exit(next_ident, 0, server._refresh_exit, server.build_preflight_gate)
        cf_after = next(c for c in recovered["categories"]["ip_reputation"]["checks"] if c["id"] == "cf_trace")
        self.assertEqual(cf_after["status"], "PASS")
        self.assertFalse(cf_after.get("recheck_unverified"))
        self.assertEqual(recovered["preflight_gate"]["status"], "GO")

        # WARN report (unusual colo) also keeps WARN + original loc on non-timeout failure.
        warn_store = reports.Snapshots()
        warn_trace = probe((True, "ip=8.8.8.8\nloc=US\ncolo=NRT\nwarp=off", 40, "", {"http_code": 200}))[0]
        warn_ident, _ = finalized(warn_store, warn_trace)
        bad_http = (False, "", 50, "curl: (22) The requested URL returned error: 503", {"http_code": 503})
        with patch.object(server, "curl_trace_fetch", return_value=bad_http):
            warn_revised = warn_store.recheck_exit(warn_ident, 0, server._refresh_exit, server.build_preflight_gate)
        warn_chk = next(c for c in warn_revised["categories"]["ip_reputation"]["checks"] if c["id"] == "cf_trace")
        self.assertEqual(warn_chk["status"], "WARN")
        self.assertTrue(warn_chk.get("recheck_unverified"))
        self.assertIn("原结果保留。", warn_chk.get("recheck_observed", ""))
        self.assertEqual(warn_revised["egress_summary"]["loc"], "US")
        self.assertEqual(warn_store.exit_state("US"), "review")
