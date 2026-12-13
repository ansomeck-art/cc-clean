"""Offline checks for preference ownership, policy labels and pulse persistence."""
from collections import deque
from pathlib import Path
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import server
import tray_app


class ModeTests(unittest.TestCase):
    def detect(self, rc, ps, adapter):
        with patch.object(server, "IS_WINDOWS", False), patch.object(server, "IS_MACOS", True), \
                patch.object(server, "run_cmd", return_value=(rc, ps, "")), \
                patch.object(server.mac_platform, "mac_check_tun_details", return_value=adapter):
            return server.detect_network_mode()

    def test_failed_empty_partial_conflicting_never_assume_gateway(self):
        for rc, ps, adapter in [(1, "", {}), (0, "", {}), (1, "", {"tun_up": False}),
                                (0, "launchd", {"tun_up": False, "tun_readable": False}),
                                (0, "launchd", {"tun_up": True}), (0, "Clash", {"tun_up": False}),
                                (0, "", {"tun_up": False, "tun_readable": True})]:
            mode = self.detect(rc, ps, adapter)
            self.assertIsNone(mode["recommended"])
            for cfg in server.NETWORK_MODES:
                self.assertEqual(server.network_mode_consistency_check(cfg, mode)["status"], "UNVERIFIED")

    def test_route_check_failure_is_not_proof_of_interface_outage(self):
        trace = dict(ok=True, ip="192.0.2.9", loc="US", colo="DFW")
        with patch.object(server, "_trace_neutral_cloudflare", return_value=trace), \
             patch.object(server, "_check_tun_cross_platform", return_value=(False, [], [], [])), \
             patch.object(server, "get_prefs", return_value={"network_mode": "local_tun"}), \
             patch.object(server, "PULSE_HISTORY", deque(maxlen=500)), \
             patch.object(server, "BASELINE_IP", None), patch.object(server, "_append_pulse_log"), \
             patch.object(server.MONITOR, "protection", None):
            event = server._run_pulse("US")["event"]
        self.assertTrue(event["anomaly"])
        self.assertIn("TUN 连接或路由未通过核验", event["anomaly_reasons"])
        self.assertNotIn("TUN隧道离线", event["anomaly_reasons"])

    def test_plan_tracks_component_dispatch(self):
        for active in (False, True):
            plan = server.probe_plan(active)
            self.assertEqual(plan["components"], [label for label, _, _ in server.component_probes(active)])
            self.assertEqual(bool(plan["optional"]), active)
            self.assertIn("Stripe JS", plan["components"])
            self.assertIn("hCaptcha JS", plan["components"])
            self.assertEqual("Claude Portal" in plan["components"], active)

    def test_tray_uses_running_policy_not_preference(self):
        state = dict(running=True, prefs=dict(protection_mode="hard_leak"),
                     protection=dict(enabled=True, running=True, status="safe"))
        self.assertIn("待核实", tray_app.policy_label(state))
        for policy, label in (("alert", "仅告警"), ("hard_leak", "明确泄漏")):
            state["protection"]["kill_policy"] = policy
            self.assertIn(label, tray_app.policy_label(state))
            self.assertIn(label, tray_app.status_view(state)["tunnel"])
        state["protection"]["enabled"] = False
        self.assertIn("已关闭", tray_app.policy_label(state))
        state["running"] = False
        self.assertIn("暂停", tray_app.policy_label(state))

    def test_temporary_toggle_never_writes_start_preference(self):
        with patch.object(server, "MONITOR") as monitor, patch.object(server, "update_prefs") as update:
            for value in (True, False):
                with patch.dict(server._PREFS, auto_start_monitor=value):
                    for running in (True, False):
                        monitor.status.return_value = {"running": running}
                        tray_app.toggle_monitor()
            self.assertEqual(monitor.start.call_count, 2)
            self.assertEqual(monitor.stop.call_count, 2)
            update.assert_not_called()


class HistoryTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "history.jsonl"
        self.path.write_text('{"timestamp":"previous"}\n')
        for key, value in (("_HISTORY_SEQ", 1), ("_HISTORY_EPOCH", "fixture"),
                           ("PULSE_LOG_PATH", str(self.path)), ("BASELINE_IP", "192.0.2.1"),
                           ("PULSE_HISTORY", deque([{"timestamp": "previous"}], maxlen=500))):
            patcher = patch.object(server, key, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def test_failed_flush_or_replace_preserves_history(self):
        for name in ("fsync", "replace"):
            with patch.object(server.os, name, side_effect=OSError("fixture")), self.assertRaises(OSError):
                server._clear_pulse_log(server._history_cursor())
            self.assertEqual(server.BASELINE_IP, "192.0.2.1")
            self.assertEqual(server.PULSE_HISTORY[0]["timestamp"], "previous")
            self.assertIn("previous", self.path.read_text())
            self.assertEqual(len(list(self.path.parent.iterdir())), 1)

    def test_only_confirmed_prefix_removed_even_if_append_precedes_clear(self):
        def append(row):
            with server.HISTORY_LOCK:
                server.PULSE_HISTORY.append(row)
                server._append_pulse_log(row)

        append(dict(timestamp="second"))
        cutoff = server.MONITOR.status()["history_cursor"]
        newer = dict(timestamp="second", ok=True, ip="192.0.2.3")
        append(newer)
        for bad in (None, "", False, "stale.2", "fixture.4", "fixture.-1"):
            with self.assertRaises(ValueError):
                server._clear_pulse_log(bad)
        self.assertEqual(len(server.PULSE_HISTORY), 3)
        self.assertEqual(server._clear_pulse_log(cutoff), 2)
        self.assertEqual(server._clear_pulse_log(cutoff), 0)
        self.assertEqual(list(server.PULSE_HISTORY), [newer])
        self.assertEqual(server.BASELINE_IP, newer["ip"])
        server._load_pulse_history()
        self.assertEqual(list(server.PULSE_HISTORY), [newer])
        self.assertEqual(server.BASELINE_IP, newer["ip"])
        with self.assertRaises(ValueError):
            server._clear_pulse_log(cutoff)

    def test_history_limit_cannot_shift_the_confirmed_boundary(self):
        cutoff = server._history_cursor()
        with patch.object(server, "_atomic_write"):
            for i in range(501):
                row = {"timestamp": str(i)}
                server.PULSE_HISTORY.append(row)
                server._append_pulse_log(row)
        self.assertEqual(server._clear_pulse_log(cutoff), 0)
        self.assertEqual(len(server.PULSE_HISTORY), 500)

    def test_concurrent_append_survives_clear_and_reload(self):
        waiting, release = threading.Event(), threading.Event()
        original = server._atomic_write
        def pause(path, text):
            if not text:
                waiting.set()
                release.wait(2)
            original(path, text)
        def append():
            with server.HISTORY_LOCK:
                row = dict(timestamp="new")
                server.PULSE_HISTORY.append(row)
                server._append_pulse_log(row)
        with patch.object(server, "_atomic_write", side_effect=pause):
            clear = threading.Thread(target=server._clear_pulse_log, args=(server._history_cursor(),))
            clear.start()
            self.assertTrue(waiting.wait(2))
            writer = threading.Thread(target=append)
            writer.start()
            release.set()
            clear.join(2)
            writer.join(2)
            self.assertFalse(clear.is_alive() or writer.is_alive())
        self.assertIsNone(server.BASELINE_IP)
        server._load_pulse_history()
        self.assertEqual(list(server.PULSE_HISTORY), [dict(timestamp="new")])
