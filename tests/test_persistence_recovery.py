"""Private runtime file recovery. All files in these cases are disposable fixtures."""
from collections import deque
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import server


class PersistenceRecoveryTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.prefs = self.root / "prefs.json"
        self.events = self.root / "pulse-events.jsonl"
        state = patch.multiple(
            server, PREFS_PATH=str(self.prefs), PULSE_LOG_PATH=str(self.events),
            _PREFS=dict(server.PREFS_DEFAULTS), _PREF_EXTRAS={},
            _PREF_FILE=server._RuntimeFile(), _HISTORY_FILE=server._RuntimeFile(),
            PULSE_HISTORY=deque(maxlen=500), BASELINE_IP=None,
            _HISTORY_EPOCH="fixture", _HISTORY_SEQ=0, _SCAN_REVISION=0,
            MONITOR=server.MonitorController(), _SNAPSHOTS=server.scan_report.Snapshots(),
        )
        state.start()
        self.addCleanup(state.stop)

    def status(self, key):
        return server.get_prefs()["persistence"][key]

    def checkpoint(self, path, expected):
        backups = list(self.root.glob(path.name + ".recovery-*.bak"))
        self.assertEqual(len(backups), 1)
        self.assertEqual(backups[0].read_bytes(), expected)
        if sys.platform != "win32":
            self.assertEqual(backups[0].stat().st_mode & 0o777, 0o600)

    def append(self, row):
        with server.HISTORY_LOCK:
            server.PULSE_HISTORY.append(row)
            server._append_pulse_log(row)

    def test_future_preferences_roundtrip_without_application_or_disclosure(self):
        future = {"option": [True, "future"]}
        self.prefs.write_text(json.dumps({"target": "JP", "extension": future}))
        prefs = server._load_prefs()
        self.assertEqual(prefs["target"], "JP")
        self.assertEqual(self.status("preferences"), "ok")
        self.assertFalse(prefs["protection_enabled"] or prefs["auto_start_monitor"])
        self.assertNotIn("extension", prefs)
        updated = server.update_prefs({"interval_sec": 60})
        self.assertNotIn("extension", updated)
        self.assertEqual(json.loads(self.prefs.read_text())["extension"], future)
        self.assertNotIn("persistence", json.loads(self.prefs.read_text()))
        self.assertEqual(server._load_prefs(), updated)
        self.assertEqual(list(self.root.iterdir()), [self.prefs])

    def test_invalid_fields_preserve_valid_settings_and_original_bytes(self):
        original = b'{"target":"JP","auto_start_monitor":true,"interval_sec":23,"notify_enabled":"bad"}'
        self.prefs.write_bytes(original)
        loaded = server._load_prefs()
        self.assertTrue(loaded["auto_start_monitor"])
        self.assertEqual(loaded["target"], "JP")
        self.assertFalse(loaded["notify_enabled"])
        self.assertEqual(self.status("preferences"), "recovery_pending")
        self.assertEqual(list(self.root.iterdir()), [self.prefs])
        self.assertEqual(self.prefs.read_bytes(), original)
        server.update_prefs({"interval_sec": 15})
        server.update_prefs({"interval_sec": 60})
        self.assertEqual(self.status("preferences"), "recovered")
        self.checkpoint(self.prefs, original)
        self.assertEqual(server._load_prefs()["interval_sec"], 60)
        self.assertEqual(self.status("preferences"), "ok")

    def test_malformed_preferences_recover_without_enabling_missing_permissions(self):
        for raw in (b"{", b"[]", b"null", b"\xff", b'{"bad":NaN}', b'{"bad":"\\ud800"}',
                    b" " * (server._PREF_BYTES + 1)):
            with self.subTest(size=len(raw)):
                self.prefs.write_bytes(raw)
                prefs = server._load_prefs()
                self.assertEqual(self.status("preferences"), "recovery_pending")
                for key in ("auto_start_monitor", "protection_enabled", "notify_enabled"):
                    self.assertFalse(prefs[key])
                self.assertEqual(prefs["protection_mode"], "alert")
                self.assertEqual(self.prefs.read_bytes(), raw)
                self.assertEqual(list(self.root.iterdir()), [self.prefs])

    def test_failed_backup_or_replace_preserves_original_and_retries_once(self):
        original = b'{"target":"JP"'
        self.prefs.write_bytes(original)
        server._load_prefs()
        before = dict(server._PREFS)
        with patch.object(server.os, "fsync", side_effect=OSError("fixture")), self.assertRaises(OSError):
            server.update_prefs({"interval_sec": 60})
        self.assertEqual(self.status("preferences"), "write_error")
        self.assertEqual(list(self.root.iterdir()), [self.prefs])
        self.assertEqual(self.prefs.read_bytes(), original)
        with patch.object(server.os, "replace", side_effect=OSError("fixture")), self.assertRaises(OSError):
            server.update_prefs({"interval_sec": 60})
        self.assertEqual(server._PREFS, before)
        self.assertEqual(self.prefs.read_bytes(), original)
        self.checkpoint(self.prefs, original)
        server.update_prefs({"interval_sec": 60})
        self.assertEqual(self.status("preferences"), "recovered")
        self.checkpoint(self.prefs, original)

    def test_unreadable_files_are_not_treated_as_empty_or_overwritten(self):
        self.prefs.write_bytes(b'{"target":"JP"}')
        self.events.write_bytes(b'{"timestamp":"original"}\n')
        with patch("builtins.open", side_effect=PermissionError("fixture")):
            server._load_prefs()
            server._load_pulse_history()
        self.assertEqual(self.status("preferences"), "read_error")
        self.assertEqual(self.status("history"), "read_error")
        with self.assertRaises(OSError):
            server.update_prefs({"interval_sec": 60})
        self.append({"timestamp": "new"})
        with self.assertRaises(OSError):
            server._clear_pulse_log(server._history_cursor())
        self.assertEqual(self.prefs.read_bytes(), b'{"target":"JP"}')
        self.assertEqual(self.events.read_bytes(), b'{"timestamp":"original"}\n')
        self.assertEqual(len(list(self.root.iterdir())), 2)
        server._load_prefs()
        server._load_pulse_history()
        self.assertEqual(self.status("preferences"), "ok")
        self.assertEqual(self.status("history"), "ok")

    def test_damaged_history_loads_readable_rows_and_keeps_raw_on_first_save(self):
        original = (b'{"timestamp":"one","extension":true}\ninvalid\xff\n{}\n'
                    b'{"timestamp":"two","ok":true,"ip":"192.0.2.9"}\n{"timestamp":"partial')
        self.events.write_bytes(original)
        server._load_pulse_history()
        self.assertEqual([r["timestamp"] for r in server.PULSE_HISTORY], ["one", "two"])
        self.assertEqual(server.BASELINE_IP, "192.0.2.9")
        self.assertEqual(self.status("history"), "recovery_pending")
        self.assertEqual(list(self.root.iterdir()), [self.events])
        self.append({"timestamp": "three"})
        self.assertEqual(self.status("history"), "recovered")
        self.checkpoint(self.events, original)
        server._load_pulse_history()
        self.assertEqual([r["timestamp"] for r in server.PULSE_HISTORY], ["one", "two", "three"])
        self.assertTrue(server.PULSE_HISTORY[0]["extension"])
        self.assertEqual(self.status("history"), "ok")

    def test_ambiguous_preferences_and_invalid_history_rows_are_not_applied(self):
        self.prefs.write_bytes(b'{"auto_start_monitor":false,"auto_start_monitor":true}')
        self.assertFalse(server._load_prefs()["auto_start_monitor"])
        self.assertEqual(self.status("preferences"), "recovery_pending")
        rows = [{"timestamp": "one", "anomaly_reasons": "bad"},
                {"timestamp": "two", "anomaly": "false"},
                {"timestamp": "three", "ip": []},
                {"timestamp": "four", "anomaly_reasons": ["ok"]}]
        self.events.write_text("".join(json.dumps(row) + "\n" for row in rows))
        server._load_pulse_history()
        self.assertEqual(self.status("history"), "recovery_pending")
        self.assertEqual(list(server.PULSE_HISTORY), [rows[-1]])

    def test_history_tail_and_cursor_survive_corruption(self):
        good = b'{"timestamp":"two"}\n'
        original = b'{"timestamp":"one","value":"' + b"x" * 100 + b'"}\n' + good
        self.events.write_bytes(original)
        with patch.object(server, "_HISTORY_BYTES", len(good) + 9):
            server._load_pulse_history()
        self.assertEqual(list(server.PULSE_HISTORY), [{"timestamp": "two"}])
        self.assertEqual(self.status("history"), "recovery_pending")
        self.assertEqual(server._clear_pulse_log(server._history_cursor()), 1)
        self.checkpoint(self.events, original)
        self.assertEqual(self.events.read_bytes(), b"")

    def test_history_write_failure_stays_visible_until_successful_retry(self):
        with patch.object(server, "_atomic_write", side_effect=OSError("fixture")):
            self.append({"timestamp": "one"})
        status = server.MONITOR.status()
        self.assertEqual(status["prefs"]["persistence"]["history"], "write_error")
        self.assertEqual(len(status["items"]), 1)
        self.assertFalse(self.events.exists())
        self.append({"timestamp": "two"})
        self.assertEqual(self.status("history"), "ok")
        server._load_pulse_history()
        self.assertEqual([r["timestamp"] for r in server.PULSE_HISTORY], ["one", "two"])


if __name__ == "__main__":
    unittest.main()
