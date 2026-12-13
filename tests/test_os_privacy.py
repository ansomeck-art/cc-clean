"""Offline fixtures for system privacy switches. No OS settings or coordinates are read."""
from pathlib import Path
import subprocess
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import mac_platform as mac
import win_platform as windows
from scan_diagnostics import current_scan_summary


def mac_checks(zone=(0, "0", ""), location=False):
    def run(cmd, timeout):
        assert timeout == 3
        assert cmd == ["/usr/bin/defaults", "read", "/Library/Preferences/com.apple.timezone.auto", "Active"]
        if isinstance(zone, Exception):
            raise zone
        return zone

    def read_location():
        if isinstance(location, Exception):
            raise location
        return location

    return mac._mac_privacy_checks(run, read_location)


def win_checks(zone=4, machine="Deny", user="Deny", service=4, sensor=0):
    def read(root, path, key, default):
        assert default is None
        if key == "Start":
            value = {"tzautoupdate": zone, "lfsvc": service}[path.split("\\")[-1]]
        elif key == "Value":
            value = {"HKEY_LOCAL_MACHINE": machine, "HKEY_CURRENT_USER": user}[root]
        else:
            assert key == "SensorPermissionState"
            value = sensor
        if isinstance(value, Exception):
            raise value
        return value
    return windows._win_privacy_checks(read)


class PrivacySwitchTests(unittest.TestCase):
    def test_independent_checks_and_timezone_weight(self):
        for checks in (mac_checks(zone=(0, "1", "")), win_checks(zone=2), win_checks(zone=3)):
            self.assertEqual([c["id"] for c in checks], ["auto_timezone", "location_services"])
            zone, loc = checks
            self.assertEqual((zone["status"], zone["switch_state"], zone["severity"]), ("FAIL", "on", "critical"))
            self.assertEqual((loc["status"], loc["switch_state"]), ("PASS", "off"))
            summary = current_scan_summary({"os_system": {"checks": checks}})
            self.assertEqual((summary["overall_score"], summary["grade"]), (70, "D"))
            self.assertFalse(any(c["fix_cmd"] for c in checks))

    def test_mac_timezone_handles_unambiguous_boolean_values_only(self):
        for raw in ("0", "FALSE\n", " No ", "1", "True", " YES "):
            zone, _ = mac_checks(zone=(0, raw, ""))
            enabled = raw.strip().lower() in {"1", "true", "yes"}
            self.assertEqual(zone["status"], "FAIL" if enabled else "PASS")
        for raw in ("", None, "0\n1", "invalid", "0.0", 0):
            zone, _ = mac_checks(zone=(0, raw, ""))
            self.assertEqual(zone["status"], "UNVERIFIED")
            self.assertIn(zone["reason_code"], {"invalid", "empty"})

    def test_mac_location_is_separate_and_unknown_never_means_off(self):
        zone, loc = mac_checks(location=True)
        self.assertEqual((zone["status"], loc["status"], loc["severity"]), ("PASS", "WARN", "low"))
        self.assertEqual(loc["source"], "core_location")
        for raw in ("", "0", "no", None, 0, 1, "on\noff", "invalid"):
            _, loc = mac_checks(location=raw)
            self.assertEqual((loc["switch_state"], loc["status"]), ("unknown", "UNVERIFIED"))

    def test_mac_errors_are_redacted_and_do_not_reuse_previous_values(self):
        for failure in ((1, "off", "private"), (124, "0", "private"), TimeoutError(),
                        subprocess.TimeoutExpired("private", 3), PermissionError("private"),
                        OSError("private"), (0, "private", "")):
            for name, index in (("zone", 0), ("location", 1)):
                first = mac_checks()
                self.assertEqual(first[index]["status"], "PASS")
                checks = mac_checks(**{name: failure})
                self.assertEqual(checks[index]["status"], "UNVERIFIED")
                self.assertEqual(checks[1 - index]["status"], "PASS")
                self.assertNotIn("private", str(checks))
                self.assertTrue(checks[index]["reason_code"])

    def test_windows_unreadable_invalid_or_mixed_location_never_passes(self):
        for overrides in ({"user": "Allow"}, {"machine": "Allow"}, {"service": 2},
                          {"sensor": 1}, {"sensor": False}, {"sensor": None},
                          {"user": "private"}, {"service": None}, {"service": 4.0},
                          {"machine": PermissionError("private")}, {"machine": None}):
            zone, loc = win_checks(**overrides)
            self.assertEqual(zone["status"], "PASS")
            self.assertEqual((loc["status"], loc["switch_state"]), ("UNVERIFIED", "unknown"))
            self.assertIn(loc["reason_code"], {"unavailable", "invalid", "conflict"})
            self.assertNotIn("private", str(loc))

    def test_windows_location_on_and_auto_zone_unknown(self):
        for raw in (None, 0, 1, 4.0, "4", True, "private", OSError("private")):
            zone, loc = win_checks(zone=raw, machine="Allow", user="allow", service=3, sensor=1)
            self.assertEqual((zone["status"], zone["switch_state"]), ("UNVERIFIED", "unknown"))
            self.assertNotIn("private", str(zone))
            self.assertEqual((loc["status"], loc["switch_state"], loc["severity"]), ("WARN", "on", "high"))


if __name__ == "__main__":
    unittest.main()
