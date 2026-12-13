"""Only directory handles and synthetic switch results are needed for the home tab."""
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import desktop_access as access


class DesktopAccessTest(unittest.TestCase):
    def test_open_does_not_probe_directories_by_default(self):
        switches = lambda: [{"id": "auto_timezone", "switch_state": "on"}]
        with patch.object(access, "directory_state") as read:
            result = access.access_summary("/unused", switches)
        read.assert_not_called()
        self.assertEqual(result, {"auto_timezone": "on", "location_services": "unknown"})

    def test_explicit_check_mixed_results(self):
        with patch.object(access, "directory_state", side_effect=["denied", "readable", "denied", "missing"]):
            result = access.access_summary("/unused", lambda: [], check_directories=True)
        self.assertEqual(result["safari"], "denied")
        self.assertEqual(result["safari_web"], "partial")
        self.assertEqual(result["orion"], "missing")
        self.assertEqual(access.combine(["missing", "missing"]), "missing")
        self.assertEqual(access.combine(["unknown", "denied"]), "unknown")

    @unittest.skipUnless(hasattr(access.os, "O_DIRECTORY") and hasattr(access.os, "O_NOFOLLOW"), "POSIX")
    def test_directory_probe_no_content_required(self):
        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp)
            self.assertEqual(access.directory_state(folder), "readable")
            self.assertEqual(access.directory_state(folder / "missing"), "missing")
            for exc, expected in [(PermissionError(), "denied"), (OSError(), "unknown")]:
                with patch.object(access.os, "open", side_effect=exc):
                    self.assertEqual(access.directory_state(folder), expected)
