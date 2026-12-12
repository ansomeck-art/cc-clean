"""Temporary local preferences and network-free request ledger tests."""
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import privacy_evidence
import probe_results
from test_scan_report import compose, raw_scan, snapshot, reports, server, observations


class PermissionRecordTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.file = self.root / "Preferences"

    def save(self, entries):
        settings = {"exceptions":{"geolocation": entries}}
        self.file.write_text(json.dumps({"private":"omitted", "profile":{"content_settings":settings}}))

    def test_only_exact_desktop_site(self):
        self.save({"https://claude.ai:443,*":{"setting":1},
                   "https://claude.ai.invalid,*":{"setting":2},
                   "https://claude.ai,https://other.invalid":{"setting":2}})
        record = privacy_evidence.desktop_permissions(self.root)
        self.assertEqual(record["records"], ["record_allowed"])
        self.assertNotIn("omitted", str(record))
        raw = dict(raw_scan(), target_permissions=record)
        store = reports.Snapshots()
        initial, ident = snapshot(store, raw=raw)
        self.file.write_text("{}")
        final = store.submit(dict(ident, samples=observations(), sample_state="complete"), 0, server.build_preflight_gate)
        shared = store.submit(ident, 0, server.build_preflight_gate, export=True)
        for report in (initial, final, shared):
            self.assertEqual(report["privacy"]["states"], dict(permission="record_allowed", read="unknown",
                             transfer="unknown", original_ip="unknown"))
        self.assertEqual(shared["preflight_gate"]["status"], "GO")
        self.assertNotIn("target_permissions", shared)
        self.assertNotIn("observed_at", str(shared))

    def test_absent_invalid_and_conflicting(self):
        self.assertEqual(privacy_evidence.desktop_permissions(self.root)["status"], "missing")
        self.file.write_text('{"profile":{},"profile":[]}')
        self.assertEqual(privacy_evidence.desktop_permissions(self.root)["status"], "unavailable")
        self.save({"https://claude.ai,*":{"setting":True}})
        self.assertEqual(privacy_evidence.desktop_permissions(self.root)["status"], "partial")
        self.save({"https://claude.ai,*":{"setting":1},"https://claude.ai:443,*":{"setting":2}})
        raw = dict(raw_scan(), target_permissions=privacy_evidence.desktop_permissions(self.root))
        self.assertEqual(compose(raw)["privacy"]["states"]["permission"], "conflict")
        self.save({"https://claude.ai,*":{"setting":2}})
        self.assertEqual(privacy_evidence.desktop_permissions(self.root)["records"], ["record_denied"])
        with patch.object(privacy_evidence.os, "open", side_effect=PermissionError):
            self.assertEqual(privacy_evidence.desktop_permissions(self.root)["status"], "unavailable")

    def test_does_not_follow_or_overread(self):
        self.file.write_text("{}")
        with patch.object(privacy_evidence, "_MAX_PREFERENCES", 1):
            self.assertEqual(privacy_evidence.desktop_permissions(self.root)["status"], "unavailable")
        with patch.object(Path, "is_symlink", return_value=True):
            self.assertEqual(privacy_evidence.desktop_permissions(self.root)["status"], "unavailable")


class RequestLedgerTests(unittest.TestCase):
    def test_no_urls_results_or_errors_in_ledger(self):
        def fallback():
            probe_results.note_transport(28)
            probe_results.note_transport(0)
            return {"ok":True,"ip":"192.0.2.1"}
        with ThreadPoolExecutor(1) as pool:
            ledger = probe_results.Ledger(pool)
            ledger.submit("test", None)
            ledger.submit("test", fallback)
            ledger.submit("test", lambda: {"ok":False,"error":"timeout"})
            ledger.submit("test", lambda: {"ok":False,"error":"private"})
            ledger.submit("test", lambda: {"ok":True})
        self.assertEqual([row["state"] for row in ledger.rows],
                         ["skipped","partial","timeout","failed","completed"])
        self.assertEqual(ledger.rows[1]["attempts"], ["timeout","completed"])
        self.assertNotIn("192.0.2", str(ledger.rows))
        self.assertNotIn("private", str(ledger.rows))

    def test_failed_request_without_message(self):
        self.assertEqual(probe_results.outcome({}, ["timeout"]), "timeout")
        self.assertEqual(probe_results.outcome({"resolved":{"a":"ERR","b":"192.0.2.1"}}), "partial")
        self.assertEqual(probe_results.outcome((False, "", 1, "timed out")), "timeout")
