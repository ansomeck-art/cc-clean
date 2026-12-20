"""Offline, disposable fixtures for the v4 maintenance contract."""
import os
from pathlib import Path
import sqlite3
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

import claude_cleaner as cleaner
from cleanup_policy import Confirmations, PreviewConflict, outcome


class CleanupSafety(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="rg-scope-")
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name) / "home"
        self.home.mkdir()
        self.files = self.home / "Library/Caches/Claude"
        self.cache = self.files / "Cache.db"
        self.options = dict(include_cli=False, include_keychain=False, include_browsers=False,
                            authorized=[], allow_quit=False, platform_name="darwin",
                            home=self.home, tmpdir=Path(tmp.name) / "tmp",
                            run_cmd_fn=lambda *args: (0, "1 0 /sbin/launchd", ""))
        local = patch.object(cleaner, "confirmations", Confirmations())
        local.start()
        self.addCleanup(local.stop)

    def touch(self, path):
        path.parent.mkdir(exist_ok=True, parents=True)
        path.write_bytes(b"fixture")
        return path

    def preview(self):
        return cleaner.preview_cleanup(**self.options)

    def execute(self, preview):
        return cleaner.execute_cleanup(preview["confirm_token"], **self.options)

    def test_missing_options_wrong_types_and_legacy_confirmation(self):
        self.touch(self.cache)
        for key in ("include_cli", "include_browsers", "include_keychain", "allow_quit", "authorized"):
            params = self.options.copy()
            del params[key]
            with self.assertRaises(ValueError):
                cleaner.preview_cleanup(**params)
            with self.assertRaises(ValueError):
                cleaner.execute_cleanup("invalid", **params)
            for value in (1, "false", None):
                with self.assertRaises(ValueError):
                    cleaner.preview_cleanup(**dict(params, **{key: value}))
        with self.assertRaises(PreviewConflict):
            cleaner.execute_cleanup("RESET_CLAUDE_ENV", **self.options)
        self.assertTrue(self.cache.exists())

    def test_full_preview_is_not_authorization(self):
        self.options.update(include_cli=True, include_keychain=True, include_browsers=True)
        self.touch(self.cache)
        paths = [self.touch(self.home / name) for name in (
            ".claude/skills/a.md", ".claude/agents/a.md", ".claude/commands/c.md", ".claude/CLAUDE.md",
            ".claude/projects/example/memory/project.md", ".claude/projects/example/chat.jsonl",
            ".claude/settings.json", ".claude.json", ".claude.json.backup2", ".claude/unknown",
            "Library/LaunchAgents/com.anthropic.claudefordesktop.plist",
            "Library/Caches/Claude/personal.md", "Library/Application Support/Claude/user-file")]
        prev = self.preview()
        self.assertEqual(prev["selected_count"], 1)
        self.assertEqual(prev["retained_count"], len(paths))
        self.assertNotIn("example", str(prev))
        result = self.execute(prev)
        self.assertEqual(result["status"], "DONE_RETAINED")
        self.assertTrue(all(p.read_bytes() == b"fixture" for p in paths))
        self.options["authorized"] = ["history"]
        prev = self.preview()
        self.assertEqual(prev["selected_count"], 1)
        self.options["authorized"] = []
        with self.assertRaises(PreviewConflict):
            self.execute(prev)
        self.assertTrue(all(p.exists() for p in paths))

    def test_scope_changes_cancel_expiry_and_replay(self):
        self.touch(self.cache)
        prev = self.preview()
        self.touch(self.files / "personal.txt")
        self.assertEqual(self.execute(prev)["status"], "RECONFIRM")
        prev = self.preview()
        self.cache.write_bytes(b"changed")
        self.assertEqual(self.execute(prev)["status"], "RECONFIRM")
        prev = self.preview()
        cleaner.cleanup_status(prev["confirm_token"], cancel=True)
        with self.assertRaises(PreviewConflict):
            self.execute(prev)
        with patch("cleanup_policy.time.monotonic", return_value=10):
            prev = self.preview()
        with patch("cleanup_policy.time.monotonic", return_value=310):
            with self.assertRaises(PreviewConflict):
                self.execute(prev)
        self.assertTrue(self.cache.exists())
        prev = self.preview()
        with patch.object(cleaner, "_apply", wraps=cleaner._apply) as action:
            result = self.execute(prev)
            self.assertEqual(self.execute(prev), result)
            self.assertEqual(cleaner.cleanup_status(prev["confirm_token"]), result)
            self.assertEqual(action.call_count, 1)

    def test_repeated_cancellation_does_not_fill_store(self):
        store = Confirmations()
        for _ in range(store.LIMIT + 5):
            key = store.issue((), b"")
            store.status(key, cancel=True)
        self.assertLessEqual(len(store.entries), store.LIMIT)

    def test_double_submit_same_and_different_windows(self):
        store = Confirmations()
        one, two = store.issue((), b""), store.issue((), b"")
        started, release = threading.Event(), threading.Event()
        calls = []

        def once(ticket):
            calls.append(1)
            started.set()
            release.wait(3)
            return {"status": "CANCELLED" if ticket.cancel.is_set() else "DONE"}

        worker = threading.Thread(target=store.run, args=(one, (), once))
        worker.start()
        try:
            self.assertTrue(started.wait(2))
            self.assertEqual(store.run(one, (), once)["status"], "RUNNING")
            with self.assertRaises(PreviewConflict):
                store.run(two, (), once)
            store.status(one, cancel=True)
        finally:
            release.set()
            worker.join(3)
        self.assertEqual(store.run(one, (), once)["status"], "CANCELLED")
        self.assertEqual(calls, [1])

    def test_before_and_after_normal_quit(self):
        self.touch(self.cache)
        calls = []
        uid = getattr(os, "getuid", lambda: 0)()

        def fake(cmd, timeout):
            if cmd[0] == "/bin/ps":
                active = "" if calls else f"\n8471 {uid} /Applications/Claude.app/Contents/MacOS/Claude"
                return 0, "1 0 /sbin/launchd" + active, ""
            if cmd[0] == "/usr/bin/osascript":
                calls.append(1)
                self.touch(self.files / "new-file")
            return 0, "", ""

        self.options.update(run_cmd_fn=fake)
        self.assertEqual(self.execute(self.preview())["status"], "SKIPPED")
        self.options["allow_quit"] = True
        prev = self.preview()
        self.cache.write_bytes(b"new")
        self.assertEqual(self.execute(prev)["status"], "RECONFIRM")
        self.assertEqual(calls, [])
        result = self.execute(self.preview())
        self.assertEqual(result["status"], "RECONFIRM")
        self.assertEqual(result["exited_apps"], ["Claude"])
        self.assertEqual(calls, [1])
        self.assertTrue(self.cache.exists())

    def test_unknown_and_reopened_processes_skip(self):
        self.touch(self.cache)
        uid = getattr(os, "getuid", lambda: 0)()
        for observation in ("", f"4567 {uid} Claude"):
            state = iter(["1 0 /sbin/launchd", "1 0 /sbin/launchd", observation])

            def fake(cmd, timeout):
                return 0, next(state) if cmd[0] == "/bin/ps" else "", ""

            self.options.update(run_cmd_fn=fake)
            res = self.execute(self.preview())
            self.assertEqual(res["counts"]["skipped"], 1)
            self.assertTrue(self.cache.exists())

    def test_browser_read_failure_names_actual_browser(self):
        self.options.update(include_browsers=True)
        original = Path.lstat
        for owner, directory in (("Orion", "Application Support/Orion/Defaults"),
                                 ("Safari", "WebKit/com.apple.Safari")):
            denied = self.home / "Library" / directory / "WebsiteData"

            def lstat(path):
                if path == denied:
                    raise PermissionError
                return original(path)

            with patch.object(Path, "lstat", lstat):
                preview = self.preview()
            self.assertEqual(preview["browser_denied_apps"], [owner])
            self.assertEqual(preview["browser_tcc_denied"], owner == "Safari")
            self.assertFalse(preview["clean"])

    def test_preview_process_status_is_informational(self):
        self.touch(self.cache)
        for processes, expected in ((None, "unknown"), ({42: "Claude"}, "busy"), ({}, "ready")):
            with patch.object(cleaner, "_processes", return_value=processes):
                preview = self.preview()
            self.assertEqual(preview["groups"][0]["items"][0]["availability"], expected)
            self.assertTrue(self.cache.exists())

    def itp_fixture(self, safari=False, quit_allowed=False):
        path = self.home / "Library/Containers/com.apple.Safari/Data/Library/WebKit/WebsiteData/Default/ResourceLoadStatistics/observations.db"
        path.parent.mkdir(parents=True)
        db = sqlite3.connect(str(path))
        try:
            db.execute("CREATE TABLE ObservedDomains (domainID INTEGER PRIMARY KEY, registrableDomain TEXT)")
            db.executemany("INSERT INTO ObservedDomains VALUES (?,?)",
                           [(1, "claude.ai"), (2, "anthropic.com"), (3, "keep.example")])
            db.commit()
        finally:
            db.close()
        apps = ["com.apple.WebKit.Networking", "cookied"]
        if safari:
            apps.append("Safari")
        quit_requests = []
        uid = getattr(os, "getuid", lambda: 0)()

        def runner(cmd, timeout):
            if cmd[0] == "/bin/ps":
                lines = [f"{914001 + i} {uid} /test/{name}" for i, name in enumerate(apps)]
                return 0, "\n".join(lines), ""
            if cmd[0] == "/usr/bin/osascript":
                quit_requests.append(cmd[-1])
                apps.remove("Safari")
            return 0, "", ""

        self.options.update(include_browsers=True, authorized=["browser"], allow_quit=quit_allowed, run_cmd_fn=runner)
        return path, apps, quit_requests

    def test_itp_quit_does_not_require_stopping_unrelated_webkit(self):
        path, apps, requests = self.itp_fixture(safari=True, quit_allowed=True)
        with patch.object(cleaner, "_mac_path_busy", return_value=False):
            preview = self.preview()
            self.assertEqual(preview["running_process_names"], ["Safari"])
            self.assertEqual(preview["groups"][0]["items"][0]["availability"], "busy")
            result = self.execute(preview)
        self.assertEqual(result["status"], "DONE", result)
        self.assertEqual(result["units"]["records"], 2)
        self.assertEqual(result["exited_apps"], ["Safari"])
        self.assertEqual(len(requests), 1)
        self.assertEqual(apps, ["com.apple.WebKit.Networking", "cookied"])
        db = sqlite3.connect(str(path))
        try:
            self.assertEqual(db.execute("SELECT domainID FROM ObservedDomains").fetchall(), [(3,)])
        finally:
            db.close()

    def test_itp_rechecks_occupancy_and_refuses_unknown_or_reopened_browser(self):
        path, apps, requests = self.itp_fixture()
        before = path.read_bytes()
        for state, label in ((True, "占用"), (None, "无法核实")):
            with self.subTest(state=state), patch.object(cleaner, "_mac_path_busy", return_value=False) as check:
                preview = self.preview()
                row = preview["groups"][0]["items"][0]
                self.assertEqual(row["availability"], "ready")
                self.assertIn("执行前", row["availability_detail"])
                check.return_value = state
                result = self.execute(preview)
                self.assertEqual(result["status"], "SKIPPED")
                self.assertIn(label, result["failed_items"][0]["reason"])
                self.assertNotIn(str(self.home), str(result))
                self.assertEqual(path.read_bytes(), before)
        with patch.object(cleaner, "_mac_path_busy", return_value=False):
            preview = self.preview()
            apps.append("Safari")
            self.assertEqual(self.execute(preview)["status"], "RECONFIRM")
            self.assertEqual(self.execute(self.preview())["status"], "SKIPPED")
        self.assertEqual(requests, [])
        self.assertEqual(path.read_bytes(), before)

    def test_itp_shared_processes_still_block_other_storage(self):
        path, _, _ = self.itp_fixture()
        origin = path.parent.parent / "A/B/origin"
        self.touch(origin).write_bytes(b"\x00https\x00claude.ai\x00")
        # Actually open origin file -> still safely skipped while free observations.db cleans.
        with patch.object(cleaner, "_mac_path_busy", side_effect=lambda p: p == origin):
            result = self.execute(self.preview())
        self.assertEqual(result["status"], "PARTIAL_SKIPPED")
        self.assertEqual(result["units"]["records"], 2)
        self.assertTrue(origin.exists())
        # Shared WebKit/cookied daemons NOT holding the file -> origin bucket cleans safely too.
        with patch.object(cleaner, "_mac_path_busy", return_value=False):
            result2 = self.execute(self.preview())
        self.assertEqual(result2["status"], "DONE", result2)
        self.assertFalse(origin.exists())

    def test_safari_all_storage_checks_occupancy_persona_origin_and_tombstones(self):
        wk = self.home / "Library/Containers/com.apple.Safari/Data/Library/WebKit/WebsiteData/Default/Persona/origin"
        self.touch(wk).write_bytes(b"\x00https\x00inquiry.withpersona.com\x00")
        hist = self.home / "Library/Safari/History.db"
        hist.parent.mkdir(parents=True, exist_ok=True)
        with sqlite3.connect(str(hist)) as db:
            db.execute("CREATE TABLE history_items (id INTEGER PRIMARY KEY, url TEXT)")
            db.execute("CREATE TABLE history_tombstones (id INTEGER PRIMARY KEY, url TEXT)")
            db.execute("INSERT INTO history_tombstones VALUES (1, 'https://inquiry.withpersona.com/verify')")
            db.execute("INSERT INTO history_tombstones VALUES (2, 'https://keep.example/')")
        apps = ["com.apple.WebKit.Networking", "cookied"]
        uid = getattr(os, "getuid", lambda: 0)()

        def runner(cmd, timeout):
            if cmd[0] == "/bin/ps":
                return 0, "\n".join(f"{920000 + i} {uid} /test/{n}" for i, n in enumerate(apps)), ""
            return 0, "", ""

        self.options.update(include_browsers=True, authorized=["browser"], allow_quit=False, run_cmd_fn=runner)
        # Name helper matches Persona without false-matching lookalikes.
        self.assertTrue(cleaner._name_is_risk("https_inquiry.withpersona.com_0.indexeddb.leveldb"))
        self.assertFalse(cleaner._name_is_risk("https_notwithpersona.com_0.indexeddb.leveldb"))
        self.assertTrue(cleaner._host_is_risk("claude.ai."))

        # Busy directory descendant blocks WebsiteData; unknown blocks too.
        with patch.object(cleaner, "_mac_path_busy", side_effect=lambda p: p == wk):
            prev = self.preview()
            avail = {it["kind"]: it["availability"] for g in prev["groups"] for it in g["items"]}
            self.assertEqual(avail["webkit_origin_dir"], "busy")
            self.assertEqual(avail["browser_sqlite"], "ready")
        with patch.object(cleaner, "_mac_path_busy", return_value=False):
            prev = self.preview()
            self.assertEqual(prev["selected_count"], 2)
            # Mutate tombstone row between preview and execute -> skipped as history_changed.
            with sqlite3.connect(str(hist)) as db:
                db.execute("DELETE FROM history_tombstones WHERE id = 1")
            item = dict(_real_path=hist, _browser_procs=("Safari",), _sqlite_op="safari_history", record_count=1)
            self.assertEqual(cleaner._execute_browser_sqlite_clean(item, [self.home]), (False, "history_changed"))
            # Re-insert and run full clean.
            with sqlite3.connect(str(hist)) as db:
                db.execute("INSERT INTO history_tombstones VALUES (1, 'https://inquiry.withpersona.com/verify')")
            out = self.execute(self.preview())
        self.assertEqual(out["status"], "DONE", out)
        self.assertFalse(wk.parent.exists())
        with sqlite3.connect(str(hist)) as db:
            self.assertEqual(db.execute("SELECT id FROM history_tombstones").fetchall(), [(2,)])

    def test_safari_favicons_rejected_resources_vacuum_and_plists(self):
        import plistlib
        fav = self.home / "Library/Safari/Favicon Cache/favicons.db"
        fav.parent.mkdir(parents=True, exist_ok=True)
        with sqlite3.connect(str(fav)) as db:
            db.execute("CREATE TABLE page_url (url TEXT, uuid TEXT)")
            db.execute("CREATE TABLE rejected_resources (page_url TEXT, icon_url TEXT, timestamp INTEGER)")
            db.execute("INSERT INTO rejected_resources VALUES ('https://claude.ai/secret-token', 'https://claude.ai/favicon.ico', 1)")
            db.execute("INSERT INTO rejected_resources VALUES ('https://keep.example/', 'https://keep.example/favicon.ico', 2)")
        closed = self.home / "Library/Safari/RecentlyClosedTabs.plist"
        closed.write_bytes(plistlib.dumps({
            "ClosedTabOrWindowPersistentStatesVersion": 1,
            "ClosedTabOrWindowPersistentStates": [
                {"PersistentStateType": 0, "PersistentState": {"TabURL": "https://inquiry.withpersona.com/idv?tok=SECRET"}},
                {"PersistentStateType": 1, "PersistentState": {"TabStates": [
                    {"TabURL": "https://claude.ai/magic-link#SECRET"},
                    {"TabURL": "https://keep.example/page"},
                ]}},
                {"PersistentStateType": 0, "PersistentState": {"TabURL": "https://docs.example/"}},
            ],
        }, fmt=plistlib.FMT_BINARY))
        tmpl = self.home / "Library/Safari/Template Icons/CacheSettings.plist"
        tmpl.parent.mkdir(parents=True, exist_ok=True)
        tmpl.write_bytes(plistlib.dumps({
            "TemplateIconCacheVersion": 1,
            "TemplateIcons": {"anthropic.com": {"v": 1}, "keep.example": {"v": 2}},
        }, fmt=plistlib.FMT_BINARY))

        import mac_platform
        self.assertIn("claude.ai", mac_platform.scan_safari(self.home)["favicon_domains"])

        uid = getattr(os, "getuid", lambda: 0)()
        self.options.update(
            include_browsers=True, authorized=["browser"], allow_quit=False,
            run_cmd_fn=lambda cmd, timeout: (0, f"1 {uid} /sbin/launchd", "") if cmd[0] == "/bin/ps" else (0, "", ""),
        )
        with patch.object(cleaner, "_mac_path_busy", return_value=False):
            prev = self.preview()
            self.assertEqual(prev["selected_count"], 3)
            out = self.execute(prev)
        self.assertEqual(out["status"], "DONE", out)
        # VACUUM must wipe raw deleted bytes from favicons.db
        self.assertNotIn(b"secret-token", fav.read_bytes())
        with sqlite3.connect(str(fav)) as db:
            self.assertEqual(db.execute("SELECT page_url FROM rejected_resources").fetchall(), [("https://keep.example/",)])
        # RecentlyClosedTabs keeps only non-risk tabs
        ct = plistlib.loads(closed.read_bytes())["ClosedTabOrWindowPersistentStates"]
        self.assertEqual(len(ct), 2)
        self.assertEqual(ct[0]["PersistentState"]["TabStates"], [{"TabURL": "https://keep.example/page"}])
        self.assertEqual(ct[1]["PersistentState"]["TabURL"], "https://docs.example/")
        # Template Icons keeps only keep.example
        ti = plistlib.loads(tmpl.read_bytes())["TemplateIcons"]
        self.assertEqual(list(ti.keys()), ["keep.example"])
        self.assertEqual(mac_platform.scan_safari(self.home)["favicon_domains"], {})

    def test_safari_container_snapshots_hash_salts_alt_services_and_hsts(self):
        import plistlib
        sc = self.home / "Library/Containers/com.apple.Safari/Data/Library"
        # TabSnapshots + matching PNG
        ts_db = sc / "Caches/com.apple.Safari/TabSnapshots/Metadata.db"
        ts_db.parent.mkdir(parents=True, exist_ok=True)
        bad_png = self.touch(ts_db.parent / "bad-snap.png")
        keep_png = self.touch(ts_db.parent / "keep-snap.png")
        with sqlite3.connect(str(ts_db)) as db:
            db.execute("CREATE TABLE snapshot_metadata (uuid TEXT PRIMARY KEY, date_created REAL, filename TEXT, url TEXT)")
            db.execute("INSERT INTO snapshot_metadata VALUES ('u1', 1, 'bad-snap.png', 'https://claude.ai/idv-complete?tok=SECRET')")
            db.execute("INSERT INTO snapshot_metadata VALUES ('u2', 2, 'keep-snap.png', 'https://keep.example/')")
        # DeviceIdHashSalts
        bad_salt = sc / "WebKit/WebsiteData/DeviceIdHashSalts/1/BADHASH"
        keep_salt = sc / "WebKit/WebsiteData/DeviceIdHashSalts/1/KEEPHASH"
        bad_salt.parent.mkdir(parents=True, exist_ok=True)
        bad_salt.write_bytes(plistlib.dumps({"origin": "https_inquiry.withpersona.com_0", "parentOrigin": "https_claude.ai_0", "lastTimeUsed": 1.0}, fmt=plistlib.FMT_BINARY))
        keep_salt.write_bytes(plistlib.dumps({"origin": "https_keep.example_0", "parentOrigin": "https_keep.example_0", "lastTimeUsed": 1.0}, fmt=plistlib.FMT_BINARY))
        # MediaKeys origin bucket
        bad_mk = self.touch(sc / "WebKit/MediaKeys/v1/MKHASH/origin")
        bad_mk.write_bytes(b"\x00https\x00inquiry.withpersona.com\x00")
        # AlternativeService.sqlite
        alt_db = sc / "Caches/WebKit/AlternativeServices/AlternativeService.sqlite"
        alt_db.parent.mkdir(parents=True, exist_ok=True)
        with sqlite3.connect(str(alt_db)) as db:
            db.execute("CREATE TABLE alt_services (partition TEXT, host TEXT, alternateHost TEXT, port INT, alternatePort INT, type INT, creation_time INT, expires_time INT)")
            db.execute("INSERT INTO alt_services VALUES ('claude.ai', 'api.anthropic.com', 'api.anthropic.com', 443, 443, 1, 1, 2)")
            db.execute("INSERT INTO alt_services VALUES ('keep.example', 'keep.example', 'keep.example', 443, 443, 1, 1, 2)")
        # HSTS.plist
        hsts = sc / "Caches/WebKit/HSTS/HSTS.plist"
        hsts.parent.mkdir(parents=True, exist_ok=True)
        hsts.write_bytes(plistlib.dumps({
            "com.apple.CFNetwork.defaultStorageSession": {
                "claude.ai": {"Expiry": 1},
                "withpersona.com": {"Expiry": 1},
                "keep.example": {"Expiry": 1},
            }
        }, fmt=plistlib.FMT_BINARY))

        uid = getattr(os, "getuid", lambda: 0)()
        self.options.update(
            include_browsers=True, authorized=["browser"], allow_quit=False,
            run_cmd_fn=lambda cmd, timeout: (0, f"1 {uid} /sbin/launchd", "") if cmd[0] == "/bin/ps" else (0, "", ""),
        )
        with patch.object(cleaner, "_mac_path_busy", return_value=False):
            prev = self.preview()
            self.assertEqual(prev["selected_count"], 5)
            out = self.execute(prev)
        self.assertEqual(out["status"], "DONE", out)
        self.assertFalse(bad_png.exists())
        self.assertTrue(keep_png.exists())
        self.assertNotIn(b"idv-complete", ts_db.read_bytes())
        self.assertFalse(bad_salt.exists())
        self.assertTrue(keep_salt.exists())
        self.assertFalse(bad_mk.parent.exists())
        with sqlite3.connect(str(alt_db)) as db:
            self.assertEqual(db.execute("SELECT host FROM alt_services").fetchall(), [("keep.example",)])
        self.assertNotIn(b"anthropic.com", alt_db.read_bytes())
        hs = plistlib.loads(hsts.read_bytes())["com.apple.CFNetwork.defaultStorageSession"]
        self.assertEqual(list(hs.keys()), ["keep.example"])

    def test_local_agent_mode_sessions_splits_uuid_and_preserves_skills_plugin(self):
        cdir = self.home / "Library/Application Support/Claude"
        uuid_dir = "12345678-1234-1234-1234-123456789abc"
        sess = self.touch(cdir / "local-agent-mode-sessions" / uuid_dir / "state.json")
        skill = self.touch(cdir / "local-agent-mode-sessions/skills-plugin" / uuid_dir / "SKILL.md")
        target_cache = self.touch(cdir / "Cache.noindex/Cache_Data/data_0")
        sym_cache = cdir / "Cache"
        try:
            sym_cache.symlink_to("Cache.noindex")
        except (OSError, NotImplementedError):
            sym_cache = None

        uid = getattr(os, "getuid", lambda: 0)()
        launchd_jobs = {"shipit": True}

        def runner(cmd, timeout):
            if cmd[0] == "/bin/ps":
                return 0, f"1 {uid} /sbin/launchd", ""
            if cmd[:2] == ["/bin/launchctl", "list"]:
                if launchd_jobs["shipit"]:
                    return 0, "PID\tStatus\tLabel\n-\t0\tcom.anthropic.claudefordesktop.ShipIt\n", ""
                return 0, "PID\tStatus\tLabel\n", ""
            if cmd[:2] == ["/bin/launchctl", "remove"] and cmd[2] == "com.anthropic.claudefordesktop.ShipIt":
                launchd_jobs["shipit"] = False
                return 0, "", ""
            return 0, "", ""

        self.options.update(authorized=["desktop", "startup"], run_cmd_fn=runner)
        prev = self.preview()
        dumped = str(prev)
        self.assertNotIn(uuid_dir, dumped)
        labels = [it["label"] for g in prev["groups"] for it in g["items"]]
        self.assertTrue(any("skills-plugin" in lbl for lbl in labels))
        self.assertTrue(any("ShipIt" in lbl for lbl in labels))
        if sym_cache is not None:
            self.assertTrue(any("Cache -> Cache.noindex" in lbl for lbl in labels))
        out = self.execute(prev)
        self.assertEqual(out["status"], "DONE", out)
        self.assertFalse(sess.exists())
        self.assertFalse(skill.exists())
        self.assertFalse(target_cache.parent.parent.exists())
        self.assertFalse(launchd_jobs["shipit"])
        if sym_cache is not None:
            self.assertFalse(sym_cache.is_symlink())
        # Non-UUID content inside skills-plugin must still remain protected.
        user_drop = self.touch(cdir / "local-agent-mode-sessions/skills-plugin/notes.md")
        self.assertTrue(user_drop.exists())
        prev2 = self.preview()
        self.assertEqual(prev2["selected_count"], 0)
        self.assertGreater(prev2["retained_count"], 0)
        self.assertTrue(user_drop.exists())

    def test_itp_release_after_quit_rechecks_the_database_and_browser(self):
        path, apps, _ = self.itp_fixture(safari=True, quit_allowed=True)
        before = path.read_bytes()
        observations = iter([True, False])

        def releasing(_path):
            busy = next(observations)
            if not busy:
                apps.append("Safari")
            return busy

        with patch.object(cleaner, "_mac_path_busy", side_effect=releasing):
            result = self.execute(self.preview())
        self.assertEqual(result["status"], "SKIPPED")
        self.assertIn("Safari", result["failed_items"][0]["reason"])
        self.assertEqual(path.read_bytes(), before)

    def test_itp_busy_sqlite_and_changed_selection_are_preserved(self):
        path, _, _ = self.itp_fixture()
        with patch.object(cleaner, "_mac_path_busy", return_value=False):
            db = sqlite3.connect(str(path))
            try:
                db.execute("BEGIN IMMEDIATE")
                result = self.execute(self.preview())
                self.assertEqual(result["status"], "SKIPPED")
                self.assertIn("占用", result["failed_items"][0]["reason"])
            finally:
                db.close()
            item = dict(_real_path=path, _browser_procs=("Safari",), _sqlite_op="safari_itp", record_count=1)
            before = path.read_bytes()
            self.assertEqual(cleaner._execute_browser_sqlite_clean(item, [self.home]), (False, "itp_changed"))
            self.assertEqual(path.read_bytes(), before)

    def test_itp_sidecar_occupancy_and_invalid_links_do_not_allow_writes(self):
        path, _, _ = self.itp_fixture()
        for suffix in ("", "-wal", "-shm", "-journal"):
            side = Path(str(path) + suffix)
            if suffix:
                self.touch(side)
            with self.subTest(suffix=suffix), patch.object(cleaner, "_mac_path_busy", side_effect=lambda p: p == side):
                self.assertEqual(cleaner._itp_availability(path)[0], "busy")
            if suffix:
                side.unlink()
        try:
            Path(str(path) + "-shm").symlink_to(path)
        except (OSError, NotImplementedError):
            self.skipTest("symlinks unavailable")
        with patch.object(cleaner, "_mac_path_busy", return_value=False):
            self.assertEqual(cleaner._itp_availability(path)[0], "unknown")

    @unittest.skipUnless(sys.platform == "darwin", "macOS file reference check")
    def test_itp_native_reference_check_on_disposable_database(self):
        path, _, _ = self.itp_fixture()
        with path.open("rb"):
            self.assertIs(cleaner._mac_path_busy(path), True)
            self.assertEqual(self.execute(self.preview())["status"], "SKIPPED")
        self.assertIs(cleaner._mac_path_busy(path), False)
        self.assertIsNone(cleaner._mac_path_busy(path.parent / "missing.db"))
        self.assertEqual(self.execute(self.preview())["status"], "DONE")

    def test_safari_denied_format_error_and_empty(self):
        self.options.update(include_browsers=True)
        self.assertTrue(self.preview()["clean"])
        with patch.object(cleaner, "_discover_mac_safari_and_webkit_items", return_value=([], True)):
            prev = self.preview()
            self.assertTrue(prev["browser_tcc_denied"])
            self.assertFalse(prev["clean"])
            self.assertIsNone(prev["confirm_token"])
        self.touch(self.home / "Library/Cookies/Cookies.binarycookies")
        self.assertGreater(self.preview()["unverified_count"], 0)
        self.assertFalse(self.preview()["clean"])

    def test_verification_detects_reappearance_and_denied_reads(self):
        self.touch(self.cache)
        with patch.object(cleaner.time, "sleep", side_effect=lambda _: self.touch(self.cache)):
            result = self.execute(self.preview())
        self.assertEqual(result["status"], "FAILED")
        self.assertEqual(result["units"]["files"], 0)
        original = cleaner._path_exists_lstat

        def denied_after_write(path):
            if path == self.files and not self.cache.exists():
                cleaner._gap()
                return False
            return original(path)

        with patch.object(cleaner, "_path_exists_lstat", side_effect=denied_after_write):
            result = self.execute(self.preview())
        self.assertEqual(result["status"], "UNVERIFIED")
        self.assertEqual(result["counts"]["unverified"], 1)

    def test_sqlite_batches_and_rollback(self):
        path = self.home / "temporary.db"
        connection = sqlite3.connect(str(path))
        self.addCleanup(connection.close)
        connection.execute("CREATE TABLE sample(id INTEGER PRIMARY KEY)")
        connection.executemany("INSERT INTO sample VALUES (?)", ((i,) for i in range(1002)))
        connection.commit()
        ids = list(range(1001))
        sql = "DELETE FROM sample WHERE id IN ({ids})"
        connection.execute("CREATE TRIGGER stop BEFORE DELETE ON sample WHEN old.id = 501 "
                           "BEGIN SELECT RAISE(ABORT, 'test'); END")
        with self.assertRaises(sqlite3.IntegrityError):
            with connection:
                cleaner._delete_batches(connection.cursor(), sql, ids)
        self.assertEqual(connection.execute("SELECT count(*) FROM sample").fetchone(), (1002,))
        connection.execute("DROP TRIGGER stop")
        if hasattr(connection, "setlimit"):
            connection.setlimit(sqlite3.SQLITE_LIMIT_VARIABLE_NUMBER, 12)
        with connection:
            cleaner._delete_batches(connection.cursor(), sql, ids)
        self.assertEqual(connection.execute("SELECT id FROM sample").fetchall(), [(1001,)])

    def test_interrupted_database_operation_preserves_entire_store(self):
        path = self.home / "temporary.db"
        with sqlite3.connect(str(path)) as db:
            db.execute("CREATE TABLE urls(id INTEGER PRIMARY KEY, url TEXT)")
            db.executemany("INSERT INTO urls VALUES (?,?)", ((i, "test.invalid") for i in range(1001)))
            db.execute("INSERT INTO urls VALUES (1001, 'keep.invalid')")
            db.execute("CREATE TRIGGER stop BEFORE DELETE ON urls WHEN old.id = 501 "
                       "BEGIN SELECT RAISE(ABORT, 'test'); END")
        db.close()
        item = {"_real_path": path, "_sqlite_op": "chromium_history"}
        with patch.object(cleaner, "_host_is_risk", side_effect=lambda value: value == "test.invalid"):
            ok, code = cleaner._execute_browser_sqlite_clean(item, [self.home])
        self.assertFalse(ok)
        self.assertEqual(code, "sqlite_error")
        db = sqlite3.connect(str(path))
        self.addCleanup(db.close)
        self.assertEqual(db.execute("SELECT count(*) FROM urls").fetchone(), (1002,))

    def test_incomplete_enumeration_cannot_authorize_a_directory(self):
        root = self.home / "Library/Application Support/Claude/Cache"
        paths = [self.touch(root / f"data_{n}") for n in range(4)]
        with patch.object(cleaner, "_LIMIT", 2):
            prev = self.preview()
        self.assertGreater(prev["unverified_count"], 0)
        self.assertIsNone(prev["confirm_token"])
        self.assertFalse(prev["clean"])
        self.assertTrue(all(p.exists() for p in paths))

    def test_mixed_cache_and_new_files_are_never_swept(self):
        note = self.touch(self.files / "Cache/personal.txt")
        prev = self.preview()
        self.assertIsNone(prev["confirm_token"])
        self.assertGreater(prev["unverified_count"], 0)
        self.assertEqual(note.read_bytes(), b"fixture")
        other = self.home / "Library/Application Support/Claude"
        self.touch(other / "Code Cache/data_0")
        replacement = other / "personal.txt"
        with patch.object(cleaner.time, "sleep", side_effect=lambda _: self.touch(replacement)):
            result = self.execute(self.preview())
        self.assertFalse(result["clean"])
        self.assertTrue(any("新项目" in n for n in result["manual_notes"]))
        self.assertTrue(replacement.exists())

    def test_windows_unreadable_process_state_cannot_trigger_exit(self):
        self.options.update(platform_name="win32", allow_quit=True, include_cli=True, authorized=["config"])
        path = self.touch(self.home / ".claude.json")
        calls = []
        def runner(cmd, timeout):
            calls.append(cmd[0])
            return 1, "", ""
        self.options["run_cmd_fn"] = runner
        with patch.dict(os.environ, {"APPDATA": str(self.home / "roaming"),
                                     "LOCALAPPDATA": str(self.home / "local")}):
            prev = self.preview()
            self.assertEqual(prev["process_state"], "unknown")
            self.assertIsNone(prev["running_process_count"])
            res = self.execute(prev)
        self.assertEqual(res["counts"]["skipped"], 1)
        self.assertEqual(set(calls), {"tasklist"})
        self.assertTrue(path.exists())

    def test_abort_at_next_item_boundary(self):
        first = self.touch(self.files / "Cache.db")
        second = self.touch(self.files / "GPUCache")
        prev = self.preview()
        apply = cleaner._apply
        def once(*args):
            result = apply(*args)
            cleaner.cleanup_status(prev["confirm_token"], cancel=True)
            return result
        with patch.object(cleaner, "_apply", side_effect=once):
            res = self.execute(prev)
        self.assertEqual(res["status"], "PARTIAL_SKIPPED")
        self.assertFalse(first.exists())
        self.assertTrue(second.exists())
        self.assertEqual(res["counts"]["verified_done"], 1)
        self.assertEqual(res["counts"]["skipped"], 1)

    def test_outcome_priority(self):
        rows = [
            ((0, 0, 0, 0, 0, 1), "UNVERIFIED"), ((0, 0, 3, 0, 0, 0), "SKIPPED"),
            ((0, 0, 0, 0, 5, 0), "RETAINED_ONLY"), ((0, 0, 0, 0, 0, 0), "EMPTY"),
            ((1, 1, 1, 1, 0, 0), "PARTIAL_FAILED"), ((2, 0, 0, 0, 3, 0), "DONE_RETAINED"),
            ((0, 0, 0, 1, 0, 0), "UNVERIFIED"), ((2, 0, 0, 0, 0, 1), "PARTIAL_UNVERIFIED"),
            ((0, 1, 1, 0, 0, 0), "FAILED"), ((2, 0, 0, 0, 0, 0), "DONE"),
            ((2, 0, 1, 0, 0, 0), "PARTIAL_SKIPPED"),
        ]
        for values, expected in rows:
            keys = ("verified_done", "failed", "skipped", "unverified", "retained", "unreadable_scopes")
            self.assertEqual(outcome(dict(zip(keys, values)))[0], expected)

    def test_unselected_safari_exit_keeps_cache_token_valid_and_shared_owner_rechecks(self):
        self.touch(self.cache)
        itp = self.home / "Library/Containers/com.apple.Safari/Data/Library/WebKit/WebsiteData/Default/ResourceLoadStatistics/observations.db"
        itp.parent.mkdir(parents=True)
        with sqlite3.connect(str(itp)) as db:
            db.execute("CREATE TABLE ObservedDomains (domainID INTEGER PRIMARY KEY, registrableDomain TEXT)")
            db.execute("INSERT INTO ObservedDomains VALUES (1, 'claude.ai')")
        retained_desktop = self.touch(self.home / "Library/Application Support/Claude/config.json")
        uid = getattr(os, "getuid", lambda: 0)()
        running_apps = ["Safari"]

        def runner(cmd, timeout):
            if cmd[0] == "/bin/ps":
                lines = ["1 0 /sbin/launchd"] + [f"{7000 + i} {uid} /Applications/{app}.app/Contents/MacOS/{app}"
                                                 for i, app in enumerate(running_apps)]
                return 0, "\n".join(lines), ""
            return 0, "", ""

        self.options.update(include_browsers=True, authorized=[], allow_quit=False, run_cmd_fn=runner)
        prev = self.preview()
        self.assertEqual(prev["running_process_names"], [])
        self.assertEqual(prev["retained_process_names"], ["Safari"])
        running_apps.remove("Safari")  # Unselected Safari exits after preview
        res = self.execute(prev)
        self.assertEqual(res["status"], "DONE_RETAINED", res)
        self.assertTrue(res["mutated"])
        self.assertFalse(self.cache.exists())
        self.assertTrue(retained_desktop.exists())

        # Shared process owner ('Claude') between selected cache and retained config must still reconfirm on PID change
        self.touch(self.cache)
        prev_shared = self.preview()
        running_apps.append("Claude")
        res_reconfirm = self.execute(prev_shared)
        self.assertEqual(res_reconfirm["status"], "RECONFIRM")
        self.assertFalse(res_reconfirm["mutated"])
        self.assertTrue(self.cache.exists())

    def test_cleanup_mutation_callback_fires_only_when_state_changes(self):
        self.touch(self.cache)
        mutations = []
        prev = self.preview()
        self.cache.write_bytes(b"modified")
        noop = cleaner.execute_cleanup(prev["confirm_token"], on_complete=lambda r: mutations.append(r["mutated"]),
                                       **self.options)
        self.assertEqual(noop["status"], "RECONFIRM")
        self.assertEqual(mutations, [False])

        mutations.clear()
        prev2 = self.preview()
        done = cleaner.execute_cleanup(prev2["confirm_token"], on_complete=lambda r: mutations.append(r["mutated"]),
                                       **self.options)
        self.assertEqual(done["status"], "DONE")
        self.assertEqual(mutations, [True])

    def test_cleaner_selects_network_cookies_and_device_binding_files_when_desktop_authorized(self):
        cdir = self.home / "Library/Application Support/Claude"
        targets = [
            self.touch(cdir / "Network/Cookies"),
            self.touch(cdir / "Network/Network Persistent State"),
            self.touch(cdir / "ant-device-registry.json"),
            self.touch(cdir / "ant-device-key-generation.json"),
            self.touch(cdir / "ant-device-key-read.json"),
            self.touch(cdir / "bridge-state.json"),
            self.touch(self.home / ".claude/state/unattended-serving-consent.json"),
        ]
        keep_mcp = self.touch(cdir / "claude_desktop_config.json")
        keep_state_note = self.touch(self.home / ".claude/state/other-state.json")

        self.options.update(include_cli=True, authorized=["desktop"])
        prev = self.preview()
        res = self.execute(prev)
        self.assertEqual(res["status"], "DONE_RETAINED", res)
        for t in targets:
            self.assertFalse(t.exists(), f"expected {t} to be cleaned")
        self.assertTrue(keep_mcp.exists())
        self.assertTrue(keep_state_note.exists())

    def test_non_gui_helper_processes_do_not_appear_as_quittable_apps(self):
        self.touch(self.cache)
        uid = getattr(os, "getuid", lambda: 0)()

        def runner(cmd, timeout):
            if cmd[0] == "/bin/ps":
                return 0, "\n".join([
                    "1 0 /sbin/launchd",
                    f"8101 {uid} /Applications/Claude.app/Contents/MacOS/chrome-native-host",
                    f"8102 {uid} /Library/Caches/com.anthropic.claudefordesktop.ShipIt",
                ]), ""
            return 0, "", ""

        self.options.update(run_cmd_fn=runner)
        prev = self.preview()
        self.assertEqual(prev["process_state"], "running")
        self.assertEqual(prev["running_process_names"], [])
        self.assertEqual(prev["background_process_names"],
                         ["Claude Native Host", "com.anthropic.claudefordesktop.ShipIt"])

    def test_cache_labels_name_allowlisted_dirs_and_truncated_sibling_does_not_unverify(self):
        cdir = self.home / "Library/Application Support/Claude"
        self.touch(cdir / ("Code Cache/electron-preload/" + ("a" * 64) + "-" + ("b" * 64) + ".cache"))
        self.touch(cdir / "GraphiteDawnCache/data_0")
        prev = self.preview()
        labels = [it["label"] for g in prev["groups"] for it in g["items"] if it["disposition"] == "selected"]
        self.assertIn("桌面应用可再生成缓存 (Code Cache)", labels)
        self.assertIn("桌面应用可再生成缓存 (GraphiteDawnCache)", labels)
        # Even if an unrelated sibling triggers 'truncated' during post-verify, directly absent paths verify as done.
        real_inventory = cleaner._inventory
        calls = {"n": 0}

        def inventory_with_truncated(scope, runner):
            calls["n"] += 1
            res = real_inventory(scope, runner)
            if calls["n"] >= 3:
                res[4].add("truncated")
            return res

        with patch.object(cleaner, "_inventory", side_effect=inventory_with_truncated):
            out = self.execute(prev)
        self.assertEqual(out["counts"]["verified_done"], 2)
        self.assertEqual(out["counts"]["unverified"], 0)

    def test_v19_account_uuid_state_persona_domain_system_state_and_cli_backups(self):
        cdir = self.home / "Library/Application Support/Claude"
        targets = [
            self.touch(cdir / "cowork-enabled-cli-ops.json"),
            self.touch(cdir / "cowork-memory-resets.json"),
            self.touch(cdir / "plan-usage-history.json"),
            self.touch(cdir / "vm-support-probe.json"),
            self.touch(cdir / "claude-code-sessions/uuid-1/state.json"),
            self.touch(cdir / "plugin-list/uuid-1/list.json"),
            self.touch(cdir / "scheduled-task-grants/uuid-1/grant.json"),
            self.touch(cdir / "spaces-present/uuid-1/s.json"),
            self.touch(cdir / "mark-lastQuitCleanup"),
            self.touch(self.home / "Library/Caches/com.anthropic.claudefordesktop.ShipIt/ShipIt_stderr.log"),
            self.touch(self.home / "Library/HTTPStorages/com.anthropic.claudefordesktop/httpstorages.sqlite"),
            self.touch(self.home / "Library/Saved Application State/com.anthropic.claudefordesktop.savedState/data.data"),
            self.touch(self.home / "Library/Application Support/com.apple.sharedfilelist/com.apple.LSSharedFileList.ApplicationRecentDocuments/com.anthropic.claudefordesktop.sfl3"),
            self.touch(self.home / ".claude/backups/.claude.json.backup.12345"),
        ]
        # Persona IDV domain must be recognized as risk host for browser cleanup
        self.assertTrue(cleaner._host_is_risk("inquiry.withpersona.com"))
        self.assertTrue(cleaner._host_is_risk(".withpersona.com"))
        self.assertFalse(cleaner._host_is_risk("notwithpersona.com"))

        self.options.update(include_cli=True, authorized=["desktop", "backups", "config"])
        res = self.execute(self.preview())
        self.assertEqual(res["status"], "DONE", res)
        for t in targets:
            self.assertFalse(t.exists(), f"expected {t} to be cleaned")


