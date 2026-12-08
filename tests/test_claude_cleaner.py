"""Regression tests for claude_cleaner (preview, allowlist, symlink safety, Keychain/defaults, Windows, HTTP CSRF)."""
import http.client
import json
import os
from pathlib import Path
import sqlite3
import struct
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import claude_cleaner
import mac_platform
import server


def _make_cookie_record(domain: str, name: str, path: str, value: str) -> bytes:
    dom_b = domain.encode("utf-8") + b"\x00"
    name_b = name.encode("utf-8") + b"\x00"
    path_b = path.encode("utf-8") + b"\x00"
    val_b = value.encode("utf-8") + b"\x00"
    hdr_len = 56
    url_off = hdr_len
    name_off = url_off + len(dom_b)
    path_off = name_off + len(name_b)
    val_off = path_off + len(path_b)
    total_sz = val_off + len(val_b)
    hdr = struct.pack(
        "<IIIIIIII8sdd",
        total_sz, 0, 5, 0, url_off, name_off, path_off, val_off,
        b"\x00" * 8, 790000000.0, 780000000.0,
    )
    assert len(hdr) == hdr_len
    return hdr + dom_b + name_b + path_b + val_b


def _make_binarycookies(pages_cookies):
    pages = []
    for cookie_tuples in pages_cookies:
        recs = [_make_cookie_record(*ct) for ct in cookie_tuples]
        p_hdr_len = 12 + 4 * len(recs)
        offs = []
        cur = p_hdr_len
        for r in recs:
            offs.append(cur)
            cur += len(r)
        page = (
            b"\x00\x00\x01\x00"
            + struct.pack("<I", len(recs))
            + struct.pack(f"<{len(recs)}I", *offs)
            + b"\x00\x00\x00\x00"
            + b"".join(recs)
        )
        pages.append(page)
    cksum = sum(p[i] for p in pages for i in range(0, len(p), 4)) & 0xFFFFFFFF
    footer_plist = b"bplist00\xd0\x08\x00\x00\x00\x00\x00\x00\x01\x01\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x09"
    return (
        b"cook"
        + struct.pack(">I", len(pages))
        + struct.pack(f">{len(pages)}I", *(len(p) for p in pages))
        + b"".join(pages)
        + struct.pack(">I", cksum)
        + b"\x07\x17\x20\x05"
        + struct.pack(">I", len(footer_plist))
        + footer_plist
    )


class ClaudeCleanerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="rg-cleaner-test-")
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.home = self.base / "SECRET_USERNAME"
        self.tmpdir = self.base / "user_tmp"
        self.home.mkdir()
        self.tmpdir.mkdir()

    def _touch(self, path: Path, content: str = "x") -> Path:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        return path

    def test_macos_preview_and_complete_cleanup_zero_residue(self):
        # Populate comprehensive macOS Claude Desktop + ShipIt + ByHost + Logs + CLI + Bridge fixtures
        claude_files = [
            self.home / "Library/Application Support/Claude/ant-did",
            self.home / "Library/Application Support/Claude/Cookies",
            self.home / "Library/Application Support/Claude/fcache",
            self.home / "Library/Application Support/Claude/config.json",
            self.home / "Library/Application Support/Claude/IndexedDB/https_claude.ai_0.indexeddb.leveldb/000001.ldb",
            self.home / "Library/Application Support/Claude/Local Storage/leveldb/000001.ldb",
            self.home / "Library/Application Support/Claude/sentry/scope_v3.json",
            self.home / "Library/Application Support/Claude-3p/ant-did",
            self.home / "Library/Logs/Claude/main.log",
            self.home / "Library/Logs/DiagnosticReports/Claude-2026-12-07.ips",
            self.home / "Library/Application Support/CrashReporter/Claude_1234.plist",
            self.home / "Library/Caches/com.anthropic.claudefordesktop/Cache.db",
            self.home / "Library/Caches/com.anthropic.claudefordesktop.ShipIt/ShipItState.plist",
            self.home / "Library/HTTPStorages/com.anthropic.claudefordesktop/httpstorages.sqlite",
            self.home / "Library/Saved Application State/com.anthropic.claudefordesktop.savedState/data.data",
            self.home / "Library/Application Support/com.apple.sharedfilelist/com.apple.LSSharedFileList.ApplicationRecentDocuments/com.anthropic.claudefordesktop.sfl3",
            self.home / "Library/Preferences/com.anthropic.claudefordesktop.plist",
            self.home / "Library/Preferences/ByHost/com.anthropic.claudefordesktop.ShipIt.SECRET-HW-UUID.plist",
            self.home / "Library/LaunchAgents/com.anthropic.claudefordesktop.helper.plist",
            self.tmpdir / "com.anthropic.claudefordesktop.ShipIt.tmp1",
            self.home / ".claude/settings.json",
            self.home / ".claude.json",
            self.home / ".claude.json.backup.12345",
            self.home / ".anthropic/state.json",
            self.home / ".config/claude/config.json",
            self.home / "Library/Application Support/Google/Chrome/NativeMessagingHosts/com.anthropic.claude_browser_extension.json",
        ]
        for fp in claude_files:
            self._touch(fp, "data")

        # Bystanders that MUST NEVER be touched
        bystanders = [
            self._touch(self.home / "Documents/my-claude-notes.md", "keep"),
            self._touch(self.home / "Library/Application Support/Google/Chrome/Default/Cookies", "keep-chrome"),
            self._touch(self.home / "Library/Application Support/Google/Chrome/NativeMessagingHosts/com.other.ext.json", "keep-nmh"),
            self._touch(self.home / "Library/Preferences/com.apple.finder.plist", "keep-finder"),
            self._touch(self.tmpdir / "claude-re/research.md", "keep-research"),
        ]

        my_uid = os.getuid()
        state = {
            "alive_claude_pid": 999991,
            "domains": {"com.apple.finder", "com.anthropic.claudefordesktop"},
            "keychain": {"Claude Safe Storage", "Claude Code-credentials", "Apple ID"},
            "deleted_kc": [],
            "defaults_cmds": [],
            "killed": [],
        }

        def fake_cmd(cmd, timeout=6):
            argv = list(cmd)
            if argv[0] == "/bin/ps":
                lines = [f"888888 {my_uid} /Applications/Safari.app/Contents/MacOS/Safari"]
                if state["alive_claude_pid"]:
                    lines.append(f"{state['alive_claude_pid']} {my_uid} /Applications/Claude.app/Contents/MacOS/Claude")
                return 0, "\n".join(lines), ""
            if argv[:2] == ["/usr/bin/defaults", "domains"]:
                return 0, ", ".join(sorted(state["domains"])), ""
            if argv[0] == "/usr/bin/defaults" and "delete" in argv:
                state["defaults_cmds"].append(argv)
                dom = argv[-1]
                if dom in state["domains"]:
                    state["domains"].discard(dom)
                    return 0, "", ""
                return 1, "", "not found"
            if argv[:2] == ["/usr/bin/security", "dump-keychain"]:
                blocks = []
                for svce in sorted(state["keychain"]):
                    blocks.append(f'keychain: "/Users/x/login.keychain-db"\nclass: "genp"\nattributes:\n    "svce"<blob>="{svce}"\n')
                return 0, "".join(blocks), ""
            if argv[:3] == ["/usr/bin/security", "delete-generic-password", "-s"]:
                svce = argv[3]
                if svce in state["keychain"]:
                    state["keychain"].discard(svce)
                    state["deleted_kc"].append(svce)
                    return 0, "", ""
                return 44, "", "not found"
            if argv[0] == "/bin/launchctl":
                return 0, "", ""
            return 0, "", ""

        def fake_kill(pid, sig):
            state["killed"].append((pid, sig))
            if pid == state["alive_claude_pid"]:
                state["alive_claude_pid"] = None

        preview = claude_cleaner.preview_cleanup(
            include_cli=True, include_keychain=True,
            home=self.home, tmpdir=self.tmpdir, platform_name="darwin", run_cmd_fn=fake_cmd,
        )
        self.assertFalse(preview["clean"])
        self.assertEqual(preview["running_process_count"], 1)
        self.assertGreaterEqual(preview["total_items"], 15)
        dumped_preview = json.dumps(preview, ensure_ascii=False)
        for secret in ("SECRET_USERNAME", "SECRET-HW-UUID", "Apple ID"):
            self.assertNotIn(secret, dumped_preview)

        # Invalid confirmation token must raise and delete nothing
        with self.assertRaises(ValueError):
            claude_cleaner.execute_cleanup(
                confirm="BAD_TOKEN",
                home=self.home, tmpdir=self.tmpdir, platform_name="darwin",
                run_cmd_fn=fake_cmd, kill_fn=fake_kill,
            )
        self.assertTrue((self.home / "Library/Application Support/Claude/ant-did").exists())

        # Valid confirmation token cleans everything cleanly
        res = claude_cleaner.execute_cleanup(
            confirm=claude_cleaner.CONFIRM_TOKEN,
            include_cli=True, include_keychain=True,
            home=self.home, tmpdir=self.tmpdir, platform_name="darwin",
            run_cmd_fn=fake_cmd, kill_fn=fake_kill,
        )
        self.assertTrue(res["ok"])
        self.assertTrue(res["clean"])
        self.assertEqual(res["stopped_processes"], 1)
        self.assertEqual(res["post_verify"]["total_items"], 0)
        self.assertEqual(sorted(state["deleted_kc"]), ["Claude Code-credentials", "Claude Safe Storage"])
        self.assertIn("Apple ID", state["keychain"])
        self.assertIn("com.apple.finder", state["domains"])
        self.assertNotIn("com.anthropic.claudefordesktop", state["domains"])
        self.assertTrue(any("-currentHost" in c for c in state["defaults_cmds"]))

        for fp in claude_files:
            self.assertFalse(fp.exists(), f"should have been removed: {fp}")
        for keep in bystanders:
            self.assertTrue(keep.exists(), f"bystander must never be removed: {keep}")

    def test_symlink_escape_does_not_delete_outside_target(self):
        outside = self.base / "outside_precious"
        precious = self._touch(outside / "precious.txt", "do-not-delete")
        app_sup = self.home / "Library/Application Support"
        app_sup.mkdir(parents=True)
        link = app_sup / "Claude"
        link.symlink_to(outside)

        res = claude_cleaner.execute_cleanup(
            confirm=claude_cleaner.CONFIRM_TOKEN,
            include_cli=False, include_keychain=False,
            home=self.home, tmpdir=self.tmpdir, platform_name="darwin",
            run_cmd_fn=lambda *a, **k: (0, "", ""), kill_fn=lambda *a: None,
        )
        self.assertTrue(res["ok"])
        self.assertFalse(link.is_symlink())
        self.assertTrue(precious.exists())
        self.assertEqual(precious.read_text(encoding="utf-8"), "do-not-delete")

    def test_include_cli_and_keychain_toggles(self):
        self._touch(self.home / "Library/Application Support/Claude/ant-did", "did")
        cli_cfg = self._touch(self.home / ".claude.json", "{}")
        kc_deleted = []

        def fake_cmd(cmd, timeout=6):
            argv = list(cmd)
            if argv[:2] == ["/usr/bin/security", "dump-keychain"]:
                return 0, 'keychain: "k"\nclass: "genp"\n"svce"<blob>="Claude Safe Storage"\n', ""
            if argv[:3] == ["/usr/bin/security", "delete-generic-password", "-s"]:
                kc_deleted.append(argv[3])
                return 0, "", ""
            return 0, "", ""

        res = claude_cleaner.execute_cleanup(
            confirm=claude_cleaner.CONFIRM_TOKEN,
            include_cli=False, include_keychain=False,
            home=self.home, tmpdir=self.tmpdir, platform_name="darwin",
            run_cmd_fn=fake_cmd, kill_fn=lambda *a: None,
        )
        self.assertTrue(res["ok"])
        self.assertFalse((self.home / "Library/Application Support/Claude").exists())
        self.assertTrue(cli_cfg.exists())
        self.assertEqual(kc_deleted, [])

    def test_windows_cleanup_preview_and_execute(self):
        appdata = self.base / "WinAppData"
        localappdata = self.base / "WinLocalAppData"
        f1 = self._touch(appdata / "Claude/ant-did", "did")
        f2 = self._touch(localappdata / "Packages/Claude_abc/LocalCache/Roaming/Claude/fcache", "fc")
        f3 = self._touch(localappdata / "claude-desktop-updater/state.json", "{}")
        f4 = self._touch(self.home / ".claude.json", "{}")
        keep = self._touch(appdata / "OtherApp/keep.txt", "safe")

        env = {"APPDATA": str(appdata), "LOCALAPPDATA": str(localappdata)}
        with patch.dict(os.environ, env, clear=False):
            prev = claude_cleaner.preview_cleanup(
                include_cli=True, home=self.home, tmpdir=self.tmpdir, platform_name="win32",
                run_cmd_fn=lambda *a, **k: (1, "", ""),
            )
            self.assertFalse(prev["clean"])
            self.assertEqual(prev["total_items"], 4)

            res = claude_cleaner.execute_cleanup(
                confirm=claude_cleaner.CONFIRM_TOKEN,
                include_cli=True, home=self.home, tmpdir=self.tmpdir, platform_name="win32",
                run_cmd_fn=lambda *a, **k: (1, "", ""),
            )
            self.assertTrue(res["ok"])
            self.assertTrue(res["clean"])
            for gone in (f1, f2, f3, f4):
                self.assertFalse(gone.exists())
            self.assertTrue(keep.exists())

    def test_http_api_csrf_and_confirm_guard(self):
        httpd, port = server.create_http_server("127.0.0.1", 0)
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(lambda: (httpd.shutdown(), httpd.server_close(), thread.join(2)))

        def req(method, path, headers=None, body=None):
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
            conn.request(method, path, body=body, headers=headers or {})
            resp = conn.getresponse()
            st, raw = resp.status, resp.read()
            conn.close()
            return st, raw

        with patch.object(claude_cleaner, "preview_cleanup", return_value={"supported": True, "total_items": 0, "clean": True}):
            st, raw = req("GET", "/api/cleanup/preview")
            self.assertEqual(st, 200)
            self.assertTrue(json.loads(raw)["supported"])

        with patch.object(claude_cleaner, "execute_cleanup", return_value={"ok": True, "clean": True}) as mock_exec:
            # Missing CSRF header => 403
            self.assertEqual(req("POST", "/api/cleanup/execute", body=b'{"confirm":"RESET_CLAUDE_ENV"}')[0], 403)
            # Cross-origin => 403
            self.assertEqual(
                req("POST", "/api/cleanup/execute",
                    headers={"X-Region-Guard": "1", "Origin": "https://evil.com"},
                    body=b'{"confirm":"RESET_CLAUDE_ENV"}')[0],
                403,
            )
            mock_exec.assert_not_called()

            # Valid CSRF + valid confirm => 200
            valid_hdrs = {
                "X-Region-Guard": "1",
                "Origin": f"http://127.0.0.1:{port}",
                "Sec-Fetch-Site": "same-origin",
                "Content-Type": "application/json",
            }
            st, raw = req("POST", "/api/cleanup/execute", headers=valid_hdrs, body=b'{"confirm":"RESET_CLAUDE_ENV"}')
            self.assertEqual(st, 200)
            mock_exec.assert_called_once()

        # Real confirm validation (unmocked): wrong confirm => 400
        valid_hdrs = {"X-Region-Guard": "1", "Content-Type": "application/json"}
        st, _ = req("POST", "/api/cleanup/execute", headers=valid_hdrs, body=b'{"confirm":"WRONG"}')
        self.assertEqual(st, 400)

    def test_safari_surgical_cleanup_preserves_other_sites_and_clears_audit(self):
        wk_base = self.home / "Library/Containers/com.apple.Safari/Data/Library/WebKit/WebsiteData"
        # Unified storage buckets: one risk (claude.ai), one bystander (github.com)
        claude_bucket = wk_base / "Default/aaaa1111/aaaa1111"
        github_bucket = wk_base / "Default/bbbb2222/bbbb2222"
        self._touch(claude_bucket / "origin", "\x00https\x00claude.ai\x00")
        self._touch(claude_bucket / "LocalStorage/sqlite3.db", "claude-ls")
        self._touch(github_bucket / "origin", "\x00https\x00github.com\x00")
        self._touch(github_bucket / "LocalStorage/sqlite3.db", "github-ls")

        # Safari ITP observations.db
        itp_db = wk_base / "ResourceLoadStatistics/observations.db"
        itp_db.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(itp_db))
        conn.execute("CREATE TABLE ObservedDomains (domainID INTEGER PRIMARY KEY, registrableDomain TEXT)")
        conn.execute("CREATE TABLE TopLevelDomains (topLevelDomainID INTEGER)")
        conn.executemany(
            "INSERT INTO ObservedDomains VALUES (?, ?)",
            [(1, "claude.ai"), (2, "stripe.com"), (3, "github.com")],
        )
        conn.executemany("INSERT INTO TopLevelDomains VALUES (?)", [(1,), (2,), (3,)])
        conn.commit()
        conn.close()

        # Safari Cookies.binarycookies (2 pages: claude+github on page 1, stripe on page 2)
        bc_path = self.home / "Library/Containers/com.apple.Safari/Data/Library/Cookies/Cookies.binarycookies"
        bc_path.parent.mkdir(parents=True, exist_ok=True)
        bc_path.write_bytes(_make_binarycookies([
            [
                (".claude.ai", "sessionKey", "/", "SECRET-CLAUDE-COOKIE"),
                (".github.com", "user_session", "/", "KEEP-GITHUB-COOKIE"),
            ],
            [
                (".stripe.com", "__stripe_mid", "/", "SECRET-STRIPE-MID"),
            ],
        ]))

        # Safari History.db
        hist_db = self.home / "Library/Safari/History.db"
        hist_db.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(hist_db))
        conn.execute("CREATE TABLE history_items (id INTEGER PRIMARY KEY, url TEXT)")
        conn.execute("CREATE TABLE history_visits (id INTEGER PRIMARY KEY, history_item INTEGER, title TEXT)")
        conn.executemany(
            "INSERT INTO history_items VALUES (?, ?)",
            [(10, "https://claude.ai/chat/SECRET-CHAT-ID"), (20, "https://github.com/torvalds")],
        )
        conn.executemany(
            "INSERT INTO history_visits VALUES (?, ?, ?)",
            [(100, 10, "Claude Secret"), (200, 20, "GitHub")],
        )
        conn.commit()
        conn.close()

        # Pre-check: mac_platform.scan_safari sees the residue before cleaning
        pre_safari = mac_platform.scan_safari(self.home)
        self.assertEqual(pre_safari["observed"], "站点域=1; ITP=2; 历史域=1")

        my_uid = os.getuid()
        alive_pids = {
            777001: f"777001 {my_uid} /Applications/Safari.app/Contents/MacOS/Safari",
            777002: f"777002 {my_uid} /System/Library/Frameworks/CFNetwork.framework/Support/cookied",
        }
        killed = []

        def fake_cmd(cmd, timeout=6):
            argv = list(cmd)
            if argv[0] == "/bin/ps":
                return 0, "\n".join(alive_pids.values()), ""
            return 0, "", ""

        def fake_kill(pid, sig):
            killed.append((pid, sig))
            alive_pids.pop(pid, None)

        prev = claude_cleaner.preview_cleanup(
            include_cli=True, include_keychain=False, include_browsers=True,
            home=self.home, tmpdir=self.tmpdir, platform_name="darwin", run_cmd_fn=fake_cmd,
        )
        self.assertFalse(prev["clean"])
        self.assertEqual(prev["total_items"], 4)
        self.assertIn("Safari", prev["running_process_names"])
        dumped = json.dumps(prev, ensure_ascii=False)
        for secret in ("SECRET-CLAUDE-COOKIE", "KEEP-GITHUB-COOKIE", "SECRET-CHAT-ID", "torvalds", "SECRET_USERNAME"):
            self.assertNotIn(secret, dumped)

        res = claude_cleaner.execute_cleanup(
            confirm=claude_cleaner.CONFIRM_TOKEN,
            include_cli=True, include_keychain=False, include_browsers=True,
            home=self.home, tmpdir=self.tmpdir, platform_name="darwin",
            run_cmd_fn=fake_cmd, kill_fn=fake_kill,
        )
        self.assertTrue(res["ok"])
        self.assertTrue(res["clean"])
        self.assertEqual(res["post_verify"]["total_items"], 0)
        self.assertEqual({pid for pid, _ in killed}, {777001, 777002})

        # Verify claude.ai bucket & empty parent hash dir removed, while github.com bucket survives
        self.assertFalse(claude_bucket.exists())
        self.assertFalse(claude_bucket.parent.exists())
        self.assertTrue((github_bucket / "LocalStorage/sqlite3.db").exists())

        # Verify ITP observations.db kept ONLY github.com
        conn = sqlite3.connect(str(itp_db))
        self.assertEqual(conn.execute("SELECT registrableDomain FROM ObservedDomains").fetchall(), [("github.com",)])
        self.assertEqual(conn.execute("SELECT topLevelDomainID FROM TopLevelDomains").fetchall(), [(3,)])
        conn.close()

        # Verify Cookies.binarycookies has valid checksum, 0 risk cookies, and kept github.com cookie intact
        cleaned_bc = bc_path.read_bytes()
        rm_after, verified_bc = claude_cleaner._filter_binarycookies_bytes(cleaned_bc)
        self.assertEqual(rm_after, 0)
        self.assertIsNotNone(verified_bc)
        self.assertIn(b"KEEP-GITHUB-COOKIE", cleaned_bc)
        self.assertNotIn(b"SECRET-CLAUDE-COOKIE", cleaned_bc)
        self.assertNotIn(b"SECRET-STRIPE-MID", cleaned_bc)

        # Verify History.db kept ONLY github.com
        conn = sqlite3.connect(str(hist_db))
        self.assertEqual(conn.execute("SELECT url FROM history_items").fetchall(), [("https://github.com/torvalds",)])
        self.assertEqual(conn.execute("SELECT history_item FROM history_visits").fetchall(), [(20,)])
        conn.close()

        # Verify mac_platform.scan_safari now reports 0 across all dimensions
        post_safari = mac_platform.scan_safari(self.home)
        self.assertEqual(post_safari["observed"], "站点域=0; ITP=0; 历史域=0")

    def test_chromium_and_firefox_surgical_cleanup_and_browser_toggle(self):
        # Chrome Default profile
        chrome_prof = self.home / "Library/Application Support/Google/Chrome/Default"
        chrome_prof.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(chrome_prof / "Cookies"))
        conn.execute("CREATE TABLE cookies (host_key TEXT, name TEXT)")
        conn.executemany("INSERT INTO cookies VALUES (?, ?)", [(".claude.ai", "sessionKey"), (".google.com", "SID")])
        conn.commit()
        conn.close()

        conn = sqlite3.connect(str(chrome_prof / "History"))
        conn.execute("CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT)")
        conn.execute("CREATE TABLE visits (id INTEGER PRIMARY KEY, url INTEGER)")
        conn.executemany("INSERT INTO urls VALUES (?, ?)", [(1, "https://anthropic.com/pricing"), (2, "https://google.com")])
        conn.executemany("INSERT INTO visits VALUES (?, ?)", [(10, 1), (20, 2)])
        conn.commit()
        conn.close()

        c_idb_bad = self._touch(chrome_prof / "IndexedDB/https_claude.ai_0.indexeddb.leveldb/0001.ldb", "bad")
        c_idb_keep = self._touch(chrome_prof / "IndexedDB/https_google.com_0.indexeddb.leveldb/0001.ldb", "keep")

        # Firefox profile with secret salt in folder name
        ff_prof = self.home / "Library/Application Support/Firefox/Profiles/SECRET_FF_SALT.default-release"
        ff_prof.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(ff_prof / "cookies.sqlite"))
        conn.execute("CREATE TABLE moz_cookies (id INTEGER PRIMARY KEY, host TEXT)")
        conn.executemany("INSERT INTO moz_cookies VALUES (?, ?)", [(1, ".hcaptcha.com"), (2, ".google.com")])
        conn.commit()
        conn.close()

        ff_store_bad = self._touch(ff_prof / "storage/default/https+++claude.ai/ls/data.sqlite", "bad")
        ff_store_keep = self._touch(ff_prof / "storage/default/https+++google.com/ls/data.sqlite", "keep")

        # When include_browsers=False, 0 browser items are flagged or deleted
        prev_off = claude_cleaner.preview_cleanup(
            include_cli=False, include_keychain=False, include_browsers=False,
            home=self.home, tmpdir=self.tmpdir, platform_name="darwin",
            run_cmd_fn=lambda *a, **k: (0, "", ""),
        )
        self.assertTrue(prev_off["clean"])
        self.assertEqual(prev_off["total_items"], 0)

        # When include_browsers=True, all 5 risk items across Chrome & Firefox are found without leaking Firefox salt
        prev_on = claude_cleaner.preview_cleanup(
            include_cli=False, include_keychain=False, include_browsers=True,
            home=self.home, tmpdir=self.tmpdir, platform_name="darwin",
            run_cmd_fn=lambda *a, **k: (0, "", ""),
        )
        self.assertEqual(prev_on["total_items"], 5)
        self.assertNotIn("SECRET_FF_SALT", json.dumps(prev_on, ensure_ascii=False))

        res = claude_cleaner.execute_cleanup(
            confirm=claude_cleaner.CONFIRM_TOKEN,
            include_cli=False, include_keychain=False, include_browsers=True,
            home=self.home, tmpdir=self.tmpdir, platform_name="darwin",
            run_cmd_fn=lambda *a, **k: (0, "", ""), kill_fn=lambda *a: None,
        )
        self.assertTrue(res["ok"])
        self.assertTrue(res["clean"])
        self.assertFalse(c_idb_bad.parent.exists())
        self.assertTrue(c_idb_keep.exists())
        self.assertFalse(ff_store_bad.parents[1].exists())
        self.assertTrue(ff_store_keep.exists())

        conn = sqlite3.connect(str(chrome_prof / "Cookies"))
        self.assertEqual(conn.execute("SELECT host_key FROM cookies").fetchall(), [(".google.com",)])
        conn.close()
        conn = sqlite3.connect(str(chrome_prof / "History"))
        self.assertEqual(conn.execute("SELECT url FROM urls").fetchall(), [("https://google.com",)])
        conn.close()
        conn = sqlite3.connect(str(ff_prof / "cookies.sqlite"))
        self.assertEqual(conn.execute("SELECT host FROM moz_cookies").fetchall(), [(".google.com",)])
        conn.close()


if __name__ == "__main__":
    unittest.main()
