#!/usr/bin/env python3
"""Explicit, user-triggered Claude local environment cleaner (macOS & Windows).

Design invariants:
- Strictly opt-in: NEVER invoked automatically by scans, startup, or background monitors.
- Strict server-side allowlist: NEVER accepts arbitrary filesystem paths from callers.
- Symlink-safe & boundary-checked: links are excluded from the confirmed scope; every real
  deletion target must reside strictly inside the resolved user home or user temp dir.
- Zero secret/PII leakage: reports use redacted template paths and counts only; Keychain
  inspection reads service metadata only (never `-d`, never decrypts passwords/tokens).
- Preserves /Applications/Claude.app (application binary) and user browser profiles.
"""

from __future__ import annotations

import csv
from contextvars import ContextVar
import hashlib
import os
import plistlib
import stat
from pathlib import Path
import re
import shutil
import sqlite3
import struct
import subprocess
import sys
import tempfile
import time
import urllib.parse
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple

from audit_common import risk_root, risk_tags
from cleanup_policy import CATEGORIES, confirmations, options, outcome

# Discovery can be concurrent. Retain only scope codes, never exception text or paths.
_gaps = ContextVar("cleanup_gaps", default=None)


def _gap(code="file_access"):
    current = _gaps.get()
    if current is not None:
        current.add(code)


_MAC_DEFAULTS_DOMAINS = (
    "com.anthropic.claudefordesktop",
    "com.anthropic.claudefordesktop.ShipIt",
    "com.anthropic.claudefordesktop.helper",
)

_MAC_KEYCHAIN_DESKTOP_EXACT = frozenset({
    "Claude Safe Storage",
    "com.anthropic.claudefordesktop",
    "com.anthropic.claudefordesktop.ShipIt",
    "com.anthropic.claudefordesktop.helper",
})
_MAC_KEYCHAIN_DESKTOP_PREFIXES = (
    "com.anthropic.claudefordesktop.",
    "com.anthropic.claude.",
)
_MAC_KEYCHAIN_CLI_EXACT = frozenset({
    "Claude Code-credentials",
    "Claude Code",
})
_MAC_KEYCHAIN_CLI_PREFIXES = (
    "Claude Code-credentials-",
)

_MAC_CLAUDE_PROC_NAMES = frozenset({
    "Claude",
    "Claude Helper",
    "Claude Helper (GPU)",
    "Claude Helper (Renderer)",
    "Claude Helper (Plugin)",
    "Claude Helper (Alerts)",
    "com.anthropic.claudefordesktop.ShipIt",
    "cowork-vm-node",
    "cowork-svc",
})

_MAC_BROWSER_NMH_DIRS = (
    ("Chrome", "Library/Application Support/Google/Chrome/NativeMessagingHosts"),
    ("Chrome Canary", "Library/Application Support/Google/Chrome Canary/NativeMessagingHosts"),
    ("Chromium", "Library/Application Support/Chromium/NativeMessagingHosts"),
    ("Arc", "Library/Application Support/Arc/User Data/NativeMessagingHosts"),
    ("Brave", "Library/Application Support/BraveSoftware/Brave-Browser/NativeMessagingHosts"),
    ("Edge", "Library/Application Support/Microsoft Edge/NativeMessagingHosts"),
    ("Vivaldi", "Library/Application Support/Vivaldi/NativeMessagingHosts"),
    ("Firefox", "Library/Application Support/Mozilla/NativeMessagingHosts"),
)

_MANUAL_BOUNDARIES = [
    "预览只列本次可识别的范围。未选择的类别、个人创作和无法分类的资料将保留。",
    "处理结果仅说明复核时的本地状态。请先保存未完成的工作，已删除数据可能无法恢复。",
]

_WEBKIT_STRUCTURAL = frozenset({
    "WebsiteData", "Default", "Custom", "LocalStorage", "IndexedDB",
    "ResourceLoadStatistics", "CacheStorage", "ServiceWorkers", "AlternativeServices",
})

_MAC_CHROMIUM_ROOTS = (
    ("Chrome", "Library/Application Support/Google/Chrome", ("Google Chrome",)),
    ("Chrome Canary", "Library/Application Support/Google/Chrome Canary", ("Google Chrome Canary",)),
    ("Chromium", "Library/Application Support/Chromium", ("Chromium",)),
    ("Arc", "Library/Application Support/Arc", ("Arc",)),
    ("Brave", "Library/Application Support/BraveSoftware/Brave-Browser", ("Brave Browser",)),
    ("Edge", "Library/Application Support/Microsoft Edge", ("Microsoft Edge",)),
    ("Vivaldi", "Library/Application Support/Vivaldi", ("Vivaldi",)),
)

_MAC_FIREFOX_ROOTS = (
    ("Firefox", "Library/Application Support/Firefox", ("firefox", "Firefox")),
    ("Zen", "Library/Application Support/zen", ("zen", "Zen")),
    ("Zen", ".zen", ("zen", "Zen")),
)

_WIN_CHROMIUM_ROOTS = (
    ("Chrome", "Google/Chrome/User Data", ("chrome.exe",)),
    ("Edge", "Microsoft/Edge/User Data", ("msedge.exe",)),
    ("Brave", "BraveSoftware/Brave-Browser/User Data", ("brave.exe",)),
    ("Arc", "Packages/TheBrowserCompany.Arc_ttt1ap7aakyb4/LocalCache/Local/Arc/User Data", ("Arc.exe",)),
    ("Vivaldi", "Vivaldi/User Data", ("vivaldi.exe",)),
    ("Chromium", "Chromium/User Data", ("chromium.exe",)),
)


def _default_run_cmd(cmd: Sequence[str], timeout: int = 8) -> Tuple[int, str, str]:
    try:
        proc = subprocess.run(
            list(cmd),
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return proc.returncode, proc.stdout or "", proc.stderr or ""
    except (OSError, subprocess.SubprocessError) as exc:
        return -1, "", str(exc)


def _path_exists_lstat(path: Path) -> bool:
    try:
        os.lstat(path)
        return True
    except FileNotFoundError:
        return False
    except OSError:
        _gap()
        return False


def _is_within_boundary(path: Path, roots: Sequence[Path]) -> bool:
    """Verify parent directory resolves strictly inside one of the allowed roots."""
    try:
        parent_real = Path(os.path.realpath(path.parent))
        resolved_self = Path(os.path.realpath(path)) if not path.is_symlink() else parent_real / path.name
    except OSError:
        return False
    for root in roots:
        try:
            root_real = Path(os.path.realpath(root))
        except OSError:
            continue
        if resolved_self == root_real:
            return False  # Never allow deleting the root home/tmp directory itself!
        try:
            parent_real.relative_to(root_real)
            if not path.is_symlink():
                resolved_self.relative_to(root_real)
            return True
        except ValueError:
            continue
    return False


def _safe_remove_path(path: Path, allowed_roots: Sequence[Path]) -> Tuple[bool, str]:
    """Remove only an allowlisted file or directory."""
    if not _path_exists_lstat(path):
        return False, "already_absent"
    if not _is_within_boundary(path, allowed_roots):
        return False, "boundary_rejected"
    try:
        if path.is_symlink():
            return False, "boundary_rejected"
        if not path.is_dir():
            path.unlink()
            return True, "removed"
        shutil.rmtree(path)
        return True, "removed"
    except FileNotFoundError:
        return False, "already_absent"
    except PermissionError:
        return False, "permission_denied"
    except OSError:
        return False, "io_error"


def _allowlisted_keychain_service(service: str, include_cli: bool) -> Optional[str]:
    if not service:
        return None
    if service in _MAC_KEYCHAIN_DESKTOP_EXACT or service.startswith(_MAC_KEYCHAIN_DESKTOP_PREFIXES):
        return "desktop"
    if include_cli and (service in _MAC_KEYCHAIN_CLI_EXACT or service.startswith(_MAC_KEYCHAIN_CLI_PREFIXES)):
        return "cli"
    return None


def _inspect_mac_keychain_items(
    run_cmd_fn: Callable[[Sequence[str], int], Tuple[int, str, str]],
    include_cli: bool,
) -> Tuple[List[str], bool]:
    """Read-only Keychain metadata scan (no -d, zero secret decryption).

    Returns (sorted_genp_services, has_protected_hw_key).
    """
    rc, out, _ = run_cmd_fn(["/usr/bin/security", "dump-keychain"], 6)
    if rc != 0 or not isinstance(out, str):
        _gap("keychain")
        return [], False
    services = set()
    hw_key_present = False
    for block in out.split("keychain: "):
        if not block or not re.search(r"claude|anthropic", block, re.I):
            continue
        cls_m = re.search(r'class:\s*"([^"]+)"', block)
        cls_name = cls_m.group(1) if cls_m else ""
        svce_m = re.search(r'"svce"<blob>="([^"]+)"', block)
        service = svce_m.group(1) if svce_m else ""
        if cls_name == "genp":
            if _allowlisted_keychain_service(service, include_cli):
                services.add(service)
        elif re.search(r"com\.anthropic\.claude\.hwkey|com\.anthropic\.claudefordesktop", block, re.I):
            hw_key_present = True
    return sorted(services), hw_key_present


_MAC_INACTIVE_LAUNCHCTL_ALLOWLIST = frozenset({
    "com.anthropic.claudefordesktop.ShipIt",
})
_UUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.I)


def _discover_mac_inactive_launchctl_jobs(
    run_cmd_fn: Callable[[Sequence[str], int], Tuple[int, str, str]],
) -> List[str]:
    rc, out, _ = run_cmd_fn(["/bin/launchctl", "list"], 4)
    if rc != 0 or not isinstance(out, str):
        return []
    found = []
    for line in out.splitlines():
        parts = line.split("\t")
        if len(parts) < 3:
            continue
        pid, _, label = parts[0].strip(), parts[1].strip(), parts[2].strip()
        if pid == "-" and label in _MAC_INACTIVE_LAUNCHCTL_ALLOWLIST:
            found.append(label)
    return sorted(set(found))


def _detect_mac_defaults_domains(
    run_cmd_fn: Callable[[Sequence[str], int], Tuple[int, str, str]],
) -> List[str]:
    rc, out, _ = run_cmd_fn(["/usr/bin/defaults", "domains"], 4)
    if rc != 0 or not isinstance(out, str):
        _gap("preferences")
        return []
    present = {part.strip() for part in out.split(",") if part.strip()}
    return [dom for dom in _MAC_DEFAULTS_DOMAINS if dom in present]


def _host_is_risk(raw_host_or_url: Any) -> bool:
    if not isinstance(raw_host_or_url, str) or not raw_host_or_url:
        return False
    s = raw_host_or_url.strip()
    if "://" in s:
        try:
            host = urllib.parse.urlsplit(s).hostname or ""
        except ValueError:
            host = ""
    else:
        host = s.split("/", 1)[0].split(":", 1)[0]
    host = host.strip().strip(".").lower()
    return bool(host and (risk_root(host) or host == "withpersona.com" or host.endswith(".withpersona.com")))


def _name_is_risk(name: Any) -> bool:
    s = str(name or "")
    if risk_tags(s):
        return True
    return any(_host_is_risk(tok) for tok in re.findall(r"[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}", s))


def _snapshot_sqlite_rows(db_path: Path, sql: str) -> Tuple[str, List[Tuple[Any, ...]]]:
    status, rows = _read_snapshot(db_path, sql)
    if status not in {"ok", "missing"}:
        _gap("browser_read")
    return status, rows


def _read_snapshot(db_path: Path, sql: str) -> Tuple[str, List[Tuple[Any, ...]]]:
    """Read-only snapshot query without locking or touching live browser DBs."""
    try:
        if not stat.S_ISREG(db_path.lstat().st_mode):
            return "error", []
    except FileNotFoundError:
        return "missing", []
    except OSError as exc:
        return ("denied" if isinstance(exc, PermissionError) else "error"), []
    try:
        with tempfile.TemporaryDirectory(prefix="rg-bclean-") as tmp:
            dst = Path(tmp) / "snap.db"
            for suffix in ("", "-wal", "-shm"):
                src = Path(str(db_path) + suffix)
                if src.is_file() and not src.is_symlink():
                    shutil.copyfile(src, str(dst) + suffix)
            uri = "file:" + urllib.parse.quote(str(dst)) + "?mode=ro"
            conn = sqlite3.connect(uri, uri=True, timeout=2)
            try:
                conn.execute("PRAGMA query_only=ON")
                rows = conn.execute(sql).fetchmany(50001)
                return ("truncated", []) if len(rows) > 50000 else ("ok", rows)
            finally:
                conn.close()
    except PermissionError:
        return "denied", []
    except (OSError, sqlite3.Error):
        return "error", []


def _filter_binarycookies_bytes(raw: bytes) -> Tuple[int, Optional[bytes]]:
    """Surgically strip only risk_root cookies from Apple Cookies.binarycookies.

    Verifies original 32-bit page checksum and 0x07172005 footer magic before touching
    anything, then rebuilds remaining pages and recomputes the exact 32-bit checksum.
    Never extracts or logs cookie values.
    """
    if len(raw) < 16 or raw[:4] != b"cook":
        return 0, None
    num_pages = struct.unpack(">I", raw[4:8])[0]
    hdr_end = 8 + 4 * num_pages
    if num_pages > 100000 or hdr_end > len(raw):
        return 0, None
    page_sizes = struct.unpack(f">{num_pages}I", raw[8:hdr_end])
    off = hdr_end
    orig_pages: List[bytes] = []
    orig_sum = 0
    for ps in page_sizes:
        if ps < 16 or off + ps > len(raw):
            return 0, None
        page = raw[off:off + ps]
        if page[:4] != b"\x00\x00\x01\x00":
            return 0, None
        orig_pages.append(page)
        orig_sum += sum(page[i] for i in range(0, len(page), 4))
        off += ps
    tail = raw[off:]
    if len(tail) < 8 or tail[4:8] != b"\x07\x17\x20\x05":
        return 0, None
    stored_ck = struct.unpack(">I", tail[:4])[0]
    if (orig_sum & 0xFFFFFFFF) != stored_ck:
        return 0, None

    removed = 0
    new_pages: List[bytes] = []
    for page in orig_pages:
        nc = struct.unpack("<I", page[4:8])[0]
        if nc > 100000 or 12 + 4 * nc > len(page):
            return 0, None
        c_offs = struct.unpack(f"<{nc}I", page[8:8 + 4 * nc])
        kept_records: List[bytes] = []
        for co in c_offs:
            if co + 44 > len(page):
                return 0, None
            csz = struct.unpack("<I", page[co:co + 4])[0]
            if csz < 44 or co + csz > len(page):
                return 0, None
            rec = page[co:co + csz]
            url_off = struct.unpack("<I", rec[16:20])[0]
            if url_off >= len(rec):
                return 0, None
            nul = rec.find(b"\x00", url_off)
            if nul < 0:
                return 0, None
            dom = rec[url_off:nul].decode("utf-8", errors="ignore")
            if _host_is_risk(dom):
                removed += 1
            else:
                kept_records.append(rec)
        if kept_records:
            p_hdr_len = 12 + 4 * len(kept_records)
            new_offs = []
            cur = p_hdr_len
            for rec in kept_records:
                new_offs.append(cur)
                cur += len(rec)
            rebuilt_page = (
                b"\x00\x00\x01\x00"
                + struct.pack("<I", len(kept_records))
                + struct.pack(f"<{len(kept_records)}I", *new_offs)
                + b"\x00\x00\x00\x00"
                + b"".join(kept_records)
            )
            new_pages.append(rebuilt_page)

    if removed == 0:
        return 0, raw
    new_sum = sum(p[i] for p in new_pages for i in range(0, len(p), 4)) & 0xFFFFFFFF
    rebuilt = (
        b"cook"
        + struct.pack(">I", len(new_pages))
        + (struct.pack(f">{len(new_pages)}I", *(len(p) for p in new_pages)) if new_pages else b"")
        + b"".join(new_pages)
        + struct.pack(">I", new_sum)
        + tail[4:]
    )
    return removed, rebuilt


def _filter_closed_tabs_plist(raw: bytes) -> Tuple[int, Optional[bytes]]:
    """Surgically remove only risk-domain entries from Safari RecentlyClosedTabs.plist."""
    try:
        data = plistlib.loads(raw)
    except (ValueError, plistlib.InvalidFileException, OSError):
        return 0, None
    if not isinstance(data, dict):
        return 0, None
    states = data.get("ClosedTabOrWindowPersistentStates")
    if not isinstance(states, list):
        return 0, None
    removed = 0
    kept = []
    for entry in states:
        if not isinstance(entry, dict):
            kept.append(entry)
            continue
        ps = entry.get("PersistentState")
        if not isinstance(ps, dict):
            kept.append(entry)
            continue
        if isinstance(ps.get("TabURL"), str) and _host_is_risk(ps["TabURL"]):
            removed += 1
            continue
        if isinstance(ps.get("TabStates"), list):
            kept_tabs = []
            for tab in ps["TabStates"]:
                if isinstance(tab, dict) and isinstance(tab.get("TabURL"), str) and _host_is_risk(tab["TabURL"]):
                    removed += 1
                else:
                    kept_tabs.append(tab)
            if not kept_tabs and ps["TabStates"]:
                continue
            if len(kept_tabs) != len(ps["TabStates"]):
                entry = dict(entry, PersistentState=dict(ps, TabStates=kept_tabs))
        kept.append(entry)
    if removed == 0:
        return 0, raw
    fmt = plistlib.FMT_BINARY if raw.startswith(b"bplist00") else plistlib.FMT_XML
    updated = dict(data, ClosedTabOrWindowPersistentStates=kept)
    try:
        return removed, plistlib.dumps(updated, fmt=fmt)
    except (ValueError, TypeError, OverflowError):
        return 0, None


def _filter_template_icons_plist(raw: bytes) -> Tuple[int, Optional[bytes]]:
    """Surgically remove only risk-domain keys from Safari Template Icons CacheSettings.plist."""
    try:
        data = plistlib.loads(raw)
    except (ValueError, plistlib.InvalidFileException, OSError):
        return 0, None
    if not isinstance(data, dict):
        return 0, None
    icons = data.get("TemplateIcons")
    if not isinstance(icons, dict):
        return 0, None
    kept_icons = {}
    removed = 0
    for key, val in icons.items():
        if _host_is_risk(str(key)):
            removed += 1
        else:
            kept_icons[key] = val
    if removed == 0:
        return 0, raw
    fmt = plistlib.FMT_BINARY if raw.startswith(b"bplist00") else plistlib.FMT_XML
    updated = dict(data, TemplateIcons=kept_icons)
    try:
        return removed, plistlib.dumps(updated, fmt=fmt)
    except (ValueError, TypeError, OverflowError):
        return 0, None


def _filter_hsts_plist(raw: bytes) -> Tuple[int, Optional[bytes]]:
    """Surgically remove only risk-domain entries from WebKit HSTS.plist."""
    try:
        data = plistlib.loads(raw)
    except (ValueError, plistlib.InvalidFileException, OSError):
        return 0, None
    if not isinstance(data, dict):
        return 0, None
    removed = 0
    updated = {}
    for session_key, session_val in data.items():
        if isinstance(session_val, dict):
            kept = {}
            for host, meta in session_val.items():
                if _host_is_risk(str(host)):
                    removed += 1
                else:
                    kept[host] = meta
            updated[session_key] = kept
        else:
            updated[session_key] = session_val
    if removed == 0:
        return 0, raw
    fmt = plistlib.FMT_BINARY if raw.startswith(b"bplist00") else plistlib.FMT_XML
    try:
        return removed, plistlib.dumps(updated, fmt=fmt)
    except (ValueError, TypeError, OverflowError):
        return 0, None


def _atomic_replace_bytes(target: Path, content: bytes, allowed_roots: Sequence[Path]) -> Tuple[bool, str]:
    if not _is_within_boundary(target, allowed_roots) or target.is_symlink():
        return False, "boundary_rejected"
    try:
        mode = target.stat().st_mode & 0o777
    except OSError:
        mode = 0o600
    fd = -1
    tmp_path = ""
    try:
        fd, tmp_path = tempfile.mkstemp(prefix=".rg-bc-", dir=str(target.parent))
        if hasattr(os, "fchmod"):
            os.fchmod(fd, mode)
        with os.fdopen(fd, "wb") as handle:
            fd = -1
            handle.write(content)
        os.replace(tmp_path, target)
        return True, "updated"
    except PermissionError:
        return False, "permission_denied"
    except OSError:
        return False, "io_error"
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        if tmp_path and os.path.exists(tmp_path):
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def _delete_batches(cursor, statement, values):
    """Bound each statement by the connection budget. The enclosing DB owns commit."""
    limit = 500
    if hasattr(cursor.connection, "getlimit"):
        limit = min(limit, cursor.connection.getlimit(sqlite3.SQLITE_LIMIT_VARIABLE_NUMBER))
    if limit < 1:
        raise sqlite3.OperationalError("SQL variable budget exhausted")
    for start in range(0, len(values), limit):
        batch = values[start:start + limit]
        cursor.execute(statement.replace("{ids}", ",".join("?" for _ in batch)), batch)


def _is_safari_itp(item):
    # Orion shares the SQL operation but has its own browser and storage.
    return item.get("_sqlite_op") == "safari_itp" and "Safari" in item.get("_browser_procs", ())


def _is_safari_path_checked(item):
    """True for Safari storage items verified directly by file occupancy alongside Safari GUI."""
    return ("Safari" in item.get("_browser_procs", ())
            and item.get("kind") in {"browser_sqlite", "safari_binarycookies",
                                     "safari_closed_tabs", "safari_template_icons",
                                     "safari_hsts", "safari_hash_salt", "webkit_origin_dir"})


def _safari_busy_labels(item) -> Tuple[str, str, str]:
    op = item.get("_sqlite_op")
    kind = item.get("kind")
    if op == "safari_itp":
        return ("Safari 防追踪库或其配套文件仍被占用，请稍后重新预览",
                "防追踪库及配套文件未见占用，执行前会复查",
                "无法核实 Safari 防追踪库的占用状态，将保留该项，请重新预览")
    if op == "safari_history":
        return ("Safari 历史库或其配套文件仍被占用，请稍后重新预览",
                "历史库及配套文件未见占用，执行前会复查",
                "无法核实 Safari 历史库的占用状态，将保留该项，请重新预览")
    if op == "safari_favicons":
        return ("Safari 图标库或其配套文件仍被占用，请稍后重新预览",
                "图标库及配套文件未见占用，执行前会复查",
                "无法核实 Safari 图标库的占用状态，将保留该项，请重新预览")
    if op == "safari_tab_snapshots":
        return ("Safari 标签快照库或其配套文件仍被占用，请稍后重新预览",
                "标签快照库及配套文件未见占用，执行前会复查",
                "无法核实 Safari 标签快照库的占用状态，将保留该项，请重新预览")
    if op == "safari_alt_services":
        return ("Safari Alt-Svc 缓存库或其配套文件仍被占用，请稍后重新预览",
                "Alt-Svc 缓存库及配套文件未见占用，执行前会复查",
                "无法核实 Safari Alt-Svc 缓存库的占用状态，将保留该项，请重新预览")
    if kind == "safari_hsts":
        return ("Safari HSTS 缓存文件仍被占用，请稍后重新预览",
                "HSTS 缓存文件未见占用，执行前会复查",
                "无法核实 Safari HSTS 缓存文件的占用状态，将保留该项，请重新预览")
    if kind == "safari_hash_salt":
        return ("Safari 媒体设备盐值文件仍被占用，请稍后重新预览",
                "媒体设备盐值文件未见占用，执行前会复查",
                "无法核实 Safari 媒体设备盐值文件的占用状态，将保留该项，请重新预览")
    if kind == "safari_binarycookies":
        return ("Safari Cookie 文件仍被占用，请稍后重新预览",
                "Cookie 文件未见占用，执行前会复查",
                "无法核实 Safari Cookie 文件的占用状态，将保留该项，请重新预览")
    if kind == "safari_closed_tabs":
        return ("Safari 最近关闭标签记录仍被占用，请稍后重新预览",
                "最近关闭标签记录未见占用，执行前会复查",
                "无法核实 Safari 最近关闭标签记录的占用状态，将保留该项，请重新预览")
    if kind == "safari_template_icons":
        return ("Safari 图标配置缓存仍被占用，请稍后重新预览",
                "图标配置缓存未见占用，执行前会复查",
                "无法核实 Safari 图标配置缓存的占用状态，将保留该项，请重新预览")
    return ("Safari 站点存储桶或其内部文件仍被占用，请稍后重新预览",
            "站点存储桶未见占用，执行前会复查",
            "无法核实 Safari 站点存储桶的占用状态，将保留该项，请重新预览")


def _mac_path_busy(path: Path) -> Optional[bool]:
    """Darwin proc_listpidspath returns bytes, or -1 on error. Never expose PIDs."""
    if sys.platform != "darwin":
        return None
    import ctypes as c
    try:
        lookup = c.CDLL("/usr/lib/libproc.dylib").proc_listpidspath
        lookup.argtypes = [c.c_uint32, c.c_uint32, c.c_char_p, c.c_uint32, c.c_void_p, c.c_int]
        lookup.restype = c.c_int
        pids = (c.c_int * 256)()
        # PROC_ALL_PIDS, exact file, including event-only references.
        size = lookup(1, 0, os.fsencode(path), 0, pids, c.sizeof(pids))
        if 0 <= size <= c.sizeof(pids) and size % c.sizeof(c.c_int) == 0:
            return size > 0
    except (AttributeError, OSError, ValueError, c.ArgumentError):
        pass
    return None


def _itp_availability(path: Path) -> Tuple[str, str]:
    return _sqlite_file_availability(
        path,
        "Safari 防追踪库或其配套文件仍被占用，请稍后重新预览",
        "防追踪库及配套文件未见占用，执行前会复查",
        "无法核实 Safari 防追踪库的占用状态，将保留该项，请重新预览",
    )


def _sqlite_file_availability(path: Path, busy_msg: str, ready_msg: str, unknown_msg: str,
                              *, sidecars: Tuple[str, ...] = ("", "-wal", "-shm", "-journal")) -> Tuple[str, str]:
    for suffix in sidecars:
        part = Path(str(path) + suffix)
        try:
            info = part.lstat()
        except FileNotFoundError:
            if suffix:
                continue
            return "unknown", unknown_msg
        except OSError:
            return "unknown", unknown_msg
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            return "unknown", unknown_msg
        busy = _mac_path_busy(part)
        if busy is None:
            return "unknown", unknown_msg
        if busy:
            return "busy", busy_msg
    return "ready", ready_msg


def _safari_item_availability(item: Dict[str, Any]) -> Tuple[str, str]:
    path: Path = item["_real_path"]
    busy_msg, ready_msg, unknown_msg = _safari_busy_labels(item)
    kind = item.get("kind")
    if kind == "browser_sqlite":
        return _sqlite_file_availability(path, busy_msg, ready_msg, unknown_msg)
    if kind in {"safari_binarycookies", "safari_closed_tabs", "safari_template_icons", "safari_hsts", "safari_hash_salt"}:
        return _sqlite_file_availability(path, busy_msg, ready_msg, unknown_msg, sidecars=("",))
    if kind == "webkit_origin_dir":
        todo = [path]
        visited = 0
        while todo:
            node = todo.pop()
            try:
                info = node.lstat()
            except OSError:
                return "unknown", unknown_msg
            if stat.S_ISLNK(info.st_mode):
                return "unknown", unknown_msg
            if stat.S_ISREG(info.st_mode):
                if info.st_nlink != 1:
                    return "unknown", unknown_msg
            elif not stat.S_ISDIR(info.st_mode):
                return "unknown", unknown_msg
            busy = _mac_path_busy(node)
            if busy is None:
                return "unknown", unknown_msg
            if busy:
                return "busy", busy_msg
            if stat.S_ISDIR(info.st_mode):
                try:
                    for child in node.iterdir():
                        visited += 1
                        if visited > _LIMIT:
                            return "unknown", unknown_msg
                        todo.append(child)
                except OSError:
                    return "unknown", unknown_msg
        return "ready", ready_msg
    return "unknown", unknown_msg


def _execute_browser_sqlite_clean(item: Dict[str, Any], allowed_roots: Sequence[Path]) -> Tuple[bool, str]:
    db_path: Path = item["_real_path"]
    op: str = item["_sqlite_op"]
    if not db_path.is_file() or db_path.is_symlink():
        return False, "already_absent"
    if not _is_within_boundary(db_path, allowed_roots):
        return False, "boundary_rejected"
    try:
        conn = sqlite3.connect(db_path.absolute().as_uri() + "?mode=rw", uri=True,
                               timeout=0 if _is_safari_path_checked(item) else 4)
        try:
            conn.execute("BEGIN IMMEDIATE")
            cur = conn.cursor()
            if op == "safari_itp":
                rows = cur.execute("SELECT domainID, registrableDomain FROM ObservedDomains").fetchall()
                bad_ids = [r[0] for r in rows if r and len(r) >= 2 and _host_is_risk(str(r[1] or ""))]
                if _is_safari_itp(item) and len(bad_ids) != item.get("record_count"):
                    conn.rollback()
                    return False, "itp_changed"
                if bad_ids:
                    tables = [r[0] for r in cur.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()]
                    for tbl in tables:
                        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", str(tbl)):
                            continue
                        cols = [c[1] for c in cur.execute(f'PRAGMA table_info("{tbl}")').fetchall()]
                        for col in cols:
                            if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", str(col)) and str(col).lower().endswith("domainid"):
                                _delete_batches(cur, f'DELETE FROM "{tbl}" WHERE "{col}" IN ({{ids}})', bad_ids)
            elif op == "safari_history":
                rows = cur.execute("SELECT id, url FROM history_items").fetchall()
                bad_ids = [r[0] for r in rows if r and len(r) >= 2 and _host_is_risk(str(r[1] or ""))]
                tables = {r[0] for r in cur.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
                tbad = []
                if "history_tombstones" in tables:
                    trows = cur.execute("SELECT id, url FROM history_tombstones").fetchall()
                    tbad = [r[0] for r in trows if r and len(r) >= 2 and _host_is_risk(str(r[1] or ""))]
                if item.get("record_count") is not None and (len(bad_ids) + len(tbad)) != item.get("record_count"):
                    conn.rollback()
                    return False, "history_changed"
                if bad_ids:
                    if "history_visits" in tables:
                        _delete_batches(cur, "DELETE FROM history_visits WHERE history_item IN ({ids})", bad_ids)
                    if "history_items_to_tags" in tables:
                        _delete_batches(cur, "DELETE FROM history_items_to_tags WHERE history_item IN ({ids})", bad_ids)
                    _delete_batches(cur, "DELETE FROM history_items WHERE id IN ({ids})", bad_ids)
                if tbad:
                    _delete_batches(cur, "DELETE FROM history_tombstones WHERE id IN ({ids})", tbad)
            elif op == "safari_favicons":
                rows = cur.execute("SELECT rowid, url, uuid FROM page_url").fetchall()
                bad_rowids = [r[0] for r in rows if r and len(r) >= 2 and _host_is_risk(str(r[1] or ""))]
                bad_uuids = [r[2] for r in rows if r and len(r) >= 3 and r[2] and _host_is_risk(str(r[1] or ""))]
                tables = {r[0] for r in cur.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
                rbad = []
                if "rejected_resources" in tables:
                    rrows = cur.execute("SELECT rowid, page_url, icon_url FROM rejected_resources").fetchall()
                    rbad = [r[0] for r in rrows if r and len(r) >= 3 and (
                        _host_is_risk(str(r[1] or "")) or _host_is_risk(str(r[2] or "")))]
                if item.get("record_count") is not None and (len(bad_rowids) + len(rbad)) != item.get("record_count"):
                    conn.rollback()
                    return False, "favicons_changed"
                if bad_rowids:
                    _delete_batches(cur, "DELETE FROM page_url WHERE rowid IN ({ids})", bad_rowids)
                if bad_uuids and "icon_info" in tables:
                    _delete_batches(cur, "DELETE FROM icon_info WHERE uuid IN ({ids}) AND uuid NOT IN (SELECT uuid FROM page_url)", bad_uuids)
                if rbad:
                    _delete_batches(cur, "DELETE FROM rejected_resources WHERE rowid IN ({ids})", rbad)
            elif op == "safari_tab_snapshots":
                rows = cur.execute("SELECT rowid, filename, url FROM snapshot_metadata").fetchall()
                bad = [r for r in rows if r and len(r) >= 3 and _host_is_risk(str(r[2] or ""))]
                if item.get("record_count") is not None and len(bad) != item.get("record_count"):
                    conn.rollback()
                    return False, "snapshots_changed"
                bad_rowids = [r[0] for r in bad]
                bad_files = [str(r[1]) for r in bad if r[1] and Path(str(r[1])).name == str(r[1]) and str(r[1]) not in {".", ".."}]
                if bad_rowids:
                    _delete_batches(cur, "DELETE FROM snapshot_metadata WHERE rowid IN ({ids})", bad_rowids)
            elif op == "safari_alt_services":
                rows = cur.execute("SELECT rowid, partition, host, alternateHost FROM alt_services").fetchall()
                bad = [r[0] for r in rows if r and len(r) >= 4 and (
                    _host_is_risk(str(r[1] or "")) or _host_is_risk(str(r[2] or "")) or _host_is_risk(str(r[3] or "")))]
                if item.get("record_count") is not None and len(bad) != item.get("record_count"):
                    conn.rollback()
                    return False, "alt_services_changed"
                if bad:
                    _delete_batches(cur, "DELETE FROM alt_services WHERE rowid IN ({ids})", bad)
            elif op == "chromium_cookies":
                rows = cur.execute("SELECT rowid, host_key FROM cookies").fetchall()
                bad = [r[0] for r in rows if r and len(r) >= 2 and _host_is_risk(str(r[1] or ""))]
                if bad:
                    _delete_batches(cur, "DELETE FROM cookies WHERE rowid IN ({ids})", bad)
            elif op == "chromium_dips":
                tables = [r[0] for r in cur.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()]
                for tbl in tables:
                    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", str(tbl)):
                        continue
                    cols = [c[1] for c in cur.execute(f'PRAGMA table_info("{tbl}")').fetchall()]
                    for col in cols:
                        if col in {"site", "host", "top_level_site", "registrable_domain"}:
                            rows = cur.execute(f'SELECT rowid, "{col}" FROM "{tbl}"').fetchall()
                            bad = [r[0] for r in rows if r and len(r) >= 2 and _host_is_risk(str(r[1] or ""))]
                            if bad:
                                _delete_batches(cur, f'DELETE FROM "{tbl}" WHERE rowid IN ({{ids}})', bad)
            elif op == "chromium_history":
                rows = cur.execute("SELECT id, url FROM urls").fetchall()
                bad = [r[0] for r in rows if r and len(r) >= 2 and _host_is_risk(str(r[1] or ""))]
                if bad:
                    tables = {r[0] for r in cur.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
                    if "visits" in tables:
                        _delete_batches(cur, "DELETE FROM visits WHERE url IN ({ids})", bad)
                    _delete_batches(cur, "DELETE FROM urls WHERE id IN ({ids})", bad)
            elif op == "firefox_cookies":
                rows = cur.execute("SELECT id, host FROM moz_cookies").fetchall()
                bad = [r[0] for r in rows if r and len(r) >= 2 and _host_is_risk(str(r[1] or ""))]
                if bad:
                    _delete_batches(cur, "DELETE FROM moz_cookies WHERE id IN ({ids})", bad)
            elif op == "firefox_places":
                rows = cur.execute("SELECT id, url FROM moz_places").fetchall()
                bad = [r[0] for r in rows if r and len(r) >= 2 and _host_is_risk(str(r[1] or ""))]
                if bad:
                    tables = {r[0] for r in cur.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
                    if "moz_historyvisits" in tables:
                        _delete_batches(cur, "DELETE FROM moz_historyvisits WHERE place_id IN ({ids})", bad)
                    _delete_batches(cur, "DELETE FROM moz_places WHERE id IN ({ids})", bad)
            else:
                raise ValueError("unrecognized database operation")
            conn.commit()
            try:
                # Overwrite freed SQLite pages and truncate WAL so deleted URLs do not linger in raw bytes.
                conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                conn.execute("VACUUM")
                conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            except sqlite3.Error:
                pass
            if op == "safari_tab_snapshots":
                for fname in bad_files:
                    _safe_remove_path(db_path.parent / fname, allowed_roots)
            return True, "cleaned"
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()
    except PermissionError:
        return False, "permission_denied"
    except sqlite3.Error as exc:
        message = str(exc).lower()
        if "locked" in message or "busy" in message:
            return False, "busy"
        if "variable" in message or "budget" in message:
            return False, "sqlite_limit"
        return False, "sqlite_error"
    except OSError:
        return False, "io_error"


def _discover_chromium_browser_items(
    browser_name: str,
    root: Path,
    proc_names: Tuple[str, ...],
) -> List[Dict[str, Any]]:
    items: List[Dict[str, Any]] = []
    try:
        if not root.is_dir() or root.is_symlink():
            return items
        base = root
        profiles = [c for c in sorted(base.iterdir()) if c.is_dir() and not c.is_symlink() and (c.name == "Default" or c.name.startswith("Profile "))]
        if not profiles and (base / "User Data").is_dir() and not (base / "User Data").is_symlink():
            base = base / "User Data"
            profiles = [c for c in sorted(base.iterdir()) if c.is_dir() and not c.is_symlink() and (c.name == "Default" or c.name.startswith("Profile "))]
    except OSError:
        _gap("browser_read")
        return items

    for prof in profiles:
        p_label = "Default" if prof.name == "Default" else "Profile *"
        for crel in ("Cookies", "Network/Cookies"):
            cdb = prof / crel
            st, rows = _snapshot_sqlite_rows(cdb, "SELECT host_key FROM cookies")
            if st == "ok":
                cnt = sum(1 for (h,) in rows if _host_is_risk(str(h or "")))
                if cnt:
                    items.append({
                        "label": f"{browser_name} ({p_label}) 关联站点 Cookies：{cnt} 条记录",
                        "kind": "browser_sqlite",
                        "record_count": cnt,
                        "_real_path": cdb,
                        "_sqlite_op": "chromium_cookies",
                        "_browser_procs": proc_names,
                    })
        dips = prof / "DIPS"
        st_t, tables = _snapshot_sqlite_rows(dips, "SELECT name FROM sqlite_master WHERE type='table'")
        if st_t == "ok":
            dips_cnt = 0
            for (tbl,) in tables:
                if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", str(tbl)):
                    continue
                st_c, cols = _snapshot_sqlite_rows(dips, f'PRAGMA table_info("{tbl}")')
                if st_c != "ok":
                    continue
                for col in (c[1] for c in cols if c[1] in {"site", "host", "top_level_site", "registrable_domain"}):
                    st_r, rrows = _snapshot_sqlite_rows(dips, f'SELECT "{col}" FROM "{tbl}"')
                    if st_r == "ok":
                        dips_cnt += sum(1 for (v,) in rrows if _host_is_risk(str(v or "")))
            if dips_cnt:
                items.append({
                    "label": f"{browser_name} ({p_label}) DIPS 防追踪库：{dips_cnt} 条记录",
                    "kind": "browser_sqlite",
                    "record_count": dips_cnt,
                    "_real_path": dips,
                    "_sqlite_op": "chromium_dips",
                    "_browser_procs": proc_names,
                })
        hdb = prof / "History"
        st_h, hrows = _snapshot_sqlite_rows(hdb, "SELECT url FROM urls")
        if st_h == "ok":
            hcnt = sum(1 for (u,) in hrows if _host_is_risk(str(u or "")))
            if hcnt:
                items.append({
                    "label": f"{browser_name} ({p_label}) 关联站点历史记录：{hcnt} 条记录",
                    "kind": "browser_sqlite",
                    "record_count": hcnt,
                    "_real_path": hdb,
                    "_sqlite_op": "chromium_history",
                    "_browser_procs": proc_names,
                })
        idb_root = prof / "IndexedDB"
        try:
            if idb_root.is_dir() and not idb_root.is_symlink():
                for child in sorted(idb_root.iterdir()):
                    if _name_is_risk(child.name):
                        items.append({
                            "label": f"{browser_name} ({p_label}) IndexedDB 关联源存储",
                            "kind": "browser_path",
                            "_real_path": child,
                            "_browser_procs": proc_names,
                        })
        except OSError:
            _gap()
    return items


def _discover_firefox_browser_items(
    browser_name: str,
    root: Path,
    proc_names: Tuple[str, ...],
) -> List[Dict[str, Any]]:
    items: List[Dict[str, Any]] = []
    try:
        if not root.is_dir() or root.is_symlink():
            return items
        p_parent = root / "Profiles" if (root / "Profiles").is_dir() else root
        profiles = [c for c in sorted(p_parent.iterdir()) if c.is_dir() and not c.is_symlink()]
    except OSError:
        _gap("browser_read")
        return items

    for prof in profiles:
        cdb = prof / "cookies.sqlite"
        st_c, crows = _snapshot_sqlite_rows(cdb, "SELECT host FROM moz_cookies")
        if st_c == "ok":
            ccnt = sum(1 for (h,) in crows if _host_is_risk(str(h or "")))
            if ccnt:
                items.append({
                    "label": f"{browser_name} 关联站点 Cookies：{ccnt} 条记录",
                    "kind": "browser_sqlite",
                    "record_count": ccnt,
                    "_real_path": cdb,
                    "_sqlite_op": "firefox_cookies",
                    "_browser_procs": proc_names,
                })
        pdb = prof / "places.sqlite"
        st_p, prows = _snapshot_sqlite_rows(pdb, "SELECT url FROM moz_places")
        if st_p == "ok":
            pcnt = sum(1 for (u,) in prows if _host_is_risk(str(u or "")))
            if pcnt:
                items.append({
                    "label": f"{browser_name} 关联站点历史记录：{pcnt} 条记录",
                    "kind": "browser_sqlite",
                    "record_count": pcnt,
                    "_real_path": pdb,
                    "_sqlite_op": "firefox_places",
                    "_browser_procs": proc_names,
                })
        sdir = prof / "storage/default"
        try:
            if sdir.is_dir() and not sdir.is_symlink():
                for child in sorted(sdir.iterdir()):
                    if _name_is_risk(child.name):
                        items.append({
                            "label": f"{browser_name} 关联站点本地存储",
                            "kind": "browser_path",
                            "_real_path": child,
                            "_browser_procs": proc_names,
                        })
        except OSError:
            _gap()
    return items


def _discover_mac_safari_and_webkit_items(home: Path) -> Tuple[List[Dict[str, Any]], bool]:
    """Discover Safari (and Orion) risk-domain site data, ITP, binarycookies, and history.

    Return Safari denial separately. Orion has its own scope code.
    """
    items: List[Dict[str, Any]] = []
    safari_denied = False

    def mark_denied(browser):
        nonlocal safari_denied
        if browser == "Orion":
            _gap("orion")
        else:
            safari_denied = True

    safari_procs = ("Safari",)

    for label_prefix, wk_root, procs in (
        ("Safari", home / "Library/Containers/com.apple.Safari/Data/Library/WebKit/WebsiteData", safari_procs),
        ("Safari", home / "Library/Containers/com.apple.Safari/Data/Library/WebKit/MediaKeys", safari_procs),
        ("Safari", home / "Library/WebKit/com.apple.Safari/WebsiteData", safari_procs),
        ("Safari", home / "Library/WebKit/com.apple.Safari/MediaKeys", safari_procs),
        ("Orion", home / "Library/Application Support/Orion/Defaults/WebsiteData", ("Orion",)),
    ):
        try:
            if not stat.S_ISDIR(wk_root.lstat().st_mode):
                continue
        except PermissionError:
            mark_denied(label_prefix)
            continue
        except FileNotFoundError:
            continue
        except OSError:
            _gap("browser_read")
            continue

        def _on_walk_err(exc: OSError) -> None:
            if isinstance(exc, PermissionError):
                mark_denied(label_prefix)
            else:
                _gap("browser_read")

        matched_dirs: List[Path] = []
        itp_dbs: List[Path] = []
        for directory, dirs, files in os.walk(wk_root, onerror=_on_walk_err, followlinks=False):
            dpath = Path(directory)
            dirs[:] = [n for n in dirs if not (dpath / n).is_symlink()]
            if "origin" in files and dpath.name not in _WEBKIT_STRUCTURAL and dpath.parent.name != "Custom":
                try:
                    raw = (dpath / "origin").read_bytes()[:4096].decode("latin-1", errors="ignore")
                    if any(_host_is_risk(c) for c in re.findall(r"[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}", raw)):
                        matched_dirs.append(dpath)
                except PermissionError:
                    mark_denied(label_prefix)
                except OSError:
                    _gap()
            if "observations.db" in files:
                itp_dbs.append(dpath / "observations.db")
            if dpath.parent.name == "DeviceIdHashSalts" or (dpath.name == "DeviceIdHashSalts"):
                for fn in files:
                    sp = dpath / fn
                    try:
                        if not stat.S_ISREG(sp.lstat().st_mode):
                            continue
                        sdata = plistlib.loads(sp.read_bytes())
                    except PermissionError:
                        mark_denied(label_prefix)
                        continue
                    except (OSError, ValueError, plistlib.InvalidFileException):
                        continue
                    if isinstance(sdata, dict) and (
                        _name_is_risk(str(sdata.get("origin") or ""))
                        or _name_is_risk(str(sdata.get("parentOrigin") or ""))
                    ):
                        items.append({
                            "label": f"{label_prefix} WebKit 媒体设备盐值 (DeviceIdHashSalts)",
                            "kind": "safari_hash_salt",
                            "_real_path": sp,
                            "_browser_procs": procs,
                        })

        # Keep top-most matched origin dirs if nested
        matched_set = set(matched_dirs)
        dedup_dirs = [d for d in matched_dirs if not any(p in matched_set for p in d.parents)]
        for od in dedup_dirs:
            items.append({
                "label": f"{label_prefix} WebsiteData 关联站点存储桶",
                "kind": "webkit_origin_dir",
                "_real_path": od,
                "_browser_procs": procs,
            })

        for itp_db in itp_dbs:
            st_i, irows = _snapshot_sqlite_rows(itp_db, "SELECT registrableDomain FROM ObservedDomains")
            if st_i == "denied":
                mark_denied(label_prefix)
            elif st_i == "ok":
                icnt = sum(1 for (d,) in irows if _host_is_risk(str(d or "")))
                if icnt:
                    items.append({
                        "label": f"{label_prefix} ITP 防追踪库 (observations.db)：{icnt} 个关联域名",
                        "kind": "browser_sqlite",
                        "record_count": icnt,
                        "_real_path": itp_db,
                        "_sqlite_op": "safari_itp",
                        # WebKit networking and cookied are shared across apps.
                        # Check the database itself in addition to the Safari GUI.
                        "_browser_procs": ("Safari",) if label_prefix == "Safari" else procs,
                    })

    # Safari Cookies.binarycookies
    for bc_rel in (
        "Library/Containers/com.apple.Safari/Data/Library/Cookies/Cookies.binarycookies",
        "Library/Cookies/Cookies.binarycookies",
    ):
        bc_path = home / bc_rel
        try:
            if not stat.S_ISREG(bc_path.lstat().st_mode):
                continue
            raw_bc = bc_path.read_bytes()
        except PermissionError:
            safari_denied = True
            continue
        except FileNotFoundError:
            continue
        except OSError:
            _gap("browser_read")
            continue
        rm_cnt, checked = _filter_binarycookies_bytes(raw_bc)
        if checked is None:
            _gap("browser_read")
            continue
        if rm_cnt > 0:
            items.append({
                "label": f"Safari Cookies.binarycookies：{rm_cnt} 条关联 Cookie（仅剔除关联域）",
                "kind": "safari_binarycookies",
                "record_count": rm_cnt,
                "_real_path": bc_path,
                "_browser_procs": safari_procs,
            })

    # Safari History.db & Favicon Cache/favicons.db
    hist_path = home / "Library/Safari/History.db"
    st_h, hrows = _snapshot_sqlite_rows(hist_path, "SELECT url FROM history_items")
    if st_h == "denied":
        safari_denied = True
    elif st_h == "ok":
        hcnt = sum(1 for (u,) in hrows if _host_is_risk(str(u or "")))
        st_ht, ht_tables = _snapshot_sqlite_rows(hist_path, "SELECT name FROM sqlite_master WHERE type='table'")
        if st_ht == "ok" and any(r and r[0] == "history_tombstones" for r in ht_tables):
            st_tb, tbrows = _snapshot_sqlite_rows(hist_path, "SELECT url FROM history_tombstones")
            if st_tb == "ok":
                hcnt += sum(1 for (u,) in tbrows if _host_is_risk(str(u or "")))
            elif st_tb == "denied":
                safari_denied = True
        if hcnt:
            items.append({
                "label": f"Safari 浏览历史 (History.db)：{hcnt} 条关联历史记录",
                "kind": "browser_sqlite",
                "record_count": hcnt,
                "_real_path": hist_path,
                "_sqlite_op": "safari_history",
                "_browser_procs": safari_procs,
            })

    fav_path = home / "Library/Safari/Favicon Cache/favicons.db"
    st_f, frows = _snapshot_sqlite_rows(fav_path, "SELECT url FROM page_url")
    if st_f == "denied":
        safari_denied = True
    elif st_f == "ok":
        fcnt = sum(1 for (u,) in frows if _host_is_risk(str(u or "")))
        st_ft, ft_tables = _snapshot_sqlite_rows(fav_path, "SELECT name FROM sqlite_master WHERE type='table'")
        if st_ft == "ok" and any(r and r[0] == "rejected_resources" for r in ft_tables):
            st_rr, rrrows = _snapshot_sqlite_rows(fav_path, "SELECT page_url, icon_url FROM rejected_resources")
            if st_rr == "ok":
                fcnt += sum(1 for r in rrrows if r and len(r) >= 2 and (
                    _host_is_risk(str(r[0] or "")) or _host_is_risk(str(r[1] or ""))))
            elif st_rr == "denied":
                safari_denied = True
        if fcnt:
            items.append({
                "label": f"Safari 图标缓存 (favicons.db)：{fcnt} 条关联记录",
                "kind": "browser_sqlite",
                "record_count": fcnt,
                "_real_path": fav_path,
                "_sqlite_op": "safari_favicons",
                "_browser_procs": safari_procs,
            })

    for rel_plist, kind_name, filter_fn, label_tmpl in (
        ("Library/Safari/RecentlyClosedTabs.plist", "safari_closed_tabs", _filter_closed_tabs_plist,
         "Safari 最近关闭标签页 (RecentlyClosedTabs.plist)：{n} 条关联记录"),
        ("Library/Safari/Template Icons/CacheSettings.plist", "safari_template_icons", _filter_template_icons_plist,
         "Safari 模板图标配置 (Template Icons/CacheSettings.plist)：{n} 条关联记录"),
    ):
        plist_path = home / rel_plist
        try:
            if not stat.S_ISREG(plist_path.lstat().st_mode):
                continue
            raw_pl = plist_path.read_bytes()
        except PermissionError:
            safari_denied = True
            continue
        except FileNotFoundError:
            continue
        except OSError:
            _gap("browser_read")
            continue
        rm_pl, checked_pl = filter_fn(raw_pl)
        if checked_pl is None:
            _gap("browser_read")
            continue
        if rm_pl > 0:
            items.append({
                "label": label_tmpl.format(n=rm_pl),
                "kind": kind_name,
                "record_count": rm_pl,
                "_real_path": plist_path,
                "_browser_procs": safari_procs,
            })

    # Safari Container caches: TabSnapshots, AlternativeService.sqlite, and HSTS.plist
    ts_path = home / "Library/Containers/com.apple.Safari/Data/Library/Caches/com.apple.Safari/TabSnapshots/Metadata.db"
    st_ts, ts_rows = _snapshot_sqlite_rows(ts_path, "SELECT url FROM snapshot_metadata")
    if st_ts == "denied":
        safari_denied = True
    elif st_ts == "ok":
        ts_cnt = sum(1 for (u,) in ts_rows if _host_is_risk(str(u or "")))
        if ts_cnt:
            items.append({
                "label": f"Safari 标签页快照与截图 (TabSnapshots/Metadata.db)：{ts_cnt} 条关联记录",
                "kind": "browser_sqlite",
                "record_count": ts_cnt,
                "_real_path": ts_path,
                "_sqlite_op": "safari_tab_snapshots",
                "_browser_procs": safari_procs,
            })

    alt_path = home / "Library/Containers/com.apple.Safari/Data/Library/Caches/WebKit/AlternativeServices/AlternativeService.sqlite"
    st_alt, alt_rows = _snapshot_sqlite_rows(alt_path, "SELECT partition, host, alternateHost FROM alt_services")
    if st_alt == "denied":
        safari_denied = True
    elif st_alt == "ok":
        alt_cnt = sum(1 for r in alt_rows if r and len(r) >= 3 and (
            _host_is_risk(str(r[0] or "")) or _host_is_risk(str(r[1] or "")) or _host_is_risk(str(r[2] or ""))))
        if alt_cnt:
            items.append({
                "label": f"Safari HTTP/3 Alt-Svc 缓存 (AlternativeService.sqlite)：{alt_cnt} 条关联记录",
                "kind": "browser_sqlite",
                "record_count": alt_cnt,
                "_real_path": alt_path,
                "_sqlite_op": "safari_alt_services",
                "_browser_procs": safari_procs,
            })

    hsts_path = home / "Library/Containers/com.apple.Safari/Data/Library/Caches/WebKit/HSTS/HSTS.plist"
    try:
        if stat.S_ISREG(hsts_path.lstat().st_mode):
            raw_hsts = hsts_path.read_bytes()
            rm_hsts, chk_hsts = _filter_hsts_plist(raw_hsts)
            if chk_hsts is None:
                _gap("browser_read")
            elif rm_hsts > 0:
                items.append({
                    "label": f"Safari HSTS 缓存 (HSTS.plist)：{rm_hsts} 条关联记录",
                    "kind": "safari_hsts",
                    "record_count": rm_hsts,
                    "_real_path": hsts_path,
                    "_browser_procs": safari_procs,
                })
    except PermissionError:
        safari_denied = True
    except FileNotFoundError:
        pass
    except OSError:
        _gap("browser_read")

    return items, safari_denied


def _discover_mac_targets(
    home: Path,
    tmpdir: Path,
    include_cli: bool,
    include_keychain: bool,
    include_browsers: bool,
    run_cmd_fn: Callable[[Sequence[str], int], Tuple[int, str, str]],
) -> Tuple[List[Dict[str, Any]], List[str], List[str], bool, bool]:
    """Build grouped macOS cleanup inventory using strict allowlists only.

    Returns (groups_with_real_paths, active_defaults_domains, keychain_services, has_hw_key, browser_tcc_denied).
    Note: `_real_path` is strictly internal and stripped before serializing any API output.
    """
    groups: List[Dict[str, Any]] = []

    def add_group(gid: str, title: str, items: List[Dict[str, Any]]) -> None:
        groups.append({"id": gid, "title": title, "items": items})

    def path_item(path: Path, label: str, kind: str = "path") -> Optional[Dict[str, Any]]:
        if not _path_exists_lstat(path):
            return None
        return {
            "label": label,
            "kind": kind,
            "_real_path": path,
        }

    # 1. Desktop core fingerprints, telemetry, LevelDB/IndexedDB/Cookies/Sentry/fcache/config
    core_items: List[Dict[str, Any]] = []
    for rel in (
        "Library/Application Support/Claude",
        "Library/Application Support/Claude-3p",
        "Library/Application Support/Claude-Data",
        "Library/Application Support/Anthropic",
        "Library/Application Support/AnthropicClaude",
    ):
        item = path_item(home / rel, "~/" + rel)
        if item:
            core_items.append(item)
    add_group("desktop_core", "桌面端核心指纹、遥测与存储（ant-did / IndexedDB / Cookies / Local Storage / Sentry / fcache）", core_items)

    # 2. Logs & Crash reports
    log_items: List[Dict[str, Any]] = []
    for rel in (
        "Library/Logs/Claude",
        "Library/Logs/Claude-3p",
        "Library/Logs/com.anthropic.claudefordesktop",
    ):
        item = path_item(home / rel, "~/" + rel)
        if item:
            log_items.append(item)
    for rel_dir, tmpl in (
        ("Library/Logs/DiagnosticReports", "~/Library/Logs/DiagnosticReports/Claude*"),
        ("Library/Logs/DiagnosticReports/Retired", "~/Library/Logs/DiagnosticReports/Retired/Claude*"),
        ("Library/Application Support/CrashReporter", "~/Library/Application Support/CrashReporter/Claude*"),
    ):
        parent = home / rel_dir
        try:
            if parent.is_dir() and not parent.is_symlink():
                for child in sorted(parent.iterdir()):
                    if re.match(r"^Claude(?:[-_ .]|$)", child.name, re.I):
                        item = path_item(child, tmpl)
                        if item:
                            log_items.append(item)
        except OSError:
            _gap()
    add_group("logs_and_crash", "运行日志、Cowork 日志与崩溃报告", log_items)

    # 3. Caches, ShipIt updater, HTTPStorages, WebKit, Saved State, Containers (direct), LaunchAgents, TMP
    cache_items: List[Dict[str, Any]] = []
    seen_cache_paths = set()
    for rel in (
        "Library/Caches/Claude",
        "Library/Containers/com.anthropic.claudefordesktop",
        "Library/Group Containers/Q6L2SF6YDW.com.anthropic.claudefordesktop",
    ):
        p = home / rel
        item = path_item(p, "~/" + rel)
        if item:
            cache_items.append(item)
            seen_cache_paths.add(p)

    # Future-proof prefix sweep inside non-TCC Library cache/state directories
    for rel_dir, prefixes, tmpl_prefix in (
        ("Library/Caches", ("com.anthropic.claudefordesktop", "com.anthropic.claude."), "~/Library/Caches/"),
        ("Library/HTTPStorages", ("com.anthropic.claudefordesktop", "com.anthropic.claude."), "~/Library/HTTPStorages/"),
        ("Library/Cookies", ("com.anthropic.claudefordesktop", "com.anthropic.claude."), "~/Library/Cookies/"),
        ("Library/WebKit", ("com.anthropic.claudefordesktop", "com.anthropic.claude."), "~/Library/WebKit/"),
        ("Library/Saved Application State", ("com.anthropic.claudefordesktop", "com.anthropic.claude."), "~/Library/Saved Application State/"),
        ("Library/Application Support/com.apple.sharedfilelist/com.apple.LSSharedFileList.ApplicationRecentDocuments",
         ("com.anthropic.claudefordesktop",), "~/Library/Application Support/com.apple.sharedfilelist/.../"),
    ):
        parent = home / rel_dir
        try:
            if parent.is_dir() and not parent.is_symlink():
                for child in sorted(parent.iterdir()):
                    if child not in seen_cache_paths and child.name.startswith(prefixes):
                        item = path_item(child, tmpl_prefix + child.name)
                        if item:
                            cache_items.append(item)
                            seen_cache_paths.add(child)
        except OSError:
            _gap()

    la_dir = home / "Library/LaunchAgents"
    try:
        if la_dir.is_dir() and not la_dir.is_symlink():
            for child in sorted(la_dir.iterdir()):
                if child.name.startswith("com.anthropic.claudefordesktop") and child.name.endswith(".plist"):
                    item = path_item(child, "~/Library/LaunchAgents/com.anthropic.claudefordesktop*.plist", kind="launch_agent")
                    if item:
                        cache_items.append(item)
    except OSError:
        _gap()

    try:
        if tmpdir.is_dir() and not tmpdir.is_symlink():
            for child in sorted(tmpdir.iterdir()):
                if (
                    child.name.startswith("com.anthropic.claudefordesktop")
                    or child.name == "Claude Crashes"
                    or child.name.startswith(("claude-desktop-", "AnthropicClaude-"))
                ):
                    item = path_item(child, "$TMPDIR/" + ("com.anthropic.claudefordesktop*" if child.name.startswith("com.anthropic.") else "Claude 临时缓存"))
                    if item:
                        cache_items.append(item)
    except OSError:
        _gap()
    for job in _discover_mac_inactive_launchctl_jobs(run_cmd_fn):
        cache_items.append({
            "label": f"系统更新作业残留 (launchctl: {job}，未运行)",
            "kind": "launchctl_job",
            "_service": job,
        })
    add_group("caches_and_state", "网络缓存、HTTPStorages、ShipIt 更新器与窗口状态", cache_items)

    # 4. Preferences, ByHost ShipIt plist & cfprefsd memory cache
    pref_items: List[Dict[str, Any]] = []
    pref_dir = home / "Library/Preferences"
    try:
        if pref_dir.is_dir() and not pref_dir.is_symlink():
            for child in sorted(pref_dir.iterdir()):
                if child.name.startswith(("com.anthropic.claudefordesktop", "com.anthropic.claude.")):
                    item = path_item(child, "~/Library/Preferences/" + child.name)
                    if item:
                        pref_items.append(item)
    except OSError:
        _gap()
    byhost = home / "Library/Preferences/ByHost"
    try:
        if byhost.is_dir() and not byhost.is_symlink():
            for child in sorted(byhost.iterdir()):
                if child.name.startswith(("com.anthropic.claudefordesktop", "com.anthropic.claude.")) and child.name.endswith(".plist"):
                    # Redact hardware UUID in ByHost filename
                    item = path_item(child, "~/Library/Preferences/ByHost/com.anthropic.claudefordesktop*.plist")
                    if item:
                        pref_items.append(item)
    except OSError:
        _gap()
    active_domains = _detect_mac_defaults_domains(run_cmd_fn)
    for dom in active_domains:
        pref_items.append({
            "label": f"cfprefsd 内存偏好域：{dom}",
            "kind": "defaults_domain",
            "_domain": dom,
        })
    add_group("preferences_and_cfprefsd", "系统偏好 plist、ByHost 更新器记录与 cfprefsd 缓存", pref_items)

    # 5. macOS Keychain allowlisted Claude entries (metadata only, never decrypts)
    kc_items: List[Dict[str, Any]] = []
    kc_services: List[str] = []
    has_hw_key = False
    if include_keychain:
        kc_services, has_hw_key = _inspect_mac_keychain_items(run_cmd_fn, include_cli=include_cli)
        for svce in kc_services:
            kc_items.append({
                "label": f"Keychain 通用密码项：{svce}",
                "kind": "keychain",
                "_service": svce,
            })
    add_group("keychain", "macOS 钥匙串 Claude 加密根密钥（Claude Safe Storage 等）", kc_items)

    # 6. Optional: Claude Code CLI & Browser NativeMessagingHosts manifests
    cli_items: List[Dict[str, Any]] = []
    if include_cli:
        for rel in (
            ".claude",
            ".claude.json",
            ".anthropic",
            ".config/claude",
            ".config/claude-code",
            ".local/share/claude",
            ".local/state/claude",
            ".cache/claude",
            ".cache/claude-cli-nodejs",
            "Library/Caches/claude-cli-nodejs",
            "Library/Application Support/claude-code",
            "Library/Application Support/claude-cli-nodejs",
        ):
            item = path_item(home / rel, "~/" + rel)
            if item:
                cli_items.append(item)
        try:
            for child in sorted(home.iterdir()):
                if child.name.startswith(".claude.json.backup"):
                    item = path_item(child, "~/.claude.json.backup*")
                    if item:
                        cli_items.append(item)
        except OSError:
            _gap()
        for browser_name, rel_dir in _MAC_BROWSER_NMH_DIRS:
            nmh = home / rel_dir
            try:
                if nmh.is_dir() and not nmh.is_symlink():
                    for child in sorted(nmh.iterdir()):
                        if child.name.startswith("com.anthropic.claude") and child.name.endswith(".json"):
                            item = path_item(child, f"{browser_name} NativeMessagingHosts/com.anthropic.claude*.json")
                            if item:
                                cli_items.append(item)
            except OSError:
                _gap()
    add_group("cli_and_bridge", "Claude Code CLI 本地状态与浏览器扩展桥接清单（可选）", cli_items)

    # 7. Optional: Surgical browser site-data cleanup (Safari / Chromium / Firefox risk domains only)
    browser_items: List[Dict[str, Any]] = []
    browser_tcc_denied = False
    if include_browsers:
        safari_items, browser_tcc_denied = _discover_mac_safari_and_webkit_items(home)
        browser_items.extend(safari_items)
        for bname, brel, bprocs in _MAC_CHROMIUM_ROOTS:
            browser_items.extend(_discover_chromium_browser_items(bname, home / brel, bprocs))
        for bname, brel, bprocs in _MAC_FIREFOX_ROOTS:
            browser_items.extend(_discover_firefox_browser_items(bname, home / brel, bprocs))
    add_group(
        "browser_site_data",
        "浏览器关联站点定向清理（Safari / Chrome / Arc / Edge / Firefox，仅删关联域名）",
        browser_items,
    )

    return groups, active_domains, kc_services, has_hw_key, browser_tcc_denied


def _discover_win_targets(
    home: Path,
    tmpdir: Path,
    include_cli: bool,
    include_browsers: bool = True,
) -> List[Dict[str, Any]]:
    appdata = Path(os.environ.get("APPDATA") or (home / "AppData/Roaming"))
    localappdata = Path(os.environ.get("LOCALAPPDATA") or (home / "AppData/Local"))
    groups: List[Dict[str, Any]] = []

    def path_item(path: Path, label: str) -> Optional[Dict[str, Any]]:
        if not _path_exists_lstat(path):
            return None
        return {
            "label": label,
            "kind": "path",
            "_real_path": path,
        }

    core_items: List[Dict[str, Any]] = []
    for cand, label in (
        (appdata / "Claude", r"%APPDATA%\Claude"),
        (localappdata / "AnthropicClaude", r"%LOCALAPPDATA%\AnthropicClaude"),
        (localappdata / "Claude", r"%LOCALAPPDATA%\Claude"),
        (localappdata / "Claude-3p", r"%LOCALAPPDATA%\Claude-3p"),
        (localappdata / "Claude-Data", r"%LOCALAPPDATA%\Claude-Data"),
    ):
        item = path_item(cand, label)
        if item:
            core_items.append(item)

    pkgs = localappdata / "Packages"
    try:
        if pkgs.is_dir() and not pkgs.is_symlink():
            for pkg in sorted(pkgs.iterdir()):
                if pkg.name.startswith("Claude_"):
                    for sub, label in (
                        (pkg / "LocalCache/Roaming/Claude", r"%LOCALAPPDATA%\Packages\Claude_*\LocalCache\Roaming\Claude"),
                        (pkg / "LocalCache/Local/Claude", r"%LOCALAPPDATA%\Packages\Claude_*\LocalCache\Local\Claude"),
                        (pkg / "LocalCache/Local/Claude-3p", r"%LOCALAPPDATA%\Packages\Claude_*\LocalCache\Local\Claude-3p"),
                    ):
                        item = path_item(sub, label)
                        if item:
                            core_items.append(item)
    except OSError:
        _gap()
    groups.append({"id": "desktop_core", "title": "桌面端核心指纹、MSIX 容器与遥测数据", "items": core_items})

    cache_items: List[Dict[str, Any]] = []
    updater = path_item(localappdata / "claude-desktop-updater", r"%LOCALAPPDATA%\claude-desktop-updater")
    if updater:
        cache_items.append(updater)
    groups.append({"id": "caches_and_state", "title": "更新器与本地缓存", "items": cache_items})

    cli_items: List[Dict[str, Any]] = []
    if include_cli:
        for cand, label in (
            (home / ".claude", r"%USERPROFILE%\.claude"),
            (home / ".claude.json", r"%USERPROFILE%\.claude.json"),
            (home / ".anthropic", r"%USERPROFILE%\.anthropic"),
            (localappdata / "claude-cli-nodejs", r"%LOCALAPPDATA%\claude-cli-nodejs"),
        ):
            item = path_item(cand, label)
            if item:
                cli_items.append(item)
        try:
            for child in sorted(home.iterdir()):
                if child.name.startswith(".claude.json.backup"):
                    item = path_item(child, r"%USERPROFILE%\.claude.json.backup*")
                    if item:
                        cli_items.append(item)
        except OSError:
            _gap()
    groups.append({"id": "cli_and_bridge", "title": "Claude Code CLI 本地状态（可选）", "items": cli_items})

    browser_items: List[Dict[str, Any]] = []
    if include_browsers:
        for bname, brel, bprocs in _WIN_CHROMIUM_ROOTS:
            browser_items.extend(_discover_chromium_browser_items(bname, localappdata / brel, bprocs))
        browser_items.extend(_discover_firefox_browser_items("Firefox", appdata / "Mozilla/Firefox", ("firefox.exe",)))
    groups.append({
        "id": "browser_site_data",
        "title": "浏览器关联站点定向清理（Chrome / Edge / Brave / Arc / Firefox，仅删关联域名）",
        "items": browser_items,
    })
    return groups


def _execute_fs_or_browser_item(
    item: Dict[str, Any],
    allowed_roots: Sequence[Path],
) -> Tuple[bool, str]:
    kind = item["kind"]
    real_p: Path = item["_real_path"]
    if kind in ("path", "browser_path", "safari_hash_salt"):
        return _safe_remove_path(real_p, allowed_roots)
    if kind == "cache_alias_symlink":
        if (real_p.name != "Cache" or real_p.parent.name not in {"Claude", "Claude-3p", "Claude-Data"}
                or not _is_within_boundary(real_p, allowed_roots)):
            return False, "boundary_rejected"
        try:
            st = real_p.lstat()
            if not stat.S_ISLNK(st.st_mode) or os.readlink(real_p) != "Cache.noindex":
                return False, "boundary_rejected"
            real_p.unlink()
            return True, "removed"
        except FileNotFoundError:
            return False, "already_absent"
        except PermissionError:
            return False, "permission_denied"
        except OSError:
            return False, "io_error"
    if kind == "webkit_origin_dir":
        return _safe_remove_path(real_p, allowed_roots)
    if kind == "browser_sqlite":
        return _execute_browser_sqlite_clean(item, allowed_roots)
    if kind in {"safari_binarycookies", "safari_closed_tabs", "safari_template_icons", "safari_hsts"}:
        if not _path_exists_lstat(real_p):
            return False, "already_absent"
        try:
            raw_data = real_p.read_bytes()
        except PermissionError:
            return False, "permission_denied"
        except OSError:
            return False, "io_error"
        if kind == "safari_binarycookies":
            rm_cnt, new_data = _filter_binarycookies_bytes(raw_data)
            err_fmt, err_chg = "binarycookies_format_unverified", "cookies_changed"
        elif kind == "safari_closed_tabs":
            rm_cnt, new_data = _filter_closed_tabs_plist(raw_data)
            err_fmt, err_chg = "plist_format_unverified", "plist_changed"
        elif kind == "safari_template_icons":
            rm_cnt, new_data = _filter_template_icons_plist(raw_data)
            err_fmt, err_chg = "plist_format_unverified", "plist_changed"
        else:
            rm_cnt, new_data = _filter_hsts_plist(raw_data)
            err_fmt, err_chg = "plist_format_unverified", "plist_changed"
        if new_data is None:
            return False, err_fmt
        if (item.get("record_count") is not None and rm_cnt != item.get("record_count")) or rm_cnt == 0:
            return False, err_chg
        return _atomic_replace_bytes(real_p, new_data, allowed_roots)
    return False, f"unsupported_kind:{kind}"


_NOTES = {
    "file_access": "部分文件无法完整枚举，数量未知，已保留相关范围。",
    "browser_read": "部分浏览器数据拒读、格式不支持或超出读取上限，结果未核实。",
    "safari": "Safari 部分数据读取被拒，该范围的内容未知。",
    "orion": "Orion 部分数据读取被拒，该范围的内容未知。",
    "preferences": "系统偏好列表不可用，偏好状态未核实。",
    "keychain": "钥匙串元数据未能完整读取，相关状态未核实。",
    "protected_key": "受系统保护的钥匙串项目不在可处理范围内。",
    "process": "未能确认相关进程状态，跳过关联写入。",
    "truncated": "目录枚举超出上限，数量仅为下界，保留未核实范围。",
    "changed": "复检发现清单外的新项目，已保留，请重新预览。",
}
_DAEMONS = {"cookied", "com.apple.WebKit.Networking", "cfprefsd"}
_NON_QUITTABLE_HELPERS = (_MAC_CLAUDE_PROC_NAMES - {"Claude"}) | {"Claude Native Host", "cowork-svc.exe"}
_NON_GUI_PROCS = _DAEMONS | _NON_QUITTABLE_HELPERS
_LIMIT = 25000


def _roots(plat, home, tmp):
    roots = [home, tmp]
    if plat == "win32":
        roots += [Path(os.environ.get("APPDATA") or home / "AppData/Roaming"),
                  Path(os.environ.get("LOCALAPPDATA") or home / "AppData/Local")]
    return roots


def _processes(plat, names, runner):
    """None means unknown. Empty or unparsable process output never proves exit."""
    found = {}
    try:
        if plat == "win32":
            rc, text, _ = runner(["tasklist", "/FO", "CSV", "/NH"], 5)
            if rc or not text.strip():
                return None
            wanted = {name.lower(): name for name in names}
            for row in csv.reader(text.splitlines()):
                if len(row) < 2 or not row[1].isdigit():
                    return None
                if row[0].lower() in wanted:
                    found[int(row[1])] = wanted[row[0].lower()]
        else:
            rc, text, _ = runner(["/bin/ps", "-axo", "pid=,uid=,comm="], 4)
            if rc or not text.strip():
                return None
            for line in text.splitlines():
                if not line.strip():
                    continue
                pid, uid, cmd = line.strip().split(None, 2)
                if int(uid) != getattr(os, "getuid", lambda: 0)() or int(pid) == os.getpid():
                    continue
                name = os.path.basename(cmd)
                if name == "chrome-native-host" and "/Claude.app/" in cmd:
                    name = "Claude Native Host"
                if name in names:
                    found[int(pid)] = name
        return found
    except (OSError, ValueError, TypeError, AttributeError, csv.Error):
        return None


def _request_exit(plat, running, runner, cancel):
    """Only request a normal GUI quit. No signals, service stop or escalation."""
    requested = set()
    for pid, name in running.items():
        if cancel.is_set():
            break
        if name in _NON_GUI_PROCS or name in requested:
            continue
        if plat == "darwin":
            # Names come exclusively from the built-in foreground app list.
            cmd = ["/usr/bin/osascript", "-e",
                   f'if application "{name}" is running then tell application "{name}" to quit']
        else:
            cmd = ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
                   f"$p=Get-Process -Id {int(pid)} -ErrorAction Stop; "
                   f"if ($p.ProcessName -eq '{Path(name).stem}') {{[void]$p.CloseMainWindow()}}"]
        runner(cmd, 5)
        requested.add(name)
    return requested


def _identity(path, roots, *, recursive=False, sqlite=False, cache=False, allow_plugin_cache=False):
    """Bind consent to object identity and metadata. Never read file contents."""
    root = next((r for r in roots if path != r and r in path.parents), None)
    if root is None or not _is_within_boundary(path, roots):
        raise ValueError("boundary")
    # A link even within home must not redirect an approved cache to a user project.
    parent = root
    for part in path.relative_to(root).parts[:-1]:
        parent /= part
        if parent.is_symlink() or getattr(parent, "is_junction", lambda: False)():
            raise ValueError("linked parent")
    digest = hashlib.sha256()
    todo = [path]
    visited = 0
    if sqlite:
        for ext in ("-wal", "-journal"):
            sidecar = Path(str(path) + ext)
            try:
                sidecar.lstat()
            except FileNotFoundError:
                continue
            todo.append(sidecar)
    while todo:
        node = todo.pop()
        st = node.lstat()
        if (not (stat.S_ISDIR(st.st_mode) or stat.S_ISREG(st.st_mode)) or
                getattr(st, "st_file_attributes", 0) & 0x400 or
                (stat.S_ISREG(st.st_mode) and st.st_nlink > 1)):
            raise ValueError("unverified object")
        digest.update(repr((str(node), st.st_dev, st.st_ino, st.st_size, st.st_mode,
                            st.st_mtime_ns, st.st_ctime_ns)).encode("utf-8", "surrogateescape"))
        if recursive and stat.S_ISDIR(st.st_mode):
            children = []
            for child in node.iterdir():
                visited += 1
                if visited > _LIMIT:
                    _gap("truncated")
                    raise ValueError("truncated")
                if cache and not re.fullmatch(
                        r"(?:Cache_Data|No_Vary_Search|journal\.baj|snapshot\.baf|js|wasm|webui_js|electron-preload|index(?:-dir)?|the-real-index|data_[0-9]+|f_[a-f0-9]+|[a-f0-9]{16}_[0-9]+|[a-f0-9]{64}-[a-f0-9]{64}\.cache)",
                        child.name, re.I):
                    raise ValueError("unclassified cache content")
                if (not allow_plugin_cache and (
                        child.name.lower() in {"skills", "agents", "commands", "memory", "claude.md", "settings.json"}
                        or child.suffix.lower() in {".md", ".docx", ".pdf", ".pages", ".xlsx"})):
                    raise ValueError("protected")
                children.append(child)
            todo.extend(sorted(children))
    return digest.digest()


def _file_row(path, label, category):
    return {"kind": "path", "_real_path": path, "label": label, "_category": category}


def _children(path):
    children = []
    for child in path.iterdir():
        if len(children) >= _LIMIT:
            _gap("truncated")
            raise ValueError("truncated")
        children.append(child)
    return sorted(children)


def _personal_items(path, roots):
    """Enumerate personal files without exposing their names or removing parents."""
    todo = [path]
    seen = 0
    while todo:
        parent = todo.pop()
        try:
            _identity(parent, roots)
            for child in _children(parent):
                seen += 1
                if seen > _LIMIT:
                    _gap("truncated")
                    return
                relative = child.relative_to(path).parts
                category, label = "protected", "未知文件或个人资料（保留）"
                if child.is_symlink() or getattr(child, "is_junction", lambda: False)():
                    label = "链接或未知目标（保留）"
                elif relative[0] in {"skills", "agents", "commands", "CLAUDE.md"}:
                    label = "个人指令、技能与创作（保留）"
                elif len(relative) == 3 and relative[0] == "projects" and child.name == "memory":
                    label = "项目记忆（保留）"
                elif child.is_dir() and (relative == ("projects",) or
                                         (len(relative) == 2 and relative[0] == "projects") or
                                         relative in {("state",), ("backups",)}):
                    todo.append(child)
                    continue
                elif child.is_file():
                    if relative == ("settings.json",):
                        category, label = "config", "CLI 个人设置"
                    elif relative == ("state", "unattended-serving-consent.json"):
                        category, label = "desktop", "无人值守服务硬件绑定记录"
                    elif len(relative) == 2 and relative[0] == "backups" and child.name.startswith(".claude.json.backup"):
                        category, label = "backups", "CLI 配置备份"
                    elif len(relative) == 3 and relative[0] == "projects" and child.suffix == ".jsonl":
                        category, label = "history", "项目会话记录"
                yield _file_row(child, label, category)
        except (OSError, ValueError):
            _gap()


def _classify(group, item, roots):
    kind = item["kind"]
    path = item.get("_real_path")
    if kind == "keychain":
        yield dict(item, _category="keychain", label="已识别的应用钥匙串项目")
    elif kind in {"launch_agent", "launchctl_job"}:
        yield dict(item, _category="startup")
    elif group == "preferences_and_cfprefsd":
        yield dict(item, _category="preferences", label="应用整组偏好" if kind == "defaults_domain" else "应用偏好文件")
    elif group == "browser_site_data":
        yield dict(item, _category="browser")
    elif group == "logs_and_crash":
        if path.is_file() and path.suffix.lower() in {".log", ".ips", ".crash", ".plist"}:
            yield dict(item, _category="logs")
        elif path.is_dir() and not path.is_symlink():
            try:
                _identity(path, roots)
                for child in _children(path):
                    if child.is_file() and child.suffix.lower() == ".log":
                        yield _file_row(child, "应用诊断日志", "logs")
                    else:
                        yield _file_row(child, "未知内容（保留）", "protected")
            except (OSError, ValueError):
                _gap()
        else:
            yield dict(item, _category="protected")
    elif group == "cli_and_bridge":
        if path.name == ".claude" and path.is_dir() and not path.is_symlink():
            yield from _personal_items(path, roots)
        elif path.name == ".claude.json" and path.is_file():
            yield dict(item, _category="config")
        elif path.name.startswith(".claude.json.backup") and path.is_file():
            yield dict(item, _category="backups")
        else:
            yield dict(item, _category="protected")
    elif group == "desktop_core" and path.is_dir() and not path.is_symlink():
        # Never recursively remove a mixed application root.
        try:
            _identity(path, roots)
            for child in _children(path):
                if child.name in {
                    "Cache", "Cache.noindex", "Code Cache", "GPUCache",
                    "DawnGraphiteCache", "GraphiteDawnCache", "DawnWebGPUCache",
                } and not child.is_symlink():
                    yield _file_row(child, f"桌面应用可再生成缓存 ({child.name})", "cache")
                elif child.name == "Cache" and child.is_symlink():
                    try:
                        target_link = os.readlink(child)
                    except OSError:
                        target_link = ""
                    if target_link == "Cache.noindex" and path.name in {"Claude", "Claude-3p", "Claude-Data"}:
                        yield {"kind": "cache_alias_symlink", "_real_path": child,
                               "label": "桌面应用缓存符号链接 (Cache -> Cache.noindex)", "_category": "cache"}
                    else:
                        yield _file_row(child, "未知文件或混合内容（保留）", "protected")
                elif child.name == "local-agent-mode-sessions" and child.is_dir() and not child.is_symlink():
                    try:
                        _identity(child, roots)
                        for sub in _children(child):
                            if sub.name == "skills-plugin" and sub.is_dir() and not sub.is_symlink():
                                sp_children = _children(sub)
                                if sp_children and all(
                                    c.is_dir() and not c.is_symlink() and _UUID_RE.fullmatch(c.name)
                                    for c in sp_children
                                ):
                                    row = _file_row(sub, "桌面应用 Cowork 插件技能缓存 (local-agent-mode-sessions/skills-plugin，含旧 UUID)", "desktop")
                                    row["_plugin_cache"] = True
                                    yield row
                                else:
                                    yield _file_row(sub, "桌面应用内置技能插件 (local-agent-mode-sessions/skills-plugin，含非 UUID 项，保留)", "protected")
                            elif _UUID_RE.fullmatch(sub.name):
                                yield _file_row(sub, "桌面应用本地存储 (local-agent-mode-sessions/账号会话目录)", "desktop")
                            else:
                                yield _file_row(sub, "桌面应用本地存储 (local-agent-mode-sessions 子项)", "desktop")
                    except (OSError, ValueError):
                        _gap()
                elif child.name in {"config.json", "Preferences", "Local State", "claude_desktop_config.json"} and child.is_file():
                    yield _file_row(child, f"桌面应用个人设置 ({child.name})", "config")
                elif child.name in {
                    "IndexedDB", "Local Storage", "Session Storage", "Cookies",
                    "Cookies-journal", "Cookies-wal", "Cookies-shm",
                    "Network", "DIPS", "DIPS-wal", "DIPS-journal",
                    "SharedStorage", "SharedStorage-wal", "Trust Tokens", "Trust Tokens-journal",
                    "Service Worker", "WebStorage", "blob_storage",
                    "sentry", "fcache", "ant-did",
                    "claude-code-sessions", "plugin-list",
                    "scheduled-task-grants", "spaces-present", "claude-code",
                    "Crashpad", "Extension State", "File System", "shared_proto_db",
                    "GPUPersistentCache", "Shared Dictionary", "VideoDecodeStats",
                    "downloads-under-way",
                } or ((child.name in {
                    "ant-device-registry.json", "ant-device-key-generation.json",
                    "ant-device-key-read.json", "bridge-state.json",
                    "cowork-enabled-cli-ops.json", "cowork-memory-resets.json",
                    "plan-usage-history.json", "vm-support-probe.json",
                    "ssh-remote-server-state.json", "artifact-apps-installed.json",
                    "git-worktrees.json", "last-good-load.json", "window-state.json",
                    "remote-file-download-parts.json", "Network Persistent State",
                    "TransportSecurity", "declarative_performance_observer.db",
                    "declarative_performance_observer.db-journal",
                    "declarative_performance_observer.db-wal",
                    "declarative_performance_observer.db-shm",
                    "running-app.lock", "buddy-state",
                } or child.name.startswith("mark-")) and child.is_file()):
                    yield _file_row(child, f"桌面应用本地存储 ({child.name})", "desktop")
                else:
                    yield _file_row(child, "未知文件或混合内容（保留）", "protected")
        except (OSError, ValueError):
            _gap()
    elif group == "caches_and_state":
        if (path.parent.name == "Caches" and path.name in {"Claude", "com.anthropic.claudefordesktop"}
                and path.is_dir() and not path.is_symlink()):
            try:
                _identity(path, roots)
                for child in _children(path):
                    if child.name in {"Cache.db", "Cache.db-wal", "Cache.db-shm", "Cache", "GPUCache", "Code Cache"}:
                        yield _file_row(child, f"桌面应用可再生成缓存 ({child.name})", "cache")
                    elif child.name == "fsCachedData" and child.is_dir() and not child.is_symlink():
                        yield _file_row(child, "桌面应用网络缓存 (fsCachedData)", "desktop")
                    else:
                        yield _file_row(child, "其他缓存目录内容（保留）", "protected")
            except (OSError, ValueError):
                _gap()
        elif (path.parent.name == "Caches" and path.name.startswith("com.anthropic.claudefordesktop.")
                and not path.is_symlink()):
            yield _file_row(path, f"桌面应用更新器缓存 ({path.name})", "desktop")
        elif (path.parent.name in {"HTTPStorages", "Saved Application State", "Cookies", "WebKit"}
                and path.name.startswith(("com.anthropic.claudefordesktop", "com.anthropic.claude."))
                and not path.is_symlink()):
            yield _file_row(path, f"桌面应用系统状态 ({path.parent.name}/{path.name})", "desktop")
        elif (path.name.startswith("com.anthropic.claudefordesktop")
                and path.suffix.lower() in {".sfl2", ".sfl3", ".sfl4"} and path.is_file()):
            yield _file_row(path, f"系统最近使用记录 ({path.name})", "desktop")
        else:
            yield dict(item, _category="protected", label="其他应用状态或混合内容（保留）")
    else:
        yield dict(item, _category="protected", label="未知文件或受保护的项目")

def _stamp(item, roots):
    kind = item["kind"]
    path = item.get("_real_path")
    if path is None:
        return item.get("_domain") or item.get("_service")
    if kind == "cache_alias_symlink":
        if (path.name != "Cache" or path.parent.name not in {"Claude", "Claude-3p", "Claude-Data"}
                or not _is_within_boundary(path, roots)):
            raise ValueError("boundary")
        root = next((r for r in roots if path != r and r in path.parents), None)
        if root is None:
            raise ValueError("boundary")
        parent = root
        for part in path.relative_to(root).parts[:-1]:
            parent /= part
            if parent.is_symlink() or getattr(parent, "is_junction", lambda: False)():
                raise ValueError("linked parent")
        st = path.lstat()
        target = os.readlink(path)
        if not stat.S_ISLNK(st.st_mode) or target != "Cache.noindex":
            raise ValueError("unverified symlink")
        return hashlib.sha256(repr((str(path), st.st_dev, st.st_ino, st.st_mode, target)).encode("utf-8", "surrogateescape")).digest()
    if item["kind"] in {"launch_agent", "browser_sqlite", "safari_binarycookies",
                        "safari_closed_tabs", "safari_template_icons", "safari_hsts",
                        "safari_hash_salt"} or item["_category"] in {
            "config", "history", "backups", "preferences", "logs"}:
        if not stat.S_ISREG(path.lstat().st_mode):
            raise ValueError("expected regular file")
    return _identity(path, roots, recursive=item["_category"] != "protected",
                     sqlite=kind == "browser_sqlite", cache=item["_category"] == "cache",
                     allow_plugin_cache=bool(item.get("_plugin_cache")))


def _key(item):
    return (item["kind"], item.get("_real_path"), item.get("_domain"), item.get("_service"))


def _browser_uncertain(item, gaps):
    owners = item.get("_browser_procs", ())
    return ("browser_read" in gaps or ("safari" in gaps and "Safari" in owners)
            or ("orion" in gaps and "Orion" in owners))


def _inventory(scope, runner, *, preview=False):
    plat, home, tmp, opts = scope
    cli, keychain, browsers, auth, _ = opts
    roots = _roots(plat, home, tmp)
    gaps = set()
    token = _gaps.set(gaps)
    groups, items = [], []
    owners = {"Claude.exe", "cowork-svc.exe"} if plat == "win32" else _MAC_CLAUDE_PROC_NAMES | {"Claude Native Host"}
    try:
        if plat == "darwin":
            source, _, _, hardware, denied = _discover_mac_targets(home, tmp, cli, keychain, browsers, runner)
            if denied:
                gaps.add("safari")
            if hardware:
                gaps.add("protected_key")
        elif plat == "win32":
            source = _discover_win_targets(home, tmp, cli, browsers)
        else:
            source = []
        seen = set()
        for group in source:
            public = []
            for original in group["items"]:
                for item in _classify(group["id"], original, roots):
                    if _key(item) in seen:
                        continue
                    seen.add(_key(item))
                    category = item["_category"]
                    kind = item["kind"]
                    path = item.get("_real_path")
                    records = kind in {"browser_sqlite", "safari_binarycookies",
                                       "safari_closed_tabs", "safari_template_icons", "safari_hsts"}
                    unit = "system" if path is None else "records" if records else (
                        "directories" if path.is_dir() else "files")
                    disposition = "selected" if category == "cache" or category in auth else "retained"
                    if category == "protected":
                        item["_stamp"] = None
                    else:
                        try:
                            item["_stamp"] = _stamp(item, roots)
                        except ValueError as exc:
                            item["_stamp"] = None
                            if str(exc) == "protected":
                                disposition = "retained"
                            else:
                                disposition = "unverified"
                                gaps.add("file_access")
                        except OSError:
                            item["_stamp"] = None
                            disposition = "unverified"
                            gaps.add("file_access")
                    if category == "browser" and _browser_uncertain(item, gaps):
                        disposition = "unverified"
                    item["_owners"] = set(item.get("_browser_procs", owners))
                    count = item["record_count"] if records else 1
                    row = dict(label=item["label"], kind=kind, unit=unit, count=count, disposition=disposition)
                    public.append(row)
                    items.append(dict(item, **row))
            if public:
                groups.append(dict(id=group["id"], title=group["title"], items=public, item_count=len(public)))
    finally:
        _gaps.reset(token)
    selected = [i for i in items if i["disposition"] == "selected"]
    selected_owners = {n for i in selected for n in i["_owners"]}
    names = {n for i in items if i["_category"] != "protected" for n in i["_owners"]}
    all_running = _processes(plat, names, runner) if names and source else {}
    if all_running is None:
        running = None
        gaps.add("process")
        retained_process_names = []
        background_process_names = []
    else:
        running = {p: n for p, n in all_running.items() if n in selected_owners}
        background_process_names = sorted(set(running.values()) & _NON_QUITTABLE_HELPERS)
        retained_process_names = sorted((set(all_running.values()) - set(running.values())) - _NON_GUI_PROCS)
    categories = []
    for category, (title, impact) in CATEGORIES.items():
        n = sum(i["_category"] == category and i["disposition"] != "unverified" for i in items)
        if n:
            categories.append(dict(id=category, title=title, impact=impact, count=n))
    # Occupancy is informational. Authorization and execution still recheck processes.
    active = set((running or {}).values())
    for entry, row in zip(items, (row for group in groups for row in group["items"])):
        if entry["disposition"] == "selected":
            row["availability"] = ("unknown" if running is None else
                                   "busy" if active & entry["_owners"] else "ready")
            if preview and _is_safari_path_checked(entry):
                if row["availability"] == "ready":
                    row["availability"], row["availability_detail"] = _safari_item_availability(entry)
                elif row["availability"] == "busy":
                    row["availability_detail"] = ("Safari 正在运行，退出后仍需复查数据库占用"
                                                  if entry.get("kind") == "browser_sqlite"
                                                  else "Safari 正在运行，退出后仍需复查文件占用")
    manifest = sorted(repr((_key(i), i["_stamp"], i["_category"], i["disposition"], i["count"],
                            sorted(i["_owners"]))) for i in items)
    digest = hashlib.sha256(repr((manifest, sorted(gaps))).encode()).digest()
    retained = sum(i["disposition"] == "retained" for i in items)
    supported = plat in {"win32", "darwin"}
    summary = ("当前平台暂不支持清理" if not supported else
               "部分范围未核实" if gaps else "请核对所选范围" if selected else
               "仅有保留项，未执行" if retained else "本次所选范围未发现可处理项")
    public = {
        "platform": {"win32": "windows", "darwin": "macos"}.get(plat, plat),
        "supported": supported, "include_cli": cli, "include_keychain": keychain and plat == "darwin",
        "include_browsers": browsers, "groups": groups, "categories": categories, "summary": summary,
        "process_state": "unknown" if running is None else "running" if running else "stopped",
        "running_process_names": sorted(set((running or {}).values()) - _NON_GUI_PROCS),
        "background_process_names": background_process_names,
        "retained_process_names": retained_process_names,
        "running_process_count": len(running) if running is not None else None,
        "total_items": len(items), "selected_count": len(selected), "retained_count": retained,
        "unverified_count": len(gaps), "browser_tcc_denied": "safari" in gaps,
        "browser_denied_apps": [app for app in ("Safari", "Orion") if app.lower() in gaps],
        "clean": supported and not items and not gaps,
        "manual_boundaries": [_NOTES[g] for g in sorted(gaps)] + list(_MANUAL_BOUNDARIES),
    }
    return public, selected, digest, running, gaps, items


def _bind(digest, running):
    processes = None if running is None else sorted(running.items())
    return hashlib.sha256(digest + repr(processes).encode()).digest()


def _scope(include_cli, include_keychain, include_browsers, authorized, allow_quit,
           home, tmpdir, platform_name):
    opts = options(include_cli, include_keychain, include_browsers, authorized, allow_quit)
    return (platform_name or sys.platform, Path(home or Path.home()).absolute(),
            Path(tmpdir or tempfile.gettempdir()).absolute(), opts)


def preview_cleanup(include_cli=None, include_keychain=None, include_browsers=None, *,
                    authorized=None, allow_quit=None, home=None, tmpdir=None,
                    platform_name=None, run_cmd_fn=None):
    scope = _scope(include_cli, include_keychain, include_browsers, authorized, allow_quit,
                   home, tmpdir, platform_name)
    public, selected, digest, running, _, _ = _inventory(scope, run_cmd_fn or _default_run_cmd, preview=True)
    public["expires_in_sec"] = confirmations.TTL
    public["confirm_token"] = (confirmations.issue(scope, _bind(digest, running)) if selected else None)
    return public


def cleanup_status(confirm, *, cancel=False):
    return confirmations.status(confirm, cancel=cancel)


def execute_cleanup(confirm, include_cli=None, include_keychain=None, include_browsers=None, *,
                    authorized=None, allow_quit=None, home=None, tmpdir=None,
                    platform_name=None, run_cmd_fn=None, on_complete=None):
    scope = _scope(include_cli, include_keychain, include_browsers, authorized, allow_quit,
                   home, tmpdir, platform_name)

    def _run(t):
        res = _execute(t, run_cmd_fn or _default_run_cmd)
        if on_complete is not None:
            on_complete(res)
        return res

    return confirmations.run(confirm, scope, _run)


def _apply(item, roots, runner):
    kind = item["kind"]
    if kind == "defaults_domain":
        # Never delete other domains or currentHost data absent from this preview.
        rc, _, _ = runner(["/usr/bin/defaults", "delete", item["_domain"]], 4)
        return rc == 0, "偏好操作未完成"
    if kind == "keychain":
        rc, _, _ = runner(["/usr/bin/security", "delete-generic-password", "-s", item["_service"]], 5)
        return rc == 0, "钥匙串操作未完成"
    if kind == "launchctl_job":
        job = item.get("_service")
        if job not in _MAC_INACTIVE_LAUNCHCTL_ALLOWLIST:
            return False, "invalid_job"
        if job not in _discover_mac_inactive_launchctl_jobs(runner):
            return False, "busy"
        rc, _, _ = runner(["/bin/launchctl", "remove", job], 4)
        return rc == 0, "未能移除未运行的更新作业"
    if kind == "launch_agent":
        path = item["_real_path"]
        rc, _, _ = runner(["/bin/launchctl", "bootout", f"gui/{getattr(os, 'getuid', lambda: 0)()}", str(path)], 4)
        if rc != 0:
            return False, "未能确认卸载启动项，保留原文件"
        if _stamp(item, roots) != item["_stamp"]:
            return False, "启动项已卸载，文件已变化，未移除文件"
        return _safe_remove_path(path, roots)
    return _execute_fs_or_browser_item(item, roots)


def _execute(ticket, runner):
    scope = ticket.scope
    plat, home, tmp, opts = scope
    roots = _roots(plat, home, tmp)
    initial, selected, digest, running, gaps, before = _inventory(scope, runner)
    notes = list(initial["manual_boundaries"])
    exited, problems = [], []
    attempted_write = False
    counts = dict(selected=len(selected), verified_done=0, failed=0, skipped=0, unverified=0,
                  retained=initial["retained_count"], unreadable_scopes=len(gaps))
    units = dict(records=0, files=0, directories=0, system=0)

    def result(status, title):
        mutated = bool(attempted_write or exited or counts["verified_done"] or counts["failed"] or counts["unverified"])
        return dict(status=status, summary=title, counts=counts, units=units, exited_apps=exited,
                    stopped_processes=len(exited), failed_items=problems, manual_notes=notes,
                    mutated=mutated,
                    ok=status in {"DONE", "DONE_RETAINED", "EMPTY"}, clean=status in {"DONE", "EMPTY"})

    def stop(title):
        counts["skipped"] = len(selected)
        return result("CANCELLED" if ticket.cancel.is_set() else "RECONFIRM", title)

    if _bind(digest, running) != ticket.digest:
        return stop("清单或进程已变化，未执行，请重新预览")
    if ticket.cancel.is_set():
        return stop("已取消，未执行")
    release_until = 0
    if running and opts[-1]:
        owners = {n for i in selected for n in i["_owners"]}
        requested = _request_exit(plat, {p: n for p, n in running.items() if n in owners}, runner, ticket.cancel)
        if requested:
            if "Safari" in requested and any(_is_safari_path_checked(i) for i in selected):
                # A normal quit can return while Safari is still releasing its files.
                release_until = time.monotonic() + 2
                while time.monotonic() < release_until and _processes(plat, {"Safari"}, runner):
                    if ticket.cancel.wait(0.15):
                        break
            _, _, new_digest, current, _, _ = _inventory(scope, runner)
            if current is not None:
                exited.extend(sorted(requested - set(current.values())))
            else:
                notes.append("已请求正常退出，但无法核实退出结果。")
            if (new_digest != digest or current is None or
                    not current.items() <= running.items()):
                return stop("请求退出后清单或进程发生变化，工具未写入数据，请重新预览")
    pending = []
    for index, item in enumerate(selected):
        if ticket.cancel.is_set():
            counts["skipped"] += len(selected) - index
            notes.append("已停止后续操作，已发生的变更不会自动回滚。")
            break
        current = _processes(plat, item["_owners"], runner)
        if current is None or running is None or current:
            reason = ("进程状态未知" if current is None or running is None else
                      "Safari 仍在运行，请退出后重新预览" if _is_safari_path_checked(item) else "应用或后台服务仍在运行")
            counts["skipped"] += 1
            problems.append(dict(label=item["label"], reason=reason))
            continue
        try:
            same = _stamp(item, roots) == item["_stamp"]
            if same and _is_safari_path_checked(item):
                state, detail = _safari_item_availability(item)
                while state == "busy" and time.monotonic() < release_until and not ticket.cancel.wait(0.15):
                    state, detail = _safari_item_availability(item)
                if state != "ready":
                    counts["skipped"] += 1
                    problems.append(dict(label=item["label"], reason=detail))
                    continue
                # The file and the foreground process can both change while waiting.
                current = _processes(plat, item["_owners"], runner)
                if current is None or current:
                    counts["skipped"] += 1
                    reason = "Safari 已重新启动，请退出后重新预览" if current else "无法确认 Safari 是否已退出，请重新预览"
                    problems.append(dict(label=item["label"], reason=reason))
                    continue
                same = _stamp(item, roots) == item["_stamp"]
        except (ValueError, OSError):
            same = False
        if not same or ticket.cancel.is_set():
            counts["skipped"] += len(selected) - index
            notes.append("已停止后续操作，清单变化或操作已取消，请重新预览。")
            break
        try:
            ok, reason = _apply(item, roots, runner)
        except (ValueError, OSError):
            ok, reason = False, "执行异常，结果未知"
        if not (ok and reason == "already_absent"):
            attempted_write = True
        if ok and reason != "already_absent":
            pending.append(item)
        else:
            changed_reasons = {"itp_changed", "history_changed", "favicons_changed", "cookies_changed",
                               "plist_changed", "snapshots_changed", "alt_services_changed"}
            key = ("skipped" if reason in ({"busy"} | changed_reasons) else "unverified" if reason in {
                "already_absent", "permission_denied", "执行异常，结果未知"} else "failed")
            counts[key] += 1
            if _is_safari_path_checked(item):
                busy_msg, _, _ = _safari_busy_labels(item)
                reason = {
                    "busy": busy_msg,
                    "itp_changed": "防追踪库中的记录已变化，请重新预览",
                    "history_changed": "历史库中的记录已变化，请重新预览",
                    "favicons_changed": "图标库中的记录已变化，请重新预览",
                    "cookies_changed": "Cookie 记录已变化，请重新预览",
                    "plist_changed": "Safari 标签、图标或 HSTS 记录已变化，请重新预览",
                    "snapshots_changed": "标签快照库中的记录已变化，请重新预览",
                    "alt_services_changed": "Alt-Svc 缓存库中的记录已变化，请重新预览",
                }.get(reason, reason)
            problems.append(dict(label=item["label"], reason=reason))
    if pending:
        # Compare each effect to fresh reads, never infer success from an empty failed scan.
        observations = []
        original_keys = {_key(i) for i in before}
        for attempt in range(2):
            if attempt:
                time.sleep(0.15)
            _, _, _, _, post_gaps, observed = _inventory(scope, runner)
            observed_keys = {_key(i) for i in observed}
            if observed_keys - original_keys:
                post_gaps.add("changed")
            observations.append((observed_keys, post_gaps))
            for code in post_gaps - gaps:
                notes.append(_NOTES[code])
            gaps.update(post_gaps)
        counts["unreadable_scopes"] = len(gaps)
        for item in pending:
            if any(_key(item) in keys for keys, _ in observations):
                counts["failed"] += 1
                problems.append(dict(label=item["label"], reason="复检仍存在或结果回变"))
            elif any(_uncertain(item, errors) for _, errors in observations):
                counts["unverified"] += 1
                problems.append(dict(label=item["label"], reason="已执行，效果未核实"))
            else:
                counts["verified_done"] += 1
                units[item["unit"]] += item["count"]
    status, title = outcome(counts)
    if ticket.cancel.is_set() and counts["skipped"]:
        title += "，已停止后续操作"
    return result(status, title)


def _path_verified_absent(item):
    path = item.get("_real_path")
    if item.get("kind") not in {"path", "cache_alias_symlink", "safari_hash_salt"} or path is None:
        return False
    try:
        path.lstat()
        return False
    except FileNotFoundError:
        return True
    except OSError:
        return False


def _uncertain(item, gaps):
    if item["kind"] == "keychain":
        return "keychain" in gaps
    if item["kind"] == "defaults_domain":
        return "preferences" in gaps
    if item["_category"] == "browser" and _browser_uncertain(item, gaps):
        return True
    if "file_access" in gaps:
        return True
    if "truncated" in gaps:
        return not _path_verified_absent(item)
    return False
