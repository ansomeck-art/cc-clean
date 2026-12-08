#!/usr/bin/env python3
"""Explicit, user-triggered Claude local environment cleaner (macOS & Windows).

Design invariants:
- Strictly opt-in: NEVER invoked automatically by scans, startup, or background monitors.
- Strict server-side allowlist: NEVER accepts arbitrary filesystem paths from callers.
- Symlink-safe & boundary-checked: symlinks are unlinked without following; every real
  deletion target must reside strictly inside the resolved user home or user temp dir.
- Zero secret/PII leakage: reports use redacted template paths and counts only; Keychain
  inspection reads service metadata only (never `-d`, never decrypts passwords/tokens).
- Preserves /Applications/Claude.app (application binary) and user browser profiles.
"""

from __future__ import annotations

import os
from pathlib import Path
import re
import shutil
import signal
import sqlite3
import struct
import subprocess
import sys
import tempfile
import time
import urllib.parse
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple

from audit_common import risk_root, risk_tags

CONFIRM_TOKEN = "RESET_CLAUDE_ENV"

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
    "浏览器其他网站数据保护：勾选浏览器站点清理时，仅外科手术式移除 Claude / Anthropic / Stripe / hCaptcha 等风控关联域名记录，保留你其他所有网站的密码、书签与登录态（为追求极致隔离，仍建议为新号新建独立空白浏览器 Profile）。",
    "硬件不可变标识：macOS IOPlatformUUID / 硬件序列号 / Secure Enclave 硬件背书密钥无法通过删除本地文件改写。",
    "网络层红线：若当前仍存在 Stripe/Sift 出口分裂或脏/伪住宅 IP，清理本地后直接登录新号仍会触发风控——请先修复分流规则并确认出口干净，再重新打开 Claude。",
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


def _fmt_bytes(num: int) -> str:
    size = float(max(0, num))
    for unit in ("B", "KB", "MB", "GB"):
        if size < 1024.0 or unit == "GB":
            return f"{int(size)} {unit}" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024.0
    return f"{size:.1f} GB"


def _path_exists_lstat(path: Path) -> bool:
    try:
        os.lstat(path)
        return True
    except OSError:
        return False


def _measure_path(path: Path, max_entries: int = 25000) -> Tuple[int, int]:
    """Return (file_count, total_bytes) without following symlinks."""
    try:
        st = os.lstat(path)
    except OSError:
        return 0, 0
    if not os.path.isdir(path) or os.path.islink(path):
        return 1, int(getattr(st, "st_size", 0) or 0)
    files = 0
    total = 0
    stack = [path]
    visited = 0
    while stack and visited < max_entries:
        cur = stack.pop()
        try:
            with os.scandir(cur) as it:
                for entry in it:
                    visited += 1
                    if visited > max_entries:
                        break
                    try:
                        est = entry.stat(follow_symlinks=False)
                        if entry.is_dir(follow_symlinks=False):
                            stack.append(Path(entry.path))
                        else:
                            files += 1
                            total += int(getattr(est, "st_size", 0) or 0)
                    except OSError:
                        files += 1
        except OSError:
            continue
    return max(files, 1), total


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
    """Delete a single allowlisted file/dir/symlink safely."""
    if not _path_exists_lstat(path):
        return True, "already_absent"
    if not _is_within_boundary(path, allowed_roots):
        return False, "boundary_rejected"
    try:
        if path.is_symlink() or not path.is_dir():
            path.unlink()
            return True, "removed"
        shutil.rmtree(path)
        return True, "removed"
    except FileNotFoundError:
        return True, "already_absent"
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


def _detect_mac_defaults_domains(
    run_cmd_fn: Callable[[Sequence[str], int], Tuple[int, str, str]],
) -> List[str]:
    rc, out, _ = run_cmd_fn(["/usr/bin/defaults", "domains"], 4)
    if rc != 0 or not isinstance(out, str):
        return []
    present = {part.strip() for part in out.split(",") if part.strip()}
    return [dom for dom in _MAC_DEFAULTS_DOMAINS if dom in present]


def _find_mac_running_claude_pids(
    run_cmd_fn: Callable[[Sequence[str], int], Tuple[int, str, str]],
) -> List[Tuple[int, str]]:
    """Find current-user Claude Desktop / Helper / ShipIt / Cowork PIDs safely."""
    rc, out, _ = run_cmd_fn(["/bin/ps", "-axo", "pid=,uid=,comm="], 4)
    if rc != 0 or not isinstance(out, str):
        return []
    my_uid = os.getuid()
    my_pid = os.getpid()
    matches: List[Tuple[int, str]] = []
    for line in out.splitlines():
        parts = line.strip().split(None, 2)
        if len(parts) < 3:
            continue
        try:
            pid = int(parts[0])
            uid = int(parts[1])
        except ValueError:
            continue
        if uid != my_uid or pid == my_pid:
            continue
        comm = parts[2].strip()
        base = os.path.basename(comm)
        if base in _MAC_CLAUDE_PROC_NAMES:
            matches.append((pid, base))
        elif base == "chrome-native-host" and ("/Claude.app/" in comm or "com.anthropic.claudefordesktop" in comm):
            matches.append((pid, "Claude Native Host"))
    return matches


def _stop_mac_claude_processes(
    run_cmd_fn: Callable[[Sequence[str], int], Tuple[int, str, str]],
    kill_fn: Optional[Callable[[int, int], None]] = None,
) -> int:
    killer = kill_fn or os.kill
    targets = _find_mac_running_claude_pids(run_cmd_fn)
    if not targets:
        return 0
    stopped_pids = set()
    for pid, _ in targets:
        try:
            killer(pid, signal.SIGTERM)
            stopped_pids.add(pid)
        except OSError:
            pass
    deadline = time.monotonic() + 2.5
    while time.monotonic() < deadline:
        remaining = [pid for pid, _ in _find_mac_running_claude_pids(run_cmd_fn) if pid in stopped_pids]
        if not remaining:
            return len(stopped_pids)
        time.sleep(0.15)
    for pid, _ in _find_mac_running_claude_pids(run_cmd_fn):
        if pid in stopped_pids:
            try:
                killer(pid, signal.SIGKILL)
            except OSError:
                pass
    time.sleep(0.3)
    return len(stopped_pids)


def _stop_mac_named_processes(
    proc_names: Set[str],
    run_cmd_fn: Callable[[Sequence[str], int], Tuple[int, str, str]],
    kill_fn: Optional[Callable[[int, int], None]] = None,
) -> int:
    """Cleanly stop current-user processes whose basename is in proc_names."""
    if not proc_names:
        return 0
    killer = kill_fn or os.kill

    def _matching_pids() -> List[int]:
        rc, out, _ = run_cmd_fn(["/bin/ps", "-axo", "pid=,uid=,comm="], 4)
        if rc != 0 or not isinstance(out, str):
            return []
        my_uid = os.getuid()
        my_pid = os.getpid()
        pids = []
        for line in out.splitlines():
            parts = line.strip().split(None, 2)
            if len(parts) < 3:
                continue
            try:
                pid, uid = int(parts[0]), int(parts[1])
            except ValueError:
                continue
            if uid == my_uid and pid != my_pid and os.path.basename(parts[2].strip()) in proc_names:
                pids.append(pid)
        return pids

    targets = _matching_pids()
    if not targets:
        return 0
    stopped = set()
    for pid in targets:
        try:
            killer(pid, signal.SIGTERM)
            stopped.add(pid)
        except OSError:
            pass
    deadline = time.monotonic() + 2.2
    while time.monotonic() < deadline:
        if not [p for p in _matching_pids() if p in stopped]:
            return len(stopped)
        time.sleep(0.15)
    for pid in _matching_pids():
        if pid in stopped:
            try:
                killer(pid, signal.SIGKILL)
            except OSError:
                pass
    time.sleep(0.25)
    return len(stopped)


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
    host = host.strip().lstrip(".").lower()
    return bool(host and risk_root(host))


def _snapshot_sqlite_rows(db_path: Path, sql: str) -> Tuple[str, List[Tuple[Any, ...]]]:
    """Read-only snapshot query without locking or touching live browser DBs."""
    try:
        if not db_path.is_file() or db_path.is_symlink():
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
                rows = conn.execute(sql).fetchmany(50000)
                return "ok", rows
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


def _clean_webkit_origin_dir(target: Path, allowed_roots: Sequence[Path]) -> Tuple[bool, str]:
    parent = target.parent
    ok, reason = _safe_remove_path(target, allowed_roots)
    if ok and parent.name not in _WEBKIT_STRUCTURAL and parent.parent.name != "Custom":
        try:
            if parent.is_dir() and not parent.is_symlink() and not any(parent.iterdir()):
                _safe_remove_path(parent, allowed_roots)
        except OSError:
            pass
    return ok, reason


def _execute_browser_sqlite_clean(item: Dict[str, Any], allowed_roots: Sequence[Path]) -> Tuple[bool, str]:
    db_path: Path = item["_real_path"]
    op: str = item["_sqlite_op"]
    if not db_path.is_file() or db_path.is_symlink():
        return True, "already_absent"
    if not _is_within_boundary(db_path, allowed_roots):
        return False, "boundary_rejected"
    try:
        conn = sqlite3.connect(str(db_path), timeout=4)
        try:
            cur = conn.cursor()
            if op == "safari_itp":
                rows = cur.execute("SELECT domainID, registrableDomain FROM ObservedDomains").fetchall()
                bad_ids = [r[0] for r in rows if r and len(r) >= 2 and _host_is_risk(str(r[1] or ""))]
                if bad_ids:
                    placeholders = ",".join("?" for _ in bad_ids)
                    tables = [r[0] for r in cur.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()]
                    for tbl in tables:
                        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", str(tbl)):
                            continue
                        cols = [c[1] for c in cur.execute(f'PRAGMA table_info("{tbl}")').fetchall()]
                        for col in cols:
                            if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", str(col)) and str(col).lower().endswith("domainid"):
                                cur.execute(f'DELETE FROM "{tbl}" WHERE "{col}" IN ({placeholders})', bad_ids)
            elif op == "safari_history":
                rows = cur.execute("SELECT id, url FROM history_items").fetchall()
                bad_ids = [r[0] for r in rows if r and len(r) >= 2 and _host_is_risk(str(r[1] or ""))]
                if bad_ids:
                    placeholders = ",".join("?" for _ in bad_ids)
                    tables = {r[0] for r in cur.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
                    if "history_visits" in tables:
                        cur.execute(f"DELETE FROM history_visits WHERE history_item IN ({placeholders})", bad_ids)
                    if "history_items_to_tags" in tables:
                        cur.execute(f"DELETE FROM history_items_to_tags WHERE history_item IN ({placeholders})", bad_ids)
                    cur.execute(f"DELETE FROM history_items WHERE id IN ({placeholders})", bad_ids)
                tables = {r[0] for r in cur.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
                if "history_tombstones" in tables:
                    trows = cur.execute("SELECT id, url FROM history_tombstones").fetchall()
                    tbad = [r[0] for r in trows if r and len(r) >= 2 and _host_is_risk(str(r[1] or ""))]
                    if tbad:
                        tp = ",".join("?" for _ in tbad)
                        cur.execute(f"DELETE FROM history_tombstones WHERE id IN ({tp})", tbad)
            elif op == "safari_favicons":
                rows = cur.execute("SELECT rowid, url, uuid FROM page_url").fetchall()
                bad_rowids = [r[0] for r in rows if r and len(r) >= 2 and _host_is_risk(str(r[1] or ""))]
                bad_uuids = [r[2] for r in rows if r and len(r) >= 3 and r[2] and _host_is_risk(str(r[1] or ""))]
                if bad_rowids:
                    ph = ",".join("?" for _ in bad_rowids)
                    cur.execute(f"DELETE FROM page_url WHERE rowid IN ({ph})", bad_rowids)
                tables = {r[0] for r in cur.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
                if bad_uuids and "icon_info" in tables:
                    uh = ",".join("?" for _ in bad_uuids)
                    cur.execute(f"DELETE FROM icon_info WHERE uuid IN ({uh}) AND uuid NOT IN (SELECT uuid FROM page_url)", bad_uuids)
            elif op == "chromium_cookies":
                rows = cur.execute("SELECT rowid, host_key FROM cookies").fetchall()
                bad = [r[0] for r in rows if r and len(r) >= 2 and _host_is_risk(str(r[1] or ""))]
                if bad:
                    ph = ",".join("?" for _ in bad)
                    cur.execute(f"DELETE FROM cookies WHERE rowid IN ({ph})", bad)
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
                                ph = ",".join("?" for _ in bad)
                                cur.execute(f'DELETE FROM "{tbl}" WHERE rowid IN ({ph})', bad)
            elif op == "chromium_history":
                rows = cur.execute("SELECT id, url FROM urls").fetchall()
                bad = [r[0] for r in rows if r and len(r) >= 2 and _host_is_risk(str(r[1] or ""))]
                if bad:
                    ph = ",".join("?" for _ in bad)
                    tables = {r[0] for r in cur.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
                    if "visits" in tables:
                        cur.execute(f"DELETE FROM visits WHERE url IN ({ph})", bad)
                    cur.execute(f"DELETE FROM urls WHERE id IN ({ph})", bad)
            elif op == "firefox_cookies":
                rows = cur.execute("SELECT id, host FROM moz_cookies").fetchall()
                bad = [r[0] for r in rows if r and len(r) >= 2 and _host_is_risk(str(r[1] or ""))]
                if bad:
                    ph = ",".join("?" for _ in bad)
                    cur.execute(f"DELETE FROM moz_cookies WHERE id IN ({ph})", bad)
            elif op == "firefox_places":
                rows = cur.execute("SELECT id, url FROM moz_places").fetchall()
                bad = [r[0] for r in rows if r and len(r) >= 2 and _host_is_risk(str(r[1] or ""))]
                if bad:
                    ph = ",".join("?" for _ in bad)
                    tables = {r[0] for r in cur.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
                    if "moz_historyvisits" in tables:
                        cur.execute(f"DELETE FROM moz_historyvisits WHERE place_id IN ({ph})", bad)
                    cur.execute(f"DELETE FROM moz_places WHERE id IN ({ph})", bad)
            conn.commit()
            try:
                conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            except sqlite3.Error:
                pass
            return True, "cleaned"
        finally:
            conn.close()
    except PermissionError:
        return False, "permission_denied"
    except (OSError, sqlite3.Error):
        return False, "sqlite_locked_or_error"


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
                        "file_count": cnt,
                        "size_bytes": 0,
                        "size_human": f"{cnt} 条记录",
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
                    "file_count": dips_cnt,
                    "size_bytes": 0,
                    "size_human": f"{dips_cnt} 条记录",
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
                    "file_count": hcnt,
                    "size_bytes": 0,
                    "size_human": f"{hcnt} 条记录",
                    "_real_path": hdb,
                    "_sqlite_op": "chromium_history",
                    "_browser_procs": proc_names,
                })
        idb_root = prof / "IndexedDB"
        try:
            if idb_root.is_dir() and not idb_root.is_symlink():
                for child in sorted(idb_root.iterdir()):
                    if risk_tags(child.name):
                        fc, sz = _measure_path(child)
                        items.append({
                            "label": f"{browser_name} ({p_label}) IndexedDB 关联源存储",
                            "kind": "browser_path",
                            "file_count": fc,
                            "size_bytes": sz,
                            "size_human": _fmt_bytes(sz),
                            "_real_path": child,
                            "_browser_procs": proc_names,
                        })
        except OSError:
            pass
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
                    "file_count": ccnt,
                    "size_bytes": 0,
                    "size_human": f"{ccnt} 条记录",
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
                    "file_count": pcnt,
                    "size_bytes": 0,
                    "size_human": f"{pcnt} 条记录",
                    "_real_path": pdb,
                    "_sqlite_op": "firefox_places",
                    "_browser_procs": proc_names,
                })
        sdir = prof / "storage/default"
        try:
            if sdir.is_dir() and not sdir.is_symlink():
                for child in sorted(sdir.iterdir()):
                    if risk_tags(child.name):
                        fc, sz = _measure_path(child)
                        items.append({
                            "label": f"{browser_name} 关联站点本地存储",
                            "kind": "browser_path",
                            "file_count": fc,
                            "size_bytes": sz,
                            "size_human": _fmt_bytes(sz),
                            "_real_path": child,
                            "_browser_procs": proc_names,
                        })
        except OSError:
            pass
    return items


def _discover_mac_safari_and_webkit_items(home: Path) -> Tuple[List[Dict[str, Any]], bool]:
    """Discover Safari (and Orion) risk-domain site data, ITP, binarycookies, and history.

    Returns (items, tcc_denied).
    """
    items: List[Dict[str, Any]] = []
    tcc_denied = False
    safari_procs = ("Safari", "com.apple.WebKit.Networking", "cookied")

    for label_prefix, wk_root, procs in (
        ("Safari", home / "Library/Containers/com.apple.Safari/Data/Library/WebKit/WebsiteData", safari_procs),
        ("Safari", home / "Library/WebKit/com.apple.Safari/WebsiteData", safari_procs),
        ("Orion", home / "Library/Application Support/Orion/Defaults/WebsiteData", ("Orion",)),
    ):
        try:
            if not wk_root.exists():
                continue
        except PermissionError:
            tcc_denied = True
            continue
        except OSError:
            continue

        def _on_walk_err(exc: OSError) -> None:
            nonlocal tcc_denied
            if isinstance(exc, PermissionError):
                tcc_denied = True

        matched_dirs: List[Path] = []
        itp_dbs: List[Path] = []
        for directory, dirs, files in os.walk(wk_root, onerror=_on_walk_err, followlinks=False):
            dpath = Path(directory)
            dirs[:] = [n for n in dirs if not (dpath / n).is_symlink()]
            if "origin" in files and dpath.name not in _WEBKIT_STRUCTURAL and dpath.parent.name != "Custom":
                try:
                    raw = (dpath / "origin").read_bytes()[:4096].decode("latin-1", errors="ignore")
                    if any(risk_root(c) for c in re.findall(r"[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}", raw)):
                        matched_dirs.append(dpath)
                except PermissionError:
                    tcc_denied = True
                except OSError:
                    pass
            if "observations.db" in files:
                itp_dbs.append(dpath / "observations.db")

        # Keep top-most matched origin dirs if nested
        matched_set = set(matched_dirs)
        dedup_dirs = [d for d in matched_dirs if not any(p in matched_set for p in d.parents)]
        for od in dedup_dirs:
            fc, sz = _measure_path(od)
            items.append({
                "label": f"{label_prefix} WebsiteData 关联站点存储桶",
                "kind": "webkit_origin_dir",
                "file_count": fc,
                "size_bytes": sz,
                "size_human": _fmt_bytes(sz),
                "_real_path": od,
                "_browser_procs": procs,
            })

        for itp_db in itp_dbs:
            st_i, irows = _snapshot_sqlite_rows(itp_db, "SELECT registrableDomain FROM ObservedDomains")
            if st_i == "denied":
                tcc_denied = True
            elif st_i == "ok":
                icnt = sum(1 for (d,) in irows if _host_is_risk(str(d or "")))
                if icnt:
                    items.append({
                        "label": f"{label_prefix} ITP 防追踪库 (observations.db)：{icnt} 个关联域名",
                        "kind": "browser_sqlite",
                        "file_count": icnt,
                        "size_bytes": 0,
                        "size_human": f"{icnt} 个域名",
                        "_real_path": itp_db,
                        "_sqlite_op": "safari_itp",
                        "_browser_procs": procs,
                    })

    # Safari Cookies.binarycookies
    for bc_rel in (
        "Library/Containers/com.apple.Safari/Data/Library/Cookies/Cookies.binarycookies",
        "Library/Cookies/Cookies.binarycookies",
    ):
        bc_path = home / bc_rel
        try:
            if not bc_path.is_file() or bc_path.is_symlink():
                continue
            raw_bc = bc_path.read_bytes()
        except PermissionError:
            tcc_denied = True
            continue
        except OSError:
            continue
        rm_cnt, _ = _filter_binarycookies_bytes(raw_bc)
        if rm_cnt > 0:
            items.append({
                "label": f"Safari Cookies.binarycookies：{rm_cnt} 条关联 Cookie（仅剔除关联域）",
                "kind": "safari_binarycookies",
                "file_count": rm_cnt,
                "size_bytes": 0,
                "size_human": f"{rm_cnt} 条 Cookie",
                "_real_path": bc_path,
                "_browser_procs": safari_procs,
            })

    # Safari History.db & Favicon Cache/favicons.db
    hist_path = home / "Library/Safari/History.db"
    st_h, hrows = _snapshot_sqlite_rows(hist_path, "SELECT url FROM history_items")
    if st_h == "denied":
        tcc_denied = True
    elif st_h == "ok":
        hcnt = sum(1 for (u,) in hrows if _host_is_risk(str(u or "")))
        if hcnt:
            items.append({
                "label": f"Safari 浏览历史 (History.db)：{hcnt} 条关联历史记录",
                "kind": "browser_sqlite",
                "file_count": hcnt,
                "size_bytes": 0,
                "size_human": f"{hcnt} 条记录",
                "_real_path": hist_path,
                "_sqlite_op": "safari_history",
                "_browser_procs": safari_procs,
            })

    fav_path = home / "Library/Safari/Favicon Cache/favicons.db"
    st_f, frows = _snapshot_sqlite_rows(fav_path, "SELECT url FROM page_url")
    if st_f == "denied":
        tcc_denied = True
    elif st_f == "ok":
        fcnt = sum(1 for (u,) in frows if _host_is_risk(str(u or "")))
        if fcnt:
            items.append({
                "label": f"Safari 图标缓存 (favicons.db)：{fcnt} 条关联记录",
                "kind": "browser_sqlite",
                "file_count": fcnt,
                "size_bytes": 0,
                "size_human": f"{fcnt} 条记录",
                "_real_path": fav_path,
                "_sqlite_op": "safari_favicons",
                "_browser_procs": safari_procs,
            })

    return items, tcc_denied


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
        fcount, nbytes = _measure_path(path)
        return {
            "label": label,
            "kind": kind,
            "file_count": fcount,
            "size_bytes": nbytes,
            "size_human": _fmt_bytes(nbytes),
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
            pass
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
            pass

    la_dir = home / "Library/LaunchAgents"
    try:
        if la_dir.is_dir() and not la_dir.is_symlink():
            for child in sorted(la_dir.iterdir()):
                if child.name.startswith("com.anthropic.claudefordesktop") and child.name.endswith(".plist"):
                    item = path_item(child, "~/Library/LaunchAgents/com.anthropic.claudefordesktop*.plist", kind="launch_agent")
                    if item:
                        cache_items.append(item)
    except OSError:
        pass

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
        pass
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
        pass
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
        pass
    active_domains = _detect_mac_defaults_domains(run_cmd_fn)
    for dom in active_domains:
        pref_items.append({
            "label": f"cfprefsd 内存偏好域：{dom}",
            "kind": "defaults_domain",
            "file_count": 1,
            "size_bytes": 0,
            "size_human": "内存缓存",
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
                "file_count": 1,
                "size_bytes": 0,
                "size_human": "钥匙串条目",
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
            pass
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
                pass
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
        fcount, nbytes = _measure_path(path)
        return {
            "label": label,
            "kind": "path",
            "file_count": fcount,
            "size_bytes": nbytes,
            "size_human": _fmt_bytes(nbytes),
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
        pass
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
            pass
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


def _find_mac_running_named_pids(
    proc_names: Set[str],
    run_cmd_fn: Callable[[Sequence[str], int], Tuple[int, str, str]],
) -> List[Tuple[int, str]]:
    if not proc_names:
        return []
    rc, out, _ = run_cmd_fn(["/bin/ps", "-axo", "pid=,uid=,comm="], 4)
    if rc != 0 or not isinstance(out, str):
        return []
    my_uid = os.getuid()
    my_pid = os.getpid()
    matches: List[Tuple[int, str]] = []
    for line in out.splitlines():
        parts = line.strip().split(None, 2)
        if len(parts) < 3:
            continue
        try:
            pid, uid = int(parts[0]), int(parts[1])
        except ValueError:
            continue
        if uid != my_uid or pid == my_pid:
            continue
        base = os.path.basename(parts[2].strip())
        if base in proc_names:
            matches.append((pid, base))
    return matches


def _execute_fs_or_browser_item(
    item: Dict[str, Any],
    allowed_roots: Sequence[Path],
) -> Tuple[bool, str]:
    kind = item["kind"]
    real_p: Path = item["_real_path"]
    if kind in ("path", "browser_path"):
        return _safe_remove_path(real_p, allowed_roots)
    if kind == "webkit_origin_dir":
        return _clean_webkit_origin_dir(real_p, allowed_roots)
    if kind == "browser_sqlite":
        return _execute_browser_sqlite_clean(item, allowed_roots)
    if kind == "safari_binarycookies":
        if not _path_exists_lstat(real_p):
            return True, "already_absent"
        try:
            raw_bc = real_p.read_bytes()
        except PermissionError:
            return False, "permission_denied"
        except OSError:
            return False, "io_error"
        _, new_bc = _filter_binarycookies_bytes(raw_bc)
        if new_bc is None:
            return False, "binarycookies_format_unverified"
        return _atomic_replace_bytes(real_p, new_bc, allowed_roots)
    return False, f"unsupported_kind:{kind}"


def _public_groups(groups: List[Dict[str, Any]]) -> Tuple[List[Dict[str, Any]], int, int, int]:
    out = []
    total_items = total_files = total_bytes = 0
    for grp in groups:
        pub_items = []
        g_files = g_bytes = 0
        for item in grp["items"]:
            g_files += int(item.get("file_count", 0))
            g_bytes += int(item.get("size_bytes", 0))
            pub_items.append({
                "label": item["label"],
                "kind": item["kind"],
                "file_count": item["file_count"],
                "size_bytes": item["size_bytes"],
                "size_human": item["size_human"],
            })
        total_items += len(pub_items)
        total_files += g_files
        total_bytes += g_bytes
        out.append({
            "id": grp["id"],
            "title": grp["title"],
            "item_count": len(pub_items),
            "file_count": g_files,
            "total_bytes": g_bytes,
            "total_human": _fmt_bytes(g_bytes),
            "items": pub_items,
        })
    return out, total_items, total_files, total_bytes


_TCC_SAFARI_NOTE = (
    "受 macOS 隐私权限 (TCC) 限制，未能完整读取 Safari 沙箱目录；可在「系统设置 → 隐私与安全性 → 完全磁盘访问权限」"
    "勾选 RegionGuard 后重试，或在 Safari「设置 → 隐私 → 管理网站数据」中手动清理。"
)


def preview_cleanup(
    include_cli: bool = True,
    include_keychain: bool = True,
    include_browsers: bool = True,
    *,
    home: Optional[Path] = None,
    tmpdir: Optional[Path] = None,
    platform_name: Optional[str] = None,
    run_cmd_fn: Optional[Callable[[Sequence[str], int], Tuple[int, str, str]]] = None,
) -> Dict[str, Any]:
    """Read-only preview of every Claude artifact that will be removed."""
    plat = platform_name or sys.platform
    user_home = Path(home) if home is not None else Path.home()
    user_tmp = Path(tmpdir) if tmpdir is not None else Path(tempfile.gettempdir())
    runner = run_cmd_fn or _default_run_cmd

    if plat == "darwin":
        groups, _, _, has_hw_key, browser_tcc_denied = _discover_mac_targets(
            user_home, user_tmp, include_cli, include_keychain, include_browsers, runner
        )
        running = list(_find_mac_running_claude_pids(runner))
        matched_browser_apps = {
            p for grp in groups for it in grp["items"] for p in it.get("_browser_procs", ())
            if p not in {"cookied", "com.apple.WebKit.Networking"}
        }
        if matched_browser_apps:
            seen_pids = {pid for pid, _ in running}
            for pid, bname in _find_mac_running_named_pids(matched_browser_apps, runner):
                if pid not in seen_pids:
                    running.append((pid, bname))
                    seen_pids.add(pid)
        running_labels = sorted({name for _, name in running})
        pub_groups, total_items, total_files, total_bytes = _public_groups(groups)
        manual_notes = list(_MANUAL_BOUNDARIES)
        if browser_tcc_denied:
            manual_notes.insert(0, _TCC_SAFARI_NOTE)
        if has_hw_key:
            manual_notes.insert(0, "检测到受系统保护的硬件 Keychain 条目（com.anthropic.claude.hwkey），CLI 无法直接删除，请在「钥匙串访问」中人工确认。")
        return {
            "platform": "macos",
            "supported": True,
            "confirm_token": CONFIRM_TOKEN,
            "include_cli": bool(include_cli),
            "include_keychain": bool(include_keychain),
            "include_browsers": bool(include_browsers),
            "browser_tcc_denied": bool(browser_tcc_denied),
            "running_process_count": len(running),
            "running_process_names": running_labels,
            "total_items": total_items,
            "total_files": total_files,
            "total_bytes": total_bytes,
            "total_human": _fmt_bytes(total_bytes),
            "clean": total_items == 0,
            "groups": pub_groups,
            "manual_boundaries": manual_notes,
        }

    if plat == "win32":
        groups = _discover_win_targets(user_home, user_tmp, include_cli, include_browsers)
        pub_groups, total_items, total_files, total_bytes = _public_groups(groups)
        return {
            "platform": "windows",
            "supported": True,
            "confirm_token": CONFIRM_TOKEN,
            "include_cli": bool(include_cli),
            "include_keychain": False,
            "include_browsers": bool(include_browsers),
            "browser_tcc_denied": False,
            "running_process_count": 0,
            "running_process_names": [],
            "total_items": total_items,
            "total_files": total_files,
            "total_bytes": total_bytes,
            "total_human": _fmt_bytes(total_bytes),
            "clean": total_items == 0,
            "groups": pub_groups,
            "manual_boundaries": list(_MANUAL_BOUNDARIES),
        }

    return {
        "platform": plat,
        "supported": False,
        "confirm_token": CONFIRM_TOKEN,
        "include_cli": bool(include_cli),
        "include_keychain": False,
        "include_browsers": bool(include_browsers),
        "browser_tcc_denied": False,
        "running_process_count": 0,
        "running_process_names": [],
        "total_items": 0,
        "total_files": 0,
        "total_bytes": 0,
        "total_human": "0 B",
        "clean": True,
        "groups": [],
        "manual_boundaries": list(_MANUAL_BOUNDARIES),
    }


def execute_cleanup(
    confirm: str,
    include_cli: bool = True,
    include_keychain: bool = True,
    include_browsers: bool = True,
    *,
    home: Optional[Path] = None,
    tmpdir: Optional[Path] = None,
    platform_name: Optional[str] = None,
    run_cmd_fn: Optional[Callable[[Sequence[str], int], Tuple[int, str, str]]] = None,
    kill_fn: Optional[Callable[[int, int], None]] = None,
) -> Dict[str, Any]:
    """Execute allowlisted Claude environment reset after explicit confirmation."""
    if confirm != CONFIRM_TOKEN:
        raise ValueError("missing or invalid confirmation token")

    plat = platform_name or sys.platform
    user_home = Path(home) if home is not None else Path.home()
    user_tmp = Path(tmpdir) if tmpdir is not None else Path(tempfile.gettempdir())
    runner = run_cmd_fn or _default_run_cmd

    if plat not in ("darwin", "win32"):
        return {
            "ok": False,
            "clean": False,
            "error": "当前平台暂不支持一键清理",
            "removed_items": 0,
            "removed_files": 0,
            "removed_bytes": 0,
            "removed_human": "0 B",
            "failed_items": [],
        }

    stopped_processes = 0
    removed_items = 0
    removed_files = 0
    removed_bytes = 0
    keychain_removed: List[str] = []
    defaults_flushed: List[str] = []
    failed_items: List[Dict[str, str]] = []
    manual_notes = list(_MANUAL_BOUNDARIES)

    if plat == "darwin":
        stopped_processes = _stop_mac_claude_processes(runner, kill_fn=kill_fn)
        groups, active_domains, kc_services, has_hw_key, browser_tcc_denied = _discover_mac_targets(
            user_home, user_tmp, include_cli, include_keychain, include_browsers, runner
        )
        # Stop ONLY browsers that actually have matched risk-domain residue so they don't hold locks or flush RAM cache back
        browser_procs = {p for grp in groups for it in grp["items"] for p in it.get("_browser_procs", ())}
        app_procs = browser_procs - {"cookied"}
        if app_procs:
            stopped_processes += _stop_mac_named_processes(app_procs, runner, kill_fn=kill_fn)
        if "cookied" in browser_procs:
            stopped_processes += _stop_mac_named_processes({"cookied"}, runner, kill_fn=kill_fn)

        # Flush cfprefsd (normal + currentHost ByHost) BEFORE deleting plist files so cfprefsd won't rewrite them.
        for dom in _MAC_DEFAULTS_DOMAINS:
            rc_std, _, _ = runner(["/usr/bin/defaults", "delete", dom], 4)
            rc_host, _, _ = runner(["/usr/bin/defaults", "-currentHost", "delete", dom], 4)
            if rc_std == 0 or rc_host == 0:
                defaults_flushed.append(dom)

        allowed_roots = [user_home, user_tmp]
        uid_num = os.getuid()
        for grp in groups:
            for item in grp["items"]:
                kind = item["kind"]
                if kind == "launch_agent":
                    real_p = item["_real_path"]
                    runner(["/bin/launchctl", "bootout", f"gui/{uid_num}", str(real_p)], 4)
                    ok, reason = _safe_remove_path(real_p, allowed_roots)
                    if ok:
                        removed_items += 1
                        removed_files += item["file_count"]
                        removed_bytes += item["size_bytes"]
                    else:
                        failed_items.append({"label": item["label"], "reason": reason})
                elif kind in ("path", "browser_path", "webkit_origin_dir", "browser_sqlite", "safari_binarycookies"):
                    ok, reason = _execute_fs_or_browser_item(item, allowed_roots)
                    if ok:
                        removed_items += 1
                        removed_files += item["file_count"]
                        removed_bytes += item["size_bytes"]
                    else:
                        failed_items.append({"label": item["label"], "reason": reason})
                elif kind == "defaults_domain":
                    dom = item["_domain"]
                    if dom in defaults_flushed or dom not in _detect_mac_defaults_domains(runner):
                        removed_items += 1
                    else:
                        failed_items.append({"label": item["label"], "reason": "defaults_delete_failed"})
                elif kind == "keychain":
                    svce = item["_service"]
                    deleted_any = False
                    for _ in range(16):
                        rc, _, _ = runner(["/usr/bin/security", "delete-generic-password", "-s", svce], 5)
                        if rc == 0:
                            deleted_any = True
                        else:
                            break
                    if deleted_any:
                        keychain_removed.append(svce)
                        removed_items += 1
                    else:
                        failed_items.append({"label": item["label"], "reason": "keychain_delete_failed"})

        if browser_tcc_denied:
            manual_notes.insert(0, _TCC_SAFARI_NOTE)
        if has_hw_key:
            manual_notes.insert(0, "本机存在受系统保护的硬件 Keychain 条目（com.anthropic.claude.hwkey），需在「钥匙串访问」中人工确认。")

    else:
        for img in ("Claude.exe", "cowork-svc.exe"):
            rc, _, _ = runner(["taskkill", "/F", "/IM", img], 5)
            if rc == 0:
                stopped_processes += 1
        groups = _discover_win_targets(user_home, user_tmp, include_cli, include_browsers)
        browser_procs = sorted({p for grp in groups for it in grp["items"] for p in it.get("_browser_procs", ())})
        for img in browser_procs:
            rc, _, _ = runner(["taskkill", "/F", "/IM", img], 5)
            if rc == 0:
                stopped_processes += 1
        appdata = Path(os.environ.get("APPDATA") or (user_home / "AppData/Roaming"))
        localappdata = Path(os.environ.get("LOCALAPPDATA") or (user_home / "AppData/Local"))
        allowed_roots = [user_home, user_tmp, appdata, localappdata]
        for grp in groups:
            for item in grp["items"]:
                ok, reason = _execute_fs_or_browser_item(item, allowed_roots)
                if ok:
                    removed_items += 1
                    removed_files += item["file_count"]
                    removed_bytes += item["size_bytes"]
                else:
                    failed_items.append({"label": item["label"], "reason": reason})

    post = preview_cleanup(
        include_cli=include_cli,
        include_keychain=include_keychain,
        include_browsers=include_browsers,
        home=user_home,
        tmpdir=user_tmp,
        platform_name=plat,
        run_cmd_fn=runner,
    )
    return {
        "ok": len(failed_items) == 0,
        "clean": bool(post["clean"] and len(failed_items) == 0),
        "stopped_processes": stopped_processes,
        "removed_items": removed_items,
        "removed_files": removed_files,
        "removed_bytes": removed_bytes,
        "removed_human": _fmt_bytes(removed_bytes),
        "keychain_removed": keychain_removed,
        "defaults_flushed": defaults_flushed,
        "failed_items": failed_items,
        "manual_notes": manual_notes,
        "post_verify": post,
    }
