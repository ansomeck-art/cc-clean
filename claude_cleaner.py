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
import subprocess
import sys
import tempfile
import time
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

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
    "浏览器站点数据（Safari / Chrome / Arc 等）：本工具不会清空你的浏览器配置，换新号前请新建独立浏览器 Profile 或手动清除 claude.ai / anthropic.com / stripe.com / hcaptcha.com 站点数据。",
    "硬件不可变标识：macOS IOPlatformUUID / 硬件序列号 / Secure Enclave 硬件背书密钥无法通过删除本地文件改写。",
    "网络层红线：若当前仍存在 Stripe/Sift 出口分裂或脏/伪住宅 IP，清理本地后直接登录新号仍会触发风控——请先修复分流规则并确认出口干净，再重新打开 Claude。",
]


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


def _discover_mac_targets(
    home: Path,
    tmpdir: Path,
    include_cli: bool,
    include_keychain: bool,
    run_cmd_fn: Callable[[Sequence[str], int], Tuple[int, str, str]],
) -> Tuple[List[Dict[str, Any]], List[str], List[str], bool]:
    """Build grouped macOS cleanup inventory using strict allowlists only.

    Returns (groups_with_real_paths, active_defaults_domains, keychain_services, has_hw_key).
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

    return groups, active_domains, kc_services, has_hw_key


def _discover_win_targets(
    home: Path,
    tmpdir: Path,
    include_cli: bool,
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
    return groups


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


def preview_cleanup(
    include_cli: bool = True,
    include_keychain: bool = True,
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
        groups, _, _, has_hw_key = _discover_mac_targets(user_home, user_tmp, include_cli, include_keychain, runner)
        running = _find_mac_running_claude_pids(runner)
        running_labels = sorted({name for _, name in running})
        pub_groups, total_items, total_files, total_bytes = _public_groups(groups)
        manual_notes = list(_MANUAL_BOUNDARIES)
        if has_hw_key:
            manual_notes.insert(0, "检测到受系统保护的硬件 Keychain 条目（com.anthropic.claude.hwkey），CLI 无法直接删除，请在「钥匙串访问」中人工确认。")
        return {
            "platform": "macos",
            "supported": True,
            "confirm_token": CONFIRM_TOKEN,
            "include_cli": bool(include_cli),
            "include_keychain": bool(include_keychain),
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
        groups = _discover_win_targets(user_home, user_tmp, include_cli)
        pub_groups, total_items, total_files, total_bytes = _public_groups(groups)
        return {
            "platform": "windows",
            "supported": True,
            "confirm_token": CONFIRM_TOKEN,
            "include_cli": bool(include_cli),
            "include_keychain": False,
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
        groups, active_domains, kc_services, has_hw_key = _discover_mac_targets(
            user_home, user_tmp, include_cli, include_keychain, runner
        )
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
                elif kind == "path":
                    real_p = item["_real_path"]
                    ok, reason = _safe_remove_path(real_p, allowed_roots)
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

        if has_hw_key:
            manual_notes.insert(0, "本机存在受系统保护的硬件 Keychain 条目（com.anthropic.claude.hwkey），需在「钥匙串访问」中人工确认。")

    else:
        for img in ("Claude.exe", "cowork-svc.exe"):
            rc, _, _ = runner(["taskkill", "/F", "/IM", img], 5)
            if rc == 0:
                stopped_processes += 1
        groups = _discover_win_targets(user_home, user_tmp, include_cli)
        appdata = Path(os.environ.get("APPDATA") or (user_home / "AppData/Roaming"))
        localappdata = Path(os.environ.get("LOCALAPPDATA") or (user_home / "AppData/Local"))
        allowed_roots = [user_home, user_tmp, appdata, localappdata]
        for grp in groups:
            for item in grp["items"]:
                ok, reason = _safe_remove_path(item["_real_path"], allowed_roots)
                if ok:
                    removed_items += 1
                    removed_files += item["file_count"]
                    removed_bytes += item["size_bytes"]
                else:
                    failed_items.append({"label": item["label"], "reason": reason})

    post = preview_cleanup(
        include_cli=include_cli,
        include_keychain=include_keychain,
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
