#!/usr/bin/env python3
"""
Region Guard — Local Cross-Platform (Windows / macOS) Region, Network Leak & Risk Audit Web Server.

Pure Python 3.9+ standard library backend bound strictly to 127.0.0.1.
Audits remain read-only; explicitly enabled macOS protection can terminate verified Claude Desktop processes;
never reads or exposes secrets, tokens, passwords, or cookie values.
"""

import argparse
import collections
import concurrent.futures
import datetime
import email.utils
import errno
import http.server
import ipaddress
import json
import locale
import os
import platform
import plistlib
import re
import shlex
import shutil
import socket
import sqlite3
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import zlib
import mac_platform
import claude_cleaner
from cleanup_policy import OPTION_KEYS, PreviewConflict
from proxy_runtime import BEACON_HOSTS, PAYMENT_HOSTS, PaymentRouteObserver, beacon_route_check, payment_route_check
from readonly_telemetry import ReadonlyTelemetryService, telemetry_filter_check
from service_diagnostics import DIAGNOSTIC_KEYS, DIAGNOSTIC_LABELS, classify_http
from client_version import ClaudeVersionObserver
from traffic_watch import ClaudeTrafficWatch
from native_connections import native_backend_available
from protection import FastProtector
import scan_report
import privacy_evidence
import probe_results
import secrets
from scan_diagnostics import (DOMAIN_CONSISTENCY_DOMAINS, domain_consistency_check, edns_check,
                              mac_killswitch_check, proxy_latency_check,
                              geoip_consistency_check)
from reputation_diagnostics import blackbox_listing, build_reputation_diagnostics
from probe_timing import TIMING_MARKER, parse_curl_timing
from audit_common import count_log_tail, safe_parse_clash_yaml, safe_parse_surge_conf, inspect_telemetry
from typing import Any, Deque, Dict, List, Optional, Tuple

IS_WINDOWS = sys.platform == "win32"
IS_MACOS = sys.platform == "darwin"
IS_LINUX = sys.platform.startswith("linux")
PLATFORM_KEY = "windows" if IS_WINDOWS else ("macos" if IS_MACOS else "linux")
CREATE_NO_WINDOW = 0x08000000 if IS_WINDOWS else 0

if IS_WINDOWS:
    import ctypes
    import win_platform  # type: ignore
else:
    ctypes = None  # type: ignore
    win_platform = None  # type: ignore


def _detect_platform_label() -> str:
    arch = platform.machine() or ""
    if IS_WINDOWS:
        rel = platform.release() or ""
        try:
            ver_parts = platform.version().split(".")
            build = int(ver_parts[2]) if len(ver_parts) >= 3 else 0
            if rel == "10" and build >= 22000:
                rel = "11"
        except Exception:
            pass
        return f"Windows {rel} ({arch})".strip()
    if IS_MACOS:
        mac_ver = platform.mac_ver()[0] or ""
        return f"macOS {mac_ver} ({arch})".strip()
    return f"{platform.system()} ({arch})".strip()


PLATFORM_LABEL = _detect_platform_label()


def _resolve_curl_bin() -> str:
    if IS_WINDOWS:
        sys32_curl = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "curl.exe")
        if os.path.isfile(sys32_curl):
            return sys32_curl
        return shutil.which("curl.exe") or shutil.which("curl") or "curl.exe"
    if IS_MACOS and os.path.isfile("/usr/bin/curl"):
        return "/usr/bin/curl"
    return shutil.which("curl") or "/usr/bin/curl"


CURL_BIN = _resolve_curl_bin()
WHOIS_BIN = ("/usr/bin/whois" if IS_MACOS and os.path.isfile("/usr/bin/whois") else (shutil.which("whois") or ""))


BASE_DIR = os.path.dirname(os.path.abspath(__file__))
RESOURCE_DIR = getattr(sys, "_MEIPASS", BASE_DIR)
RUNTIME_DIR = os.path.dirname(sys.executable) if getattr(sys, "frozen", False) else BASE_DIR


def _resolve_user_data_dir() -> str:
    if IS_MACOS:
        path = os.path.expanduser("~/Library/Application Support/RegionGuard")
    elif IS_WINDOWS:
        path = os.path.join(os.environ.get("LOCALAPPDATA") or os.path.expanduser("~"), "RegionGuard")
    else:
        path = os.path.expanduser("~/.local/share/region-guard")
    override = os.environ.get("REGIONGUARD_DATA_DIR")
    if override:
        path = os.path.abspath(override)
        name = os.path.basename(path)
        if (not os.path.isabs(override) or not (name == "RegionGuard" or name.startswith("regionguard-test-"))
                or ".app/" in (os.path.realpath(path) + "/").lower() or os.path.islink(path)):
            raise ValueError("invalid private RegionGuard data directory")
    uid = str(os.getuid()) if hasattr(os, "getuid") else str(os.getpid())
    fallback = os.path.join(tempfile.gettempdir(), "region-guard-" + uid)
    for candidate in ((path,) if override else (path, fallback)):
        try:
            if ".app/" in os.path.realpath(candidate) + "/" or os.path.islink(candidate):
                continue
            os.makedirs(candidate, mode=0o700, exist_ok=True)
            if not IS_WINDOWS:
                if os.stat(candidate).st_uid != os.getuid():
                    continue
                os.chmod(candidate, 0o700)
            return candidate
        except OSError:
            continue
    raise RuntimeError("无法创建 RegionGuard 私有运行目录")


USER_DATA_DIR = _resolve_user_data_dir()
TELEMETRY_SERVICE = ReadonlyTelemetryService(USER_DATA_DIR)
CLIENT_VERSION = ClaudeVersionObserver(USER_DATA_DIR)
CLAUDE_TRAFFIC = ClaudeTrafficWatch(interval_ms=500)
STATIC_DIR = os.path.join(RESOURCE_DIR, "static")
ALLOWED_STATIC = {
    "index.html": "text/html; charset=utf-8",
    "style.css": "text/css; charset=utf-8",
    "app.js": "application/javascript; charset=utf-8",
    "fingerprint-checks.js": "application/javascript; charset=utf-8",
    "locale-checks.js": "application/javascript; charset=utf-8",
}

RESTRICTED_COUNTRIES = {"CN", "HK", "MO", "RU", "BY", "KP", "IR", "CU", "SY"}
RESTRICTED_COLOS = {
    "HKG", "MFM", "PVG", "PEK", "CAN", "SZX", "CTU", "SHA", "WUH", "TSN",
    "CKG", "NKG", "XIY", "HGH", "FOC", "KMG", "TAO", "DLC", "SHE", "HRB",
    "CGO", "CSX", "TNA", "SYX", "HAK", "URC", "LHW", "TYN", "HET", "INC",
    "XMN", "DME", "SVO", "LED", "MSQ", "THR",
}
HOSTING_ASN_KEYWORDS = (
    "SHARED-USE", "HOSTING", "CLOUD", "DATACENTER", "DATA CENTER", "SERVER",
    "COLOCATION", "VPS", "VPN", "PROXY", "DIGITALOCEAN", "VULTR", "LINODE",
    "AKAMAI", "OVH", "HETZNER", "AMAZON", "AWS", "GOOGLE", "MICROSOFT",
    "AZURE", "ORACLE", "ALIBABA", "TENCENT", "HUAWEI", "BYTEDANCE", "VOLCENGINE",
    "BAIDU", "UCLOUD", "KINGSOFT", "CLOUDFLARE", "FASTLY", "CONTABO", "CHOOPA",
    "LEASEWEB", "M247", "DATACAMP", "PACKETHUB", "ZENLAYER", "DMIT", "BANDWAGON",
    "IT7", "RACKNERD", "CLAWCLOUD", "NETCUP", "SCALEWAY", "UPCLOUD", "KAMATERA",
    "IONOS", "GODADDY", "BLUEHOST", "CDN77", "G-CORE", "GCORE", "XTOM", "MISAKA",
    "AKARI", "HYTRON", "BAGE", "NEAROUTE", "EONS", "COGENT", "HURRICANE",
    "MULLVAD", "NORDVPN", "SURFSHARK", "EXPRESSVPN", "PROTON", "CYBERGHOST",
)
RDNS_HOSTING_KEYWORDS = (
    "vps", "cloud", "server", "hosting", "datacenter", "proxy", "vpn", "exit",
    "vultr", "linode", "amazonaws", "googleusercontent", "contaboserver",
    "racknerd", "dmit", "hetzner", "ovh.", "digitalocean", "scaleway", "m247",
)
RESTRICTED_TIMEZONES = {
    "Asia/Shanghai",
    "Asia/Chongqing",
    "Asia/Harbin",
    "Asia/Urumqi",
    "Asia/Kashgar",
    "Asia/Hong_Kong",
    "Asia/Macau",
    "PRC",
    "Hongkong",
}
CLAUDE_RISK_DOMAINS = (
    "claude.ai",
    "claude.com",
    "anthropic.com",
    "claudeusercontent.com",
    "claudemcpcontent.com",
    "hcaptcha.com",
    "stripe.com",
    "stripe.network",
    "assets.claude.ai", "bridge.claudeusercontent.com", "config.claude.com",
    "pivot.claude.ai", "browser-intake-us5-datadoghq.com", "sentry.io", "statsig.com",
)
CN_DNS_SERVERS = {
    "114.114.114.114",
    "114.114.115.115",
    "223.5.5.5",
    "223.6.6.6",
    "119.29.29.29",
    "182.254.116.116",
    "180.76.76.76",
    "1.2.4.8",
    "2400:3200::1",
    "2400:3200:baba::1",
    "240c::6666",
    "240c::6644",
}

TARGETS: Dict[str, Dict[str, Any]] = {
    "SG": {
        "code": "SG",
        "name": "新加坡 (Singapore)",
        "keywords": ["singapore"],
        "timezones": ["Asia/Singapore"],
        "utc_offsets_sec": [28800],
        "js_offset_mins": [-480],
        "expected_colos": ["SIN"],
        "locales": ["en_SG", "en-SG", "en-US", "en_US"],
    },
    "US": {
        "code": "US",
        "name": "美国 (United States)",
        "keywords": ["united states", "usa"],
        "timezones": [
            "America/Los_Angeles",
            "America/New_York",
            "America/Chicago",
            "America/Denver",
            "America/Phoenix",
            "America/Detroit",
            "America/Indiana/Indianapolis",
            "America/Kentucky/Louisville",
            "America/Boise",
            "America/Anchorage",
            "America/Juneau",
            "Pacific/Honolulu",
        ],
        "utc_offsets_sec": [-36000, -32400, -28800, -25200, -21600, -18000, -14400],
        "js_offset_mins": [600, 540, 480, 420, 360, 300, 240],
        "expected_colos": [
            "SJC", "LAX", "SEA", "ORD", "DFW", "IAD", "EWR", "MIA", "ATL", "DEN",
            "STL", "BOS", "PHX", "MSP", "DTW", "CLT", "SLC", "PDX", "IAH", "MCI",
            "PHL", "LAS", "SAN", "BNA", "CMH", "TPA", "SMF", "RDU", "IND", "PIT",
            "CLE", "AUS", "SAT", "MEM", "OMA", "MKE", "BUF", "ORF", "RIC", "JAX",
            "HNL", "ANC", "ABQ", "OKC", "TUL", "CHS", "TLH", "FSD", "BOI", "GEG",
        ],
        "locales": ["en_US", "en-US"],
    },
    "JP": {
        "code": "JP",
        "name": "日本 (Japan)",
        "keywords": ["japan"],
        "timezones": ["Asia/Tokyo"],
        "utc_offsets_sec": [32400],
        "js_offset_mins": [-540],
        "expected_colos": ["NRT", "HND", "KIX"],
        "locales": ["ja_JP", "ja-JP", "en_JP", "en-US", "en_US"],
    },
    "GB": {
        "code": "GB",
        "name": "英国 (United Kingdom)",
        "keywords": ["united kingdom", "britain", "england"],
        "timezones": ["Europe/London"],
        "utc_offsets_sec": [0, 3600],
        "js_offset_mins": [0, -60],
        "expected_colos": ["LHR", "MAN"],
        "locales": ["en_GB", "en-GB", "en-US", "en_US"],
    },
    "TW": {
        "code": "TW",
        "name": "台湾 (Taiwan)",
        "keywords": ["taiwan"],
        "timezones": ["Asia/Taipei"],
        "utc_offsets_sec": [28800],
        "js_offset_mins": [-480],
        "expected_colos": ["TPE", "KHH"],
        "locales": ["zh_TW", "zh-TW", "zh-Hant", "en_TW", "en-US"],
    },
    "AU": {
        "code": "AU",
        "name": "澳大利亚 (Australia)",
        "keywords": ["australia"],
        "timezones": [
            "Australia/Sydney", "Australia/Melbourne", "Australia/Brisbane",
            "Australia/Perth", "Australia/Adelaide", "Australia/Hobart", "Australia/Darwin",
        ],
        "utc_offsets_sec": [39600, 37800, 36000, 34200, 28800],
        "js_offset_mins": [-660, -630, -600, -570, -480],
        "expected_colos": ["SYD", "MEL", "BNE", "PER"],
        "locales": ["en_AU", "en-AU", "en-US", "en_US"],
    },
    "CA": {
        "code": "CA",
        "name": "加拿大 (Canada)",
        "keywords": ["canada"],
        "timezones": [
            "America/Toronto", "America/Vancouver", "America/Edmonton",
            "America/Montreal", "America/Winnipeg", "America/Halifax",
            "America/Regina", "America/St_Johns",
        ],
        "utc_offsets_sec": [-28800, -25200, -21600, -18000, -14400, -12600, -10800, -9000],
        "js_offset_mins": [480, 420, 360, 300, 240, 210, 180, 150],
        "expected_colos": ["YYZ", "YVR", "YUL", "YYC"],
        "locales": ["en_CA", "en-CA", "fr_CA", "fr-CA", "en-US"],
    },
    "DE": {
        "code": "DE",
        "name": "德国 (Germany)",
        "keywords": ["germany"],
        "timezones": ["Europe/Berlin"],
        "utc_offsets_sec": [3600, 7200],
        "js_offset_mins": [-60, -120],
        "expected_colos": ["FRA", "MUC", "DUS", "TXL"],
        "locales": ["de_DE", "de-DE", "en_DE", "en-US", "en_US"],
    },
}


PULSE_LOG_PATH = os.path.join(USER_DATA_DIR, "pulse-events.jsonl")
PREFS_PATH = os.path.join(USER_DATA_DIR, "prefs.json")
RUNTIME_INFO_PATH = os.path.join(USER_DATA_DIR, "runtime.json")
LOCK_FILE_PATH = os.path.join(USER_DATA_DIR, "instance.lock")
SHUTDOWN_EVENT = threading.Event()
_COMMAND_LOCK = threading.Lock()
_ACTIVE_COMMANDS = set()
HISTORY_LOCK = threading.Lock()
PULSE_HISTORY: Deque[Dict[str, Any]] = collections.deque(maxlen=500)
# Cursor counts appends, even when a bounded deque evicts its oldest record.
_HISTORY_EPOCH = secrets.token_hex(12)
_HISTORY_SEQ = 0
BASELINE_IP: Optional[str] = None


def now_iso() -> str:
    return datetime.datetime.now().astimezone().isoformat(timespec="seconds")


def _decode_cmd_bytes(raw: bytes) -> str:
    if not raw:
        return ""
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        pass
    if IS_WINDOWS and ctypes is not None:
        try:
            cp = ctypes.windll.kernel32.GetOEMCP()
            if cp:
                return raw.decode(f"cp{cp}", errors="replace")
        except Exception:
            pass
    enc = locale.getpreferredencoding(False) or "utf-8"
    return raw.decode(enc, errors="replace")


def shutdown_observers():
    """Stop only subprocesses launched by RegionGuard; never other applications."""
    SHUTDOWN_EVENT.set()
    TELEMETRY_SERVICE.stop()
    CLAUDE_TRAFFIC.stop()
    with _COMMAND_LOCK:
        commands = tuple(_ACTIVE_COMMANDS)
    for command in commands:
        try:
            command.terminate()
        except OSError:
            pass


def run_cmd(cmd: List[str], timeout: int = 8, env=None) -> Tuple[int, str, str]:
    command = None
    if SHUTDOWN_EVENT.is_set():
        return 124, "", "RegionGuard closing"
    try:
        if env is None and cmd and os.path.basename(cmd[0]).lower() in {"curl", "curl.exe"}:
            env = {k: v for k, v in os.environ.items() if k.lower() not in
                   {"http_proxy", "https_proxy", "all_proxy", "no_proxy"}}
        kwargs = dict(stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
        if IS_WINDOWS:
            kwargs["creationflags"] = CREATE_NO_WINDOW
        command = subprocess.Popen(cmd, **kwargs)
        with _COMMAND_LOCK:
            _ACTIVE_COMMANDS.add(command)
            if SHUTDOWN_EVENT.is_set():
                command.terminate()
        try:
            stdout, stderr = command.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            command.kill()
            command.communicate()
            probe_results.note_transport(124)
            return 124, "", "timeout"
        probe_results.note_transport(command.returncode)
        return command.returncode, _decode_cmd_bytes(stdout), _decode_cmd_bytes(stderr)
    except Exception:
        probe_results.note_transport(1)
        return 1, "", "command unavailable"
    finally:
        if command is not None:
            with _COMMAND_LOCK:
                _ACTIVE_COMMANDS.discard(command)



def _curl_base_cmd(timeout: int) -> List[str]:
    cmd = [CURL_BIN, "-q", "-sS", "--max-time", str(timeout)]
    if IS_WINDOWS:
        # Avoid Windows Schannel online CRL/OCSP revocation stalls behind proxies (keeps full TLS cert verification)
        cmd.append("--ssl-no-revoke")
    return cmd


def _network_env():
    return {k: v for k, v in os.environ.items() if k.lower() not in
            {"http_proxy", "https_proxy", "all_proxy", "no_proxy"}}


def curl_fetch(
    url: str,
    timeout: int = 6,
    ipv6_only: bool = False,
    head_only: bool = False,
    ipv4_only: bool = False,
) -> Tuple[bool, str, float, str]:
    """Run system curl to match OS network & TLS trust stack (macOS SecureTransport / Windows Schannel)."""
    cmd = _curl_base_cmd(timeout) + ["-L"]
    if ipv6_only:
        cmd.append("-6")
    elif ipv4_only:
        cmd.append("-4")
    if head_only:
        cmd.append("-I")
    cmd.append(url)
    t0 = time.monotonic()
    rc, out, err = run_cmd(cmd, timeout=timeout + 2, env=_network_env())
    ms = round((time.monotonic() - t0) * 1000.0, 1)
    if rc != 0:
        return False, "", ms, (err.strip() or f"curl exit {rc}")
    return True, out, ms, ""


def curl_json(url: str, timeout: int = 6, ipv4_only: bool = False) -> Tuple[bool, Any, float, str]:
    ok, body, ms, err = curl_fetch(url, timeout=timeout, ipv4_only=ipv4_only) if ipv4_only else curl_fetch(url, timeout=timeout)
    if not ok:
        return False, None, ms, err
    try:
        return True, json.loads(body), ms, ""
    except Exception as exc:
        return False, None, ms, f"json error: {exc}"


def curl_trace_fetch(url: str, timeout: int = 6, ipv4_only: bool = False):
    """Use the existing public trace request to collect numeric curl phase times."""
    trailer = TIMING_MARKER + ('%{http_code}|%{time_namelookup}|%{time_connect}|'
                               '%{time_appconnect}|%{time_starttransfer}|%{time_total}|%{num_redirects}')
    cmd = _curl_base_cmd(timeout) + (['-4'] if ipv4_only else []) + ['-L', '--write-out', trailer, url]
    started = time.monotonic()
    rc, out, err = run_cmd(cmd, timeout=timeout + 2, env=_network_env())
    milliseconds = round((time.monotonic() - started) * 1000.0, 1)
    body, timing = parse_curl_timing(out, milliseconds)
    return rc == 0, body if rc == 0 else '', milliseconds, '' if rc == 0 else (err.strip() or 'request unavailable'), timing


def parse_cf_trace(body: str) -> Dict[str, str]:
    res: Dict[str, str] = {}
    for line in body.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            res[k.strip()] = v.strip()
    return res


def has_cjk(text: str) -> bool:
    return any("\u4e00" <= ch <= "\u9fff" for ch in text)


def has_non_ascii(text: str) -> bool:
    return any(ord(ch) > 127 for ch in text)


def make_check(
    cid: str,
    title: str,
    status: str,
    observed: str,
    detail: str,
    fix_advice: str = "",
    fix_cmd: str = "",
    severity: str = "auto",
) -> Dict[str, str]:
    if severity == "auto":
        sev = "high" if status == "FAIL" else "low"
    else:
        sev = severity
    return {
        "id": cid,
        "title": title,
        "status": status,
        "severity": sev,
        "observed": observed,
        "detail": detail,
        "fix_advice": fix_advice,
        "fix_cmd": fix_cmd,
    }


def _check_utun_status() -> Tuple[bool, List[str], List[str], List[str]]:
    details = mac_platform.mac_check_tun_details(run_cmd)
    return details["tun_up"], details["tun_ips"], details["default_routes"], details["global_v6"]


def _check_macos_ipv6_disabled() -> Dict[str, Any]:
    return mac_platform.check_ipv6_disabled(run_cmd)


# ---------------------------------------------------------------------------
# Category 1: Egress IP, Multi-DB GeoIP & WHOIS/BGP Reputation
# ---------------------------------------------------------------------------
def _query_geoip_ipinfo(ip: str = "") -> Dict[str, Any]:
    url = f"https://ipinfo.io/{urllib.parse.quote(ip)}/json" if ip else "https://ipinfo.io/json"
    ok, data, ms, err = curl_json(url, timeout=6, ipv4_only=not bool(ip)) if not ip else curl_json(url, timeout=6)
    if not ok and not ip:
        ok, data, ms, err = curl_json(url, timeout=6)
    if not ok or not isinstance(data, dict):
        return {"source": "IPinfo", "status": "ERR", "error": err, "latency_ms": ms}
    return {
        "source": "IPinfo",
        "ip": data.get("ip", ip),
        "country": data.get("country", ""),
        "city": data.get("city", ""),
        "region": data.get("region", ""),
        "timezone": data.get("timezone", ""),
        "org": data.get("org", ""),
        "proxy": None,
        "latency_ms": ms,
        "status": "OK",
    }


def _query_geoip_ipapi(ip: str = "") -> Dict[str, Any]:
    target_seg = urllib.parse.quote(ip) if ip else ""
    url = (
        f"http://ip-api.com/json/{target_seg}?fields=status,country,countryCode,"
        "regionName,city,timezone,isp,org,as,hosting,proxy,mobile,query"
    )
    ok, data, ms, err = curl_json(url, timeout=6)
    if not ok or not isinstance(data, dict) or data.get("status") != "success":
        return {"source": "ip-api.com", "status": "ERR", "error": err or "failed", "latency_ms": ms}
    return {
        "source": "ip-api.com",
        "ip": data.get("query", ip),
        "country": data.get("countryCode", ""),
        "city": data.get("city", ""),
        "region": data.get("regionName", ""),
        "timezone": data.get("timezone", ""),
        "org": f"{data.get('as', '')} / {data.get('org', '')}".strip(" /"),
        "proxy": data.get("proxy") if type(data.get("proxy")) is bool else None,
        "hosting": data.get("hosting") if type(data.get("hosting")) is bool else None,
        "mobile": data.get("mobile") if type(data.get("mobile")) is bool else None,
        "latency_ms": ms,
        "status": "OK",
    }


def _query_geoip_ifconfig() -> Dict[str, Any]:
    ok, data, ms, err = curl_json("https://ifconfig.co/json", timeout=6, ipv4_only=True)
    if not ok or not isinstance(data, dict):
        return {"source": "ifconfig.co", "status": "ERR", "error": err, "latency_ms": ms}
    return {
        "source": "ifconfig.co",
        "ip": data.get("ip", ""),
        "country": data.get("country_iso", ""),
        "city": data.get("city", ""),
        "region": data.get("region_name", ""),
        "timezone": data.get("time_zone", ""),
        "org": f"{data.get('asn', '')} {data.get('asn_org', '')}".strip(),
        "proxy": None,
        "latency_ms": ms,
        "status": "OK",
    }


def _query_geoip_ipwhois(ip: str) -> Dict[str, Any]:
    ok, data, ms, err = curl_json(f"https://ipwho.is/{urllib.parse.quote(ip)}", timeout=6)
    if not ok or not isinstance(data, dict) or not data.get("success", True):
        return {"source": "ipwho.is", "status": "ERR", "error": err or "failed", "latency_ms": ms}
    conn = data.get("connection") or {}
    tz = data.get("timezone") or {}
    return {
        "source": "ipwho.is",
        "ip": data.get("ip", ip),
        "country": data.get("country_code", ""),
        "city": data.get("city", ""),
        "region": data.get("region", ""),
        "timezone": tz.get("id", "") if isinstance(tz, dict) else "",
        "org": f"AS{conn.get('asn', '')} {conn.get('isp', '')}".strip(),
        "proxy": None,
        "latency_ms": ms,
        "status": "OK",
    }


def _query_geoip_ip2location(ip: str) -> Dict[str, Any]:
    ok, data, ms, err = curl_json(f"https://api.ip2location.io/?ip={urllib.parse.quote(ip)}", timeout=6)
    if not ok or not isinstance(data, dict) or "country_code" not in data:
        return {"source": "ip2location.io", "status": "ERR", "error": err or "rate/err", "latency_ms": ms}
    return {
        "source": "ip2location.io",
        "ip": data.get("ip", ip),
        "country": data.get("country_code", ""),
        "city": data.get("city_name", ""),
        "region": data.get("region_name", ""),
        "timezone": data.get("time_zone", ""),
        "org": f"AS{data.get('asn', '')} {data.get('as', '')}".strip(),
        "proxy": data.get("is_proxy"),
        "latency_ms": ms,
        "status": "OK",
    }


def _query_geoip_ipsb(ip: str) -> Dict[str, Any]:
    ok, data, ms, err = curl_json(f"https://api.ip.sb/geoip/{urllib.parse.quote(ip)}", timeout=6)
    if not ok or not isinstance(data, dict) or "country_code" not in data:
        return {"source": "api.ip.sb", "status": "ERR", "error": err, "latency_ms": ms}
    return {
        "source": "api.ip.sb",
        "ip": data.get("ip", ip),
        "country": data.get("country_code", ""),
        "city": data.get("city", ""),
        "region": data.get("region", ""),
        "timezone": data.get("timezone", ""),
        "org": f"AS{data.get('asn', '')} {data.get('asn_organization', '')}".strip(),
        "proxy": None,
        "latency_ms": ms,
        "status": "OK",
    }


def _query_geoip_dbip(ip: str) -> Dict[str, Any]:
    ok, data, ms, err = curl_json(f"https://api.db-ip.com/v2/free/{urllib.parse.quote(ip)}", timeout=6)
    if not ok or not isinstance(data, dict) or "countryCode" not in data:
        return {"source": "db-ip.com", "status": "ERR", "error": err, "latency_ms": ms}
    return {
        "source": "db-ip.com",
        "ip": data.get("ipAddress", ip),
        "country": data.get("countryCode", ""),
        "city": data.get("city", ""),
        "region": data.get("stateProv", ""),
        "timezone": "",
        "org": "",
        "proxy": None,
        "latency_ms": ms,
        "status": "OK",
    }


def _query_geoip_geojs(ip: str) -> Dict[str, Any]:
    ok, data, ms, err = curl_json(f"https://get.geojs.io/v1/ip/geo/{urllib.parse.quote(ip)}.json", timeout=6)
    if not ok or not isinstance(data, dict) or "country_code" not in data:
        return {"source": "geojs.io", "status": "ERR", "error": err, "latency_ms": ms}
    return {
        "source": "geojs.io",
        "ip": data.get("ip", ip),
        "country": data.get("country_code", ""),
        "city": data.get("city", ""),
        "region": data.get("region", ""),
        "timezone": data.get("timezone", ""),
        "org": f"AS{data.get('asn', '')} {data.get('organization_name', '')}".strip(),
        "proxy": None,
        "latency_ms": ms,
        "status": "OK",
    }


def _query_geoip_ripe_maxmind(ip: str) -> Dict[str, Any]:
    url = f"https://stat.ripe.net/data/maxmind-geo-lite/data.json?resource={urllib.parse.quote(ip)}"
    ok, data, ms, err = curl_json(url, timeout=6)
    if not ok or not isinstance(data, dict):
        return {"source": "RIPE MaxMind", "status": "ERR", "error": err, "latency_ms": ms}
    locs = (data.get("data") or {}).get("located_resources") or []
    country, city = "", ""
    if locs and isinstance(locs[0], dict):
        inner = locs[0].get("locations") or []
        if inner and isinstance(inner[0], dict):
            country = inner[0].get("country", "")
            city = inner[0].get("city", "")
    return {
        "source": "RIPE MaxMind",
        "ip": ip,
        "country": country,
        "city": city,
        "region": "",
        "timezone": "",
        "org": "",
        "proxy": None,
        "latency_ms": ms,
        "status": "OK" if country else "ERR",
        "error": "" if country else "empty",
    }


def _query_geoip_ipapi_is(ip: str) -> Dict[str, Any]:
    """11th GeoIP + Fraud/Abuser/Datacenter/VPN/Tor reputation engine (free, no key)."""
    ok, data, ms, err = curl_json(f"https://api.ipapi.is/?q={urllib.parse.quote(ip)}", timeout=6)
    if not ok or not isinstance(data, dict) or "location" not in data:
        return {"source": "ipapi.is", "status": "ERR", "error": err or "rate/err", "latency_ms": ms}
    loc = data.get("location") or {}
    asn = data.get("asn") or {}
    comp = data.get("company") or {}
    def flag(name):
        value = data.get(name)
        return value if type(value) is bool else None
    is_dc = flag("is_datacenter")
    is_vpn = flag("is_vpn")
    is_proxy = flag("is_proxy")
    is_tor = flag("is_tor")
    is_abuser = flag("is_abuser")
    org_txt = f"AS{asn.get('asn', '')} {asn.get('org') or comp.get('name') or ''}".strip()
    return {
        "source": "ipapi.is",
        "ip": data.get("ip", ip),
        "country": loc.get("country_code", ""),
        "city": loc.get("city", ""),
        "region": loc.get("state", ""),
        "timezone": loc.get("timezone", ""),
        "org": org_txt,
        "proxy": True if any(value is True for value in (is_vpn, is_proxy, is_tor)) else
                 (False if all(value is False for value in (is_vpn, is_proxy, is_tor)) else None),
        "is_datacenter": is_dc,
        "is_vpn": is_vpn,
        "is_proxy": is_proxy,
        "is_tor": is_tor,
        "is_abuser": is_abuser,
        "company_type": str(comp.get("type") or ""),
        "asn_type": str(asn.get("type") or ""),
        "abuser_score": str(comp.get("abuser_score") or asn.get("abuser_score") or ""),
        "latency_ms": ms,
        "status": "OK",
    }


def _query_ripe_prefix(ip: str) -> Dict[str, Any]:
    url = f"https://stat.ripe.net/data/prefix-overview/data.json?resource={urllib.parse.quote(ip)}"
    ok, data, ms, err = curl_json(url, timeout=6)
    if not ok or not isinstance(data, dict):
        return {}
    d = data.get("data") or {}
    return {"resource": d.get("resource", ""), "asns": d.get("asns") or []}


def _query_blackbox(ip: str) -> str:
    ok, body, _, _ = curl_fetch(f"https://blackbox.ipinfo.app/lookup/{urllib.parse.quote(ip)}", timeout=5)
    return body.strip() if ok and blackbox_listing(body) != "unknown" else ""


def _query_proxycheck(ip: str) -> Dict[str, Any]:
    url = f"https://proxycheck.io/v2/{urllib.parse.quote(ip)}?vpn=1&asn=1"
    ok, data, _, _ = curl_json(url, timeout=6)
    if ok and isinstance(data, dict) and ip in data and isinstance(data[ip], dict):
        return data[ip]
    return {}


def _same_egress_ip(address, egress_ip):
    if type(address) is not str or type(egress_ip) is not str:
        return False
    try:
        return ipaddress.ip_address(address) == ipaddress.ip_address(egress_ip)
    except (ValueError, TypeError):
        return False


def _reputation_geoip_for_egress(row, egress_ip):
    """A provider result for another destination cannot vote on this exit."""
    if isinstance(row, dict) and row.get("status") == "OK" and _same_egress_ip(row.get("ip"), egress_ip):
        return row
    return {'status': 'ERR'}


def _egress_timezones(geoip_rows, egress_ip):
    """Keep all distinct same-address named zones, preserving provider priority."""
    zones = []
    for row in geoip_rows:
        zone = _reputation_geoip_for_egress(row, egress_ip).get("timezone")
        if (isinstance(zone, str) and len(zone) <= 128
                and re.fullmatch(r"[A-Za-z0-9_+-]+(?:/[A-Za-z0-9_+-]+){1,3}", zone)):
            if zone not in zones:
                zones.append(zone)
    return zones


def _query_whois(ip: str) -> Dict[str, Any]:
    if not WHOIS_BIN:
        return {}
    rc, out, err = run_cmd([WHOIS_BIN, ip], timeout=9)
    if rc != 0 and not out:
        return {"error": err}
    info: Dict[str, Any] = {
        "countries": [],
        "netname": "",
        "geofeed": "",
        "org_names": [],
        "created": [],
        "addresses": [],
        "remarks": [],
        "origin": "",
    }
    for line in out.splitlines():
        s = line.strip()
        if not s or s.startswith(("%", "#")):
            continue
        if ":" not in s:
            continue
        k, v = s.split(":", 1)
        kl = k.strip().lower()
        val = v.strip()
        if not val:
            continue
        if kl == "country" and val.upper() not in info["countries"]:
            info["countries"].append(val.upper())
        elif kl in {"netname", "network-name"} and not info["netname"]:
            info["netname"] = val
        elif kl == "geofeed" and not info["geofeed"]:
            info["geofeed"] = val
        elif kl in {"org-name", "orgname", "organization"} and val not in info["org_names"]:
            info["org_names"].append(val)
        elif kl == "created" and len(info["created"]) < 3:
            info["created"].append(val)
        elif kl == "address" and len(info["addresses"]) < 4:
            info["addresses"].append(val)
        elif kl == "origin" and not info["origin"]:
            info["origin"] = val
        elif kl == "remarks" and len(info["remarks"]) < 4:
            info["remarks"].append(val)
    return info


def _query_rdap(ip: str) -> Dict[str, Any]:
    ok, data, _, _ = curl_json(f"https://rdap.org/ip/{urllib.parse.quote(ip)}", timeout=6)
    if not ok or not isinstance(data, dict):
        return {}
    out: Dict[str, Any] = {"countries": [], "netname": "", "org_names": [], "geofeed": "", "created": []}
    c = str(data.get("country") or "").strip().upper()
    if c:
        out["countries"].append(c)
    if data.get("name"):
        out["netname"] = str(data.get("name")).strip()
    for ev in data.get("events") or []:
        if isinstance(ev, dict) and ev.get("eventAction") in {"registration", "last changed"} and ev.get("eventDate"):
            out["created"].append(f"{ev['eventAction']}:{str(ev['eventDate'])[:10]}")
    for link in data.get("links") or []:
        if isinstance(link, dict):
            href = str(link.get("href") or "")
            rel = str(link.get("rel") or "").lower()
            if "geofeed" in rel or "geofeed" in href.lower():
                out["geofeed"] = href
                break
    for rem in data.get("remarks") or []:
        if isinstance(rem, dict):
            for d in rem.get("description") or []:
                m = re.search(r"https?://\S*geofeed\S*", str(d), re.I)
                if m and not out["geofeed"]:
                    out["geofeed"] = m.group(0)
    for ent in data.get("entities") or []:
        if not isinstance(ent, dict):
            continue
        vc = ent.get("vcardArray")
        if isinstance(vc, list) and len(vc) > 1 and isinstance(vc[1], list):
            for prop in vc[1]:
                if isinstance(prop, list) and len(prop) >= 4 and prop[0] == "fn":
                    fn_val = str(prop[3]).strip()
                    if fn_val and fn_val not in out["org_names"]:
                        out["org_names"].append(fn_val)
        elif ent.get("handle"):
            h = str(ent["handle"]).strip()
            if h and h not in out["org_names"]:
                out["org_names"].append(h)
    return out


def _doh_query(name: str, qtype: str = "A", timeout: int = 5) -> Tuple[bool, Dict[str, Any]]:
    url = f"https://cloudflare-dns.com/dns-query?name={urllib.parse.quote(name)}&type={urllib.parse.quote(qtype)}"
    cmd = _curl_base_cmd(timeout) + ["-H", "Accept: application/dns-json", url]
    rc, out, _ = run_cmd(cmd, timeout=timeout + 2, env=_network_env())
    if rc != 0 or not out.strip():
        return False, {}
    try:
        data = json.loads(out)
        return isinstance(data, dict), data if isinstance(data, dict) else {}
    except Exception:
        return False, {}


def _query_rdns(ip: str) -> str:
    if not re.match(r"^\d{1,3}(?:\.\d{1,3}){3}$", ip):
        return ""
    rev = ".".join(reversed(ip.split(".")))
    ok, data = _doh_query(f"{rev}.in-addr.arpa", qtype="PTR", timeout=5)
    if ok:
        for ans in data.get("Answer") or []:
            if isinstance(ans, dict) and ans.get("type") == 12 and ans.get("data"):
                return str(ans["data"]).rstrip(".")
    return ""


def _query_dnsbl_doh(ip: str) -> Dict[str, Any]:
    if not re.match(r"^\d{1,3}(?:\.\d{1,3}){3}$", ip):
        return {"checked": 0, "hits": [], "pbl_listed": False, "spamhaus_ratelimited": False}
    rev = ".".join(reversed(ip.split(".")))
    zones = [
        "zen.spamhaus.org",
        "dnsbl.dronebl.org",
        "b.barracudacentral.org",
        "dnsbl-1.uceprotect.net",
    ]
    hits: List[str] = []
    checked = 0
    pbl_listed = False
    sh_ratelimit = False
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as subpool:
        futs = {z: subpool.submit(_doh_query, f"{rev}.{z}", "A", 5) for z in zones}
        for z, fut in futs.items():
            ok, data = fut.result()
            if not ok or type(data.get("Status")) is not int or data["Status"] not in (0, 3):
                continue
            answers = data.get("Answer", [])
            if not isinstance(answers, list) or data.get("TC"):
                continue
            ans_ips = [
                str(a.get("data", "")).strip()
                for a in answers
                if isinstance(a, dict) and a.get("type") == 1 and a.get("data")
            ]
            # A blocked resolver or malformed answer provides no negative evidence.
            codes = [a for a in ans_ips if re.fullmatch(r"127[.]0[.]0[.][0-9]{1,3}", a)
                     and 0 < int(a.rsplit(".", 1)[1]) <= 255]
            if not answers or (data["Status"] == 0 and len(codes) == len(answers)):
                checked += 1
            if z == "zen.spamhaus.org":
                if any(a.startswith("127.255.255.") for a in ans_ips):
                    sh_ratelimit = True
                policy = {"127.0.0.10", "127.0.0.11"}
                pbl_listed = any(a in policy for a in codes)
                codes = [a for a in codes if a not in policy]
            if codes:
                hits.append(f"{z}({','.join(codes)})")
    return {
        "checked": checked,
        "hits": hits,
        "pbl_listed": pbl_listed,
        "spamhaus_ratelimited": sh_ratelimit,
    }


def _blacklist_check(egress_ip, dnsbl, mullvad, same_ip_is):
    """Count only completed lookups for this exit, with policy-only PBL separate."""
    if not isinstance(mullvad, dict) or not _same_egress_ip(mullvad.get("ip"), egress_ip):
        mullvad = {}
    block = mullvad.get("blacklisted")
    listed = block.get("blacklisted") if isinstance(block, dict) else None
    vpn = mullvad.get("mullvad_exit_ip")
    tor = same_ip_is.get("is_tor")
    checked = dnsbl.get("checked", 0)
    notes = [f"DNSBL 已核验 {checked}/4"]
    if dnsbl.get("pbl_listed"):
        notes.append("Spamhaus PBL 为邮件发送策略，不能据此确定家宽属性")
    if dnsbl.get("spamhaus_ratelimited"):
        notes.append("Spamhaus 查询受限或出错，未核实")
    mullvad_ok = type(listed) is bool and type(vpn) is bool
    notes.append("Mullvad 已核实" if mullvad_ok else "Mullvad 未核实")
    notes.append("Tor 已核实" if type(tor) is bool else "Tor 未核实")
    hits = list(dnsbl.get("hits") or [])
    if listed is True:
        hits.append("Mullvad 黑名单")
    if vpn is True:
        hits.append("Mullvad VPN 出口")
    if tor is True:
        hits.append("Tor 出口")
    key = "ip_dnsbl"
    title = "IP 滥用黑名单与 VPN/Tor 出口 (DNSBL + Mullvad + ipapi.is)"
    coverage = " · ".join(notes)
    if hits:
        return make_check(key, title, "FAIL", "命中 " + "、".join(hits), coverage,
                          "请向对应名单提供方核实命中原因和记录时间。", severity="critical")
    complete = checked == 4 and not dnsbl.get("spamhaus_ratelimited") and mullvad_ok and tor is False
    return make_check(key, title, "PASS" if complete else "INFO", coverage,
                      "仅统计同一出口的有效结果。未核实的来源不计入结论。"
                      if not complete else "已核实的来源未报告滥用、VPN 出口或 Tor 标记。")


def _query_mullvad() -> Dict[str, Any]:
    ok, data, _, _ = curl_json("https://am.i.mullvad.net/json", timeout=6, ipv4_only=True)
    if not ok:
        ok, data, _, _ = curl_json("https://am.i.mullvad.net/json", timeout=6)
    return data if ok and isinstance(data, dict) else {}


def _query_ipleak() -> Dict[str, Any]:
    ok, data, _, _ = curl_json("https://ipv4.ipleak.net/json/", timeout=6)
    return data if ok and isinstance(data, dict) else {}


def _query_edns_reliable() -> Tuple[bool, Any, float, str]:
    # Prefer plain HTTP first so slow proxies avoid double TLS handshakes on random redirect subdomain
    ok, data, ms, err = curl_json("http://edns.ip-api.com/json", timeout=8)
    if ok and isinstance(data, dict) and isinstance(data.get("dns"), dict):
        return True, data, ms, ""
    return curl_json("https://edns.ip-api.com/json", timeout=8)


def _probe_third_party(name: str, url: str, category: str = "risk") -> Dict[str, Any]:
    cmd = _curl_base_cmd(8) + ["-o", os.devnull, "-w", "%{http_code}|%{redirect_url}", "-I", url]
    t0 = time.monotonic()
    rc, out, err = run_cmd(cmd, timeout=10, env=_network_env())
    # Retry only a timed-out, read-only default HEAD with no HTTP reply.
    # Both attempts stay in this task's transport ledger.
    retry = (rc in (28, 124) and out.partition("|")[0].strip() in ("", "000")
             and category == "critical" and (name, url, category) in DEFAULT_COMPONENTS
             and not SHUTDOWN_EVENT.is_set())
    if retry:
        rc, out, err = run_cmd(cmd, timeout=10, env=_network_env())
    ms = round((time.monotonic() - t0) * 1000.0, 1)
    parts = out.strip().split("|", 1)
    code_str = parts[0] if parts else ""
    redir = parts[1] if len(parts) > 1 else ""
    ok = rc == 0 and code_str.isdigit() and 200 <= int(code_str) < 500
    result = {
        "name": name,
        "url": url,
        "domain": urllib.parse.urlparse(url).netloc,
        "category": category,
        "http_code": int(code_str) if code_str.isdigit() else 0,
        "redirect_url": redir,
        "latency_ms": ms,
        "ok": ok,
        "error": "" if ok else (err.strip() or f"HTTP {code_str or rc}"),
    }
    if retry:
        result.update(retried_timeout=True, status="WARN" if ok else "FAIL",
                      note="首次超时，复测收到 HTTP 响应。耗时包含两次请求。" if ok
                      else "首次超时，复测仍异常。耗时包含两次请求。")
    if category == "legacy" and not ok:
        # Fake-IP resolves even retired names locally. Check public DNS before
        # attributing a legacy host's TLS failure to the user's payment route.
        dns_ok, dns, _, _ = curl_json("https://dns.google/resolve?" + urllib.parse.urlencode(
            {"name": result["domain"], "type": "A"}), timeout=5)
        retired = bool(dns_ok and isinstance(dns, dict) and dns.get("Status") == 3)
        result.update(status="INFO" if retired else "WARN", retired=retired,
                      note="公共 DNS 返回 NXDOMAIN；旧版辅助域名，不计为支付故障" if retired
                      else "旧版辅助域名不可达；未确认停用，保留排查提示")
    return result


def _component_connectivity_check(probes):
    rows = [row for row in probes if row["category"] != "legacy"]
    critical = [r["name"] for r in rows if not r["ok"] and r["category"] == "critical"]
    telemetry = [r["name"] for r in rows if not r["ok"] and r["category"] == "telemetry"]
    recovered = [r["name"] for r in rows if r.get("retried_timeout") and r["ok"]]
    notes = []
    if critical:
        notes.append(f"关键接口异常 {len(critical)} 项 ({', '.join(critical)})")
    if telemetry:
        notes.append(f"遥测/客服接口异常 ({', '.join(telemetry)})")
    if recovered:
        notes.append("首次超时，复测有响应 (" + ", ".join(recovered) + ")")
    status = "FAIL" if critical else "WARN" if notes else "PASS" if rows else "INFO"
    observed = " · ".join(notes) or (f"{len(rows)}/{len(rows)} 第三方支付与验证接口可达" if rows else "未核实接口")
    summary = " · ".join(
        f"{r['name']} {'首次超时后复测 ' if r.get('retried_timeout') else ''}"
        f"{r['http_code'] or 'ERR'} ({r['latency_ms']} ms)" for r in rows)
    return make_check("third_party_endpoints", "第三方支付 / 人机验证接口连通性", status, observed,
                      summary + "。只读 HEAD 探测仅检查连通性。4xx 代表收到响应，登录、验证和支付结果仍未知。",
                      "请检查网络稳定性并稍后复查。" if notes else "")


def _probe_claude_edge_redirect() -> Dict[str, Any]:
    cmd = _curl_base_cmd(8) + [
        "-D-",
        "-o",
        os.devnull,
        "-w",
        "\n__RG_META__%{http_code}|%{redirect_url}",
        "https://claude.ai/login",
    ]
    t0 = time.monotonic()
    rc, out, err = run_cmd(cmd, timeout=10, env=_network_env())
    ms = round((time.monotonic() - t0) * 1000.0, 1)
    hdrs, _, meta = out.rpartition("\n__RG_META__")
    parts = meta.strip().split("|", 1)
    code_str = parts[0] if parts else ""
    redir = parts[1] if len(parts) > 1 else ""
    code = int(code_str) if code_str.isdigit() else None
    diagnostic = classify_http(status=code, headers=hdrs,
                              request_url='https://claude.ai/login',
                              error='timeout' if rc == 28 else 'network_error' if rc else None)
    reasons = diagnostic['reason_codes']
    cf_challenge = 'edge_challenge' in reasons
    blocked = 'region_denied' in reasons
    ok = rc == 0 and code is not None and 200 <= code < 400 and not blocked and not cf_challenge
    return {
        "name": "Claude Login Edge",
        "url": "https://claude.ai/login",
        "domain": "claude.ai/login",
        "category": "edge",
        "http_code": code or 0,
        "redirect_url": '/app-unavailable-in-region' if blocked else '',
        "blocked": blocked,
        "cf_challenge": cf_challenge,
        "latency_ms": ms,
        "ok": ok,
        "diagnostic": diagnostic,
        "error": '、'.join(DIAGNOSTIC_LABELS[reason] for reason in reasons) if reasons else
                 ('' if ok else '公开登录入口未获可确认响应'),
    }


def edge_gate_check(edge):
    """A bare 403 cannot establish region rejection or an account ban."""
    if isinstance(edge, dict) and edge.get('skipped_stealth'):
        return make_check(
            'claude_edge_gate',
            'Claude 公开登录入口响应分类',
            'INFO',
            '零触碰静默模式（未请求 claude.ai/login）',
            '默认不向 claude.ai/login 发送命令行 curl 探测包，避免在 Anthropic 的 Cloudflare Enterprise 日志中留下非浏览器 TLS (JA3/JA4) 指纹。',
        )
    diagnostic = edge.get('diagnostic') or {}
    codes = [key for key in DIAGNOSTIC_KEYS if key in diagnostic.get('reason_codes', [])]
    if edge.get('blocked'):
        return make_check('claude_edge_gate', 'Claude 公开登录入口响应分类', 'WARN',
                          '观察到明确地区拒绝',
                          '公开无凭据探测出现明确地区拒绝标识；这不是账号封禁或国籍判定。',
                          '核对当前出口与服务支持范围；保留客户端标识和 Cookie。', severity='high')
    if edge.get('cf_challenge'):
        return make_check('claude_edge_gate', 'Claude 公开登录入口响应分类', 'INFO',
                          'Cloudflare 人机验证',
                          'cf-mitigated: challenge 仅证明此公开探测遇到挑战；实际登录需在真实浏览器确认。',
                          severity='low')
    if codes:
        return make_check('claude_edge_gate', 'Claude 公开登录入口响应分类', 'WARN',
                          '、'.join(DIAGNOSTIC_LABELS[key] for key in codes),
                          '响应原因与地区拒绝、权限/IP 限制、人机验证及网络故障分开记录。'
                          '普通 403 原因未确认，不判封号，不清理 ant-did 或 Cookie。', severity='low')
    if not edge.get('ok'):
        return make_check('claude_edge_gate', 'Claude 公开登录入口响应分类', 'WARN',
                          '公开探测未获确认', '当前响应不足以推断账号或地区状态。', severity='low')
    return make_check('claude_edge_gate', 'Claude 公开登录入口响应分类', 'INFO',
                      '公开入口可响应', '只验证无凭据入口响应，不证明真实客户端登录或账号权限正常。')


def service_response_check(telemetry):
    counts = dict.fromkeys(DIAGNOSTIC_KEYS, 0)
    telemetry = telemetry if isinstance(telemetry, dict) else {}
    sources = telemetry.get('sources', [])
    matches = [source for source in sources if isinstance(source, dict) and source.get('id') == 'claude_logs'] if isinstance(sources, (list, tuple)) else []
    source = matches[-1] if matches else {}
    values = source.get('diagnostics')
    valid_counts = isinstance(values, dict) and any(type(values.get(key)) is int and 0 <= values[key] < 2**63 for key in DIAGNOSTIC_KEYS)
    if isinstance(values, dict):
        counts = {key: value if type(value := values.get(key)) is int and 0 <= value < 2**63 else 0
                  for key in DIAGNOSTIC_KEYS}
    # Legacy snapshots may omit state while still supplying valid fixed counts.
    # An absent, stopped, unknown or stale observer must not turn default zeroes
    # into evidence that the client's current requests succeeded.
    reason_codes = source.get('reason_codes', [])
    top_codes = telemetry.get('reason_codes', [])
    stale = any(isinstance(codes, (list, tuple)) and 'telemetry_file_stale' in codes
                for codes in (reason_codes, top_codes))
    observed = (len(matches) == 1 and valid_counts and not stale
                and source.get('state') in (None, 'safe', 'observed', 'risk')
                and telemetry.get('state') in (None, 'safe', 'observed', 'risk'))
    total = sum(counts.values())
    # The observer can positively report an empty file set. Permission
    # failures, stale snapshots and any retained events still use the path below.
    if (len(matches) == 1 and source.get("state") == "missing"
            and telemetry.get("state") in ("missing", "safe", "observed")
            and type(source.get("file_count")) is int and source["file_count"] == 0
            and source.get("limited") is False and not reason_codes and not top_codes
            and valid_counts and all(type(values.get(k)) is int and values[k] == 0 for k in DIAGNOSTIC_KEYS)):
        result = make_check("service_response_diagnostics", "Claude 历史日志窗口：服务拒绝与网络错误分类",
                            "INFO", "未发现日志文件，暂无历史记录可核验",
                            "日志缺失无法说明当前请求是否成功，也无法据此判断账号状态。")
        result["evidence_scope"] = "historical"
        return result
    prefix = '历史日志分类计数（非当前故障）：' if observed else '日志观察未获验证；仅保留有效历史分类计数：'
    scope = '观察范围存在裁限，未覆盖完整日志历史。' if source.get('limited') is True else '仅覆盖本次观察已检查的日志字节。'
    legacy = '旧版来源未提供观察状态，当前服务状态仍未获验证。' if matches and source.get('state') is None else ''
    result = make_check('service_response_diagnostics', 'Claude 历史日志窗口：服务拒绝与网络错误分类',
                      'WARN' if total or not observed else 'INFO',
                      prefix + ' · '.join(DIAGNOSTIC_LABELS[key] + ' ' + str(counts[key]) for key in DIAGNOSTIC_KEYS),
                      '这些是含启动时尾部记录的累计历史，不能判断当前请求仍在失败；同一行可命中不同分类，不能相加当作故障次数。'
                      + scope + legacy + '未解密上传或读取响应正文。403 未知不等于地区限制或封号；零计数不证明账号安全。',
                      '仅在客户端复现当前错误，并对照本次公开探测与连接观察核查；不清理日志、安装标识或 Cookie。',
                      severity='low')
    result['evidence_scope'] = 'historical'
    return result


def client_version_check(snapshot):
    current = snapshot.get('current_version', '')
    version = current if isinstance(current, str) and re.fullmatch(r'[0-9]{1,10}(?:\.[0-9]{1,10}){1,4}', current) else ''
    changed = snapshot.get('review_required') is True
    return make_check('client_version_review', 'Claude 版本变化复核提醒', 'WARN' if changed else 'INFO',
                      ('检测到版本变化，请复核只读检查范围' if changed else
                       '当前安装版本 ' + version if version else '安装版本未获确认'),
                      '只读取已知应用的版本元数据；版本变化仅提醒，不触发强退、不读队列正文。'
                      '安装版本不等于当前正在运行的进程版本。', severity='low')


def traffic_coverage_check(snapshot):
    state = snapshot.get('state')
    route = snapshot.get('route_evidence') or {}
    groups = snapshot.get('groups', [])
    counts = dict(socket=0, matched=0, proxy=0, direct=0, unknown=0, route_bypass=0)
    for group in groups if isinstance(groups, list) else []:
        if not isinstance(group, dict) or group.get('id') not in {'ClaudeDesktop', 'ClaudeHelper'}:
            continue
        def number(value):
            return value if type(value) is int and 0 <= value <= 2**31 else 0
        counts['socket'] += number(group.get('socket_count'))
        counts['matched'] += number(group.get('matched_count'))
        transports = group.get('transport_counts') or {}
        if isinstance(transports, dict):
            for key in ('proxy', 'direct', 'unknown'):
                counts[key] += number(transports.get(key))
        route_counts = group.get('route_counts') or {}
        if isinstance(route_counts, dict):
            counts['route_bypass'] += number(route_counts.get('physical_bypass'))
    def flag(name):
        return '已观察' if route.get(name) is True else '未启用' if route.get(name) is False else '未知'
    return make_check('claude_traffic_coverage', 'Claude 实际连接的只读覆盖证据',
                      'WARN' if counts['direct'] or counts['route_bypass'] else 'INFO',
                      '发现公网目的地址的物理路由例外' if counts['route_bypass'] else
                      '客户端未运行，暂无连接证据' if state == 'not_running' else
                      '已观察到部分连接元数据，全部覆盖未验证' if state == 'observed' else '连接证据未获确认',
                      'TUN ' + flag('tun_enabled') + ' · Global ' + flag('global_mode') + '。'
                      '当前 socket {socket} · 已匹配 {matched} · 代理 {proxy} · DIRECT {direct} · 未知 {unknown}。'.format(**counts) +
                      '仅将已验证 Claude 进程的 socket 与代理连接元数据关联，不抓包、不解密 HTTPS。'
                      'DIRECT 仅指控制器路由选择，不等于物理绕过或中国出口。'
                      '目的路由表证据不等于逐包实际接口证明。'
                      '未匹配连接保留未知；配置模式、路由与当前样本不能证明所有遥测或未来连接均经过代理。',
                      severity='high' if counts['route_bypass'] else 'low')


def _ntp_probe(host: str = "", port: int = 123) -> Dict[str, Any]:
    if not host:
        host = "time.windows.com" if IS_WINDOWS else "time.apple.com"
    sock = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(2.5)
        pkt = b"\x1b" + 47 * b"\x00"
        t0 = time.monotonic()
        sock.sendto(pkt, (host, port))
        data, _ = sock.recvfrom(1024)
        ms = round((time.monotonic() - t0) * 1000.0, 1)
        return {"host": f"{host}:{port}", "ok": len(data) >= 48, "latency_ms": ms}
    except socket.timeout:
        return {"host": f"{host}:{port}", "ok": False, "error": "timeout"}
    except Exception as exc:
        return {"host": f"{host}:{port}", "ok": False, "error": str(exc)}
    finally:
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass


# ---------------------------------------------------------------------------
# Category 2: Domain Split-Routing, DNS/EDNS, IPv6, UDP/STUN, Clock, Routes
# ---------------------------------------------------------------------------
def _trace_domain(domain: str, ipv4_only: bool = False, *, timeout: int = 6) -> Dict[str, Any]:
    ok, body, ms, err, timing = (
        curl_trace_fetch(f"https://{domain}/cdn-cgi/trace", timeout=timeout, ipv4_only=True)
        if ipv4_only
        else curl_trace_fetch(f"https://{domain}/cdn-cgi/trace", timeout=timeout)
    )
    if not ok:
        error_kind, error_label = 'unavailable', '请求未完成；出口未核验'
        if isinstance(err, str) and re.search(r'\bcurl:\s*\(60\)', err[:4096]):
            error_kind, error_label = 'certificate_error', 'TLS 证书校验未通过；出口未核验'
        elif isinstance(err, str) and re.search(r'\bcurl:\s*\(35\)', err[:4096]):
            error_kind, error_label = 'tls_error', 'TLS 连接未完成；出口未核验'
        else:
            codes = classify_http(error=err).get('reason_codes', [])
            if 'network_timeout' in codes or err == "timeout":
                error_kind, error_label = 'network_timeout', '请求超时；出口未核验'
            elif 'network_error' in codes:
                error_kind, error_label = 'network_error', '网络连接失败；出口未核验'
        return {
            "domain": domain,
            "ip": "",
            "loc": "",
            "colo": "",
            "warp": "unknown",
            "latency_ms": ms,
            "ok": False,
            "reachable": False,
            "trace_available": False,
            "trace_state": "unavailable",
            "probe_source": "regionguard",
            "probe_error_kind": error_kind,
            "timing": timing,
            "error": error_label,
        }
    code = (timing or {}).get("http_code")
    parsed = parse_cf_trace(body)
    trace_keys = {'ip', 'loc', 'colo', 'http', 'tls', 'warp', 'gateway', 'sni'}
    if code == 404 and timing.get("redirects") == 0 and not trace_keys.intersection(parsed):
        return dict(domain=domain, ip="", loc="", colo="", latency_ms=ms, ok=False, reachable=True,
                    trace_available=False, trace_state="missing", probe_source="regionguard",
                    probe_error_kind="trace_not_found", timing=timing,
                    error="HTTP 404，未提供出口查询路径，出口未核实")
    if code is not None and not 200 <= code < 300:
        return dict(domain=domain, ip="", loc="", colo="", warp="unknown", latency_ms=ms,
                    ok=False, reachable=True, trace_available=False, trace_state="unavailable",
                    probe_source="regionguard", probe_error_kind="http_error", timing=timing,
                    error=f"HTTP {code}，未取得有效出口信息")
    try:
        address = ipaddress.ip_address(parsed.get("ip", ""))
        if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
            address = address.ipv4_mapped
        trace_available = bool(address.is_global and not address.is_multicast and not address.is_reserved and
                               not address.is_loopback and not address.is_link_local and not address.is_unspecified and
                               '%' not in parsed.get('ip', '') and
                               re.fullmatch(r"[A-Z]{2}", parsed.get("loc", "")) and
                               parsed.get("loc") not in {'XX', 'ZZ'})
    except ValueError:
        trace_available = False
    trace_state = 'verified' if trace_available else ('invalid' if trace_keys.intersection(parsed) else 'missing')
    return {
        "domain": domain,
        "ip": str(address) if trace_available else "",
        "loc": parsed.get("loc", "") if trace_available else "",
        "colo": parsed.get("colo", "") if trace_available and re.fullmatch(r'[A-Z]{3}', parsed.get('colo', '')) else "",
        "http": parsed.get("http", "") if trace_available and parsed.get('http') in {'http/1.0', 'http/1.1', 'http/2', 'http/3'} else "",
        "tls": parsed.get("tls", "") if trace_available and parsed.get('tls') in {'TLSv1.0', 'TLSv1.1', 'TLSv1.2', 'TLSv1.3'} else "",
        "warp": (parsed.get("warp", "unknown") if parsed.get('warp') in {'on', 'plus', 'off'} else "unknown") if trace_available else "",
        "gateway": (parsed.get("gateway", "unknown") if parsed.get('gateway') in {'on', 'off'} else "unknown") if trace_available else "",
        "sni": (parsed.get("sni", "unknown") if parsed.get('sni') in {'plaintext', 'encrypted', 'off'} else "unknown") if trace_available else "",
        "latency_ms": ms,
        "ok": trace_available,
        "reachable": True,
        "trace_available": trace_available,
        "trace_state": trace_state,
        "probe_source": "regionguard",
        "timing": timing,
        "error": "" if trace_available else ('HTTP 可达，但响应中的 trace 字段无效或不完整；出口未核验'
                                               if trace_state == 'invalid' else 'HTTP 可达，但未提供 Cloudflare trace，出口未核验'),
    }


def _trace_active_exit():
    """One foreground check. Retry only transport timeouts at the same endpoint."""
    attempts = []
    for delay, limit in ((0, 6), (1, 10), (2, 15)):
        if delay and SHUTDOWN_EVENT.wait(delay):
            break
        result = _trace_domain("claude.ai", timeout=limit)
        timing = result.get("timing") or {}
        kind = result.get("probe_error_kind") or result["trace_state"]
        attempts.append(dict(limit_sec=limit, latency_ms=result["latency_ms"], outcome=kind,
                             http_code=timing.get("http_code") or 0))
        if kind != "network_timeout" or timing.get("http_code"):
            break
    return dict(result, trace_attempts=attempts)


def _trace_neutral_cloudflare() -> Dict[str, Any]:
    """Probe Cloudflare's neutral public root zone over IPv4 first (zero Anthropic traffic & no v4/v6 flap)."""
    res = _trace_domain("www.cloudflare.com", ipv4_only=True)
    if not res.get("ok"):
        for fallback_dom, v4 in (("1.1.1.1", True), ("www.cloudflare.com", False)):
            alt = _trace_domain(fallback_dom, ipv4_only=v4) if v4 else _trace_domain(fallback_dom)
            if alt.get("ok"):
                return alt
    return res


def _check_split_dns_resolution(include_anthropic: bool = False) -> Dict[str, Any]:
    """
    Resolve critical Stripe/hCaptcha/Cloudflare/telemetry domains (and optionally Anthropic
    & anti-bot challenge domains when active probing is explicitly requested) via OS resolver
    to detect DNS poisoning (0.0.0.0/127.0.0.1) or Fake-IP split divergence.
    """
    domains = [
        "js.stripe.com",
        "api.stripe.com",
        "js.hcaptcha.com",
        "one.one.one.one",
        "www.cloudflare.com",
        "browser-intake-us5-datadoghq.com",
    ]
    if include_anthropic:
        domains = [
            "claude.ai",
            "api.anthropic.com",
            "downloads.claude.ai",
            "releases.claude.com",
            "assets.claude.ai",
            "bridge.claudeusercontent.com",
            "config.claude.com",
            "pivot.claude.ai",
            "www.claudeusercontent.com",
            "sandbox.claudemcpcontent.com",
            "statsig.anthropic.com",
            "s-cdn.anthropic.com",
            "a-api.anthropic.com",
            "assets-proxy.anthropic.com",
            "o1158394.ingest.us.sentry.io",
            "m.stripe.network",
            "api.hcaptcha.com",
            "challenges.cloudflare.com",
        ] + domains
    resolved: Dict[str, str] = {}
    poisoned: List[str] = []
    fakeip_doms: List[str] = []
    realip_doms: List[str] = []

    def _is_fake_ip(ip: str) -> bool:
        return ip.startswith(("198.18.", "198.19."))

    for dom in domains:
        if SHUTDOWN_EVENT.is_set():
            break
        try:
            infos = socket.getaddrinfo(dom, 443, socket.AF_INET, socket.SOCK_STREAM)
            ip = infos[0][4][0] if infos else ""
            resolved[dom] = ip
            if ip in {"0.0.0.0", "127.0.0.1"} or ip.startswith("127."):
                poisoned.append(f"{dom}->{ip}")
            elif _is_fake_ip(ip):
                fakeip_doms.append(dom)
            elif ip:
                realip_doms.append(f"{dom}({ip})")
        except Exception:
            resolved[dom] = "ERR"

    return {
        "resolved": resolved,
        "poisoned": poisoned,
        "fakeip_domains": fakeip_doms,
        "realip_domains": realip_doms,
    }


def _check_cn_ip_url(domain: str, url: str) -> Dict[str, Any]:
    ok, body, ms, err = curl_fetch(url, timeout=6)
    ip = ""
    loc_note = ""
    if ok:
        m = re.search(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b", body)
        if m:
            ip = m.group(1)
        if "来自于：" in body:
            loc_note = body.split("来自于：", 1)[1].strip().splitlines()[0][:60]
    return {
        "domain": domain,
        "ip": ip,
        "loc": loc_note or ("proxied/non-CN" if ip else ""),
        "colo": "CN-test",
        "latency_ms": ms,
        "ok": ok,
        "error": err,
    }


def _stun_probe(host: str, port: int) -> Dict[str, Any]:
    sock = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(3.0)
        txid = os.urandom(12)
        req = struct.pack("!HHI12s", 0x0001, 0, 0x2112A442, txid)
        sock.sendto(req, (host, port))
        data, _ = sock.recvfrom(2048)
        idx = 20
        while idx + 4 <= len(data):
            atype, alen = struct.unpack("!HH", data[idx : idx + 4])
            val = data[idx + 4 : idx + 4 + alen]
            if atype == 0x0020 and alen >= 8 and val[1] == 1:
                xip = struct.unpack("!I", val[4:8])[0] ^ 0x2112A442
                ip = socket.inet_ntoa(struct.pack("!I", xip))
                return {"host": f"{host}:{port}", "ok": True, "ip": ip}
            if atype == 0x0001 and alen >= 8 and val[1] == 1:
                ip = socket.inet_ntoa(val[4:8])
                return {"host": f"{host}:{port}", "ok": True, "ip": ip}
            idx += 4 + ((alen + 3) & ~3)
        return {"host": f"{host}:{port}", "ok": True, "ip": ""}
    except socket.timeout:
        return {"host": f"{host}:{port}", "ok": False, "error": "timeout"}
    except Exception as exc:
        return {"host": f"{host}:{port}", "ok": False, "error": str(exc)}
    finally:
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass


def _check_clock_drift() -> Dict[str, Any]:
    t_before = datetime.datetime.now(datetime.timezone.utc)
    ok, headers, ms, err = curl_fetch("https://www.cloudflare.com", timeout=5, head_only=True)
    t_after = datetime.datetime.now(datetime.timezone.utc)
    local_utc = t_before + (t_after - t_before) / 2
    if not ok:
        return {"ok": False, "error": err}
    for line in headers.splitlines():
        if line.lower().startswith("date:"):
            raw_date = line.split(":", 1)[1].strip()
            try:
                srv_dt = email.utils.parsedate_to_datetime(raw_date)
                if srv_dt.tzinfo is None:
                    srv_dt = srv_dt.replace(tzinfo=datetime.timezone.utc)
                drift = (local_utc - srv_dt).total_seconds()
                return {
                    "ok": True,
                    "drift_sec": round(drift, 1),
                    "local_utc": local_utc.strftime("%Y-%m-%d %H:%M:%S UTC"),
                    "server_utc": srv_dt.astimezone(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
                }
            except Exception as exc:
                return {"ok": False, "error": str(exc)}
    return {"ok": False, "error": "no Date header"}


def _check_dns_and_proxy_scutil() -> Dict[str, Any]:
    dns_rc, dns_out, _ = run_cmd(["/usr/sbin/scutil", "--dns"], timeout=4)
    proxy_rc, proxy_out, _ = run_cmd(["/usr/sbin/scutil", "--proxy"], timeout=4)

    scoped_private_dns = set()
    utun_dns = set()
    cur_ns: List[str] = []
    cur_iface = ""
    cur_flags = ""

    def flush_block() -> None:
        if not cur_ns:
            return
        if "utun" in cur_iface:
            for ns in cur_ns:
                try:
                    utun_dns.add((ipaddress.ip_address(ns), cur_iface))
                except ValueError:
                    pass
        elif "Scoped" in cur_flags and cur_iface:
            for ns in cur_ns:
                try:
                    address = ipaddress.ip_address(ns)
                    if address.is_private:
                        scoped_private_dns.add((address, cur_iface))
                except ValueError:
                    pass

    for line in dns_out.splitlines():
        s = line.strip()
        if s.startswith("resolver #"):
            flush_block()
            cur_ns = []
            cur_iface = ""
            cur_flags = ""
        elif s.startswith("nameserver["):
            cur_ns.append(s.split(":", 1)[1].strip())
        elif s.startswith("if_index"):
            cur_iface = s.split(":", 1)[1].strip()
        elif s.startswith("flags"):
            cur_flags = s.split(":", 1)[1].strip()
    flush_block()

    sys_proxies = {}
    for line in proxy_out.splitlines():
        match = re.fullmatch(r"\s*(HTTPEnable|HTTPSEnable|SOCKSEnable|ProxyAutoConfigEnable)\s*:\s*([01])\s*", line)
        if match:
            sys_proxies[match.group(1)] = match.group(2) == "1"

    return {
        "dns_readable": dns_rc == 0,
        "proxy_readable": proxy_rc == 0,
        "utun_dns_count": len(utun_dns),
        "scoped_private_dns_count": len(scoped_private_dns),
        "sys_proxies": sys_proxies,
    }


# ---------------------------------------------------------------------------
# Category 3: Clash / VPN Sanitized Config Inspection
# ---------------------------------------------------------------------------
def _safe_parse_clash_yaml(path: str) -> Dict[str, Any]:
    return safe_parse_clash_yaml(path)


def _safe_parse_surge_conf(path: str) -> Dict[str, Any]:
    return safe_parse_surge_conf(path)


def _safe_sqlite_query(path: str, sql: str):
    return mac_platform._safe_sqlite_query(path, sql)


def audit_clash_proxy() -> Dict[str, Any]:
    result = mac_platform.mac_audit_proxy(run_cmd)
    result['checks'].insert(0, telemetry_filter_check(TELEMETRY_SERVICE.status()))
    if IS_MACOS:
        result['checks'].append(service_response_check((MONITOR.status().get('protection') or {}).get('telemetry') or {}))
        result['checks'].append(client_version_check(CLIENT_VERSION.sample()))
        traffic = CLAUDE_TRAFFIC.status()
        result['checks'].append(traffic_coverage_check(traffic.get('evidence') or {}))
    return result


def audit_macos_system(target_cfg: Dict[str, Any]) -> Dict[str, Any]:
    return mac_platform.mac_audit_system(target_cfg, run_cmd)


def _scan_safari_claude_storage() -> Dict[str, Any]:
    return mac_platform.scan_safari()


def _inspect_desktop_telemetry_artifacts_posix(cdir: str) -> Dict[str, Any]:
    return inspect_telemetry(cdir)


def audit_claude_safari_residue() -> Dict[str, Any]:
    return mac_platform.mac_audit_claude_browser_residue(run_cmd)


# ---------------------------------------------------------------------------
# Cross-Platform Helper Dispatch
# ---------------------------------------------------------------------------
def _check_tun_cross_platform() -> Tuple[bool, List[str], List[str], List[str]]:
    if IS_WINDOWS and win_platform is not None:
        return win_platform.win_check_tun_status()
    if IS_MACOS:
        return _check_utun_status()
    # Basic Linux fallback
    _, ip_out, _ = run_cmd(["ip", "-4", "route", "show", "default"], timeout=4)
    routes = [l.strip() for l in ip_out.splitlines() if l.strip()]
    tun_up = any(k in ip_out.lower() for k in ("tun", "utun", "meta", "mihomo", "clash", "wg", "198.18."))
    return tun_up, [], routes, []


def _audit_linux_system_basic(target_cfg: Dict[str, Any]) -> Dict[str, Any]:
    local_dt = datetime.datetime.now().astimezone()
    offset_sec = int(local_dt.utcoffset().total_seconds()) if local_dt.utcoffset() else 0
    tz_ok = offset_sec in target_cfg["utc_offsets_sec"]
    checks = [
        make_check(
            "sys_timezone",
            "Linux 系统时区偏移",
            "PASS" if tz_ok else "WARN",
            f"UTC{offset_sec/3600:+.1f} ({local_dt.tzname() or '-'})",
            "Linux 基础环境检测（完整 OS 深度指纹体检目前支持 Windows 与 macOS）。",
        )
    ]
    return {"title": "Linux 系统环境 (基础)", "checks": checks}


def _audit_linux_residue_basic() -> Dict[str, Any]:
    cc_json = os.path.expanduser("~/.claude.json")
    cc_dir = os.path.expanduser("~/.claude")
    has_cc = os.path.exists(cc_json) or os.path.exists(cc_dir)
    checks = [
        make_check(
            "claude_code_cli",
            "Claude Code CLI 状态 (~/.claude*)",
            "WARN" if has_cc else "PASS",
            "存在 ~/.claude* 配置" if has_cc else "0 残留",
            "换新号前请清理 ~/.claude.json 与 ~/.claude 目录。" if has_cc else "未检测到 Claude Code CLI 残留。",
        )
    ]
    return {"title": "Claude 本地文件残留 (Linux)", "checks": checks, "inventory": []}


# ---------------------------------------------------------------------------
# Full Scan Orchestrator
# ---------------------------------------------------------------------------
_SCAN_LOCK = threading.Lock()
_SCAN_FLIGHTS: Dict[tuple, concurrent.futures.Future] = {}
_SNAPSHOTS = scan_report.Snapshots()


def run_full_scan(target_code: str, probe_anthropic: bool = False, *, network_mode=None, scan_revision=None) -> Dict[str, Any]:
    target_code = target_code.upper() if target_code.upper() in TARGETS else "US"
    mode = network_mode or get_prefs()["network_mode"]
    flight_key = (target_code, bool(probe_anthropic), mode, scan_revision)
    with _SCAN_LOCK:
        flight = _SCAN_FLIGHTS.get(flight_key)
        owner = flight is None
        if owner:
            flight = concurrent.futures.Future()
            _SCAN_FLIGHTS[flight_key] = flight
    if not owner:
        return flight.result()
    try:
        result = _run_full_scan(target_code, probe_anthropic, network_mode=mode)
        flight.set_result(result)
        return result
    except BaseException as exc:
        flight.set_exception(exc)
        raise
    finally:
        with _SCAN_LOCK:
            _SCAN_FLIGHTS.pop(flight_key, None)


DEFAULT_COMPONENTS = [
    ("Stripe JS", "https://js.stripe.com/v3/", "critical"),
    ("Stripe API", "https://api.stripe.com/", "critical"),
    ("hCaptcha JS", "https://js.hcaptcha.com/1/api.js", "critical"),
    ("hCaptcha Assets", "https://newassets.hcaptcha.com/", "critical"),
    ("Google OAuth", "https://accounts.google.com/Generate204", "critical"),
    ("Apple OAuth", "https://appleid.apple.com/", "critical"),
    ("Datadog RUM", "https://browser-intake-us5-datadoghq.com/", "telemetry"),
    ("Intercom", "https://widget.intercom.io/", "telemetry"),
]
OPTIONAL_COMPONENTS = [
    ("Stripe Radar", "https://m.stripe.network/", "critical"),
    ("hCaptcha API", "https://api.hcaptcha.com/", "critical"),
    ("CF Turnstile", "https://challenges.cloudflare.com/turnstile/v0/api.js", "critical"),
    ("Sift Beacon", "https://s-cdn.anthropic.com/", "critical"),
    ("Anthropic Event API", "https://a-api.anthropic.com/", "telemetry"),
    ("Claude Assets Proxy", "https://assets-proxy.anthropic.com/", "critical"),
    ("Anthropic Statsig (旧版)", "https://statsig.anthropic.com/", "legacy"),
    ("Claude Model Catalog", "https://downloads.claude.ai/model-catalog/v1/catalog.json", "telemetry"),
    ("Claude Portal", "https://claude.com/", "critical"),
    ("Claude Artifact Sandbox", "https://www.claudeusercontent.com/", "telemetry"),
    ("Claude MCP Proxy", "https://mcp-proxy.anthropic.com/", "telemetry"),
    ("Sentry (Anthropic)", "https://o1158394.ingest.us.sentry.io/", "telemetry"),
]


def component_probes(active):
    return DEFAULT_COMPONENTS + (OPTIONAL_COMPONENTS if active else [])


def privacy_status():
    """Local-only diagnostics. Never run account, network or coordinate probes."""
    checks = []
    if IS_MACOS:
        checks = mac_platform._mac_privacy_checks(run_cmd)
    elif IS_WINDOWS and win_platform is not None:
        checks = win_platform._win_privacy_checks(win_platform._read_reg)
    return {"switches": {r["id"]: r["switch_state"] for r in checks},
            "target_permissions": privacy_evidence.desktop_permissions()}


def probe_plan(active):
    return {
        "active": bool(active),
        "components": [label for label, _, _ in component_probes(active)],
        "backend": "Cloudflare、GeoIP、DNS、Mullvad、IPLeak、STUN、NTP",
        "optional": "Claude、Anthropic 相关站点及国内 IP 回显站" if active else "",
        "conditional": "取得出口后可能追加归属、信誉、WHOIS、RDAP、反向 DNS 及 DNSBL 查询",
        "browser": "GeoJS、ipify 和可用时的 Google / Cloudflare STUN",
        "pulse": "Cloudflare，失败时可回退至 1.1.1.1 或重试",
    }


def _trace_geoip_row(primary_trace, stealth_mode):
    cf_source_label = "Cloudflare (公共边缘)" if stealth_mode else "Cloudflare (claude.ai)"
    cf_warp = primary_trace.get("warp", "unknown")
    return {
        "source": cf_source_label,
        "ip": primary_trace.get("ip", ""),
        "country": primary_trace.get("loc", ""),
        "city": f"colo={primary_trace.get('colo', '')}",
        "region": "",
        "timezone": "",
        "org": f"{primary_trace.get('http', '')} / {primary_trace.get('tls', '')}" + (f" / WARP={cf_warp}" if cf_warp in {"on", "plus"} else ""),
        "proxy": True if cf_warp in {"on", "plus"} else (False if cf_warp == "off" else None),
        "latency_ms": primary_trace.get("latency_ms", 0),
        "status": "OK" if primary_trace.get("ok") else "ERR",
        "error": primary_trace.get("error", ""),
    }


def _exit_check(trace, target, neutral=False):
    label = "公共边缘 · 零触碰模式" if neutral else "claude.ai"
    title = f"Cloudflare 入口归属与接入机房 ({label})"
    attempts = trace.get("trace_attempts") or []
    labels = {"verified": "已核实", "network_timeout": "超时", "certificate_error": "证书错误",
              "tls_error": "TLS 失败", "network_error": "连接失败", "invalid": "字段无效",
              "missing": "无出口字段", "http_error": "HTTP 异常", "trace_not_found": "HTTP 404"}
    history = " · ".join(
        f"第{i}次 {labels.get(a['outcome'], '未完成')} {a['latency_ms']/1000:.2f} 秒"
        for i, a in enumerate(attempts, 1))
    loc, colo = trace.get("loc"), trace.get("colo")
    if not trace.get("ok") or not loc or not trace.get("ip"):
        reason = trace.get("probe_error_kind")
        observation = trace.get("error") or "未获取到有效出口信息"
        if reason == "network_timeout" and len(attempts) > 1:
            observation = f"连续 {len(attempts)} 次超时，出口未核实"
        row = make_check("cf_trace", title, "UNVERIFIED", observation,
                         "本次未取得可核验的国家和出口地址，地区判断暂缺。",
                         "请在网络稳定后重新核验。")
        row["reason_code"] = {"network_timeout": "exit_timeout", "http_error": "exit_http",
                              "trace_not_found": "exit_http"}.get(
            reason, "exit_unknown")
    else:
        expected = target.get("expected_colos") or []
        observed = f"国家 {loc} · 接入机房 {colo or '未知'}"
        if loc != target["code"]:
            row = make_check("cf_trace", title, "FAIL", observed,
                             f"实测国家 {loc} 与目标 {target['code']} 不同。",
                             severity="critical" if loc in RESTRICTED_COUNTRIES else "high")
        elif colo in RESTRICTED_COLOS:
            row = make_check("cf_trace", title, "FAIL", observed,
                             "出口国家与目标一致，但接入机房位于受限地区。")
        elif expected and colo and colo not in expected:
            row = make_check("cf_trace", title, "WARN", observed,
                             "出口国家符合目标，接入机房不在该地区常用机房列表中。")
        elif len(attempts) > 1:
            row = make_check("cf_trace", title, "INFO", "超时后复测成功 · " + observed,
                             "本次出口核验已恢复。首次超时仍记录在本次报告中。")
        else:
            row = make_check("cf_trace", title, "PASS", observed, "本次出口国家符合目标地区。")
        row["exit_loc"] = loc
        row["exit_colo"] = colo or ""
    if history:
        row["detail"] += " " + history
    if len(attempts) > 1 and trace.get("ok"):
        row["recovered"] = True
    return row


def _refresh_exit(raw):
    """Refresh only the opted-in reference. Preserve the other samples and their age."""
    rows = raw["domain_matrix"]
    ip_checks = raw["categories"]["ip_reputation"]["checks"]
    routing = raw["categories"]["routing_leaks"]["checks"]
    old = next((c for c in ip_checks if c["id"] == "cf_trace"), None)
    if (not old or old.get("requires_full_scan") or not raw.get("probe_anthropic")
            or not rows or rows[0].get("domain") != "claude.ai"):
        raise scan_report.Conflict()
    # No address or URL is accepted from the browser.
    trace = _trace_active_exit()
    check = _exit_check(trace, raw["target"])
    summary = raw["egress_summary"]
    original = rows[0]
    changed = trace["ok"] and (
        not _same_egress_ip(trace["ip"], summary.get("ip"))
        or (original.get("loc") and original["loc"] != trace["loc"])
        or (original.get("warp") != trace.get("warp") and
            {trace.get("warp"), original.get("warp")}.intersection({"on", "plus"})))
    stamp = now_iso()
    raw["exit_recheck_at"] = stamp
    ledger = raw["probe_scope"]["results"]
    steps = ["completed" if a["outcome"] == "verified" else
             "timeout" if a["outcome"] == "network_timeout" else "failed" for a in trace["trace_attempts"]]
    ledger.append(dict(name="Claude · 单项复测", attempts=steps,
                       state="partial" if len(steps) > 1 and trace["ok"] else steps[-1]))
    orig_loc = str(original.get("loc") or summary.get("loc") or "").upper()
    base_detail = old.get("_base_detail") or old["detail"]
    if old["status"] != "UNVERIFIED" and not trace["ok"]:
        kind = ("本次复测超时，未能确认是否变化"
                if check.get("reason_code") == "exit_timeout"
                else "本次复测未取得有效出口样本，未能确认是否变化")
        keep_note = "原异常保留。" if old["status"] == "FAIL" else "原结果保留。"
        old.update(
            _base_detail=base_detail,
            recheck_unverified=True,
            recheck_reason_code=check.get("reason_code", "exit_unknown"),
            recheck_observed=f"{kind}（{check['observed']}）。{keep_note}",
            detail=f"{base_detail} 单项复测：{kind}（{check['observed']}）。{keep_note}",
        )
        return
    if old["status"] == "FAIL" and check["status"] != "FAIL":
        new_loc = str(trace.get("loc") or "").upper()
        old.update(
            _base_detail=base_detail,
            requires_full_scan=True,
            reason_code="exit_changed",
            recheck_changed=True,
            recheck_loc=new_loc,
            recheck_unverified=False,
            recheck_observed=(f"原报告出口为 {orig_loc}，本次复测为 {check['observed']}；出口已变化，请重新全面扫描。"
                              if orig_loc else f"本次复测为 {check['observed']}；出口已变化，请重新全面扫描。"),
            detail=f"{base_detail} 单项复测：{check['observed']}。原异常保留，请重新全面扫描。",
        )
        return
    if changed:
        # A sample from another exit cannot validate a previously collected report.
        new_loc = str(trace.get("loc") or "").upper()
        if check["status"] != "FAIL":
            check.update(status="UNVERIFIED", observed="出口参考发生变化，请重新全面扫描")
            recheck_msg = (f"原报告出口为 {orig_loc}，本次复测出口已变化，请重新全面扫描。"
                           if orig_loc else "出口参考发生变化，请重新全面扫描。")
        else:
            recheck_msg = (f"原报告出口为 {orig_loc}，本次复测为 {check['observed']}（无法与原报告合并，请重新全面扫描）。"
                           if orig_loc else f"本次复测为 {check['observed']}（无法与原报告合并，请重新全面扫描）。")
        scope_note = (f" 原报告出口国家为 {orig_loc}，本次复测出口国家为 {new_loc}，本次结果不能与原出口的检查合并，请重新全面扫描。"
                      if orig_loc and new_loc and orig_loc != new_loc
                      else " 本次结果不能与原出口的检查合并。")
        check.update(
            requires_full_scan=True,
            reason_code="exit_changed",
            recheck_changed=True,
            recheck_observed=recheck_msg,
            detail=check["detail"] + scope_note,
        )
        ip_checks[ip_checks.index(old)] = check
        return
    old.pop("recheck_unverified", None)
    old.pop("recheck_observed", None)
    if old["status"] == "UNVERIFIED" and check["status"] == "PASS":
        check.update(status="INFO", recovered=True, observed="单项复测成功 · " + check["observed"])
    rows[0] = trace
    summary.update(loc=trace.get("loc", ""), colo=trace.get("colo", ""))
    geo = _trace_geoip_row(trace, False)
    target = raw["target"]["code"]
    geo["match"] = ("ERR" if not trace["ok"] else "PASS" if trace["loc"] == target
                    else "FAIL" if trace["loc"] in RESTRICTED_COUNTRIES else "WARN")
    raw["geoip_matrix"][0] = geo
    domain_rows = rows[:len(DOMAIN_CONSISTENCY_DOMAINS)]
    for replacement, group in (
            (check, ip_checks),
            (geoip_consistency_check(raw["geoip_matrix"], summary.get("ip"), target), ip_checks),
            (domain_consistency_check(domain_rows, target), routing),
            (proxy_latency_check(domain_rows), routing)):
        for i, current in enumerate(group):
            if current["id"] == replacement["id"]:
                group[i] = replacement
                break


def _run_full_scan(target_code: str, probe_anthropic: bool = False, *, network_mode=None) -> Dict[str, Any]:
    t0 = time.monotonic()
    target_code = target_code.upper()
    if target_code not in TARGETS:
        target_code = "SG"
    target_cfg = TARGETS[target_code]
    stealth_mode = not bool(probe_anthropic)
    gateway_mode = (network_mode or get_prefs()["network_mode"]) == "gateway"

    cf_domains = ["one.one.one.one"] if stealth_mode else list(DOMAIN_CONSISTENCY_DOMAINS)

    # Bound concurrent handshakes during the initial and IP-dependent bursts.
    with concurrent.futures.ThreadPoolExecutor(max_workers=12) as pool:
        # Finish the reference request before this scan launches the rest of its
        # network traffic. Background monitoring remains fully independent.
        ledger = probe_results.Ledger(pool)
        primary_trace = (ledger.submit("Cloudflare · 出口", _trace_neutral_cloudflare) if stealth_mode
                         else ledger.submit("Claude · 出口", _trace_active_exit)).result()
        payment_observer = PaymentRouteObserver().start() if IS_MACOS else None
        f_ipinfo = ledger.submit("IPinfo", _query_geoip_ipinfo)
        f_ipapi = ledger.submit("IP-API", _query_geoip_ipapi)
        f_ifconfig = ledger.submit("ifconfig", _query_geoip_ifconfig)
        f_edns = ledger.submit("EDNS", _query_edns_reliable)
        f_mullvad = ledger.submit("Mullvad", _query_mullvad)
        f_ipleak = ledger.submit("IPLeak", _query_ipleak)
        f_ipv6 = ledger.submit("Cloudflare IPv6", curl_fetch, "https://www.cloudflare.com/cdn-cgi/trace", 5, True)
        f_clock = ledger.submit("HTTP 时钟", _check_clock_drift)
        f_stun_cf = ledger.submit("Cloudflare STUN", _stun_probe, "stun.cloudflare.com", 3478)
        f_stun_gg = ledger.submit("Google STUN", _stun_probe, "stun.l.google.com", 19302)
        f_ntp = ledger.submit("NTP", _ntp_probe)
        f_edge = ledger.submit("Claude Login Edge", None if stealth_mode else _probe_claude_edge_redirect)
        f_split_dns = ledger.submit("DNS 解析", _check_split_dns_resolution, bool(probe_anthropic))
        tp_specs = component_probes(probe_anthropic)
        f_tp = [(name, ledger.submit(name, _probe_third_party, name, url, cat)) for name, url, cat in tp_specs]

        if stealth_mode:
            for label, _, _ in OPTIONAL_COMPONENTS:
                ledger.submit(label, None)

        # Platform-specific system, TUN, proxy & residue audits
        if IS_WINDOWS and win_platform is not None:
            f_win_tun = pool.submit(win_platform.win_check_tun_details)
            f_scutil = pool.submit(win_platform.win_check_dns_and_proxy)
            f_clash = pool.submit(win_platform.win_audit_clash_proxy, _safe_parse_clash_yaml)
            f_os_sys = pool.submit(win_platform.win_audit_system, target_cfg)
            f_residue = pool.submit(win_platform.win_audit_claude_browser_residue)
            f_utun = None
        elif IS_MACOS:
            f_win_tun = None
            f_utun = pool.submit(mac_platform.mac_check_tun_details, run_cmd)
            f_scutil = pool.submit(_check_dns_and_proxy_scutil)
            f_clash = pool.submit(audit_clash_proxy)
            f_os_sys = pool.submit(audit_macos_system, target_cfg)
            f_residue = pool.submit(audit_claude_safari_residue)
        else:
            f_win_tun = None
            f_utun = pool.submit(_check_tun_cross_platform)
            f_scutil = None
            f_clash = None
            f_os_sys = pool.submit(_audit_linux_system_basic, target_cfg)
            f_residue = pool.submit(_audit_linux_residue_basic)

        extra_cf = cf_domains if stealth_mode else cf_domains[1:]
        f_domains = {d: ledger.submit("HTTP · " + d, _trace_domain, d) for d in extra_cf}
        f_cn1 = ledger.submit("myip.ipip.net", None if stealth_mode else _check_cn_ip_url, "myip.ipip.net", "https://myip.ipip.net")
        f_cn2 = ledger.submit("ip.3322.net", None if stealth_mode else _check_cn_ip_url, "ip.3322.net", "http://ip.3322.net")

        ipinfo_self = f_ipinfo.result()
        ipapi_self = f_ipapi.result()
        ifconfig_res = f_ifconfig.result()

        claude_ip = primary_trace.get("ip") or ""
        egress_ip = (
            claude_ip
            or ipinfo_self.get("ip")
            or ipapi_self.get("ip")
            or ifconfig_res.get("ip")
            or ""
        )

        # Phase B: IP-dependent GeoIP/WHOIS/DNSBL/reputation queries in parallel
        # If default overseas proxy group returned a DIFFERENT IP than claude.ai, also query IPinfo/ip-api for claude.ai's TRUE IP!
        conditional = {
            "ipinfo_true": "IPinfo 补查",
            "ipapi_true": "IP-API 补查",
            "ipwhois": "IPWhois",
            "ip2loc": "IP2Location",
            "ipsb": "IP.SB",
            "dbip": "DB-IP",
            "geojs": "GeoJS",
            "ripe_mm": "RIPE MaxMind",
            "ipapi_is": "ipapi.is",
            "ripe_pfx": "RIPE Prefix",
            "blackbox": "BlackBox",
            "proxycheck": "ProxyCheck",
            "whois": "WHOIS",
            "rdap": "RDAP",
            "rdns": "反向 DNS",
            "dnsbl": "DNSBL",
        }
        ip_futures: Dict[str, concurrent.futures.Future] = {}
        if egress_ip:
            if claude_ip and ipinfo_self.get("ip") and ipinfo_self.get("ip") != claude_ip:
                ip_futures["ipinfo_true"] = ledger.submit(conditional["ipinfo_true"], _query_geoip_ipinfo, claude_ip)
            if claude_ip and ipapi_self.get("ip") and ipapi_self.get("ip") != claude_ip:
                ip_futures["ipapi_true"] = ledger.submit(conditional["ipapi_true"], _query_geoip_ipapi, claude_ip)
            ip_futures["ipwhois"] = ledger.submit(conditional["ipwhois"], _query_geoip_ipwhois, egress_ip)
            ip_futures["ip2loc"] = ledger.submit(conditional["ip2loc"], _query_geoip_ip2location, egress_ip)
            ip_futures["ipsb"] = ledger.submit(conditional["ipsb"], _query_geoip_ipsb, egress_ip)
            ip_futures["dbip"] = ledger.submit(conditional["dbip"], _query_geoip_dbip, egress_ip)
            ip_futures["geojs"] = ledger.submit(conditional["geojs"], _query_geoip_geojs, egress_ip)
            ip_futures["ripe_mm"] = ledger.submit(conditional["ripe_mm"], _query_geoip_ripe_maxmind, egress_ip)
            ip_futures["ipapi_is"] = ledger.submit(conditional["ipapi_is"], _query_geoip_ipapi_is, egress_ip)
            ip_futures["ripe_pfx"] = ledger.submit(conditional["ripe_pfx"], _query_ripe_prefix, egress_ip)
            ip_futures["blackbox"] = ledger.submit(conditional["blackbox"], _query_blackbox, egress_ip)
            ip_futures["proxycheck"] = ledger.submit(conditional["proxycheck"], _query_proxycheck, egress_ip)
            ip_futures["whois"] = ledger.submit(conditional["whois"], _query_whois, egress_ip)
            ip_futures["rdap"] = ledger.submit(conditional["rdap"], _query_rdap, egress_ip)
            ip_futures["rdns"] = ledger.submit(conditional["rdns"], _query_rdns, egress_ip)
            ip_futures["dnsbl"] = ledger.submit(conditional["dnsbl"], _query_dnsbl_doh, egress_ip)

        for key, label in conditional.items():
            if key not in ip_futures:
                ledger.submit(label, None)

        edns_res = f_edns.result()
        mullvad_res = f_mullvad.result()
        ipleak_res = f_ipleak.result()
        ipv6_res = f_ipv6.result()
        clock_res = f_clock.result()
        stun_cf = f_stun_cf.result()
        stun_gg = f_stun_gg.result()
        ntp_res = f_ntp.result()
        edge_res = (
            {
                "name": "Claude Login Edge",
                "url": "",
                "domain": "claude.ai/login",
                "category": "edge",
                "http_code": 0,
                "redirect_url": "",
                "blocked": False,
                "cf_challenge": False,
                "latency_ms": 0,
                "ok": True,
                "skipped_stealth": True,
                "status": "INFO",
                "note": "默认模式已跳过该登录入口，未主动请求",
                "error": "",
            }
            if f_edge is None
            else f_edge.result()
        )
        split_dns_res = f_split_dns.result()
        tp_results = [edge_res] + [fut.result() for _, fut in f_tp]
        payment_routes = payment_observer.finish() if payment_observer else {}
        beacon_routes = payment_observer.finish_beacons() if payment_observer else {}
        for row in tp_results:
            if row["domain"] in payment_routes:
                row["route"] = payment_routes[row["domain"]]
            elif row["domain"] in beacon_routes:
                row["route"] = beacon_routes[row["domain"]]

        win_tun_details: Optional[Dict[str, Any]] = None
        mac_tun_details: Optional[Dict[str, Any]] = None
        if f_win_tun is not None:
            win_tun_details = f_win_tun.result()
            utun_up = bool(win_tun_details["tun_up"])
            utun_ips = list(win_tun_details["tun_ips"])
            default_routes = list(win_tun_details["default_routes"])
            global_v6 = list(win_tun_details["global_v6"])
        elif f_utun is not None:
            if IS_MACOS:
                mac_tun_details = f_utun.result()
                utun_up = bool(mac_tun_details['tun_up'])
                utun_ips = list(mac_tun_details['tun_ips'])
                default_routes = list(mac_tun_details['default_routes'])
                global_v6 = list(mac_tun_details['global_v6'])
            else:
                utun_up, utun_ips, default_routes, global_v6 = f_utun.result()
        else:
            utun_up, utun_ips, default_routes, global_v6 = False, [], [], []

        scutil_info = f_scutil.result() if f_scutil is not None else {}
        cat_clash = f_clash.result() if f_clash is not None else {"title": "代理配置", "checks": []}
        cat_os_sys = f_os_sys.result()
        cat_residue = f_residue.result()

        domain_rows: List[Dict[str, Any]] = [primary_trace] + [f_domains[d].result() for d in extra_cf]
        cn_rows: List[Dict[str, Any]] = [] if (f_cn1 is None or f_cn2 is None) else [f_cn1.result(), f_cn2.result()]

        ipinfo_res = ip_futures["ipinfo_true"].result() if "ipinfo_true" in ip_futures else ipinfo_self
        ipapi_res = ip_futures["ipapi_true"].result() if "ipapi_true" in ip_futures else ipapi_self
        ipwhois_res = ip_futures["ipwhois"].result() if "ipwhois" in ip_futures else {"source": "ipwho.is", "status": "ERR", "error": "no ip"}
        ip2loc_res = ip_futures["ip2loc"].result() if "ip2loc" in ip_futures else {"source": "ip2location.io", "status": "ERR", "error": "no ip"}
        ipsb_res = ip_futures["ipsb"].result() if "ipsb" in ip_futures else {"source": "api.ip.sb", "status": "ERR", "error": "no ip"}
        dbip_res = ip_futures["dbip"].result() if "dbip" in ip_futures else {"source": "db-ip.com", "status": "ERR", "error": "no ip"}
        geojs_res = ip_futures["geojs"].result() if "geojs" in ip_futures else {"source": "geojs.io", "status": "ERR", "error": "no ip"}
        ripe_mm_res = ip_futures["ripe_mm"].result() if "ripe_mm" in ip_futures else {"source": "RIPE MaxMind", "status": "ERR", "error": "no ip"}
        ipapi_is_res = ip_futures["ipapi_is"].result() if "ipapi_is" in ip_futures else {"source": "ipapi.is", "status": "ERR", "error": "no ip"}
        ripe_pfx = ip_futures["ripe_pfx"].result() if "ripe_pfx" in ip_futures else {}
        blackbox = ip_futures["blackbox"].result() if "blackbox" in ip_futures else ""
        proxycheck = ip_futures["proxycheck"].result() if "proxycheck" in ip_futures else {}
        whois_info = dict(ip_futures["whois"].result()) if "whois" in ip_futures else {}
        rdap_info = ip_futures["rdap"].result() if "rdap" in ip_futures else {}
        rdns = ip_futures["rdns"].result() if "rdns" in ip_futures else ""
        dnsbl_res = ip_futures["dnsbl"].result() if "dnsbl" in ip_futures else {"checked": 0, "hits": [], "pbl_listed": False, "spamhaus_ratelimited": False}

        if rdap_info:
            w_countries = list(whois_info.get("countries") or [])
            for c in rdap_info.get("countries") or []:
                if c and c not in w_countries:
                    w_countries.append(c)
            whois_info["countries"] = w_countries

            w_orgs = list(whois_info.get("org_names") or [])
            for o in rdap_info.get("org_names") or []:
                if o and o not in w_orgs:
                    w_orgs.append(o)
            whois_info["org_names"] = w_orgs

            if not whois_info.get("netname") and rdap_info.get("netname"):
                whois_info["netname"] = rdap_info["netname"]
            if not whois_info.get("geofeed") and rdap_info.get("geofeed"):
                whois_info["geofeed"] = rdap_info["geofeed"]

    # -----------------------------------------------------------------------
    # Build Category 1: ip_reputation
    # -----------------------------------------------------------------------
    cf_warp = str(primary_trace.get("warp", "unknown") or "unknown").lower()
    cf_row = _trace_geoip_row(primary_trace, stealth_mode)
    geoip_matrix = [
        cf_row,
        ipinfo_res,
        ipapi_res,
        ipapi_is_res,
        ipwhois_res,
        ip2loc_res,
        ipsb_res,
        dbip_res,
        geojs_res,
        ifconfig_res,
        ripe_mm_res,
    ]
    for row in geoip_matrix:
        country = row.get('country')
        cc = country.upper() if isinstance(country, str) else ''
        if row.get("status") != "OK":
            row["match"] = "ERR"
        elif _reputation_geoip_for_egress(row, egress_ip).get('status') != 'OK':
            row['match'] = 'WARN'
            row['match_note'] = '未确认该来源结果属于本次出口，不参与地区一致性投票'
        elif cc == target_cfg["code"]:
            row["match"] = "PASS"
        elif cc in RESTRICTED_COUNTRIES:
            row["match"] = "FAIL"
        else:
            row["match"] = "WARN"

    ip_checks: List[Dict[str, str]] = []
    cf_loc = primary_trace.get("loc", "").upper()
    cf_colo = primary_trace.get("colo", "").upper()
    ip_checks.append(_exit_check(primary_trace, target_cfg, stealth_mode))
    ip_checks.append(geoip_consistency_check(geoip_matrix, egress_ip, target_cfg['code']))

    # Attribute proxy/hosting reports to their actual source. Allocation type,
    # registration text, PTR and city-level variation are reference evidence.
    geofeed = whois_info.get("geofeed", "")
    org_names = whois_info.get("org_names") or []
    whois_countries = whois_info.get("countries") or []
    asn_list = ripe_pfx.get("asns") or []
    asn_str = ""
    if asn_list and isinstance(asn_list[0], dict):
        asn_str = f"AS{asn_list[0].get('asn', '')} {asn_list[0].get('holder', '')}"
    elif ipinfo_res.get("org"):
        asn_str = ipinfo_res.get("org", "")
    elif ipapi_is_res.get("org"):
        asn_str = ipapi_is_res.get("org", "")
    il_cc = str(ipleak_res.get("country_code") or "").upper()
    il_reg = str(ipleak_res.get("registered_country_code") or "").upper()
    if egress_ip:
        ip_checks.append(build_reputation_diagnostics(
            proxycheck=proxycheck,
            ipapi=_reputation_geoip_for_egress(ipapi_res, egress_ip),
            ipapi_is=_reputation_geoip_for_egress(ipapi_is_res, egress_ip),
            ip2location=_reputation_geoip_for_egress(ip2loc_res, egress_ip), blackbox=blackbox,
            warp=cf_warp if primary_trace.get("ok") is True else None,
            geoip_rows=[_reputation_geoip_for_egress(row, egress_ip) for row in geoip_matrix],
            target_country=target_cfg["code"],
            rdns_state="present" if rdns else "unknown",
            rdns_hosting=any(k in rdns.lower() for k in RDNS_HOSTING_KEYWORDS),
            leasing_signal="ipxo" in geofeed.lower(),
            asn_hosting=any(k in asn_str.upper() for k in HOSTING_ASN_KEYWORDS),
            registration_mismatch=bool(any(c not in {"", target_cfg["code"]} for c in whois_countries)
                                       or il_cc and il_reg and il_cc != il_reg),
            privacy_company_signal=any(isinstance(name, str) and re.match(r"^Company\s+[0-9A-Za-z]{10,}$", name)
                                       for name in org_names)))
    else:
        ip_checks.append(make_check(
            "ip_reputation_signals", "IP 网络类型与第三方信誉线索", "INFO",
            "未获取到出口 IP，信誉未核验", "请先确认网络与代理连通性；未核验不代表已确认安全。"))

    same_ip_is = _reputation_geoip_for_egress(ipapi_is_res, egress_ip)
    ip_checks.append(_blacklist_check(egress_ip, dnsbl_res, mullvad_res, same_ip_is))

    # IP Timezone check against target
    ip_zones = _egress_timezones(geoip_matrix, egress_ip)
    ip_tz = ip_zones[0] if ip_zones else ""
    if ip_tz:
        tz_match = all(zone in target_cfg["timezones"] for zone in ip_zones)
        ip_checks.append(
            make_check(
                "ip_timezone",
                "出口 IP 地理时区",
                ("INFO" if len(ip_zones) > 1 else "PASS") if tz_match else "WARN",
                "、".join(ip_zones),
                "同一出口的时区参考值均符合目标地区。" if tz_match else "部分出口时区参考值超出目标地区范围。",
            )
        )

    pc_or_is_type = proxycheck.get("type") or same_ip_is.get("company_type") or "未知"
    type_source = "proxycheck.io" if proxycheck.get("type") else ("ipapi.is" if same_ip_is.get("company_type") else "")
    egress_summary = {
        "ip": egress_ip,
        "ipv6": "",
        "ipv6_loc": "",
        "loc": cf_loc,
        "colo": cf_colo,
        "asn": asn_str,
        "timezone": ip_tz,
        "timezone_candidates": ip_zones,
        "rdns": rdns or "无",
        "geofeed": geofeed or "无",
        "whois_countries": ", ".join(whois_countries) if whois_countries else "未知",
        "whois_orgs": ", ".join(org_names) if org_names else "未知",
        "proxy_type": pc_or_is_type,
        "network_type_source": type_source,
        "abuser_score": same_ip_is.get("abuser_score", "") or "-",
    }

    # -----------------------------------------------------------------------
    # Build Category 2: routing_leaks
    # -----------------------------------------------------------------------
    leak_checks: List[Dict[str, str]] = []
    domain_matrix = domain_rows + cn_rows

    if stealth_mode:
        verified_stealth = [
            r for r in domain_rows
            if r.get("ok") and r.get("ip") and str(r.get("loc") or "").upper()
        ]
        stealth_ips = {r["ip"] for r in verified_stealth}
        stealth_locs = {str(r["loc"]).upper() for r in verified_stealth}
        if len(stealth_ips) > 1 or (stealth_locs and stealth_locs != {target_cfg["code"]}):
            leak_checks.append(
                make_check(
                    "domain_consistency",
                    "Cloudflare 中立边缘出口一致性（零触碰静默模式）",
                    "FAIL",
                    f"中立边缘出口/地区不一致 ({', '.join(sorted(stealth_locs))})",
                    "中立 Cloudflare 边缘探测发现出口 IP 分裂或与目标国家不一致。",
                    "检查代理规则，确保 Cloudflare 与海外流量统一走同一目标地区节点。",
                    severity="high",
                )
            )
        else:
            leak_checks.append(
                make_check(
                    "domain_consistency",
                    "Cloudflare 中立边缘出口一致性（零触碰静默模式）",
                    "INFO" if len(verified_stealth) < len(domain_rows) else "PASS",
                    f"零触碰静默模式：已核验 {len(verified_stealth)}/{len(domain_rows)} 个中立 Cloudflare 边缘（0 次请求 Anthropic 域名）",
                    "默认不向 claude.ai / anthropic.com 发送任何 curl 探测包，避免暴露命令行 TLS 指纹；分流一致性由本地代理规则审计与中立出口联合校验。",
                )
            )
    else:
        leak_checks.append(domain_consistency_check(domain_rows, target_cfg["code"]))

    # Multi-Group Proxy Split-Exit Detection (AI Group IP vs Default Overseas Proxy Group IP!)
    v6_ok_pre, v6_body_pre, _, _ = ipv6_res
    verified_v6_canon = None
    if v6_ok_pre:
        v6_p = parse_cf_trace(v6_body_pre)
        v6_pre_ip = v6_p.get("ip", "")
        v6_pre_loc = v6_p.get("loc", "").upper()
        if ":" in v6_pre_ip and v6_pre_loc == target_cfg["code"]:
            try:
                verified_v6_canon = ipaddress.ip_address(v6_pre_ip)
            except ValueError:
                verified_v6_canon = None

    def _same_trusted_exit(candidate_ip: str) -> bool:
        if not candidate_ip:
            return True
        if candidate_ip == claude_ip:
            return True
        try:
            cand = ipaddress.ip_address(candidate_ip)
            if claude_ip and cand == ipaddress.ip_address(claude_ip):
                return True
            if verified_v6_canon is not None and cand == verified_v6_canon:
                return True
        except ValueError:
            pass
        return False

    default_probes = [
        ("IPinfo", ipinfo_self.get("ip", ""), ipinfo_self.get("country", "")),
        ("ip-api", ipapi_self.get("ip", ""), ipapi_self.get("country", "")),
        ("ifconfig.co", ifconfig_res.get("ip", ""), ifconfig_res.get("country", "")),
        ("ipleak.net", str(ipleak_res.get("ip") or ""), str(ipleak_res.get("country_code") or "")),
    ]
    diff_default = [
        f"{src}={dip}({dcc or '?'})"
        for src, dip, dcc in default_probes
        if dip and claude_ip and not _same_trusted_exit(dip)
    ]
    if stealth_mode and claude_ip:
        # Zero-touch mode never contacts claude.ai, so an AI-group split cannot be observed here;
        # only general neutral-exit consistency is measurable. AI/payment split is covered by static split_risk_rules.
        if diff_default:
            leak_checks.append(
                make_check(
                    "ai_vs_default_proxy_split",
                    "通用出口一致性（零触碰模式：未探测 claude.ai）",
                    "WARN",
                    f"中立出口={claude_ip}({cf_loc}) ≠ 其他探测源: {', '.join(diff_default[:3])}",
                    "多个中立探测源看到的出口 IP 不一致，常见于负载均衡/多出口节点或分流规则；零触碰模式未请求 claude.ai，无法直接证明 AI 组与默认组分裂（由代理配置静态分流审计负责）。",
                    "使用 Claude 时切为 Global 全局模式并固定单一节点；如需直接核验 AI 组出口，可临时勾选「主动连测 Anthropic 域名」测一次。",
                    severity="high",
                )
            )
        else:
            leak_checks.append(
                make_check(
                    "ai_vs_default_proxy_split",
                    "通用出口一致性（零触碰模式：未探测 claude.ai）",
                    "INFO",
                    f"中立出口与其他探测源一致 ({claude_ip})",
                    "零触碰模式未请求 claude.ai，此项仅证明通用流量为单一出口；AI 专属组与默认组是否分裂由代理配置静态分流审计负责。",
                )
            )
    elif claude_ip and diff_default:
        leak_checks.append(
            make_check(
                "ai_vs_default_proxy_split",
                "AI 专属节点组 vs 默认海外代理组双出口分裂检测",
                "FAIL",
                f"claude.ai={claude_ip}({cf_loc}) ≠ 默认海外出口: {', '.join(diff_default[:3])}",
                "致命分流分裂！claude.ai 走了 AI 专属代理组，但其他海外域名（包括 Stripe / hCaptcha / Google OAuth / Datadog / Sentry 所在的默认 PROXY 组）却走了另一台服务器或另一国家！同一次登录/支付中，Anthropic 与 Stripe/hCaptcha 看到两个完全不同的 IP 与国家，这是 Rule 分流模式下最高发的隐蔽封号原因之一！",
                "使用 Claude 时切为 Global 全局模式，或将默认 PROXY 代理组与 AI 代理组选为同一个固定节点（并确保 stripe.com / stripe.network / hcaptcha.com / googleapis.com / statsig.anthropic.com 同组）。",
                severity="critical",
            )
        )
    elif claude_ip:
        seen_same = [src for src, dip, _ in default_probes if dip == claude_ip]
        leak_checks.append(
            make_check(
                "ai_vs_default_proxy_split",
                "AI 专属节点组 vs 默认海外代理组双出口分裂检测",
                "PASS",
                f"AI 出口与常规海外出口完全一致 ({claude_ip} · 核验 {len(seen_same)} 源)",
                "claude.ai 与通用海外接口走同一出口节点，不存在 AI 组与默认代理组分裂问题。",
            )
        )

    # Split-DNS / Fake-IP Divergence Check (catches stripe.network / statsig.anthropic.com bypassing Fake-IP!)
    poisoned_dns = split_dns_res.get("poisoned") or []
    fakeip_doms = split_dns_res.get("fakeip_domains") or []
    realip_doms = split_dns_res.get("realip_domains") or []
    if poisoned_dns:
        leak_checks.append(
            make_check(
                "split_dns_divergence",
                "风控关键域名本地 DNS 污染与 Fake-IP 分叉检测",
                "FAIL",
                f"命中 DNS 污染/劫持: {', '.join(poisoned_dns)}",
                "关键风控/遥测域名被解析至 0.0.0.0 或 127.0.0.1（常见于广告屏蔽规则或本地 hosts 误杀 Stripe/Statsig/hCaptcha）。",
                "检查 hosts、AdGuard、Clash 去广告规则，放行 stripe.network / statsig.anthropic.com / hcaptcha.com。",
                severity="high",
            )
        )
    elif fakeip_doms and realip_doms:
        leak_checks.append(
            make_check(
                "split_dns_divergence",
                "风控关键域名本地 DNS 污染与 Fake-IP 分叉检测",
                "WARN",
                f"Fake-IP({len(fakeip_doms)}域) 与 真实IP({', '.join(realip_doms[:4])}) 混杂分叉",
                "部分核心域名（如 claude.ai）走了 Clash Fake-IP，但 m.stripe.network / statsig.anthropic.com / hCaptcha 等返回了真实公网 IP，可能被 fake-ip-filter 放行并走直连造成 IP 分裂！",
                "检查 Clash 的 fake-ip-filter 与分流规则，确保 stripe.network、statsig.anthropic.com、hcaptcha.com 与 claude.ai 同走代理。",
                severity="high",
            )
        )
    elif not fakeip_doms and not realip_doms:
        total_dns_doms = len(split_dns_res.get("resolved") or {}) or 13
        leak_checks.append(
            make_check(
                "split_dns_divergence",
                "风控关键域名本地 DNS 污染与 Fake-IP 分叉检测",
                "WARN",
                f"本地 DNS 解析全部失败 (0/{total_dns_doms})",
                "无法通过系统 DNS 解析 claude.ai / downloads.claude.ai / stripe.network / statsig.anthropic.com，请检查本机 DNS 或代理状态。",
            )
        )
    else:
        total_dns_doms = len(split_dns_res.get("resolved") or {}) or 13
        mode_tag = (
            f"全部统一 Fake-IP ({len(fakeip_doms)}/{total_dns_doms})"
            if fakeip_doms
            else f"全部统一真实解析 ({len(realip_doms)}/{total_dns_doms})"
        )
        leak_checks.append(
            make_check(
                "split_dns_divergence",
                "风控关键域名本地 DNS 污染与 Fake-IP 分叉检测",
                "PASS",
                mode_tag,
                ("Stripe / hCaptcha / Cloudflare / Datadog 等中立风控与支付域名" if stealth_mode
                 else "claude.ai、api.anthropic.com、downloads.claude.ai、releases.claude.com、claudeusercontent.com、sentry.io、m.stripe.network 等")
                + f"共 {total_dns_doms} 个域名解析模式一致且无 DNS 劫持。",
            )
        )

    # Classify public responses without inferring region or bans from HTTP 403.
    leak_checks.append(edge_gate_check(edge_res))

    # Existing complete-HTTP timings; do not infer RTT or proxy-hop count.
    leak_checks.append(proxy_latency_check(domain_rows))

    tp_only = tp_results[1:]
    leak_checks.append(_component_connectivity_check(tp_only))

    for row in tp_only:
        if row.get("category") == "legacy" and not row["ok"]:
            leak_checks.append(make_check("legacy_statsig", "旧版 Statsig 辅助域名", row["status"],
                                          row["note"], row["error"]))
    if IS_MACOS:
        leak_checks.append(payment_route_check(payment_routes))
        leak_checks.append(beacon_route_check(beacon_routes))

    # CN IP split routing check
    cn_ips = [r["ip"] for r in cn_rows if r.get("ip")]
    if stealth_mode:
        leak_checks.append(
            make_check(
                "cn_split_check",
                "国内探测点路由方向",
                "INFO",
                "零触碰静默模式（已跳过向国内 IP 回显站发送探测）",
                "默认不向 myip.ipip.net / ip.3322.net 发送请求，避免让干净海外住宅出口向国内回显站暴露明文探测流量；分流策略已由本地代理配置静态核验。",
            )
        )
    elif cn_ips and all(ip == egress_ip for ip in cn_ips):
        leak_checks.append(
            make_check(
                "cn_split_check",
                "国内探测点路由方向 (myip.ipip.net / 3322)",
                "PASS",
                f"同走代理 ({egress_ip})",
                "国内探测点也经目标代理出口，当前处于强全局隔离状态。",
            )
        )
    elif cn_ips:
        leak_checks.append(
            make_check(
                "cn_split_check",
                "国内探测点路由方向 (myip.ipip.net / 3322)",
                "INFO",
                f"走直连 ({', '.join(set(cn_ips))})",
                "国内域名正在直连（规则分流）。请确认分流规则不会漏掉任何海外验证/统计域名（如 stripe.network / statsig.anthropic.com），且 DNS 不泄漏。",
            )
        )
    else:
        leak_checks.append(make_check("cn_split_check", "国内探测点路由方向", "INFO", "探测超时或不可达", "未获取到国内探测点返回值。"))

    # EDNS / DNS leak
    edns_ok, edns_data, _, _ = edns_res
    leak_checks.append(edns_check(edns_ok, edns_data, egress_ip, target_code, http_trace=primary_trace))

    # IPv6 leak check (avoid false positive when curl -6 is mapped through IPv4 proxy without real IPv6)
    v6_ok, v6_body, _, v6_err = ipv6_res
    if v6_ok:
        v6_parsed = parse_cf_trace(v6_body)
        v6_ip = v6_parsed.get("ip", "")
        v6_loc = v6_parsed.get("loc", "").upper()
        is_actual_v6 = ":" in v6_ip
        if not is_actual_v6 and not global_v6:
            leak_checks.append(
                make_check(
                    "ipv6_leak",
                    "IPv6 防泄漏检测",
                    "PASS",
                    f"本机无公网 IPv6（curl -6 经代理回落至 IPv4 {v6_ip} / {v6_loc}）",
                    "本机未分配公网 IPv6，curl -6 被代理映射到 IPv4 出口，不存在真实 IPv6 直连泄漏。",
                )
            )
        elif v6_loc == target_cfg["code"]:
            if is_actual_v6:
                egress_summary["ipv6"] = v6_ip
                egress_summary["ipv6_loc"] = v6_loc
            leak_checks.append(
                make_check(
                    "ipv6_leak",
                    "IPv6 防泄漏检测",
                    "PASS",
                    f"IPv6 走目标节点 (ip={v6_ip}, loc={v6_loc})",
                    "IPv6 出口与目标地区一致，无直连泄漏。",
                )
            )
        else:
            leak_checks.append(
                make_check(
                    "ipv6_leak",
                    "IPv6 防泄漏检测",
                    "FAIL",
                    f"真实 IPv6={v6_ip}, loc={v6_loc or '?'} | 本机公网v6={global_v6 or '无'}",
                    f"真实 IPv6 流量未走目标地区 {target_cfg['code']}，可能直接通过本地运营商 IPv6 泄漏！",
                    "在系统网卡属性或 Clash 中禁用 IPv6（ipv6: false）。",
                    severity="critical",
                )
            )
    else:
        if global_v6:
            leak_checks.append(
                make_check(
                    "ipv6_leak",
                    "IPv6 防泄漏检测",
                    "WARN",
                    f"外网 v6 不可达，但本机存在公网 v6: {', '.join(global_v6)}",
                    "curl -6 超时未泄漏，但网卡分配了公网 IPv6 地址，建议彻底关闭 IPv6 以防浏览器 Happy Eyeballs 或部分程序走直连。",
                    severity="high",
                )
            )
        else:
            leak_checks.append(
                make_check(
                    "ipv6_leak",
                    "IPv6 防泄漏检测",
                    "PASS",
                    "IPv6 不可达且无公网 IPv6 地址",
                    "不存在 IPv6 直连泄漏风险。",
                )
            )

    # Consolidated End-to-End IPv6 Disabled Verification (Physical NICs + Proxy Client + Live IPv6 Channel)
    os_chks_v6 = (cat_os_sys.get("checks") or []) if isinstance(cat_os_sys, dict) else []
    mac_v6_chk = next((c for c in os_chks_v6 if c.get("id") == "mac_ipv6_disabled"), None)
    # Windows: a TUN adapter's own ::/0 is not a physical IPv6 default; RA-learned physical gateways are link-local fe80::
    win_phys_v6_routes = [
        r for r in ((win_tun_details or {}).get("ipv6_default_routes") or [])
        if re.search(r"->\s*fe80:", str(r), re.I)
    ]
    nic_v6_not_off = bool(
        (mac_v6_chk and mac_v6_chk.get("status") == "FAIL")
        or global_v6
        or win_phys_v6_routes
    )
    clash_chks_v6 = (cat_clash.get("checks") or []) if isinstance(cat_clash, dict) else []
    proxy_v6_chks = [] if gateway_mode else [
        c for c in clash_chks_v6 if str(c.get("id") or "").endswith("_ipv6") or c.get("id") == "clash_ipv6"]
    proxy_v6_enabled = any(c.get("status") == "WARN" for c in proxy_v6_chks)
    proxy_v6_disabled = bool(proxy_v6_chks) and all(c.get("status") == "PASS" for c in proxy_v6_chks)
    v6_live_ip = ""
    v6_live_loc = ""
    if v6_ok:
        _vp = parse_cf_trace(v6_body)
        if ":" in (_vp.get("ip") or ""):
            v6_live_ip = _vp.get("ip", "")
            v6_live_loc = (_vp.get("loc") or "").upper()

    nic_label = "未关闭" if nic_v6_not_off else ("已关闭" if (mac_v6_chk and mac_v6_chk.get("status") == "PASS") or not IS_MACOS else "未知")
    proxy_label = ("由路由器负责" if gateway_mode else
                   ("未禁用(开启)" if proxy_v6_enabled else ("已禁用" if proxy_v6_disabled else "未显式配置")))
    ext_label = f"仍可通 ({v6_live_ip}/{v6_live_loc or '?'})" if v6_live_ip else "不可达(纯IPv4)"
    v6_summary_obs = f"系统网卡={nic_label} | 代理软件={proxy_label} | 外网IPv6={ext_label}"

    if nic_v6_not_off or (v6_live_ip and v6_live_loc != target_cfg["code"]):
        v6_dis_sev = "critical" if (v6_live_ip and v6_live_loc in RESTRICTED_COUNTRIES) else "high"
        leak_checks.append(
            make_check(
                "ipv6_fully_disabled",
                "IPv6 全局彻底禁用核验（系统网卡 + 代理软件 + 外网通道）",
                "FAIL",
                v6_summary_obs,
                "未彻底禁用 IPv6！系统物理网卡仍开启 IPv6、存在公网 IPv6 地址，或外网 IPv6 归属与目标地区不一致，浏览器 Happy Eyeballs / QUIC 可能绕过代理泄漏真实地址。",
                "先在系统网络设置关闭全部物理网卡 IPv6，再在代理软件（Clash/路由器）中关闭 IPv6（ipv6: false）。",
                severity=v6_dis_sev,
            )
        )
    elif proxy_v6_enabled or v6_live_ip:
        leak_checks.append(
            make_check(
                "ipv6_fully_disabled",
                "IPv6 全局彻底禁用核验（系统网卡 + 代理软件 + 外网通道）",
                "WARN",
                v6_summary_obs,
                "系统物理网卡已关闭 IPv6，但代理软件仍开启 IPv6（或双栈节点仍可连出 IPv6）；双栈节点的 IPv6 往往与 IPv4 归属地/ASN 不一致，建议在代理软件中一并关闭以实现 100% 纯 IPv4。",
                "在 Clash / 代理客户端设置中关闭 IPv6 开关（设置 ipv6: false 与 dns.ipv6: false）。",
                severity="high",
            )
        )
    else:
        leak_checks.append(
            make_check(
                "ipv6_fully_disabled",
                "IPv6 全局彻底禁用核验（系统网卡 + 代理软件 + 外网通道）",
                "PASS",
                v6_summary_obs,
                "系统物理网卡、代理配置与外网通道均已处于纯 IPv4 状态，无任何 IPv6 暴露。",
            )
        )
    # Roll-up only: physical NIC / proxy client / live IPv6 layers are each scored by their own checks.
    leak_checks[-1]["evidence_scope"] = "summary"
    leak_checks[-1]["detail"] += "（汇总项，不重复扣分；扣分由各子层检测项承担）"

    # UDP / STUN & NTP leak check
    stun_results = [stun_cf, stun_gg]
    stun_ips = [r["ip"] for r in stun_results if r.get("ok") and r.get("ip")]
    ntp_note = (
        f"NTP UDP 123: 正常({ntp_res.get('latency_ms')}ms)"
        if ntp_res.get("ok")
        else f"NTP UDP 123: 超时/阻断({ntp_res.get('error', 'timeout')})"
    )
    if not stun_ips:
        leak_checks.append(
            make_check(
                "udp_stun_leak",
                "UDP / STUN / NTP 穿透测试 (底层防 WebRTC/QUIC 泄漏)",
                "PASS",
                f"UDP STUN 超时/被阻断 | {ntp_note}",
                f"系统底层 UDP STUN 未回传真实公网 IP，当前不会通过 UDP/WebRTC 漏出本地公网 IP。（{ntp_note}，若 UDP 123 不通会导致系统自动校时失效）",
            )
        )
    elif all(ip == egress_ip for ip in stun_ips):
        leak_checks.append(
            make_check(
                "udp_stun_leak",
                "UDP / STUN / NTP 穿透测试 (底层防 WebRTC/QUIC 泄漏)",
                "PASS",
                f"UDP 出口一致 ({stun_ips[0]}) | {ntp_note}",
                f"UDP STUN 通过代理节点转发且出口 IP 与 TCP 一致。（{ntp_note}）",
            )
        )
    else:
        leak_checks.append(
            make_check(
                "udp_stun_leak",
                "UDP / STUN / NTP 穿透测试 (底层防 WebRTC/QUIC 泄漏)",
                "FAIL",
                f"UDP 返回 {set(stun_ips)} != TCP {egress_ip} | {ntp_note}",
                "致命泄漏！UDP STUN 返回的公网 IP 与 TCP 出口不同，说明 UDP 流量正在绕过代理直连（会直接暴露真实所在地 IP）。",
                "在代理客户端开启 TUN + UDP 转发，或在浏览器中禁用 WebRTC 非代理 UDP。",
                severity="critical",
            )
        )

    # Clock drift
    if clock_res.get("ok"):
        drift = abs(clock_res["drift_sec"])
        c_status = "PASS" if drift <= 10.0 else ("WARN" if drift <= 60.0 else "FAIL")
        leak_checks.append(
            make_check(
                "clock_drift",
                "本机 UTC 时钟同步误差",
                c_status,
                f"本机与外部时间估计相差 {clock_res['drift_sec']:+.1f} 秒",
                f"本机 {clock_res['local_utc']}，外部 HTTP 日期 {clock_res['server_utc']}。"
                "正值表示本机较快。网络延迟和响应头的秒级精度会影响估算。",
                "请用其他时间来源复核。更改时区不会消除时钟偏差。" if c_status != "PASS" else "",
            )
        )
    else:
        leak_checks.append(make_check("clock_drift", "本机 UTC 时钟同步误差", "INFO", "无法获取响应头", str(clock_res.get("error", ""))))

    # Tunnel & Kill-Switch route audit (Platform-Aware: Windows vs macOS)
    if IS_WINDOWS and win_tun_details is not None:
        non_tun_defaults = win_tun_details["non_tun_defaults"]
        tun_lowest = win_tun_details["tun_has_lowest_metric"]
        v6_all = win_tun_details["ipv6_default_routes"]
        # TUN adapters install their own ::/0 (On-link / TUN address); only RA-learned fe80:: gateways are physical
        v6_def = [r for r in v6_all if re.search(r"->\s*fe80:", str(r), re.I)]
        non_tun_defaults = [r for r in non_tun_defaults if r not in v6_all or r in v6_def]
        phys_priv_dns = win_tun_details["physical_private_dns"]
        if not utun_up:
            leak_checks.append(
                make_check(
                    "killswitch_routes",
                    "TUN 隧道与断流保护 (Kill-Switch) 风险",
                    "FAIL",
                    f"未检测到 Windows TUN 虚拟网卡；路由={default_routes[:3]}",
                    "当前未启用 TUN 虚拟网卡接管（可能仅开了系统代理或直连），Claude Code CLI、UDP 及非 WinINET 应用极易直连漏 IP。",
                    "在 Clash Verge Rev / Mihomo Party / v2rayN 中以管理员或服务模式开启 TUN 模式。",
                    severity="high",
                )
            )
        elif not tun_lowest:
            leak_checks.append(
                make_check(
                    "killswitch_routes",
                    "TUN 隧道与断流保护 (Kill-Switch) 风险",
                    "FAIL",
                    f"TUN 网卡存在 ({', '.join(utun_ips)})，但默认路由跃点数 (Metric) 高于物理网卡！",
                    f"当前默认路由: {default_routes}。Windows 优先选择 Metric 最小的默认路由，物理网卡优先级高于 TUN 会导致流量绕过 TUN 直连！",
                    "重启代理客户端的 TUN 模式并开启 auto-route / strict-route，确保 TUN 默认路由 Metric 最低。",
                    severity="critical",
                )
            )
        elif non_tun_defaults or phys_priv_dns or v6_def:
            leak_checks.append(
                make_check(
                    "killswitch_routes",
                    "TUN 隧道与断流保护 (Kill-Switch) 风险",
                    "WARN",
                    f"TUN 接管中 ({', '.join(utun_ips)}，最低 Metric)，底层网卡保留备用默认路由/私网 DNS",
                    f"存在物理网卡默认路由 {non_tun_defaults[:3]} 及物理私网 DNS {phys_priv_dns[:3]}。"
                    + (f" 且存在 IPv6 默认路由 {v6_def[:2]}。" if v6_def else "")
                    + " 平时走 TUN 正常，但 Windows 休眠唤醒或代理重启瞬间，后台程序会走物理网卡直连漏出真实 IP！",
                    "休眠/合盖前退出 Claude Desktop，并确保代理客户端开启 strict-route 与服务模式自启。",
                )
            )
        else:
            leak_checks.append(
                make_check(
                    "killswitch_routes",
                    "TUN 隧道与断流保护 (Kill-Switch) 风险",
                    "PASS",
                    f"TUN 接管中 ({', '.join(utun_ips)})",
                    "默认路由与 DNS 均由 Windows TUN 独占接管。",
                )
            )
    else:
        non_utun_defaults = [r for r in default_routes if "utun" not in r]
        dns_count = (scutil_info.get("scoped_private_dns_count")
                     if scutil_info.get("dns_readable") is True else None)
        route_count = len(non_utun_defaults)
        tun_signal = utun_up
        if IS_MACOS:
            details = mac_tun_details or {}
            if details.get('tun_readable') is not True:
                tun_signal = None
            if details.get('routes_readable') is not True:
                route_count = None
        leak_checks.append(mac_killswitch_check(
            tun_up=tun_signal, non_tun_default_count=route_count,
            scoped_private_dns_count=dns_count))

    claude_file_inventory = cat_residue.pop("inventory", []) if isinstance(cat_residue, dict) else []

    categories = {
        "ip_reputation": {"title": "出口 IP 与 11 大 GeoIP / 信誉库验真", "checks": ip_checks},
        "routing_leaks": {"title": "分流、DNS、IPv6、UDP/STUN 与断流检测", "checks": leak_checks},
        "clash_proxy": cat_clash,
        "os_system": cat_os_sys,
        "claude_residue": cat_residue,
    }
    if gateway_mode:
        _apply_gateway_mode(categories)
    try:
        _detection = detect_network_mode()
        categories["routing_leaks"]["checks"].insert(
            0, network_mode_consistency_check("gateway" if gateway_mode else "local_tun", _detection))
    except Exception:
        categories["routing_leaks"]["checks"].insert(0, network_mode_consistency_check("", {}))

    duration_ms = round((time.monotonic() - t0) * 1000.0, 1)

    return {
        "timestamp": now_iso(),
        "duration_ms": duration_ms,
        "stealth_mode": stealth_mode,
        "target_permissions": privacy_evidence.desktop_permissions(),
        "probe_scope": {**probe_plan(probe_anthropic), "conditional_started": bool(ip_futures),
                        "component_attempts": len(f_tp), "results": ledger.rows},
        "probe_anthropic": bool(probe_anthropic),
        "platform": PLATFORM_KEY,
        "platform_label": PLATFORM_LABEL,
        "target": target_cfg,
        "targets_available": [{"code": k, "name": v["name"]} for k, v in TARGETS.items()],
        "egress_summary": egress_summary,
        "geoip_matrix": geoip_matrix,
        "domain_matrix": domain_matrix,
        "third_party_matrix": tp_results,
        "claude_file_inventory": claude_file_inventory,
        "categories": categories,
    }


# Local proxy / VPN client process keywords (matched case-insensitively on process basename only).
_LOCAL_PROXY_KEYWORDS = (
    ("clash", "Clash"), ("mihomo", "Mihomo"), ("surge", "Surge"), ("shadowrocket", "Shadowrocket"),
    ("stash", "Stash"), ("sing-box", "sing-box"), ("singbox", "sing-box"), ("hiddify", "Hiddify"),
    ("v2ray", "V2Ray"), ("xray", "Xray"), ("quantumult", "Quantumult"), ("loon", "Loon"),
    ("nekoray", "NekoRay"), ("flclash", "FlClash"), ("trojan", "Trojan"), ("shadowsocks", "Shadowsocks"),
    ("wireguard", "WireGuard"), ("openvpn", "OpenVPN"), ("expressvpn", "ExpressVPN"), ("nordvpn", "NordVPN"),
    ("astrill", "Astrill"), ("letsvpn", "LetsVPN"),
)


def detect_network_mode() -> Dict[str, Any]:
    """Read-only recommendation: is a proxy/VPN client running on THIS computer?

    Only generic client labels leave this function (no paths, node names or ports). This is a
    recommendation for the user's explicit choice; it never switches modes silently, because a
    crashed local tunnel must stay a visible leak rather than be reinterpreted as gateway mode.
    """
    clients: List[str] = []
    try:
        args = ["tasklist", "/FO", "CSV", "/NH"] if IS_WINDOWS else ["/bin/ps", "-axo", "comm="]
        rc, out, _ = run_cmd(args, timeout=5 if IS_WINDOWS else 4)
        lines = [line.strip() for line in (out or "").splitlines() if line.strip()] if rc == 0 else []
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError):
        rc, lines = 1, []
    process_state = "failed" if rc != 0 else "read" if lines else "empty"
    names = ([line.split('","')[0].strip('"') for line in lines] if IS_WINDOWS
             else [os.path.basename(line) for line in lines])
    for name in names:
        low = name.lower()
        if "regionguard" in low:
            continue
        for key, label in _LOCAL_PROXY_KEYWORDS:
            if key in low and label not in clients:
                clients.append(label)
    tun_up = None
    scoped_tun_routes = 0
    try:
        if IS_WINDOWS and win_platform is not None:
            data = win_platform.win_check_tun_details()
        elif IS_MACOS:
            data = mac_platform.mac_check_tun_details(run_cmd)
            scoped_tun_routes = data.get("scoped_tun_routes", 0)
        else:
            # The basic Linux adapter cannot distinguish empty output from command failure.
            data = {"tun_up": True} if _check_tun_cross_platform()[0] else {}
        if data.get("tun_readable") is not False and type(data.get("tun_up")) is bool:
            tun_up = data["tun_up"]
    except Exception:
        pass
    complete = process_state == "read" and tun_up is not None
    conflict = complete and bool(clients) != tun_up
    if not complete:
        reason, recommendation = "进程或网卡结果缺失，无法核实当前模式", None
    elif conflict:
        reason, recommendation = "进程与网卡信号不一致，需手动核实", None
    elif clients:
        reason, recommendation = "本机进程及网卡均有本地模式证据", "local_tun"
    else:
        reason, recommendation = "本次未见本机代理进程或 TUN，未核实路由器实际转发情况", "gateway"
        if scoped_tun_routes:
            reason = (f"未见本机代理进程或全局隧道路由。{scoped_tun_routes} 条隧道路由仅限指定接口，"
                      "路由器实际转发情况未核实")
    return {
        "recommended": recommendation, "verified": bool(complete and not conflict),
        "process_state": process_state, "interface_state": "read" if tun_up is not None else "unavailable",
        "local_proxy_running": bool(clients or tun_up) if complete else None,
        "proxy_clients": clients[:6], "tun_up": tun_up, "reason": reason,
        "current": get_prefs().get("network_mode", "local_tun"),
    }


def network_mode_consistency_check(mode: str, detection: Dict[str, Any]) -> Dict[str, Any]:
    running = detection.get("local_proxy_running")
    if detection.get("verified") is False or type(running) is not bool:
        return make_check("network_mode_consistency", "网络模式一致性", "UNVERIFIED",
                          detection.get("reason", "本机进程或网卡未核实"),
                          "无法确认所选模式与当前状态一致，保留用户设置。")
    obs = f"当前={'路由器/网关代理' if mode == 'gateway' else '本机代理'} | 识别：{detection.get('reason', '未知')}"
    if mode == "gateway" and running:
        return make_check(
            "network_mode_consistency", "网络模式选择与本机实际情况是否一致", "WARN", obs,
            "你选择了「路由器/网关代理」，但本机仍在运行代理/VPN 程序或 TUN。若实际仍靠本机翻墙，"
            "网关模式会放宽 TUN 相关检测，可能漏报本机隧道掉线。",
            "若本机仍在用 Clash 等翻墙，请把网络模式切回「本机代理」；若已改用路由器翻墙，请退出本机代理软件。",
            severity="high",
        )
    if mode == "local_tun" and not running:
        return make_check(
            "network_mode_consistency", "网络模式选择与本机实际情况是否一致", "INFO", obs,
            "你选择了「本机代理」，但本机未发现代理程序或 TUN。若你已改用路由器翻墙，请切换到「路由器/网关代理」模式，"
            "否则 TUN 相关检测会持续报红；若本机代理意外退出，请立即重新打开。",
        )
    return make_check("network_mode_consistency", "网络模式选择与本机实际情况是否一致", "PASS", obs,
                      "所选网络模式与本机检测到的代理运行情况一致。")


# Checks that only make sense when this computer itself runs the proxy (local TUN).
_GATEWAY_RELAXED_IDS = frozenset((
    "mac_nwi_priority", "killswitch_routes", "win_sys_proxy", "claude_traffic_coverage",
))


def _apply_gateway_mode(categories: Dict[str, Any]) -> None:
    """Router/side-router proxy mode: a physical default route and absent local TUN are expected.

    Local-TUN-only checks and local proxy-client config checks become informational; real
    egress safety stays enforced by public exit country/IP, DNS, IPv6, UDP/WebRTC checks.
    """
    for cat_id, cat in categories.items():
        if not isinstance(cat, dict):
            continue
        for chk in cat.get("checks") or []:
            cid = str(chk.get("id") or "")
            local_proxy_cfg = cat_id == "clash_proxy" and (cid.startswith("proxy_") or cid.startswith("clash_")) \
                and cid != "proxy_discovery"
            if (cid in _GATEWAY_RELAXED_IDS or local_proxy_cfg) and chk.get("status") in {"FAIL", "WARN"}:
                chk["status"] = "INFO"
                chk["severity"] = "low"
                chk["observed"] = "网关模式（仅供参考）：" + str(chk.get("observed") or "")
                chk["detail"] = ("已选择「路由器/网关代理」模式：本机无需 TUN 或本机代理软件，物理网卡默认路由属正常；"
                                 "实际出口安全以出口国家/IP、DNS、IPv6 与 WebRTC 检测为准。原判定：" + str(chk.get("detail") or ""))
                chk["fix_advice"] = ""
                chk["fix_cmd"] = ""
    leaks = categories.get("routing_leaks")
    if isinstance(leaks, dict):
        leaks.setdefault("checks", []).insert(0, make_check(
            "network_mode", "网络模式：路由器 / 网关代理", "INFO",
            "本机不运行代理，由路由器（旁路由）透明代理",
            "已关闭「本机必须有 TUN」类判定；出口是否安全由公网出口国家/IP、IP 跳变、DNS、IPv6、UDP/WebRTC 等检测判断。"
            "请确保路由器对这台电脑使用全局单出口、关闭 IPv6 下发并使用海外 DNS。",
        ))


def build_preflight_gate(
    categories: Dict[str, Any],
    egress_summary: Dict[str, Any],
    tp_results: List[Dict[str, Any]],
) -> Dict[str, Any]:
    """Compute hard-fact pre-flight readiness (GO / CAUTION / BLOCK).

    BLOCK covers the automatic time zone privacy rule and verified checks including restricted egress, TUN/route/DNS/IPv6/UDP
    bypass, unreachable Stripe JS/API or explicit region redirect, restricted OS country/TZ,
    or a known MITM/retired RegionGuard SSL root certificate. Noisy signals (bare-curl
    cf-mitigated challenge, legacy statsig.anthropic.com, third-party Business classification)
    are advisory CAUTION only and never block on their own.
    """
    by_id: Dict[str, Dict[str, Any]] = {}
    for cat in (categories or {}).values():
        for chk in (cat.get("checks") or []):
            cid = chk.get("id")
            if cid:
                by_id[cid] = chk

    block_reasons: List[str] = []
    caution_reasons: List[str] = []

    def add_block(msg: str) -> None:
        if msg and msg not in block_reasons:
            block_reasons.append(msg)

    def add_caution(msg: str) -> None:
        if msg and msg not in caution_reasons:
            caution_reasons.append(msg)

    # 1. Egress in restricted country
    eg_loc = str((egress_summary or {}).get("loc") or "").upper()
    eg_colo = str((egress_summary or {}).get("colo") or "").upper()
    cf_chk = by_id.get("cf_trace") or {}
    has_chk_exit = "exit_loc" in cf_chk or "exit_colo" in cf_chk
    chk_loc = str(cf_chk.get("exit_loc") or "").upper()
    chk_colo = str(cf_chk.get("exit_colo") or "").upper()
    if cf_chk.get("recheck_changed"):
        recheck_loc = str(cf_chk.get("recheck_loc") or chk_loc or "").upper()
        orig_note = f"（原报告出口为 {eg_loc}，需重新全面扫描）" if eg_loc and eg_loc != chk_loc else "（需重新全面扫描）"
        if cf_chk.get("recheck_loc"):
            old_loc = chk_loc or eg_loc
            change_note = f"；单项复测出口为 {recheck_loc}，请重新全面扫描" if recheck_loc else "；单项复测出口已变化，请重新全面扫描"
            if old_loc in RESTRICTED_COUNTRIES or (cf_chk.get("status") == "FAIL" and cf_chk.get("severity") == "critical"):
                add_block(f"原报告出口归属受限地区 ({old_loc or '受限区'}){change_note}")
            elif cf_chk.get("status") == "FAIL":
                old_colo = chk_colo if has_chk_exit else eg_colo
                if old_loc and old_colo not in RESTRICTED_COLOS:
                    add_caution(f"原报告出口国家 ({old_loc}) 与当前所选目标地区不一致{change_note}")
                else:
                    add_caution(f"原报告出口或接入机房异常{change_note}")
        else:
            if eg_loc in RESTRICTED_COUNTRIES:
                add_block(f"原报告出口归属受限地区 ({eg_loc})；单项复测出口已变化，请重新全面扫描")
            if chk_loc in RESTRICTED_COUNTRIES or (cf_chk.get("status") == "FAIL" and cf_chk.get("severity") == "critical"):
                add_block(f"单项复测出口归属受限地区 ({chk_loc or '受限区'}){orig_note}")
            elif cf_chk.get("status") == "FAIL":
                if chk_loc and chk_colo not in RESTRICTED_COLOS:
                    add_caution(f"单项复测出口国家 ({chk_loc}) 与当前所选目标地区不一致{orig_note}")
                else:
                    add_caution(f"单项复测出口或接入机房异常{orig_note}")
    else:
        active_loc = chk_loc if has_chk_exit else eg_loc
        active_colo = chk_colo if has_chk_exit else eg_colo
        if active_loc in RESTRICTED_COUNTRIES or (not has_chk_exit and eg_loc in RESTRICTED_COUNTRIES) or (
                cf_chk.get("status") == "FAIL" and cf_chk.get("severity") == "critical"):
            add_block(f"当前出口归属受限地区 ({active_loc or eg_loc or '受限区'})")
        elif cf_chk.get("status") == "FAIL":
            if active_loc and active_colo not in RESTRICTED_COLOS:
                add_caution(f"出口国家 ({active_loc}) 与当前所选目标地区不一致")
            else:
                add_caution("出口或接入机房异常，请查看实测结果")

    # 2. Hard network / route / DNS / IPv6 / UDP leaks
    for cid, label in (
        ("killswitch_routes", "未走 TUN 虚拟网卡或物理网卡路由优先于 TUN"),
        ("ipv6_leak", "检测到真实 IPv6 直连或绕过目标地区泄漏"),
        ("udp_stun_leak", "UDP STUN 出口与 TCP 代理不一致（存在 UDP 绕过泄漏）"),
        ("edns_leak", "DNS/EDNS 解析出口命中 CN/HK/MO 受限地区"),
    ):
        chk = by_id.get(cid)
        if chk and chk.get("status") == "FAIL":
            add_block(label)

    # 2b. IPv6 not fully disabled (physical NIC FAIL is a hard block; proxy-only IPv6 is a caution)
    if (by_id.get("mac_ipv6_disabled") or {}).get("status") == "FAIL":
        add_block("系统物理网卡仍开启 IPv6（未彻底禁用）")
    if any((cid.endswith("_ipv6") or cid == "clash_ipv6") and chk.get("status") == "WARN"
           for cid, chk in by_id.items()):
        add_caution("代理软件仍开启 IPv6 转发，建议设为 ipv6: false 实现纯 IPv4 单出口")

    # 3. Hard payment / edge region failures (explicitly ignore legacy statsig & bare-curl cf_challenge)
    stripe_failed = [
        r.get("name", "Stripe")
        for r in (tp_results or [])
        if isinstance(r, dict)
        and r.get("name") in {"Stripe JS", "Stripe API"}
        and not r.get("ok")
    ]
    if stripe_failed:
        add_block(f"核心支付接口不可达 ({'、'.join(stripe_failed)})")

    pay_route_chk = by_id.get("payment_proxy_route") or {}
    stripe_route_split = any(
        isinstance(r, dict)
        and r.get("domain") not in BEACON_HOSTS
        and isinstance(r.get("route"), dict)
        and r["route"].get("status") == "FAIL"
        and r["route"].get("split")
        for r in (tp_results or [])
    )
    stripe_route_bypass = any(
        isinstance(r, dict)
        and r.get("domain") not in BEACON_HOSTS
        and isinstance(r.get("route"), dict)
        and r["route"].get("status") == "FAIL"
        and not r["route"].get("split")
        for r in (tp_results or [])
    )
    if pay_route_chk.get("status") == "FAIL" or stripe_route_split or stripe_route_bypass:
        obs = str(pay_route_chk.get("observed") or "")
        if stripe_route_split or "分裂" in obs:
            add_block("Stripe 支付/风控域名与 claude.ai 出口分裂（分流到不同代理节点）")
        if stripe_route_bypass or "直连" in obs or "阻断" in obs or (not stripe_route_split and "分裂" not in obs):
            add_block("Stripe 支付/风控域名正在直连或被规则阻断")

    beacon_route_chk = by_id.get("risk_beacon_proxy_route") or {}
    beacon_route_fail = (
        beacon_route_chk.get("status") == "FAIL"
        or any(
            isinstance(r, dict)
            and r.get("domain") in BEACON_HOSTS
            and isinstance(r.get("route"), dict)
            and r["route"].get("status") == "FAIL"
            for r in (tp_results or [])
        )
    )
    if beacon_route_fail:
        add_block("Sift 反欺诈 / hCaptcha / 静态资源域名直连、被阻断或与 claude.ai 出口分裂")

    split_rule_chks = [
        chk for cid, chk in by_id.items()
        if cid.endswith("split_risk_rules") and chk.get("status") == "FAIL"
    ]
    if split_rule_chks:
        add_block("代理配置将 Stripe/Sift/验证域名与 Claude 分流到不同出口节点（出口分裂）")

    edge_rows = [r for r in (tp_results or []) if isinstance(r, dict) and r.get("category") == "edge"]
    if any(r.get("blocked") for r in edge_rows):
        add_block("Claude 公开登录入口返回明确地区拒绝重定向")
    elif any(r.get("cf_challenge") for r in edge_rows):
        add_caution("无 Cookie 公开探测遇到 Cloudflare 人机挑战（不作为一票否决，以真实浏览器为准）")

    # 4. Restricted OS country/timezone, Claude Local Storage/config.json zh-Hans/zh-CN, & tainted device bindings
    for cid, label in (
        ("sys_country", "系统级国家/地区仍设为受限地区"),
        ("sys_timezone", "系统时区仍为受限地区（如 Asia/Shanghai）"),
    ):
        chk = by_id.get(cid)
        if chk and chk.get("status") == "FAIL":
            add_block(label)

    ls_locale_chk = by_id.get("claude_local_storage_locale")
    if ls_locale_chk:
        if ls_locale_chk.get("status") == "FAIL":
            add_block(f"Claude Local Storage 当前界面语言为受限简体中文（{ls_locale_chk.get('observed', 'zh-Hans')}）")
        elif ls_locale_chk.get("status") == "WARN":
            add_caution(f"Claude Local Storage 残留历史简体中文或未完整核验（{ls_locale_chk.get('observed', '')}）")

    cfg_locale_chk = by_id.get("claude_config_locale")
    if cfg_locale_chk and cfg_locale_chk.get("status") == "FAIL":
        add_block(f"Claude config.json 语言为受限简体中文（{cfg_locale_chk.get('observed', 'zh-Hans')}），可用于生成 x-app-locale 请求头，本次发送未核实")

    tainted_bind_chk = by_id.get("claude_tainted_device_binding")
    if tainted_bind_chk and tainted_bind_chk.get("status") == "FAIL":
        add_block("历史日志命中拒绝响应特征，当前仍有硬设备绑定相关本地记录。无法据此判断账号状态或服务端关联")

    # 5. Known MITM or retired RegionGuard SSL root certificates
    for cid in ("custom_root_trust", "mitm_trust_certs"):
        chk = by_id.get(cid)
        if chk and chk.get("status") == "FAIL":
            add_block(f"本机信任库存在调试代理或历史遗留 SSL 根证书（{chk.get('observed', '')}）")

    # High-priority commercial proxy / pseudo-residential warning (Module 7)
    rep_chk = by_id.get("ip_reputation_signals") or {}
    geo_chk = by_id.get("geoip_consistency") or {}
    rep_reasons = set(rep_chk.get("reason_codes") or ())
    rep_weak = set(rep_chk.get("weak_signals") or ())
    if {"third_party_proxy_positive", "third_party_hosting_positive"}.issubset(rep_reasons) and (
        geo_chk.get("status") in ("WARN", "FAIL") or "geoip_country_variation" in rep_weak
    ):
        add_caution("当前出口 IP 同时命中代理与机房托管标记（proxy+hosting）且多库国家归属分裂，极可能为商业代理池/伪住宅段，高风控场景建议更换本土民用宽带静态住宅 IP")

    # A local privacy policy, independent of the location-services master switch.
    zone = by_id.get("auto_timezone") or {}
    if zone.get("switch_state") == "on" and zone.get("status") in ("FAIL", "WARN"):
        add_block("自动设置时区的服务配置为可用，本次按隐私规则阻断"
                  if zone.get("source") == "windows_tzautoupdate"
                  else "根据当前位置自动设置时区已开启，本次按隐私规则阻断")

    # Non-blocking advisories
    for cid, label in (
        ("proxy_latency", "代理链路延迟偏高，易造成支付/验证码加载超时"),
        ("claude_startup_proxy", "Claude 启动日志显示经过本地代理转发（请确认非 HTTPS 解密代理）"),
        ("timezone_reboot", "修改系统时区后尚未重启，常驻进程可能缓存旧时区"),
        ("network_mode_consistency", "网络模式与当前本机状态不一致"),
        ("location_services", "系统定位服务已开启，目标应用授权需单独核实"),
        ("power_wake", "休眠后台唤醒设置可能造成代理瞬断"),
        ("mac_nc_vpn_cowork", "检测到系统 VPN 与 Cowork VM 冲突日志，请保持 TUN 开启并避免启用本地 Cowork VM"),
        ("mac_claude_managed_policy", "消费级 1p 模式下托管策略中的遥测禁用键会被自动剥离（不生效）"),
        ("win_claude_managed_policy", "消费级 1p 模式下托管策略中的遥测禁用键会被自动剥离（不生效）"),
        ("mac_home_path_locale", "用户主目录名包含中文/非 ASCII 字符，将通过 window.desktopHomePath 暴露"),
        ("ip_reputation_signals", "第三方信誉库存在风险提示（仅供参考，不等于服务方结论）"),
        ("geoip_consistency", "多 GeoIP 库对出口归属存在分歧"),
    ):
        chk = by_id.get(cid)
        if cid == "claude_startup_proxy" and chk and chk.get("evidence_scope") == "historical":
            continue
        if chk and chk.get("status") in ("WARN", "FAIL"):
            if cid in ("mac_claude_managed_policy", "win_claude_managed_policy") and chk.get("policy_cautions"):
                for item_caution in chk["policy_cautions"]:
                    add_caution(item_caution)
            else:
                add_caution(label)

    status = "BLOCK" if block_reasons else ("CAUTION" if caution_reasons else "GO")
    return {
        "status": status,
        "block_reasons": block_reasons,
        "caution_reasons": caution_reasons,
        "note": "本次环境预检与后台守护独立。预检阻断仅表示命中规则，不代表应用已被停止或目标已接收数据。",
    }


RUN_MODE = "cli"
NATIVE_READY = False
PREFS_DEFAULTS = {"target": "US", "interval_sec": 30, "auto_start_monitor": True, "notify_enabled": True,
                  "protection_enabled": IS_MACOS, "local_interval_ms": 100, "protection_mode": "alert",
                  "network_mode": "local_tun", "network_mode_remembered": False}
# 'alert': observe and notify only. 'hard_leak': terminate Claude only on an explicit,
# observed leak (restricted egress, TUN/route bypass, CN fields in Claude's own files).
PROTECTION_MODES = ("alert", "hard_leak")
# 'local_tun': this computer runs the proxy (Clash/Hako TUN). 'gateway': a router proxies it transparently.
NETWORK_MODES = ("local_tun", "gateway")
_PREFS_LOCK = threading.RLock()
_PREFS = dict(PREFS_DEFAULTS)
_SCAN_REVISION = time.time_ns() // 1_000_000
PULSE_LOCK = threading.Lock()
PROTECTION_HISTORY = collections.deque(maxlen=100)
PROTECTION_HISTORY_LOCK = threading.Lock()
PROTECTION_LOG_PATH = os.path.join(USER_DATA_DIR, "protection-events.jsonl")


def _atomic_write(path: str, text: str) -> None:
    """Only our own runtime files. Never write inside the signed bundle."""
    fd, temporary = tempfile.mkstemp(prefix=".regionguard-", dir=os.path.dirname(path))
    try:
        if not IS_WINDOWS:
            os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)  # only the temporary file this call created


def _validate_prefs(changes):
    if not isinstance(changes, dict) or any(key not in PREFS_DEFAULTS for key in changes):
        raise ValueError("unknown preference")
    result = dict(changes)
    if "target" in result:
        if not isinstance(result["target"], str) or result["target"].upper() not in TARGETS:
            raise ValueError("invalid target")
        result["target"] = result["target"].upper()
    if "interval_sec" in result and (type(result["interval_sec"]) is not int or result["interval_sec"] not in {15, 30, 60}):
        raise ValueError("interval must be 15, 30 or 60")
    if "local_interval_ms" in result and (type(result["local_interval_ms"]) is not int or result["local_interval_ms"] not in {50, 100, 250, 500}):
        raise ValueError("local interval must be 50, 100, 250 or 500 ms")
    for key in ("auto_start_monitor", "notify_enabled", "protection_enabled", "network_mode_remembered"):
        if key in result and type(result[key]) is not bool:
            raise ValueError("preference must be boolean")
    if "protection_mode" in result and result["protection_mode"] not in PROTECTION_MODES:
        raise ValueError("protection mode must be alert or hard_leak")
    if "network_mode" in result and result["network_mode"] not in NETWORK_MODES:
        raise ValueError("network mode must be local_tun or gateway")
    return result


class _RuntimeFile:
    """Per-file recovery state. Call under the owning preferences/history lock."""

    def __init__(self):
        self.status = "ok"
        self.backup_needed = False
        self.backed_up = False

    def damaged(self):
        self.backup_needed = True
        self.status = "recovery_pending"

    def read(self, path, limit, *, tail=False):
        self.status = "ok"
        self.backup_needed = self.backed_up = False
        try:
            if os.path.islink(path):
                raise OSError("linked runtime file")
            with open(path, "rb") as handle:
                size = os.fstat(handle.fileno()).st_size
                if size > limit:
                    self.damaged()
                    if not tail:
                        return b""
                    # Keep the latest complete lines, not the oldest prefix.
                    handle.seek(size - limit - 1)
                    partial = handle.read(1) != b"\n"
                    data = handle.read(limit)
                    return data.partition(b"\n")[2] if partial else data
                return handle.read(limit)
        except FileNotFoundError:
            return None
        except OSError:
            self.status = "read_error"
            return None

    def save(self, path, text, limit):
        if self.status == "read_error":
            raise OSError("runtime data could not be read")
        try:
            if len(text.encode("utf-8")) > limit or os.path.islink(path):
                raise OSError("unsafe runtime file")
            if self.backup_needed and not self.backed_up:
                # Preserve exact bytes once, including malformed/truncated lines.
                # Never mutate or create a backup on startup or a read-only call.
                with open(path, "rb") as source:
                    fd, backup = tempfile.mkstemp(prefix=os.path.basename(path) + ".recovery-",
                                                  suffix=".bak", dir=os.path.dirname(path))
                    try:
                        with os.fdopen(fd, "wb") as out:
                            shutil.copyfileobj(source, out, 65536)
                            out.flush()
                            os.fsync(out.fileno())
                    except BaseException:
                        os.unlink(backup)
                        raise
                self.backed_up = True
            _atomic_write(path, text)
        except OSError:
            self.status = "write_error"
            raise
        self.status = "recovered" if self.backed_up else "ok"


_PREF_FILE = _RuntimeFile()
_HISTORY_FILE = _RuntimeFile()
_PREF_EXTRAS = {}
_PREF_BYTES = 65536
_HISTORY_BYTES = 2 * 1024 * 1024


def _runtime_json(raw):
    # Duplicate keys are ambiguous, especially for user choices. Retain the
    # source bytes rather than silently applying whichever one appears last.
    def unique_keys(pairs):
        result = dict(pairs)
        if len(result) != len(pairs):
            raise ValueError("duplicate runtime field")
        return result

    item = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_keys)
    if not isinstance(item, dict):
        raise ValueError("expected JSON object")
    json.dumps(item, ensure_ascii=False, allow_nan=False).encode("utf-8")
    return item


def _load_prefs():
    global _PREFS, _PREF_EXTRAS
    with _PREFS_LOCK:
        values = dict(PREFS_DEFAULTS)
        _PREF_EXTRAS = {}
        raw = _PREF_FILE.read(PREFS_PATH, _PREF_BYTES)
        if raw is not None or _PREF_FILE.status == "read_error":
            # Existing settings must not gain new permissions through missing
            # or invalid fields. An entirely new installation keeps its defaults.
            values.update(auto_start_monitor=False, protection_enabled=False, notify_enabled=False)
        if raw is not None:
            try:
                loaded = _runtime_json(raw)
            except (ValueError, RecursionError):
                _PREF_FILE.damaged()
                loaded = {}
            for key, value in loaded.items():
                if key not in PREFS_DEFAULTS:
                    # Keep future fields on disk only, never expose or apply them.
                    _PREF_EXTRAS[key] = value
                    continue
                try:
                    values.update(_validate_prefs({key: value}))
                except (ValueError, TypeError):
                    _PREF_FILE.damaged()
        _PREFS = values
    return get_prefs()


def get_prefs():
    with _PREFS_LOCK:
        return {**_PREFS, "run_mode": RUN_MODE, "scan_revision": _SCAN_REVISION,
                "persistence": {"preferences": _PREF_FILE.status, "history": _HISTORY_FILE.status},
                "probe_plans": [probe_plan(False), probe_plan(True)]}


def invalidate_scans():
    global _SCAN_REVISION
    with _PREFS_LOCK:
        _SCAN_REVISION += 1
        _SNAPSHOTS.invalidate()


def update_prefs(changes):
    changes = _validate_prefs(changes)
    with _PREFS_LOCK:
        values = {**_PREFS, **changes}
        stored = json.dumps({**_PREF_EXTRAS, **values}, ensure_ascii=False, separators=(",", ":"))
        _PREF_FILE.save(PREFS_PATH, stored, _PREF_BYTES)
        if any(values[k] != _PREFS[k] for k in ("target", "network_mode")):
            invalidate_scans()
        _PREFS.update(values)
        MONITOR.configure(values["target"], values["interval_sec"], emit=False)
    MONITOR._emit()
    return get_prefs()


def _load_pulse_history() -> None:
    global BASELINE_IP, _HISTORY_EPOCH, _HISTORY_SEQ
    with HISTORY_LOCK:
        raw = _HISTORY_FILE.read(PULSE_LOG_PATH, _HISTORY_BYTES, tail=True)
        if _HISTORY_FILE.status == "read_error":
            return
        PULSE_HISTORY.clear()
        _HISTORY_EPOCH, _HISTORY_SEQ = secrets.token_hex(12), 0
        for line in (raw or b"").splitlines():
            try:
                event = _runtime_json(line)
                if not isinstance(event.get("timestamp"), str) or not event["timestamp"]:
                    raise ValueError("missing timestamp")
                reasons = event.get("anomaly_reasons", [])
                if not isinstance(reasons, list) or not all(isinstance(r, str) for r in reasons):
                    raise ValueError("invalid history reasons")
                if any(not isinstance(event[k], str) for k in ("target", "ip", "colo", "loc") if k in event):
                    raise ValueError("invalid history label")
                if any(type(event[k]) is not bool for k in
                       ("anomaly", "ok", "changed_ip", "changed_loc", "wake_detected") if k in event):
                    raise ValueError("invalid history flag")
            except (ValueError, RecursionError):
                _HISTORY_FILE.damaged()
                continue
            if len(PULSE_HISTORY) == PULSE_HISTORY.maxlen:
                _HISTORY_FILE.damaged()
            PULSE_HISTORY.append(event)
            _HISTORY_SEQ += 1
        BASELINE_IP = next((row["ip"] for row in PULSE_HISTORY if row.get("ok") and row.get("ip")), None)


def _save_pulse_rows(rows):
    text = "".join(json.dumps(row, ensure_ascii=False, separators=(",", ":")) + "\n" for row in rows)
    _HISTORY_FILE.save(PULSE_LOG_PATH, text, _HISTORY_BYTES)


def _append_pulse_log(event: Dict[str, Any]) -> None:
    # Called under HISTORY_LOCK after appending. A failed save stays visible in
    # get_prefs(), and the next append retries the whole in-memory window.
    global _HISTORY_SEQ
    _HISTORY_SEQ += 1
    try:
        _save_pulse_rows(PULSE_HISTORY)
    except OSError:
        return


def _history_cursor() -> str:
    # Read under HISTORY_LOCK along with the displayed records. Not persisted.
    return f"{_HISTORY_EPOCH}.{_HISTORY_SEQ}"


def _clear_pulse_log(cursor: str) -> int:
    """Clear at most the confirmed prefix, preserving any later arrivals."""
    global BASELINE_IP
    with HISTORY_LOCK:
        epoch, _, value = cursor.partition(".") if isinstance(cursor, str) else ("", "", "")
        if epoch != _HISTORY_EPOCH or not re.fullmatch(r"[0-9]{1,20}", value) or int(value) > _HISTORY_SEQ:
            raise ValueError("invalid history cursor")
        count = max(0, len(PULSE_HISTORY) - (_HISTORY_SEQ - int(value)))
        if not count:
            return 0
        remaining = list(PULSE_HISTORY)[count:]
        _save_pulse_rows(remaining)
        for _ in range(count):
            PULSE_HISTORY.popleft()
        BASELINE_IP = next((item.get("ip") for item in remaining if item.get("ok") and item.get("ip")), None)
        return count


def run_pulse(target_code: str, wake_detected: bool = False) -> Dict[str, Any]:
    with PULSE_LOCK:
        started_at = time.monotonic()
        result = _run_pulse(target_code, wake_detected)
    MONITOR.observe_pulse(result["event"], started_at)
    MONITOR.publish()
    return result


def _run_pulse(target_code: str, wake_detected: bool = False) -> Dict[str, Any]:
    global BASELINE_IP
    target_code = target_code.upper()
    if target_code not in TARGETS:
        target_code = "SG"

    trace = _trace_neutral_cloudflare()
    fast = MONITOR.protection.status() if MONITOR.protection is not None else {}
    if IS_MACOS and fast.get("running") and fast.get("enabled") and fast.get("last_check_age_ms") is not None and fast["last_check_age_ms"] < 1000:
        utun_up, utun_ips = fast.get("local_safe") is True, fast.get("interfaces", [])
    else:
        utun_up, utun_ips, _, _ = _check_tun_cross_platform()

    ip = trace.get("ip", "")
    loc = trace.get("loc", "").upper()
    colo = trace.get("colo", "").upper()
    ok = bool(trace.get("ok") and ip)
    gateway_mode = get_prefs().get("network_mode") == "gateway"

    with HISTORY_LOCK:
        prev = next((e for e in reversed(PULSE_HISTORY) if e.get("target") == target_code), None)
        if BASELINE_IP is None and ok:
            BASELINE_IP = ip
        changed_ip = bool(prev and prev.get("ip") and prev["ip"] != "-" and ip and prev["ip"] != ip)
        changed_loc = bool(prev and prev.get("loc") and prev["loc"] != "-" and loc and prev["loc"] != loc)
        anomaly_reasons: List[str] = []
        if not ok:
            anomaly_reasons.append(f"连接失败({trace.get('error', 'err')})")
        elif loc != target_code:
            anomaly_reasons.append(f"地区不匹配({loc} != {target_code})")
        if loc in RESTRICTED_COUNTRIES or colo in RESTRICTED_COLOS:
            anomaly_reasons.append("出口进入受限地区")
        if not utun_up and not gateway_mode:
            # local_safe also covers route/adapter checks. Its negation alone
            # cannot tell us whether the tunnel interface is actually offline.
            anomaly_reasons.append("TUN 连接或路由未通过核验")
        if changed_ip:
            anomaly_reasons.append(f"IP跳变({prev['ip']} -> {ip})")

        event = {
            "timestamp": now_iso(),
            "target": target_code,
            "ok": ok,
            "ip": ip or "-",
            "loc": loc or "-",
            "colo": colo or "-",
            "latency_ms": trace.get("latency_ms", 0),
            "utun_up": utun_up,
            "utun_ips": utun_ips,
            "network_mode": "gateway" if gateway_mode else "local_tun",
            "changed_ip": changed_ip,
            "changed_loc": changed_loc,
            "wake_detected": wake_detected,
            "exit_unverified_only": not ok and len(anomaly_reasons) == 1,
            "anomaly": bool(anomaly_reasons),
            "anomaly_reasons": anomaly_reasons,
            "error": trace.get("error", ""),
        }
        PULSE_HISTORY.append(event)
        _append_pulse_log(event)
        hist_count = len(PULSE_HISTORY)
        baseline = BASELINE_IP

    return {"event": event, "history_count": hist_count, "baseline_ip": baseline}


def _wake_gap(wall_delta, mono_delta, interval):
    return (wall_delta - mono_delta) > 8.0 or wall_delta > (interval + 15)


class MonitorController:
    """One worker, independent listeners, shared target/interval and dual-clock wake checks."""
    def __init__(self, protection=None, traffic=None, version_observer=None):
        self.protection = protection
        self.traffic = traffic
        self.version_observer = version_observer
        if protection is not None:
            protection.set_callback(self._on_protection_event)
        self._wake_requested = False
        self._lock = threading.RLock()
        self._lifecycle = threading.Lock()
        self._running = False
        self._target = "US"
        self._interval_sec = 30
        self._network_mode = "local_tun"
        self._stop_event = threading.Event()
        self._reconfigure = threading.Event()
        self._thread = None
        self._listeners = []
        self._error = ""
        self._traffic_error = ""

    def _on_protection_event(self, snapshot):
        # Runs on a separate dispatch thread, never on the 100ms critical path.
        with PROTECTION_HISTORY_LOCK:
            PROTECTION_HISTORY.append({"timestamp": now_iso(), **snapshot})
            text = "".join(json.dumps(item, ensure_ascii=False) + "\n" for item in PROTECTION_HISTORY)
            try:
                _atomic_write(PROTECTION_LOG_PATH, text)
            except OSError:
                pass
        if snapshot.get("local_safe") and any(code in snapshot.get("reason_codes", []) for code in ("route_pending", "wake_pending", "telemetry_pending")):
            self._reconfigure.set()
        self._emit(protection_event=snapshot)

    def observe_pulse(self, event, started_at):
        if self.protection is not None:
            self.protection.observe_pulse(event, started_at)

    def on_wake(self):
        invalidate_scans()
        with self._lock:
            if not self._running:
                return
            self._wake_requested = True
            self._reconfigure.set()
        if self.protection is not None:
            self.protection.on_wake()
        if self.traffic is not None:
            try:
                self.traffic.invalidate()
            except Exception:
                self._traffic_error = '连接观察状态待复核'

    def register_listener(self, callback):
        with self._lock:
            if callback not in self._listeners:
                self._listeners.append(callback)
        def unregister():
            with self._lock:
                if callback in self._listeners:
                    self._listeners.remove(callback)
        return unregister

    def publish(self):
        with self._lock:
            self._error = ""
        self._emit()

    def _emit(self, protection_event=None):
        snapshot = self.status()
        if protection_event is not None:
            # Preserve the exact transition/action for notifications even if the
            # current fast state has already recovered by the time callbacks run.
            snapshot["protection_event"] = protection_event
        with self._lock:
            callbacks = tuple(self._listeners)
        for callback in callbacks:
            try:
                callback(snapshot)
            except Exception:
                pass  # a UI listener cannot terminate the monitor

    def _apply_kill_policy(self, prefs):
        """Never let a missing/invalid preference fall back to the fail-closed library default."""
        net_setter = getattr(self.protection, "set_network_mode", None)
        if callable(net_setter):
            net_mode = prefs.get("network_mode")
            try:
                net_setter(net_mode if net_mode in NETWORK_MODES else "local_tun")
            except Exception:
                pass
        setter = getattr(self.protection, "set_kill_policy", None)
        if not callable(setter):
            return
        mode = prefs.get("protection_mode")
        try:
            setter(mode if mode in PROTECTION_MODES else "alert")
        except Exception:
            pass

    def configure(self, target, interval, emit=True):
        prefs = get_prefs()
        net_mode = prefs.get("network_mode") if prefs.get("network_mode") in NETWORK_MODES else "local_tun"
        with self._lock:
            changed = (self._target != target or self._interval_sec != interval
                       or self._network_mode != net_mode)
            self._target, self._interval_sec, self._network_mode = target, interval, net_mode
            if changed:
                self._reconfigure.set()
        if self.protection is not None:
            previous_protection = self.protection.status()
            if self.traffic is not None and prefs['protection_enabled'] and not previous_protection.get('enabled'):
                # A purely observational period must not arm old action evidence.
                try:
                    self.traffic.invalidate(clear_actions=True)
                except Exception:
                    self._traffic_error = '连接观察状态待复核'
            self._apply_kill_policy(prefs)
            self.protection.configure(target, prefs["protection_enabled"], prefs["local_interval_ms"], interval)
            if (prefs["protection_enabled"] and not previous_protection.get("enabled")
                    and previous_protection.get("supported", True)):
                self._reconfigure.set()  # enabling protection must not wait a full public-probe interval
        if emit:
            self._emit()

    def start(self, target_code="US", interval_sec=30):
        values = _validate_prefs({"target": target_code, "interval_sec": interval_sec})
        with self._lifecycle:
            with self._lock:
                previous = self._thread if self._stop_event.is_set() else None
            if previous is not None and previous.is_alive():
                previous.join(timeout=22)
                if previous.is_alive():
                    raise RuntimeError("previous monitor probe is still finishing")
            prefs = get_prefs()
            net_mode = prefs.get("network_mode") if prefs.get("network_mode") in NETWORK_MODES else "local_tun"
            with self._lock:
                self._target, self._interval_sec, self._network_mode = values["target"], values["interval_sec"], net_mode
                self._running = True
            if self.traffic is not None:
                try:
                    self.traffic.start()
                    self._traffic_error = ''
                except Exception:
                    self._traffic_error = '后台连接观察未能启动；当前覆盖未知'
            if self.protection is not None:
                try:
                    self._apply_kill_policy(prefs)
                    self.protection.start(values["target"], prefs["protection_enabled"], prefs["local_interval_ms"], interval_sec)
                except Exception:
                    with self._lock:
                        self._running = False
                        self._stop_event.set()
                        self._reconfigure.set()
                        failed_thread = self._thread
                    self.protection.stop()
                    if self.traffic is not None:
                        self.traffic.stop()
                    if failed_thread is not None and failed_thread is not threading.current_thread():
                        failed_thread.join(timeout=2)
                    raise
            with self._lock:
                if self._thread is not None and self._thread.is_alive():
                    self._running = True
                    self._reconfigure.set()
                else:
                    self._stop_event = threading.Event()
                    self._reconfigure = threading.Event()
                    self._running = True
                    self._thread = threading.Thread(target=self._loop, args=(self._stop_event,), name="rg-monitor", daemon=True)
                    self._thread.start()
        self._emit()
        return self.status()

    def stop(self):
        with self._lifecycle:
            with self._lock:
                self._running = False
                self._stop_event.set()
                self._reconfigure.set()
                thread = self._thread
            if self.protection is not None:
                self.protection.stop()
            if self.traffic is not None:
                self.traffic.stop()
            if thread is not None and thread is not threading.current_thread():
                thread.join(timeout=15)
        self._emit()
        return self.status()

    def _loop(self, stop_event):
        last_wall, last_mono = time.time(), time.monotonic()
        first = True
        while not stop_event.is_set():
            with self._lock:
                target, interval = self._target, self._interval_sec
                wake_requested = self._wake_requested
                self._wake_requested = False
                self._reconfigure.clear()
            wall, mono = time.time(), time.monotonic()
            wake = wake_requested or (not first and _wake_gap(wall - last_wall, mono - last_mono, interval))
            if wake and not wake_requested:
                invalidate_scans()
            if wake and not wake_requested and self.protection is not None:
                self.protection.on_wake()
            first = False
            if self.version_observer is not None:
                try:
                    self.version_observer.sample()  # never blocks the 100ms action worker
                except Exception:
                    pass  # a version hint cannot suppress the independent public safety probe
            try:
                run_pulse(target, wake_detected=wake)
                if wake and not stop_event.wait(2.0):
                    run_pulse(target, wake_detected=False)
            except Exception:
                with self._lock:
                    self._error = "后台探测未完成，请重试"
                self._emit()
            last_wall, last_mono = time.time(), time.monotonic()
            if stop_event.is_set():
                break
            self._reconfigure.wait(interval)

    def status(self):
        with self._lock:
            running = self._running
            target, interval, error = self._target, self._interval_sec, self._error
        with HISTORY_LOCK:
            items, baseline, cursor = list(PULSE_HISTORY), BASELINE_IP, _history_cursor()
        prefs = get_prefs()
        current_mode = prefs.get("network_mode") if prefs.get("network_mode") in NETWORK_MODES else "local_tun"
        # Neither a previous target's result nor an opposite network mode's pulse may paint current status.
        latest = next((
            event for event in reversed(items)
            if event.get("target") == target and event.get("network_mode", current_mode) == current_mode
        ), None)
        traffic = None
        if self.traffic is not None:
            try:
                traffic = self.traffic.status()  # memory cache; no process, socket or controller IO
            except Exception:
                traffic = dict(running=False, state='unknown', reason_codes=['traffic_observer_unavailable'])
        return dict(running=running, target=target, interval_sec=interval, baseline_ip=baseline,
                    history_cursor=cursor, total_count=len(items), anomaly_count=sum(bool(e.get("anomaly")) for e in items),
                    jump_count=sum(bool(e.get("changed_ip")) for e in items),
                    wake_count=sum(bool(e.get("wake_detected")) for e in items),
                    latest=latest, items=items, monitor_error=error, prefs=prefs,
                    scan_exit_state=_SNAPSHOTS.exit_state(target),
                    protection=self.protection.status() if self.protection is not None else None,
                    traffic=traffic, traffic_error=self._traffic_error)


PROTECTOR = FastProtector(connection_provider=CLAUDE_TRAFFIC.status,
                          connection_acknowledge=CLAUDE_TRAFFIC.acknowledge,
                          kill_policy="alert")
MONITOR = MonitorController(protection=PROTECTOR, traffic=CLAUDE_TRAFFIC if IS_MACOS else None,
                            version_observer=CLIENT_VERSION if IS_MACOS else None)
_load_prefs()
MONITOR.configure(_PREFS["target"], _PREFS["interval_sec"])
_load_pulse_history()


# ---------------------------------------------------------------------------
# HTTP Server (Strictly Read-Only Detection & Scoring)
# ---------------------------------------------------------------------------


class RegionGuardHandler(http.server.BaseHTTPRequestHandler):
    server_version = "LocalHTTP"
    sys_version = ""

    def log_message(self, format: str, *args: Any) -> None:
        return

    def _check_request_security(self, is_post: bool = False) -> bool:
        if self.client_address[0] not in {"127.0.0.1", "::1", "::ffff:127.0.0.1"}:
            self._send_json(403, {"error": "forbidden client"})
            return False
        hosts = self.headers.get_all("Host", [])
        host = hosts[0] if len(hosts) == 1 else ""
        try:
            authority = urllib.parse.urlsplit("http://" + host)
            valid = (authority.hostname in {"127.0.0.1", "localhost", "::1"}
                     and not authority.username and not authority.password
                     and not authority.path and not authority.query and not authority.fragment
                     and (authority.port or 80) == self.server.server_port)
        except ValueError:
            valid = False
        if not valid:
            self._send_json(403, {"error": "forbidden host"})
            return False
        origin = self.headers.get("Origin")
        if origin:
            try:
                source = urllib.parse.urlsplit(origin)
                valid = (source.scheme == "http" and source.hostname == authority.hostname
                         and (source.port or 80) == self.server.server_port
                         and not source.username and not source.password and not source.path
                         and not source.query and not source.fragment)
            except ValueError:
                valid = False
            if not valid:
                self._send_json(403, {"error": "forbidden origin"})
                return False
        site = self.headers.get("Sec-Fetch-Site")
        if site and site not in {"same-origin", "none"}:
            self._send_json(403, {"error": "forbidden fetch site"})
            return False
        if is_post and self.headers.get("X-Region-Guard") != "1":
            self._send_json(403, {"error": "missing X-Region-Guard"})
            return False
        return True

    def end_headers(self):
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        super().end_headers()

    def _send_json(self, code: int, payload: Any) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_static(self, filename: str) -> None:
        if filename not in ALLOWED_STATIC:
            self.send_error(404, "Not found")
            return
        full_path = os.path.join(STATIC_DIR, filename)
        if not os.path.isfile(full_path):
            self.send_error(404, "Missing asset")
            return
        with open(full_path, "rb") as f:
            data = f.read()
        self.send_response(200)
        self.send_header("Content-Type", ALLOWED_STATIC[filename])
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _read_json_body(self) -> Dict[str, Any]:
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except Exception:
            length = 0
        if length == 0:
            return {}
        if length < 0 or length > 65536:
            raise ValueError("invalid body length")
        try:
            raw = self.rfile.read(length)
            data = json.loads(raw.decode("utf-8", errors="replace"))
            if not isinstance(data, dict):
                raise ValueError("JSON object required")
            return data
        except (ValueError, UnicodeError):
            raise ValueError("invalid JSON body")

    def do_GET(self) -> None:
        if not self._check_request_security():
            return
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        qs = urllib.parse.parse_qs(parsed.query)
        target = (qs.get("target") or [get_prefs()["target"]])[0]

        if path == "/":
            self._send_static("index.html")
        elif path.startswith("/static/"):
            rel = path[len("/static/") :]
            self._send_static(rel)
        elif path == "/api/privacy/status":
            self._send_json(200, privacy_status())
        elif path == "/api/headers":
            self._send_json(
                200,
                {
                    "service": "RegionGuard",
                    "native_ready": NATIVE_READY,
                    "native_connections_available": native_backend_available(),
                    "accept_language": self.headers.get("Accept-Language", ""),
                    "user_agent": self.headers.get("User-Agent", ""),
                    "sec_ch_ua": self.headers.get("Sec-CH-UA", ""),
                    "sec_ch_ua_platform": self.headers.get("Sec-CH-UA-Platform", ""),
                    "sec_ch_ua_mobile": self.headers.get("Sec-CH-UA-Mobile", ""),
                    "sec_ch_ua_arch": self.headers.get("Sec-CH-UA-Arch", ""),
                    "sec_ch_ua_platform_version": self.headers.get("Sec-CH-UA-Platform-Version", ""),
                    "sec_ch_ua_full_version_list": self.headers.get("Sec-CH-UA-Full-Version-List", ""),
                    "dnt": self.headers.get("DNT", ""),
                    "remote_addr": self.client_address[0],
                    "platform": PLATFORM_KEY,
                    "platform_label": PLATFORM_LABEL,
                    "server_utc_ms": int(time.time() * 1000),
                },
            )
        elif path == "/api/scan":
            sid = None
            try:
                if (self.headers.get("X-Scan-Schema") != str(scan_report.SCHEMA)
                        or self.headers.get("X-Scan-Rules") != scan_report.RULES):
                    raise scan_report.Conflict()
                active = (qs.get("probe_anthropic") or ["0"])[0].lower() in {"1", "true", "yes"}
                window = self.headers.get("X-Scan-Window") or secrets.token_hex(16)
                with _PREFS_LOCK:
                    prefs = get_prefs()
                    if target != prefs["target"] or self.headers.get("X-Scan-Revision", str(_SCAN_REVISION)) != str(_SCAN_REVISION):
                        raise scan_report.Conflict()
                    config = dict(target=target, probe_anthropic=active, network_mode=prefs["network_mode"],
                                  revision=_SCAN_REVISION)
                    sid = _SNAPSHOTS.reserve(window, config)
                raw = run_full_scan(target, active, network_mode=config["network_mode"], scan_revision=config["revision"])
                with _PREFS_LOCK:
                    report = _SNAPSHOTS.attach(sid, raw, _SCAN_REVISION, build_preflight_gate)
                self._send_json(200, report)
            except scan_report.Conflict:
                self._send_json(409, {"error": "扫描已过期或配置已变更，请重新扫描"})
            except scan_report.Busy:
                self._send_json(503, {"error": "扫描窗口已满，请稍后重试"})
            except Exception:
                if sid:
                    _SNAPSHOTS.discard(sid)
                self._send_json(500, {"error": "检测未能完成，请重试"})
        elif path == "/api/pulse":
            try:
                res = run_pulse(target)
                self._send_json(200, res)
            except Exception as exc:
                self._send_json(500, {"error": "检测未能完成，请重试"})
        elif path == "/api/history":
            with HISTORY_LOCK:
                items = list(PULSE_HISTORY)
                baseline = BASELINE_IP
                cursor = _history_cursor()
            self._send_json(200, {"items": items, "baseline_ip": baseline, "history_cursor": cursor})
        elif path == "/api/network/detect":
            try:
                self._send_json(200, detect_network_mode())
            except Exception:
                self._send_json(500, {"error": "网络模式识别失败"})
        elif path == "/api/prefs":
            self._send_json(200, get_prefs())
        elif path == "/api/monitor/status":
            self._send_json(200, MONITOR.status())
        elif path == "/api/telemetry/status":
            TELEMETRY_SERVICE.refresh_trust()
            self._send_json(200, TELEMETRY_SERVICE.status())
        elif path == '/api/client-version/status':
            self._send_json(200, CLIENT_VERSION.status())
        elif path == '/api/traffic/status':
            self._send_json(200, CLAUDE_TRAFFIC.status())
        elif path == "/api/cleanup/preview":
            self._send_json(405, {"error": "请刷新页面，选择完整范围后再预览"})
        else:
            self.send_error(404, "Not found")

    def do_POST(self) -> None:
        global BASELINE_IP
        if not self._check_request_security(is_post=True):
            return
        parsed = urllib.parse.urlparse(self.path)
        qs = urllib.parse.parse_qs(parsed.query)

        try:
            if parsed.path in {"/api/telemetry/start", "/api/telemetry/stop",
                               "/api/telemetry/trust", "/api/telemetry/launch"}:
                actions = {"start": TELEMETRY_SERVICE.start, "stop": TELEMETRY_SERVICE.stop,
                           "trust": TELEMETRY_SERVICE.trust_certificate,
                           "launch": TELEMETRY_SERVICE.launch_claude}
                try:
                    self._send_json(200, actions[parsed.path.rsplit('/', 1)[1]]())
                except RuntimeError as exc:
                    self._send_json(409, {"error": str(exc)})
            elif parsed.path == '/api/client-version/review':
                body = self._read_json_body()
                try:
                    self._send_json(200, CLIENT_VERSION.mark_reviewed(body.get('expected_versions')))
                except RuntimeError as exc:
                    self._send_json(409, {'error': str(exc)})
            elif parsed.path == "/api/scan/recheck-exit":
                try:
                    result = _SNAPSHOTS.recheck_exit(self._read_json_body(), _SCAN_REVISION,
                                                      _refresh_exit, build_preflight_gate)
                except scan_report.Conflict:
                    self._send_json(409, {"error": "单项复测不可用，请重新全面扫描"})
                    return
                MONITOR._emit()
                self._send_json(200, result)
            elif parsed.path in ("/api/scan/evaluate", "/api/scan/export"):
                body = self._read_json_body()
                try:
                    with _PREFS_LOCK:
                        result = _SNAPSHOTS.submit(body, _SCAN_REVISION, build_preflight_gate,
                                                   export=parsed.path.endswith("/export"))
                except scan_report.Conflict:
                    self._send_json(409, {"error": "报告过期、版本不符或提交冲突，请重新扫描"})
                    return
                if parsed.path.endswith("/evaluate"):
                    MONITOR._emit()
                self._send_json(200, result)
            elif parsed.path == "/api/history/clear":
                try:
                    removed = _clear_pulse_log(self._read_json_body().get("history_cursor"))
                except ValueError:
                    self._send_json(409, {"error": "历史范围已失效，请刷新记录后再确认"})
                    return
                except OSError:
                    self._send_json(500, {"error": "历史记录写盘失败，未清空"})
                    return
                MONITOR._emit()
                self._send_json(200, {"ok": True, "removed": removed})
            elif parsed.path == "/api/prefs":
                self._send_json(200, update_prefs(self._read_json_body()))
            elif parsed.path == "/api/monitor/start":
                body = self._read_json_body()
                prefs = get_prefs()
                target = str((qs.get("target") or [body.get("target", prefs["target"])])[0])
                raw_interval = (qs.get("interval") or [body.get("interval", prefs["interval_sec"])])[0]
                interval = int(raw_interval)
                if target != prefs["target"] or interval != prefs["interval_sec"]:
                    update_prefs({"target": target, "interval_sec": interval})
                self._send_json(200, MONITOR.start(target, interval))
            elif parsed.path == "/api/monitor/stop":
                self._send_json(200, MONITOR.stop())
            elif parsed.path in {"/api/cleanup/preview", "/api/cleanup/execute",
                                  "/api/cleanup/cancel", "/api/cleanup/status"}:
                action = parsed.path.rsplit("/", 1)[1]
                try:
                    body = self._read_json_body()
                    required = OPTION_KEYS if action == "preview" else (
                        OPTION_KEYS | {"confirm"} if action == "execute" else {"confirm"})
                    if set(body) != required or parsed.query:
                        raise ValueError("incomplete cleanup request")
                    if action == "preview":
                        result = claude_cleaner.preview_cleanup(**body)
                    elif action == "execute":
                        def _after_cleanup(res):
                            if isinstance(res, dict) and res.get("mutated"):
                                invalidate_scans()
                                MONITOR._emit()
                        result = claude_cleaner.execute_cleanup(**body, on_complete=_after_cleanup)
                    else:
                        result = claude_cleaner.cleanup_status(body["confirm"], cancel=action == "cancel")
                    if action != "preview" and isinstance(result, dict):
                        result = {**result, "scan_revision": get_prefs()["scan_revision"]}
                except PreviewConflict as exc:
                    self._send_json(409, {"error": str(exc)})
                    return
                except (TypeError, ValueError):
                    self._send_json(400, {"error": "操作选项或确认无效，请刷新页面并重新预览"})
                    return
                except Exception:
                    self._send_json(500, {"error": "结果未核实，请先查询原操作状态或重新预览"})
                    return
                self._send_json(200, result)
            else:
                self.send_error(404, "Not found")
        except (ValueError, TypeError):
            self._send_json(400, {"error": "invalid preferences or request body"})
        except RuntimeError:
            self._send_json(503, {"error": "守护未能启动，请稍后重试"})
        except OSError:
            self._send_json(500, {"error": "无法保存 RegionGuard 偏好"})


class ThreadingHTTPServer(http.server.ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def create_http_server(host="127.0.0.1", preferred_port=8765):
    if host not in {"127.0.0.1", "localhost", "::1"}:
        raise ValueError("server must bind to loopback")
    if type(preferred_port) is not int or not 0 <= preferred_port <= 65535:
        raise ValueError("invalid port")
    server_class = ThreadingHTTPServer
    if host == "::1":
        class IPv6HTTPServer(ThreadingHTTPServer):
            address_family = socket.AF_INET6
        server_class = IPv6HTTPServer
    candidates = [preferred_port]
    if preferred_port:
        candidates.extend(p for p in range(max(8766, preferred_port + 1), 8800) if p != preferred_port)
        candidates.append(0)
    for port in candidates:
        try:
            httpd = server_class((host, port), RegionGuardHandler)
            return httpd, httpd.server_port
        except OSError as exc:
            if exc.errno not in {errno.EADDRINUSE, errno.EACCES}:
                raise
    raise OSError("no available loopback port")


def main() -> None:
    parser = argparse.ArgumentParser(description="Region Guard local diagnostic web server")
    parser.add_argument("--host", default="127.0.0.1", help="Bind host (default 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8765, help="Bind port (default 8765)")
    parser.add_argument("--open", action="store_true", help="Open dashboard in default browser after startup")
    parser.add_argument("--no-open", action="store_true", help="Do not auto-open browser (for frozen exe)")
    args = parser.parse_args()

    if args.host not in {"127.0.0.1", "localhost", "::1"}:
        raise SystemExit("Security guard: server only binds to loopback (127.0.0.1)")

    SHUTDOWN_EVENT.clear()
    srv, actual_port = create_http_server(args.host, args.port)
    url_host = "[::1]" if args.host == "::1" else args.host
    url = f"http://{url_host}:{actual_port}"
    print(f"Region Guard ({PLATFORM_LABEL}) running at {url}", flush=True)
    should_open = args.open or (getattr(sys, "frozen", False) and not args.no_open)
    if should_open:
        def _open_tab() -> None:
            try:
                import webbrowser
                webbrowser.open(url)
            except Exception:
                pass
        threading.Timer(0.6, _open_tab).start()
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        if MONITOR.protection is not None:
            MONITOR.protection.stop()
        shutdown_observers()
        MONITOR.stop()
        srv.server_close()


if __name__ == "__main__":
    main()
