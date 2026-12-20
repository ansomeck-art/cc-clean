"""Read-only macOS observations. External commands are dependency-injected."""
import re
import urllib.parse
from scan_diagnostics import power_wake_check


def check_ipv6_disabled(run_cmd_fn):
    rc, text, _ = run_cmd_fn(["/usr/sbin/networksetup", "-listnetworkserviceorder"], timeout=5)
    services = []
    pending = None
    excluded = re.compile(r"clash|hako|vpn|wireguard|tailscale|surge|mihomo|shadowrocket|stash", re.I)
    if rc == 0:
        for line in text.splitlines():
            match = re.match(r"^\((?:\d+|\*)\)\s+(.+)$", line.strip())
            if match:
                pending = match.group(1).strip()
                continue
            hw = re.match(r"\(Hardware Port:\s*(.*?),\s*Device:\s*(.*?)\)", line.strip())
            if pending and hw:
                port, device = hw.groups()
                if device and not device.startswith("utun") and not excluded.search(pending + " " + port):
                    services.append(pending)
                pending = None
    observed, not_off, unknown = [], [], []
    for service in dict.fromkeys(services):
        rc, info, _ = run_cmd_fn(["/usr/sbin/networksetup", "-getinfo", service], timeout=5)
        match = re.search(r"^IPv6:\s*(.+)$", info, re.M) if rc == 0 else None
        state = match.group(1).strip() if match else "未知"
        observed.append(f"{service}: {state}")
        if not match:
            unknown.append(service)
        elif state.lower() != "off":
            not_off.append(service)
    status = "FAIL" if not_off else ("WARN" if unknown or not services else "PASS")
    detail = "只读核验所有物理/桥接网络服务是否明确设为 IPv6: Off；未关闭不表示已发现泄漏。"
    if unknown or not services:
        detail += " 部分服务未能确认，未知状态不计为通过。"
    def quote(value):
        return "'" + value.replace("'", "'\"'\"'") + "'"
    return dict(id="mac_ipv6_disabled", title="物理网络服务 IPv6 关闭状态", status=status,
                severity="high" if not_off else "low", observed=" | ".join(observed) or "未知：无法枚举物理网络服务",
                detail=detail, fix_advice="可在系统网络设置中自行审阅 IPv6 配置。" if not_off else "",
                fix_cmd="\n".join("networksetup -setv6off " + quote(s) for s in not_off))

import datetime
import errno
import ipaddress
import json
import os
import platform
import plistlib
import shutil
import sqlite3
import stat
import struct
import subprocess
import tempfile
from pathlib import Path
from urllib.parse import quote
from proxy_runtime import HakoRuntime
from service_diagnostics import DIAGNOSTIC_KEYS, DIAGNOSTIC_LABELS, MAX_LOG_BYTES, inspect_log_diagnostics
from audit_common import (check, cn_dns, count_log_tail, inspect_app_config_locale,
                          inspect_device_binding_artifacts, inspect_local_storage_locale,
                          inspect_oauth_authorize_ban_log, inspect_telemetry, read_json,
                          risk_root, risk_tags, safe_locale, simplified,
                          safe_parse_clash_yaml, safe_parse_surge_conf, RESTRICTED_TZS)

TCC_DETAIL = "受 macOS 隐私权限 (TCC) 限制，未读取 Safari 沙箱目录。可自行在系统设置授予完全磁盘访问权限后复测，或在 Safari 设置 → 隐私 → 管理网站数据中自查。"
RESTRICTED_COUNTRIES = {"CN", "HK", "MO", "RU", "BY", "KP", "IR", "CU", "SY"}


def _home(home=None):
    return Path(home) if home is not None else Path.home()


def _state(path):
    """Unlike exists/isdir, do not swallow EPERM/EACCES (TCC)."""
    try:
        return path.stat()
    except FileNotFoundError:
        return None


def _is_permission(exc):
    return isinstance(exc, PermissionError) or getattr(exc, "errno", None) in {errno.EACCES, errno.EPERM}


def _safe_sqlite_query(db_path, sql):
    """Snapshot DB+WAL+SHM, open only the copy in SQLite read-only mode.

    Callers project metadata columns only; no cookie values or URL paths are selected.
    Permission errors and inconsistent snapshots never become an empty-success result.
    """
    path = Path(db_path)
    try:
        if _state(path) is None:
            return "missing", []
        with tempfile.TemporaryDirectory(prefix="rg-audit-") as temp:
            dst = Path(temp) / "snapshot.db"
            sources = [path, Path(str(path) + "-wal"), Path(str(path) + "-shm")]
            stamps = []
            for source in sources:
                info = _state(source)
                stamps.append((info.st_size, info.st_mtime_ns) if info else None)
                if info:
                    shutil.copyfile(source, str(dst) + str(source)[len(str(path)):])
            for source, before in zip(sources, stamps):
                info = _state(source)
                after = (info.st_size, info.st_mtime_ns) if info else None
                if before != after:
                    return "changed", []
            conn = sqlite3.connect("file:" + quote(str(dst)) + "?mode=ro", uri=True, timeout=1)
            try:
                conn.execute("PRAGMA query_only=ON")
                cursor = conn.execute(sql)
                rows = cursor.fetchmany(10001)
                return ("limited" if len(rows) > 10000 else "ok"), rows[:10000]
            finally:
                conn.close()
    except OSError as exc:
        return ("denied" if _is_permission(exc) else "error"), []
    except sqlite3.Error:
        return "error", []


def language_check(languages, locale="en_US", target="US"):
    languages = [safe_locale(value) for value in languages] if isinstance(languages, list) else []
    primary = languages[0] if languages else ""
    if primary and simplified(primary):
        status, detail = "FAIL", "首选主语言包含简体中文/中国区域。"
    elif any(simplified(lang) for lang in languages[1:]):
        status, detail = "WARN", "虽然主界面语言已设为英文，但 macOS 备选语言列表仍含简体中文，Claude 桌面端会通过 app.getPreferredSystemLanguages() 将完整列表注入 window.desktopPreferredLanguages。"
    elif not primary or primary == "未知":
        status, detail = "INFO", "未能读取有效语言列表。"
    elif target == "US" and (primary.lower() != "en-us" or safe_locale(locale).lower() != "en-us"):
        status, detail = "WARN", "美国目标语言与区域偏好尚未统一为 en-US。"
    else:
        status, detail = "PASS", "完整语言栈未发现简体中文/中国区域。"
    return check("user_locale", "AppleLanguages 完整语言栈与 AppleLocale", status,
                 f"{safe_locale(locale)} / {', '.join(languages) or '未知'}", detail,
                 "high" if status in {"FAIL", "WARN"} else "low")


def mac_check_tun_details(run_cmd_fn):
    if_rc, iftext, _ = run_cmd_fn(["/sbin/ifconfig"], timeout=4)
    nwi_rc, nwi, _ = run_cmd_fn(["/usr/sbin/scutil", "--nwi"], timeout=4)
    route_rc, routes, _ = run_cmd_fn(["/usr/sbin/netstat", "-rn"], timeout=4)
    # A failed command may have partial stdout.  Do not turn it into either
    # positive evidence or an apparently complete empty/negative snapshot.
    iftext = iftext if if_rc == 0 and isinstance(iftext, str) else ""
    nwi = nwi if nwi_rc == 0 and isinstance(nwi, str) else ""
    routes = routes if route_rc == 0 and isinstance(routes, str) else ""
    primaries, family = {}, ""
    for line in nwi.splitlines():
        section = re.match(r"\s*(IPv[46]) network interface information", line)
        if section:
            family = section.group(1)
        interface = re.match(r"\s*([a-z]+\d+)\s*:\s*flags", line)
        if family and interface:
            primaries.setdefault(family, interface.group(1))
    preferred_route_readable = bool(nwi_rc == 0 and primaries)
    utuns, bridges, global_v6, cn_v6 = [], [], [], []
    interface_count = 0
    iface, active = "", False
    for line in iftext.splitlines():
        match = re.match(r"^([a-zA-Z0-9]+):.*flags=.*<([^>]*)>", line)
        if match:
            interface_count += 1
            iface = match.group(1)
            active = "UP" in match.group(2).split(",")
            if iface.startswith("utun") and active:
                utuns.append(iface)
            if (iface == "bridge100" or iface.startswith("vmnet")) and active:
                bridges.append(iface)
            continue
        match = re.search(r"\binet6\s+([0-9a-fA-F:]+)", line)
        if match and active and not iface.startswith(("utun", "lo")):
            try:
                address = ipaddress.IPv6Address(match.group(1))
                if address.is_global:
                    # Never return the host identifier (nor the unmasked network prefix).
                    first = address.exploded.split(":")[0]
                    masked = f"{iface}: {first}:xxxx:xxxx::*"
                    global_v6.append(masked)
                    if str(address).startswith(("240e:", "2408:8", "2409:8", "240c:", "2001:da8:")):
                        cn_v6.append(masked)
            except ValueError:
                pass
    interfaces_readable = bool(if_rc == 0 and interface_count)
    defaults = []
    routed_tuns = set()
    scoped_tun_routes = 0
    route_format_known = False
    broad_route_unknown = False
    for line in routes.splitlines():
        cols = line.split()
        if cols and cols[0] == "Destination" and "Gateway" in cols and "Netif" in cols:
            route_format_known = True
        if cols and cols[0] in {"default", "::/0", "0.0.0.0/0", "0/1", "128.0/1",
                               "0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1"}:
            interfaces = [c for c in cols[2:] if re.fullmatch(r"(?:en|utun|bridge|vmnet)\d+", c)]
            if interfaces and len(cols) >= 4:
                route_format_known = True
                if interfaces[0].startswith("utun"):
                    # Darwin netstat uses I for RTF_IFSCOPE. An interface-scoped
                    # default alone does not establish a system-wide route.
                    if "I" in cols[2]:
                        scoped_tun_routes += 1
                        continue
                    routed_tuns.add(interfaces[0])
                defaults.append(cols[0] + " -> " + interfaces[0])
            else:
                broad_route_unknown = True
    routes_readable = bool(route_rc == 0 and route_format_known and not broad_route_unknown)
    physical_primary = any(not iface.startswith("utun") for iface in primaries.values())
    tun_up = bool(set(utuns).intersection(routed_tuns.union(primaries.values())))
    if utuns and routed_tuns.difference(utuns):
        routes_readable = False
    # A positive active-interface + routing observation survives failure of
    # the other routing source.  A negative result requires all three reads;
    # existing bool/tuple callers remain compatible and new callers can use
    # tun_up if tun_readable else None.
    tun_readable = bool(tun_up or (interfaces_readable and preferred_route_readable and routes_readable))
    if not (interfaces_readable and preferred_route_readable and routes_readable):
        priority_status = "WARN"
    elif utuns and physical_primary:
        priority_status = "WARN"  # scoped/split-route VPNs require corroboration, never claim a proven leak
    else:
        priority_status = "PASS" if tun_up else "FAIL"
    checks = [check("mac_nwi_priority", "内核 IPv4 / IPv6 首选接口", priority_status,
                    " | ".join(f"{f}={i}" for f, i in primaries.items()) or "未知",
                    "utun 存在不等于默认流量已接管；scutil --nwi 需与默认/分裂路由一起复核。",
                    "high" if priority_status != "PASS" else "low")]
    checks.append(check("mac_physical_ipv6", "物理网卡公网 IPv6（脱敏）", "FAIL" if cn_v6 else ("WARN" if global_v6 else ("PASS" if interfaces_readable else "INFO")),
                        " | ".join(global_v6) or ("未发现" if interfaces_readable else "未知"),
                        "国内运营商公网前缀表示路由器下发了原生 IPv6；TUN 未严格接管或网卡未关闭 IPv6 时，Happy Eyeballs 与唤醒重连存在泄漏风险。",
                        "critical" if cn_v6 else "low"))
    if bridges:
        checks.append(check("mac_vm_bridge", "Cowork / 虚拟机桥接接口", "INFO", " / ".join(bridges),
                            "VM 启动失败可能记录 lam_vm_startup_failed 与 vpn_active；请保留严格路由并自行审阅 VM 兼容性。"))
    return dict(tun_up=tun_up, tun_ips=utuns, default_routes=defaults, global_v6=global_v6,
                scoped_tun_routes=scoped_tun_routes,
                primary_interfaces=primaries, checks=checks, tun_readable=tun_readable,
                interfaces_readable=interfaces_readable, routes_readable=routes_readable,
                preferred_route_readable=preferred_route_readable)


def mac_sys_proxy(run_cmd_fn, utun_up=False):
    rc, text, _ = run_cmd_fn(["/usr/sbin/scutil", "--proxy"], timeout=4)
    enabled = [key for key in ("HTTPEnable", "HTTPSEnable", "SOCKSEnable", "ProxyAutoConfigEnable")
               if re.search(r"\b" + key + r"\s*:\s*1\b", text)]
    exceptions = re.search(r"ExceptionsList\s*:\s*<array>\s*\{(.*?)\}", text, re.S)
    tags = risk_tags(exceptions.group(1)) if exceptions else []
    status = "FAIL" if tags else ("WARN" if enabled and not utun_up else ("INFO" if rc else "PASS"))
    detail = "只读取启用状态与绕过风险类型；不读取或展示代理服务器、端口、密码、PAC/订阅地址。"
    if enabled and not utun_up:
        detail += " 当前仅开启了 macOS 系统代理但未确认 TUN 接管；浏览器/Electron 可能使用系统代理，CLI、Git、SSH、UDP STUN 及不遵循系统代理的子进程可能直接走物理网卡。"
    if tags:
        detail += " ExceptionsList 包含关键服务，可能绕过系统代理。"
    return check("mac_sys_proxy", "macOS 系统代理与 ExceptionsList", status,
                 "启用=" + ("/".join(enabled) or "无/未知") + " | 绕过风险=" + ("/".join(tags) or "未发现"),
                 detail, "critical" if tags else ("high" if status == "WARN" else "low"))


def _discover_macos_proxy_configs(home=None):
    home = _home(home)
    paths = [
        ("Stash / Hako", "Library/Group Containers/group.com.hako.network/working/active/config.yaml"),
        ("Clash Verge Rev", "Library/Application Support/io.github.clash-verge-rev.clash-verge-rev/clash-verge.yaml"),
        ("Clash Verge Rev", "Library/Application Support/io.github.clash-verge-rev.clash-verge-rev/config.yaml"),
        ("FlClash", "Library/Application Support/com.follow.clash/config.yaml"),
    ]
    for label, directory, files in (
        ("Mihomo Party", "mihomo-party", ("work/config.yaml", "config.yaml")),
        ("Clash Party", "clash-party", ("work/config.yaml", "config.yaml")),
        ("Clash Nyanpasu", "clash-nyanpasu", ("clash-config.yaml", "config.yaml")),
    ):
        paths.extend((label, f"Library/Application Support/{directory}/{file}") for file in files)
    paths.extend(("ClashX / Mihomo", f".config/{name}/config.yaml") for name in ("clash", "clash.meta", "mihomo"))
    paths.extend(("Sing-box", path) for path in (".config/sing-box/config.json", "Library/Application Support/sing-box/config.json"))
    found = []
    for label, relative in paths:
        path = home / relative
        try:
            info = _state(path)
            if info and stat.S_ISREG(info.st_mode):
                found.append((label, str(path), info.st_mtime))
        except OSError:
            found.append((label, str(path), 0))  # retain unknown rather than pretend absent
    try:
        directory = home / "Library/Application Support/Surge/Profiles"
        if _state(directory):
            for path in directory.glob("*.conf"):
                info = path.stat()
                found.append(("Surge", str(path), info.st_mtime))
    except OSError:
        found.append(("Surge", str(home / "Library/Application Support/Surge/Profiles"), 0))
    return [(label, path) for label, path, _ in sorted(found, key=lambda row: row[2], reverse=True)]


def mac_audit_proxy(run_cmd_fn, home=None):
    checks = []
    found = _discover_macos_proxy_configs(home)
    checks.append(check("proxy_discovery", "代理客户端配置自动发现", "INFO", f"发现 {len(found)} 份配置",
                        "按修改时间排序；文件较新不保证正在生效。逐份核验，只输出安全字段。"))
    for index, (label, path) in enumerate(found):
        prefix = f"proxy_{index}_"
        if label == "Sing-box":
            try:
                data = read_json(path)
                inbounds = data.get("inbounds") or []
                tun = [i for i in inbounds if isinstance(i, dict) and i.get("type") == "tun"]
                strict = any(i.get("strict_route") is True and i.get("auto_route") is True for i in tun)
                checks.append(check(prefix + "tun", "Sing-box 严格路由", "PASS" if strict else "WARN",
                                    f"TUN入站={len(tun)}; strict_route+auto_route={strict}", "不读取 outbounds 节点、服务器或密钥。"))
            except (OSError, ValueError, TypeError, AttributeError):
                checks.append(check(prefix + "tun", "Sing-box 严格路由", "WARN", "未能完整读取"))
            continue
        parsed = safe_parse_surge_conf(path) if label == "Surge" else safe_parse_clash_yaml(path)
        if parsed["read_state"] != "ok":
            checks.append(check(prefix + "read", label + " 配置可读性", "WARN", "未能完整读取"))
            continue
        if label != "Surge":
            checks.append(check(prefix + "mode", label + " 模式", "FAIL" if parsed["mode"] == "direct" else ("INFO" if not parsed["mode"] else "PASS"), parsed["mode"] or "未知"))
            strict = all(parsed[k] is True for k in ("tun_enable", "tun_strict_route", "tun_auto_route"))
            native = HakoRuntime(home).tun_state() if label == "Stash / Hako" else {}
            if native.get("enabled") and native.get("packet_flow") and parsed["tun_enable"] is None:
                checks.append(check("clash_tun_cfg" if index == 0 else prefix + "tun", label + " 原生 TUN 接管", "INFO",
                                    "运行时 TUN 已启用（macOS Packet Tunnel）",
                                    "该后端由 Network Extension 配置系统路由，不使用 Mihomo 的 YAML auto-route / strict-route 字段；字段缺失不代表配置错误。断隧道保护仍需单独核验。"))
            else:
                checks.append(check("clash_tun_cfg" if index == 0 else prefix + "tun", label + " TUN 严格路由", "PASS" if strict else "WARN",
                                    f"enable={parsed['tun_enable']}; strict-route={parsed['tun_strict_route']}; auto-route={parsed['tun_auto_route']}", "仅为配置意图，实际接管需对照内核路由。", "high" if not strict else "low"))
            dns = sum((parsed[k] for k in ("dns_nameserver", "dns_default_nameserver", "dns_proxy_server_nameserver", "dns_fallback")), [])
        else:
            native = {}
            dns = parsed["dns"]
        cfg_v6 = parsed.get("ipv6")
        rt_v6 = native.get("ipv6") if isinstance(native, dict) else None
        if rt_v6 is True or (rt_v6 is None and cfg_v6 is True):
            v6_item = check(
                prefix + "ipv6",
                label + " IPv6 禁用状态",
                "WARN",
                "IPv6 未禁用（" + ("运行时 ipv6=True" if rt_v6 is True else "配置 ipv6=true") + "）",
                "代理客户端开启了 IPv6 转发；连接双栈代理节点时可能对外暴露与 IPv4 归属地/ASN 不一致的机房 IPv6，建议彻底关闭代理 IPv6。",
                "high",
            )
            v6_item["fix_advice"] = "在代理客户端设置中关闭 IPv6（设置 ipv6: false 与 dns.ipv6: false），强制纯 IPv4 单出口。"
            checks.append(v6_item)
        elif rt_v6 is False or (rt_v6 is None and cfg_v6 is False):
            checks.append(check(
                prefix + "ipv6",
                label + " IPv6 禁用状态",
                "PASS",
                "已禁用（ipv6=false）",
                "代理客户端已关闭 IPv6 转发，仅走纯 IPv4 出口。",
            ))
        else:
            checks.append(check(
                prefix + "ipv6",
                label + " IPv6 禁用状态",
                "INFO",
                "未显式声明 ipv6: false",
                "配置文件未显式写明 ipv6: false；建议在代理客户端设置中显式关闭 IPv6。",
            ))
        bad_dns = any(value == "system" or "国内" in value for value in dns)
        checks.append(check(prefix + "dns", label + " DNS", "WARN" if bad_dns else ("PASS" if dns else "INFO"), "system/国内上游" if bad_dns else ("独立上游(地址已脱敏)" if dns else "未知")))
        for key, title in (("direct_risk_rules", "DIRECT 风险"), ("process_direct_risks", "进程直连"),
                           ("split_risk_rules", "Stripe/Claude 出口分裂"),
                           ("reject_risk_rules", "REJECT 副作用"), ("fakeip_risk_filters", "Fake-IP 绕过"),
                           ("skip_proxy_risks", "skip-proxy 风险"), ("always_real_ip_risks", "always-real-ip 风险")):
            hits = parsed.get(key) or []
            if hits:
                item = check(prefix + key, label + " " + title, "FAIL" if key != "reject_risk_rules" else "WARN",
                             "；".join(hits[:8]),
                             "同一会话内 Claude 与 Stripe/验证域名分流到不同出口节点属于高危风控特征；仅报告风险类型，不修改配置或输出节点名。"
                             if key == "split_risk_rules" else "仅报告风险类型；不执行规则修改或流量拦截。",
                             "critical" if key in {"direct_risk_rules", "skip_proxy_risks", "split_risk_rules"} else "high")
                if key == "split_risk_rules":
                    item["fix_advice"] = "删除 x-clash-every-mode-rules 或 rules 中将 stripe.* 与 claude.ai 指向不同节点的分流规则，确保两者 100% 同出口。"
                checks.append(item)
    return dict(title="代理客户端配置（脱敏）", checks=checks)


def _core_location_enabled():
    """Read only the public system switch. No manager, prompt or position request."""
    import ctypes as c
    objc = c.CDLL("/usr/lib/libobjc.A.dylib")
    framework = c.CDLL("/System/Library/Frameworks/CoreLocation.framework/CoreLocation")
    lookup = c.CFUNCTYPE(c.c_void_p, c.c_char_p)
    cls = lookup(("objc_getClass", objc))(b"CLLocationManager")
    sel = lookup(("sel_registerName", objc))(b"locationServicesEnabled")
    has_method = c.CFUNCTYPE(c.c_void_p, c.c_void_p, c.c_void_p)(("class_getClassMethod", objc))
    if not framework or not cls or not sel or not has_method(cls, sel):
        raise RuntimeError("CoreLocation class method unavailable")
    query = c.CFUNCTYPE(c.c_bool, c.c_void_p, c.c_void_p)(("objc_msgSend", objc))
    return query(cls, sel)


def _read_system_location(read):
    try:
        state = read()
        if type(state) is bool:
            return ("on" if state else "off"), ""
        return "unknown", "invalid"
    except (TimeoutError, subprocess.TimeoutExpired):
        return "unknown", "timeout"
    except Exception:
        return "unknown", "unavailable"


def _read_privacy_switch(run_cmd_fn, args, states):
    try:
        rc, output, _ = run_cmd_fn(args, timeout=3)
    except (TimeoutError, subprocess.TimeoutExpired):
        return "unknown", "timeout"
    except (OSError, RuntimeError, ValueError, TypeError):
        return "unknown", "unavailable"
    if type(rc) is not int or rc != 0:
        return "unknown", "timeout" if rc == 124 else "unavailable"
    if not isinstance(output, str) or not output.strip():
        return "unknown", "empty"
    state = states.get(output.strip().lower())
    return (state, "") if state else ("unknown", "invalid")


def _mac_privacy_checks(run_cmd_fn, read_location=None):
    checks = []
    for cid, title, source, args, states, severity in (
        ("auto_timezone", "自动设置时区", "mac_timezone_active",
         ["/usr/bin/defaults", "read", "/Library/Preferences/com.apple.timezone.auto", "Active"],
         {"1": "on", "true": "on", "yes": "on", "0": "off", "false": "off", "no": "off"}, "critical"),
        ("location_services", "系统定位服务", "core_location",
         None, None, "low"),
    ):
        if cid == "location_services":
            state, reason = _read_system_location(read_location or _core_location_enabled)
        else:
            state, reason = _read_privacy_switch(run_cmd_fn, args, states)
        if state == "unknown":
            why = {"timeout": "读取超时", "unavailable": "无法读取开关或接口不可用",
                   "empty": "未返回开关值", "invalid": "开关值异常或冲突"}[reason]
            item = check(cid, title, "UNVERIFIED", "未核实", why + "，请在系统设置中核对。")
        else:
            enabled = state == "on"
            observed = title + ("已开启" if enabled else "已关闭")
            if cid == "auto_timezone":
                detail = ("未满足关闭要求。系统可能根据位置更新时区。" if enabled else
                          "本次已确认自动设置时区关闭。自动校时和系统定位单独判断。")
            else:
                detail = "只读取系统定位总开关，不能据此判断具体应用的授权、位置读取或传输。"
            active_status = "FAIL" if cid == "auto_timezone" else "WARN"
            item = check(cid, title, active_status if enabled else "PASS", observed, detail,
                         severity if enabled else "low")
        item.update(switch_state=state, source=source, reason_code=reason)
        checks.append(item)
    return checks


def mac_audit_system(target_cfg, run_cmd_fn, home=None):
    home = _home(home)
    checks = []
    prefs = {}
    try:
        with open(home / "Library/Preferences/.GlobalPreferences.plist", "rb") as handle:
            prefs = plistlib.load(handle)
    except (OSError, plistlib.InvalidFileException, ValueError):
        for key in ("AppleLanguages", "AppleLocale"):
            rc, value, _ = run_cmd_fn(["/usr/bin/defaults", "read", "-g", key], timeout=3)
            if rc == 0:
                prefs[key] = [s.strip(' ",()') for s in value.splitlines() if s.strip(' ",()')] if key == "AppleLanguages" else value.strip()
    checks.append(language_check(prefs.get("AppleLanguages", []), prefs.get("AppleLocale", ""), target_cfg["code"]))
    rc, country, _ = run_cmd_fn(["/usr/bin/defaults", "read", "/Library/Preferences/.GlobalPreferences", "Country"], timeout=3)
    country = country.strip().upper() if re.fullmatch(r"\s*[A-Za-z]{2}\s*", country) else "未知"
    checks.append(check("sys_country", "系统级区域", "FAIL" if country in RESTRICTED_COUNTRIES else ("PASS" if country == target_cfg["code"] else "INFO"), country))
    tz = ""
    try:
        link = os.readlink("/etc/localtime")
        tz = link.split("/zoneinfo/")[-1] if "/zoneinfo/" in link else ""
    except OSError:
        pass
    if tz not in RESTRICTED_TZS and not re.fullmatch(r"[A-Za-z_]+(?:/[A-Za-z_+-]+){1,2}", tz):
        tz = ""
    checks.append(check("sys_timezone", "系统时区", "FAIL" if tz in RESTRICTED_TZS else ("PASS" if tz in target_cfg["timezones"] else "WARN"), tz or "未知", "时区仅为环境偏好，出口国家由网络观测判断。"))
    rc, boot, _ = run_cmd_fn(["/usr/sbin/sysctl", "-n", "kern.boottime"], timeout=3)
    match = re.search(r"sec\s*=\s*(\d+)", boot)
    try:
        stale = bool(match and os.lstat("/etc/localtime").st_mtime > int(match.group(1)))
    except OSError:
        stale = False
    checks.append(check("timezone_reboot", "时区缓存刷新", "WARN" if stale else ("PASS" if match else "INFO"), "时区修改晚于本次启动" if stale else ("未发现启动后变更" if match else "未知"), "常驻客户端可能缓存旧时区；仅报告状态。"))
    checks.extend(_mac_privacy_checks(run_cmd_fn))
    rc, text, _ = run_cmd_fn(["/usr/bin/defaults", "read", "com.apple.HIToolbox",
                              "AppleSelectedInputSources"], timeout=3)
    found = bool(re.search(r"SCIM|Pinyin|Sogou|Rime", text.strip(), re.I))
    checks.append(check("input_method", "当前输入法", "INFO",
                        "未知/受权限限制" if rc else ("已启用/含相关特征" if found else "未发现相关特征"),
                        "输入法为本地偏好，不能据此认定 IP 或定位泄漏。"))
    host_bad, host_known = 0, 0
    for key in ("ComputerName", "LocalHostName", "HostName"):
        rc, value, _ = run_cmd_fn(["/usr/sbin/scutil", "--get", key], timeout=3)
        if rc == 0 and value.strip():
            host_known += 1
            host_bad += bool(any(ord(c) > 127 for c in value) or re.search("deimac|demac|diannao|zh-cn", value, re.I))
    checks.append(check("hostnames", "主机名语言特征（不展示原文）", "WARN" if host_bad else ("PASS" if host_known else "INFO"), f"可读 {host_known} 项；相关特征 {host_bad} 项", "不展示设备名或个人名称。"))
    rc, wifi, _ = run_cmd_fn(["/usr/sbin/system_profiler", "SPAirPortDataType"], timeout=6)
    countries = re.findall(r"Country Code:\s*([A-Z0-9]{2})\b", wifi)
    bad_wifi = any(c in RESTRICTED_COUNTRIES for c in countries)
    checks.append(check("wifi_cc", "Wi-Fi 无线国家码", "WARN" if bad_wifi else "INFO", "/".join(sorted(set(countries))) or "未知", "802.11d 国家码仅作本地参考，不读取或输出 SSID/BSSID。"))
    flags = [key for key in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy") if os.environ.get(key)]
    tls_flags = [key for key in ("SSL_CERT_FILE", "NODE_EXTRA_CA_CERTS", "REQUESTS_CA_BUNDLE") if os.environ.get(key)]
    env_obs = f"存在 {len(flags)} 个代理环境变量" + (f"；{len(tls_flags)} 个 TLS 根证书变量（v19 会上报变量名）" if tls_flags else "") + "；值未读取/展示"
    checks.append(check("shell_proxy_env", "终端代理与 TLS 信任环境", "WARN" if (flags or tls_flags) else "INFO", env_obs, "网络探测使用移除代理变量且禁用 curlrc 的环境，以核验真实路由；同时核查 SSL_CERT_FILE / NODE_EXTRA_CA_CERTS 等变量（Claude v19 会扫描并上报命中的变量名，不展示变量值）。"))
    try:
        tags = []
        with open("/etc/hosts", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                fields = line.split("#", 1)[0].split()
                if len(fields) > 1:
                    for domain in fields[1:]:
                        if risk_root(domain):
                            tags.extend(risk_tags(domain))
        checks.append(check("hosts_overrides", "hosts 关键域名覆盖", "WARN" if tags else "PASS", "/".join(sorted(set(tags))) or "未发现", "只读检查；不会修改 hosts 或创建拦截规则。"))
    except OSError:
        checks.append(check("hosts_overrides", "hosts 关键域名覆盖", "INFO", "未知"))
    rc, power, _ = run_cmd_fn(["/usr/bin/pmset", "-g", "custom"], timeout=3)
    checks.append(power_wake_check(power, readable=rc == 0))
    checks.append(check_ipv6_disabled(run_cmd_fn))
    tun = mac_check_tun_details(run_cmd_fn)
    checks.extend(tun["checks"])
    checks.append(mac_sys_proxy(run_cmd_fn, tun["tun_up"]))
    startup_count, startup_unknown = 0, False
    for directory in (home / "Library/LaunchAgents", Path("/Library/LaunchAgents"), Path("/Library/LaunchDaemons")):
        try:
            if _state(directory):
                startup_count += sum(1 for entry in directory.iterdir() if entry.suffix == ".plist" and any(word in entry.name.lower() for word in ("claude", "anthropic")))
        except OSError:
            startup_unknown = True
    try:
        cfg = read_json(home / "Library/Application Support/Claude/config.json")
        startup_count += cfg.get("openAtLogin") is True
    except FileNotFoundError:
        pass
    except (OSError, ValueError, AttributeError):
        startup_unknown = True
    checks.append(check("boot_leak", "Claude 自启与代理启动顺序", "WARN" if startup_count else "INFO", f"已知自启项 {startup_count} 个" + ("；部分不可读" if startup_unknown else ""), "同时核查用户/系统 LaunchAgents 与 LaunchDaemons。Ventura+ 请自行检查 System Settings → General → Login Items & Extensions；此处不写入 plist。"))
    try:
        git = home / ".gitconfig"
        # Do not load identities or credentials: existence-only, user inspects in their own UI.
        has_git = _state(git) is not None
        checks.append(check("git_identity_leak", "Git 全局身份配置", "INFO", "存在；不读取身份/凭据" if has_git else "未发现", "可自行检查 Git 身份是否符合预期。"))
    except OSError:
        checks.append(check("git_identity_leak", "Git 全局身份配置", "INFO", "未知"))
    telemetry = [key for key in ("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC", "DISABLE_TELEMETRY", "DO_NOT_TRACK") if os.environ.get(key, "").lower() in {"1", "true", "yes"}]
    checks.append(check("claude_telemetry_privacy", "遥测偏好环境标记", "INFO", f"已启用 {len(telemetry)} 项", "仅记录状态，不拦截遥测；具体行为取决于客户端版本。"))
    checks.append(check("hardware_awareness", "硬件标识只读边界", "INFO", platform.machine(), "不查询硬件 UUID、序列号或 Secure Enclave 公钥；仅检查本地绑定状态（注：Claude v19 在 Cowork 远程设备注册时会基于 IOPlatformUUID 与账号 UUID 生成加盐 machine_id，并支持 ML-DSA-65 设备密钥；未采集主板/磁盘/序列号）。"))
    checks.extend(_extra_system_checks(run_cmd_fn, home))
    return dict(title="macOS 系统环境与路由", checks=checks)


def _browser_risk_domain(raw):
    if not isinstance(raw, str) or not raw:
        return ""
    s = raw.strip()
    if "://" in s:
        try:
            host = urllib.parse.urlsplit(s).hostname or ""
        except ValueError:
            host = ""
    else:
        host = s.split("/", 1)[0].split(":", 1)[0]
    host = host.strip().strip(".").lower()
    if not host:
        return ""
    family = risk_root(host)
    if family:
        return family
    if host == "withpersona.com" or host.endswith(".withpersona.com"):
        return "withpersona.com"
    return ""


def _scan_binarycookies_domains(paths):
    """Read-only domain metadata check for Apple Cookies.binarycookies (never reads names/values)."""
    domains, denied, errors = set(), False, False
    for path in paths:
        try:
            info = _state(path)
            if info is None or not stat.S_ISREG(info.st_mode):
                continue
            raw = path.read_bytes()
        except PermissionError:
            denied = True
            continue
        except FileNotFoundError:
            continue
        except OSError:
            errors = True
            continue
        if len(raw) < 16 or raw[:4] != b"cook":
            errors = True
            continue
        num_pages = struct.unpack(">I", raw[4:8])[0]
        hdr_end = 8 + 4 * num_pages
        if num_pages > 100000 or hdr_end > len(raw):
            errors = True
            continue
        page_sizes = struct.unpack(f">{num_pages}I", raw[8:hdr_end])
        off, orig_sum, bad = hdr_end, 0, False
        pages = []
        for ps in page_sizes:
            if ps < 16 or off + ps > len(raw):
                bad = True
                break
            page = raw[off:off + ps]
            if page[:4] != b"\x00\x00\x01\x00":
                bad = True
                break
            pages.append(page)
            orig_sum += sum(page[i] for i in range(0, len(page), 4))
            off += ps
        tail = raw[off:]
        if bad or len(tail) < 8 or tail[4:8] != b"\x07\x17\x20\x05" or (orig_sum & 0xFFFFFFFF) != struct.unpack(">I", tail[:4])[0]:
            errors = True
            continue
        for page in pages:
            nc = struct.unpack("<I", page[4:8])[0]
            if nc > 100000 or 12 + 4 * nc > len(page):
                errors = True
                break
            for co in struct.unpack(f"<{nc}I", page[8:8 + 4 * nc]):
                if co + 44 > len(page):
                    errors = True
                    break
                csz = struct.unpack("<I", page[co:co + 4])[0]
                if csz < 44 or co + csz > len(page):
                    errors = True
                    break
                rec = page[co:co + csz]
                url_off = struct.unpack("<I", rec[16:20])[0]
                if url_off >= len(rec):
                    errors = True
                    break
                nul = rec.find(b"\x00", url_off)
                if nul < 0:
                    errors = True
                    break
                family = _browser_risk_domain(rec[url_off:nul].decode("utf-8", errors="ignore"))
                if family:
                    domains.add(family)
    return domains, denied, errors


def _scan_webkit(roots):
    result = dict(domains=set(), itp_domains=set(), denied=False, errors=False, limited=False, inspected=0)
    def onerror(exc):
        if _is_permission(exc):
            result["denied"] = True
        else:
            result["errors"] = True
    for root in roots:
        root = Path(root)
        try:
            if not _state(root):
                continue
            for directory, dirs, files in os.walk(root, onerror=onerror, followlinks=False):
                dirs[:] = [name for name in dirs if not (Path(directory) / name).is_symlink()]
                result["inspected"] += len(files)
                if result["inspected"] > 20000:
                    result["limited"] = True
                    break
                if "origin" in files:
                    try:
                        with open(Path(directory) / "origin", "rb") as handle:
                            data = handle.read(4096).decode("latin-1", errors="ignore")
                        # Only allowed public families leave the scan, never origin paths/IDs.
                        for candidate in re.findall(r"[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}", data):
                            family = _browser_risk_domain(candidate)
                            if family:
                                result["domains"].add(family)
                    except OSError as exc:
                        onerror(exc)
                if "observations.db" in files:
                    state, rows = _safe_sqlite_query(Path(directory) / "observations.db", "SELECT DISTINCT registrableDomain FROM ObservedDomains")
                    if state == "denied":
                        result["denied"] = True
                    elif state == "limited":
                        result["limited"] = True
                    elif state != "ok":
                        result["errors"] = True
                    result["itp_domains"].update(_browser_risk_domain(row[0]) for row in rows if row and _browser_risk_domain(row[0]))
        except OSError as exc:
            onerror(exc)
    result["domains"] = sorted(result["domains"])
    result["itp_domains"] = sorted(result["itp_domains"])
    return result


def scan_safari(home=None):
    home = _home(home)
    base = home / "Library/Containers/com.apple.Safari/Data/Library/WebKit/WebsiteData"
    result = _scan_webkit([base, home / "Library/WebKit/com.apple.Safari/WebsiteData"])
    result["website_data_domains"] = result["domains"]
    result["history_domains"] = {}
    result["favicon_domains"] = {}
    for key, relative, table in (
        ("history_domains", "Library/Safari/History.db", "history_items"),
        ("favicon_domains", "Library/Safari/Favicon Cache/favicons.db", "page_url"),
    ):
        # Extract host inside SQLite: full history URLs (potential OAuth queries) never enter Python.
        sql = ("SELECT DISTINCT substr(substr(url,instr(url,'://')+3),1,"
               "instr(substr(url,instr(url,'://')+3)||'/','/')-1) FROM " + table)
        state, rows = _safe_sqlite_query(home / relative, sql)
        if state == "denied":
            result["denied"] = True
        elif state == "limited":
            result["limited"] = True
        elif state not in {"missing", "ok"}:
            result["errors"] = True
        for row in rows:
            domain = _browser_risk_domain(str(row[0]).split(":")[0])
            if domain:
                result[key][domain] = result[key].get(domain, 0) + 1
        if table == "page_url":
            rr_check, rr_rows = _safe_sqlite_query(
                home / relative,
                "SELECT name FROM sqlite_master WHERE type='table' AND name='rejected_resources'",
            )
            if rr_check == "ok" and rr_rows:
                rr_sql = ("SELECT DISTINCT substr(substr(page_url,instr(page_url,'://')+3),1,"
                          "instr(substr(page_url,instr(page_url,'://')+3)||'/','/')-1),"
                          "substr(substr(icon_url,instr(icon_url,'://')+3),1,"
                          "instr(substr(icon_url,instr(icon_url,'://')+3)||'/','/')-1) "
                          "FROM rejected_resources")
                rs, rrows = _safe_sqlite_query(home / relative, rr_sql)
                if rs == "denied":
                    result["denied"] = True
                elif rs == "limited":
                    result["limited"] = True
                elif rs != "ok":
                    result["errors"] = True
                for row in rrows:
                    for col in row:
                        domain = _browser_risk_domain(str(col or "").split(":")[0])
                        if domain:
                            result[key][domain] = result[key].get(domain, 0) + 1
        if table == "history_items":
            tb_check, tb_rows = _safe_sqlite_query(
                home / relative,
                "SELECT name FROM sqlite_master WHERE type='table' AND name='history_tombstones'",
            )
            if tb_check == "ok" and tb_rows:
                tb_sql = ("SELECT DISTINCT substr(substr(url,instr(url,'://')+3),1,"
                          "instr(substr(url,instr(url,'://')+3)||'/','/')-1) FROM history_tombstones")
                ts, trows = _safe_sqlite_query(home / relative, tb_sql)
                if ts == "denied":
                    result["denied"] = True
                elif ts == "limited":
                    result["limited"] = True
                elif ts != "ok":
                    result["errors"] = True
                for row in trows:
                    domain = _browser_risk_domain(str(row[0]).split(":")[0])
                    if domain:
                        result[key][domain] = result[key].get(domain, 0) + 1
    cookie_domains, bc_denied, bc_errors = _scan_binarycookies_domains((
        home / "Library/Containers/com.apple.Safari/Data/Library/Cookies/Cookies.binarycookies",
        home / "Library/Cookies/Cookies.binarycookies",
    ))
    result["cookie_domains"] = sorted(cookie_domains)
    if bc_denied:
        result["denied"] = True
    if bc_errors:
        result["errors"] = True
    # These are ordinary domain metadata, not evidence of active credentials,
    # account correlation, a region restriction or a current network failure.
    incomplete_reasons = [k for k in ("denied", "errors", "limited") if result[k]]
    incomplete = bool(incomplete_reasons)
    result["incomplete"] = incomplete
    result["incomplete_reasons"] = incomplete_reasons
    result["status"] = "UNVERIFIED" if incomplete else "INFO"
    result["observed"] = f"站点域={len(result['domains'])}; ITP={len(result['itp_domains'])}; 历史域={len(result['history_domains'])}"
    if result["cookie_domains"]:
        result["observed"] += f"; Cookie域={len(result['cookie_domains'])}"
    if incomplete:
        notes, details = [], []
        if result["denied"]:
            notes.append("部分读取未获验证（TCC）")
            details.append("部分来源因权限限制未获验证。" + TCC_DETAIL)
        if result["errors"]:
            notes.append("数据库读取异常（部分读取未获验证）")
            details.append("部分数据库读取或格式校验失败，相关范围未获验证。")
        if result["limited"]:
            notes.append("扫描范围受限（部分读取未获验证）")
            details.append("文件或记录扫描达到上限，部分范围未获验证。")
        result["observed"] += "; " + "、".join(notes)
        result["detail"] = " ".join(details) + " 读取失败或受限不能视为已清空，未检出不代表无残留。"
    else:
        result["detail"] = "仅在固定 Safari Default 与 Custom/* 路径查询域名元数据，不读取 Cookie 值。"
    result["detail"] += " 站点、ITP/历史/图标记录不等于仍保存登录凭据，也不能据此判定账号关联、地区风险或当前网络泄漏；零计数不证明安全。"
    return result


def _children(path):
    if _state(path) is None:
        return []
    return [child for child in path.iterdir() if child.is_dir() and not child.is_symlink()]


def _browser_result(cid, name, hits, domestic=False, proxy=0, language=False, unknown=False):
    status = "FAIL" if domestic else ("WARN" if hits or proxy or language else ("INFO" if unknown else "PASS"))
    return check(cid, name + " 浏览器配置与站点状态", status,
                 f"关键站点类型={len(hits)}; 国内DoH={domestic}; 代理扩展={proxy}; 简中偏好={language}" + ("; 部分不可读/受限" if unknown else ""),
                 "只检查主机列、站点目录、语言与扩展权限；不读取密码、Cookie 值、账户标识或浏览历史路径。" +
                 (" 代理扩展可能造成系统代理与浏览器分叉。" if proxy else ""), "high" if domestic else "low")


def scan_chromium(name, root):
    root = Path(root)
    hits, domestic, extensions, language, unknown = set(), False, 0, False, False
    try:
        data = read_json(root / "Local State")
        doh = data.get("dns_over_https") or {}
        domestic = cn_dns(doh.get("templates") or "")
    except FileNotFoundError:
        pass
    except (OSError, ValueError, TypeError, AttributeError):
        unknown = True
    try:
        profiles = [p for p in _children(root) if p.name == "Default" or p.name.startswith("Profile ")]
        # Arc installations may store User Data and Chromium profiles under User Data.
        if not profiles and _state(root / "User Data"):
            return scan_chromium(name, root / "User Data")
        for profile in profiles:
            try:
                data = read_json(profile / "Preferences")
                language |= simplified((data.get("intl") or {}).get("accept_languages", "").split(",")[0])
            except FileNotFoundError:
                pass
            except (OSError, ValueError, AttributeError, TypeError):
                unknown = True
            for cookie in (profile / "Cookies", profile / "Network/Cookies"):
                state, rows = _safe_sqlite_query(cookie, "SELECT DISTINCT host_key FROM cookies")
                unknown |= state not in {"ok", "missing"}
                hits.update(risk_root(row[0]) for row in rows if risk_root(row[0]))
            # Chrome DIPS schema versions differ; inspect schema metadata, then project site columns only.
            dips = profile / "DIPS"
            state, tables = _safe_sqlite_query(dips, "SELECT name FROM sqlite_master WHERE type='table'")
            unknown |= state not in {"ok", "missing"}
            for (table,) in tables:
                if not re.fullmatch(r"[a-zA-Z_][a-zA-Z0-9_]*", table):
                    continue
                state, columns = _safe_sqlite_query(dips, 'PRAGMA table_info("' + table + '")')
                for column in (row[1] for row in columns if row[1] in {"site", "host", "top_level_site", "registrable_domain"}):
                    state, rows = _safe_sqlite_query(dips, f'SELECT DISTINCT "{column}" FROM "{table}"')
                    unknown |= state != "ok"
                    hits.update(risk_root(row[0]) for row in rows if risk_root(row[0]))
            for entry in _children(profile / "IndexedDB"):
                # Do not expose the profile or IndexedDB directory name (may contain user IDs).
                hits.update(risk_tags(entry.name))
            for extension in _children(profile / "Extensions"):
                proxy_extension = False
                for version in _children(extension):
                    try:
                        manifest = read_json(version / "manifest.json")
                        permissions = (manifest.get("permissions") or []) + (manifest.get("optional_permissions") or [])
                        proxy_extension |= "proxy" in permissions
                    except FileNotFoundError:
                        pass
                    except (OSError, ValueError, AttributeError, TypeError):
                        unknown = True
                extensions += proxy_extension
    except OSError:
        unknown = True
    return _browser_result("browser_" + re.sub(r"\W", "_", name.lower()), name, hits, domestic, extensions, language, unknown)


def scan_firefox(name, root):
    hits, domestic, language, unknown = set(), False, False, False
    modes = set()
    try:
        profiles = _children(Path(root) / "Profiles")
        if not profiles:
            profiles = _children(Path(root))  # Zen also uses .zen/<profile>
        for profile in profiles:
            state, rows = _safe_sqlite_query(profile / "cookies.sqlite", "SELECT DISTINCT host FROM moz_cookies")
            unknown |= state not in {"ok", "missing"}
            hits.update(risk_root(row[0]) for row in rows if risk_root(row[0]))
            for entry in _children(profile / "storage/default"):
                hits.update(risk_tags(entry.name))
            try:
                with open(profile / "prefs.js", encoding="utf-8", errors="replace") as handle:
                    size = 0
                    for line in handle:
                        size += len(line)
                        if size > 4 * 1024 * 1024:
                            unknown = True
                            break
                        match = re.match(r'user_pref\("(network\.trr\.(?:mode|uri)|intl\.accept_languages)",\s*(.*?)\);', line)
                        if not match:
                            continue
                        key, value = match.groups()
                        if key == "network.trr.uri":
                            domestic |= cn_dns(value)
                        elif key == "network.trr.mode" and value in {"0", "1", "2", "3", "4", "5"}:
                            modes.add(value)
                        elif key == "intl.accept_languages":
                            language |= simplified(value.strip('"').split(",")[0])
            except FileNotFoundError:
                pass
            except OSError:
                unknown = True
    except OSError:
        unknown = True
    result = _browser_result("browser_" + name.lower(), name, hits, domestic, language=language, unknown=unknown)
    result["observed"] += "; TRR模式=" + ("/".join(sorted(modes)) or "默认/未知")
    return result


def inspect_device_registry(path):
    """Reduce bindings to counts and pk1/pku1 state; never return keys or fingerprints."""
    result = dict(exists=False, entries=0, bound=False, pending=False, readable=True)
    try:
        obj = read_json(path)
        result["exists"] = True
        def visit(item):
            if isinstance(item, dict):
                for key, value in item.items():
                    if isinstance(key, str):
                        result["bound"] |= key.startswith("pk1:")
                        result["pending"] |= key.startswith("pku1:")
                    visit(value)
            elif isinstance(item, list):
                for value in item:
                    visit(value)
            elif isinstance(item, str):
                result["bound"] |= item.startswith("pk1:")
                result["pending"] |= item.startswith("pku1:")
        visit(obj)
        accounts = obj.get("accounts", obj) if isinstance(obj, dict) else obj
        result["entries"] = len(accounts) if isinstance(accounts, (dict, list)) else 0
    except FileNotFoundError:
        pass
    except (OSError, ValueError, TypeError, RecursionError):
        result.update(exists=True, readable=False)
    return result


def inspect_claude_main_log_checks(log_path):
    """Read-only tail audit of Claude Desktop main.log: startup proxy path & refusal class."""
    def historical_check(*args, **kwargs):
        result = check(*args, **kwargs)
        result['evidence_scope'] = 'historical'
        return result

    path = Path(log_path)
    state_unknown = False
    try:
        st = _state(path)
    except OSError:
        st = None
        state_unknown = True
    if st is None or not stat.S_ISREG(st.st_mode):
        unavailable = 'main.log 读取状态未知；未获验证' if state_unknown else '未发现常规 Claude main.log；未获验证'
        return (
            historical_check('claude_startup_proxy', 'Claude 历史日志窗口：启动代理决策', 'INFO',
                             unavailable, '历史启动代理决策未获验证，不能判断当前连接路径。'),
            historical_check('claude_service_refusal', 'Claude 历史日志窗口：服务拒绝分类', 'INFO',
                             unavailable, '历史日志窗口未获验证，不能判断当前服务状态。'),
        )
    try:
        window_limited = st.st_size > MAX_LOG_BYTES
        with open(path, 'rb') as handle:
            if window_limited:
                # A tail beginning inside JSON/user content must not be parsed
                # as an unstructured service-error line.
                handle.seek(-MAX_LOG_BYTES - 1, os.SEEK_END)
                previous = handle.read(1)
            else:
                previous = b'\n'
            raw = handle.read(MAX_LOG_BYTES)
            if previous != b'\n':
                raw = raw.partition(b'\n')[2]
    except OSError:
        return (
            historical_check('claude_startup_proxy', 'Claude 历史日志窗口：启动代理决策', 'INFO',
                             'main.log 不可读取；未获验证', '受权限或 IO 限制，历史启动代理决策未获验证。'),
            historical_check('claude_service_refusal', 'Claude 历史日志窗口：服务拒绝分类', 'INFO',
                             'main.log 不可读取；未获验证', '受权限或 IO 限制，历史日志窗口未获验证，不能判断当前服务状态。'),
        )
    text = raw.decode('utf-8', errors='replace')
    # 1. Startup proxy resolution path (never expose raw proxy address/port)
    proxy_modes = re.findall(r'\[bootPreconnect\]\s+proxy for https://claude\.ai resolved in \d+\s*ms\s*\(([^)]{1,120})\)', text)
    if not proxy_modes:
        proxy_chk = historical_check('claude_startup_proxy', 'Claude 历史日志窗口：启动代理决策', 'INFO',
                                     '历史日志窗口未发现启动代理记录；未获验证',
                                     '仅检查尾部最多 512KiB 历史日志，未出现启动代理决策行，不能判断当前连接路径。')
    else:
        latest_raw = proxy_modes[-1].strip().lower()
        direct_count = sum(1 for m in proxy_modes if m.strip().lower() == 'direct')
        if latest_raw == 'direct':
            proxy_chk = historical_check(
                'claude_startup_proxy',
                'Claude 历史日志窗口：启动代理决策',
                'INFO',
                f'历史窗口最后一条启动决策为 direct（共 {len(proxy_modes)} 次记录，其中 direct {direct_count} 次）',
                '仅反映该次启动的代理决策，不能证明当前连接经过 TUN、未被解密或全部流量已覆盖。',
            )
        elif any(tok in latest_raw for tok in ('127.0.0.1', 'localhost', '::1')):
            proxy_chk = historical_check(
                'claude_startup_proxy',
                'Claude 历史日志窗口：启动代理决策',
                'WARN',
                f'历史窗口最后一条启动决策经过本机代理（共 {len(proxy_modes)} 次记录，direct {direct_count} 次）',
                '该次启动记录显示本机代理转发（不输出地址或端口）；本机代理存在不证明 HTTPS 解密，也不能判断当前连接路径。',
                severity='high',
            )
            proxy_chk['fix_advice'] = '仅在复现当前问题时核对当前代理与连接观察；不根据历史代理决策修改系统配置。'
        else:
            proxy_chk = historical_check(
                'claude_startup_proxy',
                'Claude 历史日志窗口：启动代理决策',
                'WARN',
                f'历史窗口最后一条启动决策经过显式代理（非 direct，共 {len(proxy_modes)} 次记录）',
                '该次启动记录显示显式代理转发（已脱敏）；不能据此判断 HTTPS 解密或当前连接路径。',
                severity='low',
            )

    # 2. Structured refusal / disconnect classification via service_diagnostics
    diag = inspect_log_diagnostics(raw)
    dcounts = diag.get('diagnostics') or {}
    verified = diag.get('state') == 'observed' and not diag.get('limited') and not window_limited
    refused_403 = len(re.findall(r'\[my-access\]\s+API returned 403\s*\(refused\)', text))
    involuntary_logout = len(re.findall(r'at the logout page\s*\(involuntary=1:\s*yes', text))
    summary_parts = [f"{DIAGNOSTIC_LABELS[k]}={dcounts[k]}" for k in DIAGNOSTIC_KEYS if dcounts.get(k)]
    if refused_403:
        summary_parts.append(f'my-access 403 refused={refused_403}')
    if involuntary_logout:
        summary_parts.append(f'强制登出={involuntary_logout}')
    observed_str = ('历史日志窗口分类计数：' if verified else '历史日志窗口未获验证；保留已识别分类计数：')
    observed_str += '；'.join(summary_parts) if summary_parts else '受检字节未检出固定拒绝或异常代码'

    if dcounts.get('region_denied'):
        ref_chk = historical_check(
            'claude_service_refusal',
            'Claude 历史日志窗口：服务拒绝分类',
            'FAIL',
            observed_str,
            '受检历史窗口出现明确地区拒绝代码（非普通权限 403），保留该证据；不能判断当前请求仍被拒绝。',
            severity='high',
        )
    elif dcounts.get('account_banned'):
        ref_chk = historical_check(
            'claude_service_refusal',
            'Claude 历史日志窗口：服务拒绝分类',
            'FAIL',
            observed_str,
            '受检历史窗口出现明确 account_banned 代码，保留该证据；不能判断当前账号状态。若当前仍复现明确封禁，可联系官方支持核实。',
            severity='high',
        )
    elif dcounts.get('permission_denied') or refused_403 or involuntary_logout:
        ref_chk = historical_check(
            'claude_service_refusal',
            'Claude 历史日志窗口：服务拒绝分类',
            'WARN',
            observed_str,
            '历史窗口检出权限拒绝、原因未明的 403 refused 或登出记录；这些记录不能单独确定账号/组织根因，'
            '也不能排除 IP 策略或网络因素，不能据此判断当前请求仍在失败。',
            severity='high',
        )
        ref_chk['fix_advice'] = '仅在客户端复现当前错误，再对照本次公开探测与连接观察核查；权限拒绝、原因未明 403 和登出不等于封号，不清理日志、Cookie 或安装标识。'
    elif dcounts.get('ip_restricted'):
        ref_chk = historical_check(
            'claude_service_refusal',
            'Claude 历史日志窗口：服务拒绝分类',
            'WARN',
            observed_str,
            '受检历史窗口出现明确 IP 访问限制提示，可能涉及组织 IP 策略；不能据此确定地区封锁或当前限制状态。',
            severity='low',
        )
    elif any(dcounts.get(k) for k in ('edge_challenge', 'network_timeout', 'network_error', 'http_forbidden_unknown', 'http_error')):
        ref_chk = historical_check(
            'claude_service_refusal',
            'Claude 历史日志窗口：服务拒绝分类',
            'WARN',
            observed_str,
            '受检历史窗口存在网络错误、人机挑战或原因未明的 HTTP 错误；不能判断当前请求仍失败，也不能据此判定地区拒绝或封禁。',
            severity='low',
        )
    else:
        ref_chk = historical_check(
            'claude_service_refusal',
            'Claude 历史日志窗口：服务拒绝分类',
            'INFO',
            observed_str,
            '受检字节未检出固定拒绝代码；历史零计数不能确认当前服务、账号或连接安全。',
            severity='low',
        )
    ref_chk['detail'] += ' 仅覆盖尾部最多 512KiB 的历史窗口；同一行可能命中不同分类，不能相加当作故障次数。'
    if not verified:
        ref_chk['detail'] += ' 部分格式未知或扫描受限，相关范围未获验证。'
    return proxy_chk, ref_chk


def mac_audit_claude_browser_residue(run_cmd_fn, home=None, app_paths=None):
    home = _home(home)
    checks, inventory = [], []
    cdir = home / "Library/Application Support/Claude"
    def inv(name, path, purpose, observed, status="WARN", module="Claude Desktop", *, safari_metadata=None):
        # Paths are fixed templates only, never user profile names or discovered filenames.
        item = dict(module=module, name=name, path=path, purpose=purpose, observed=observed, status=status)
        if safari_metadata is not None:
            item["itp_domain_count"] = len(safari_metadata["itp_domains"])
            item["incomplete"] = any(safari_metadata[k] for k in ("denied", "errors", "limited"))
            if safari_metadata.get("incomplete_reasons"):
                item["incomplete_reasons"] = list(safari_metadata["incomplete_reasons"])
        inventory.append(item)
    versions, version_error = [], False
    for app in (app_paths if app_paths is not None else (Path("/Applications/Claude.app"), home / "Applications/Claude.app")):
        try:
            with open(Path(app) / "Contents/Info.plist", "rb") as handle:
                version = str(plistlib.load(handle).get("CFBundleShortVersionString", ""))
            if re.fullmatch(r"[0-9]+(?:\.[0-9]+){1,4}", version):
                versions.append(version)
        except FileNotFoundError:
            pass
        except (OSError, ValueError, plistlib.InvalidFileException):
            version_error = True
    _, processes, _ = run_cmd_fn(["/bin/ps", "-axo", "pid,arch,comm"], timeout=4)
    # sysctl confirms physical ARM even when this Python itself runs under Rosetta.
    _, arm, _ = run_cmd_fn(["/usr/sbin/sysctl", "-n", "hw.optional.arm64"], timeout=3)
    translated = (arm.strip() == "1" or platform.machine() == "arm64") and any(
        re.search(r"\bx86_64\b", line) and re.search(r"(?:/|\s)Claude(?: Helper[^/]*)?(?:$|\.app/)", line)
        for line in processes.splitlines())
    checks.append(check("claude_version", "Claude 版本与 Rosetta", "WARN" if translated else "INFO",
                        f"版本={','.join(versions) or '未发现/未知'}; Rosetta={'检测到' if translated else '未检测到'}" + ("; 部分不可读" if version_error else ""),
                        "仅只读 Info.plist 与进程架构；running_under_translation 可能作为环境字段记录。"))
    registry = inspect_device_registry(cdir / "ant-device-registry.json")
    observed = (f"条目={registry['entries']}; 已绑定={registry['bound']}; 待确认={registry['pending']}" if registry["readable"] else "不可读；未知") if registry["exists"] else "未发现"
    status = "WARN" if registry["exists"] else "PASS"
    inv("ant-device-registry.json 硬件设备绑定缓存", "~/Library/Application Support/Claude/ant-device-registry.json", "仅统计账号条目及 pk1/pku1 状态，不输出 UUID/哈希", observed, status)
    checks.append(check("claude_device_registry", "硬件设备绑定状态", status, observed))
    for name, purpose in (("ant-did", "安装标识存在性"), ("ant-device-key-generation.json", "密钥轮换代数状态记录"),
                          ("ant-device-key-read.json", "硬件密钥读取异常记录"), ("bridge-state.json", "桥接配对状态")):
        try:
            exists = _state(cdir / name) is not None
            observed, status = ("存在；不读取标识原文", "WARN" if name == "ant-device-key-read.json" else "INFO") if exists else ("未发现", "PASS")
        except OSError:
            observed, status = "受权限限制；未知", "INFO"
        inv(name, "~/Library/Application Support/Claude/" + name, purpose, observed, status)
        checks.append(check("claude_" + name.replace(".", "_"), purpose, status, observed,
                            "正常安装/配对元数据的存在不表示网络泄漏或账号异常。" if status == "INFO" else ""))
    telemetry = inspect_telemetry(str(cdir))
    for prefix, name, file in (("sentry", "Sentry 文化状态与离线队列", "sentry"), ("fcache", "GrowthBook CLF 组织绑定缓存", "fcache")):
        status, notes = telemetry[prefix + "_status"], telemetry[prefix + "_notes"]
        observed = "；".join(notes) or "未发现"
        checks.append(check("claude_" + prefix, name, status, observed, severity="critical" if prefix == "sentry" and telemetry["sentry_critical"] else None))
        inv(name, "~/Library/Application Support/Claude/" + file, "仅统计存在性与状态类型", observed, status)
    counts = {key: 0 for key in ("region", "banned", "evicted", "telemetry", "device", "stripe", "network")}
    log_count, log_unknown = 0, False
    logdir = home / "Library/Logs/Claude"
    try:
        if _state(logdir):
            for path in logdir.glob("*.log"):
                if path.is_file() and not path.is_symlink():
                    log_count += 1
                    try:
                        values = count_log_tail(path)
                        for key in counts:
                            counts[key] += values[key]
                    except OSError:
                        log_unknown = True
    except OSError:
        log_unknown = True
    status = "FAIL" if any(counts[key] for key in ("region", "banned", "evicted")) else ("WARN" if any(counts.values()) or log_unknown else "INFO")
    observed = f"日志={log_count}; " + "; ".join(f"{key}={value}" for key, value in counts.items()) + ("; 部分不可读" if log_unknown else "")
    log_check = check("claude_logs", "Claude v6 历史日志窗口分类计数", status, observed,
                      "每文件最多尾部 4MB 的历史记录；逐行互斥分类，不展示日志正文。历史遥测、设备或网络记录不表示当前仍在失败；部分不可读时该范围未获验证，零计数也不证明当前安全。")
    log_check["evidence_scope"] = "historical"
    log_check["fix_advice"] = "仅在客户端复现当前错误，再对照本次公开探测和连接观察核查；不清理日志、安装标识或 Cookie。"
    checks.append(log_check)
    inv("运行日志", "~/Library/Logs/Claude/*.log", "历史日志窗口分类计数；不代表当前连接状态", observed, status)
    proxy_chk, refusal_chk = inspect_claude_main_log_checks(logdir / "main.log")
    checks.append(proxy_chk)
    checks.append(refusal_chk)
    oauth_ban = inspect_oauth_authorize_ban_log(logdir / "main.log")
    checks.append(oauth_ban["check"])
    ls_locale = inspect_local_storage_locale(str(cdir))
    ls_sev = "critical" if ls_locale["critical"] else ("high" if ls_locale["historical_restricted"] else "low")
    ls_chk = check("claude_local_storage_locale", "Claude Local Storage 界面语言（防隐形简中）",
                   ls_locale["status"], ls_locale["observed"], ls_locale["detail"], severity=ls_sev)
    ls_chk["fix_advice"] = ls_locale["fix_advice"]
    checks.append(ls_chk)
    cfg_locale = inspect_app_config_locale(str(cdir))
    cfg_chk = check("claude_config_locale", "Claude config.json 语言配置（x-app-locale 来源）",
                    cfg_locale["status"], cfg_locale["observed"], cfg_locale["detail"],
                    severity="critical" if cfg_locale["critical"] else "low")
    cfg_chk["fix_advice"] = cfg_locale["fix_advice"]
    checks.append(cfg_chk)
    # Read-only cookie key allowlist only (never selects value or encrypted_value, never reads Keychain).
    cookie_allowlist = (
        "anthropic-device-id", "__ssid", "routingHint", "signin-locale",
        "sessionKey", "sessionKeyV3", "lastActiveOrg",
        "intercom-device-id-lupk8zyo", "intercom-session-lupk8zyo",
    )
    cookie_names_found = []
    cookie_db_state = "missing"
    for cookie_rel in ("Cookies", "Network/Cookies"):
        cookie_path = cdir / cookie_rel
        try:
            st = _state(cookie_path)
            if st is None or not stat.S_ISREG(st.st_mode):
                continue
        except OSError:
            cookie_db_state = "denied"
            continue
        qstate, qrows = _safe_sqlite_query(
            cookie_path,
            "SELECT DISTINCT name FROM cookies WHERE host_key LIKE '%claude.ai' OR host_key LIKE '%anthropic.com'",
        )
        cookie_db_state = qstate
        if qstate in ("ok", "limited"):
            raw_names = {row[0] for row in qrows if row and isinstance(row[0], str)}
            cookie_names_found = [n for n in cookie_allowlist if n in raw_names]
        break
    bindings = inspect_device_binding_artifacts(str(cdir))
    hard_cookies = [n for n in ("anthropic-device-id", "__ssid", "routingHint", "signin-locale")
                    if n in cookie_names_found]
    binding_anchors = []
    if bindings["ecdsa_binding"]:
        binding_anchors.append("IndexedDB ECDSA(claude-device-binding)")
    if bindings["ant_did"]:
        binding_anchors.append("ant-did")
    if hard_cookies:
        binding_anchors.append(f"Cookies({','.join(hard_cookies)})")
    if bindings["crash_report_device"]:
        binding_anchors.append("Local Storage(crash-report-device)")
    if telemetry["fcache_status"] == "FAIL":
        binding_anchors.append("fcache(组织绑定)")
    elif bindings["fcache"]:
        binding_anchors.append("fcache")
    if registry["exists"]:
        binding_anchors.append("ant-device-registry.json")
    if bindings["key_generation"]:
        binding_anchors.append("ant-device-key-generation.json")
    try:
        unattended_st = _state(home / ".claude/state/unattended-serving-consent.json")
        if unattended_st is not None and stat.S_ISREG(unattended_st.st_mode):
            binding_anchors.append("unattended-serving-consent.json(硬件哈希)")
    except OSError:
        pass
    tainted_history = bool(oauth_ban["tainted"] or counts["banned"] > 0 or counts["region"] > 0)
    if tainted_history and binding_anchors:
        bind_chk = check(
            "claude_tainted_device_binding",
            "历史响应与当前硬设备绑定记录",
            "FAIL",
            f"存在历史拒绝响应特征，当前有 {len(binding_anchors)} 项硬设备绑定：{'、'.join(binding_anchors)}",
            "历史来源为本地日志，事件时间未核实。当前扫描另发现硬设备绑定相关记录"
            "（IndexedDB ECDSA 非导出私钥、ant-did、anthropic-device-id/__ssid 等）。历史响应特征不能证明当前账号状态，本地记录也不能证明服务端已关联不同账号。",
            severity="critical",
        )
        bind_chk["fix_advice"] = "分别核对历史记录时间和当前本地数据。此项不判断服务端处理方式。"
    elif binding_anchors:
        bind_chk = check(
            "claude_tainted_device_binding",
            "历史响应与当前硬设备绑定记录",
            "INFO",
            f"未命中受检历史特征，当前本地记录 {len(binding_anchors)} 项：{'、'.join(binding_anchors)}",
            "存在单账号正常的跨会话设备绑定文件（仅统计存在性与固定键名，不读取任何私钥/UUID/Cookie 值）。无法凭本地文件数量判断使用账号或服务端关联。",
            severity="low",
        )
    else:
        bind_chk = check(
            "claude_tainted_device_binding",
            "历史响应与当前硬设备绑定记录",
            "PASS",
            "未发现跨账号硬设备绑定残留" + ("（部分目录扫描受限）" if bindings["limited"] else ""),
            "IndexedDB ECDSA 密钥、ant-did、追踪 Cookie 与设备注册表均未发现残留。",
            severity="low",
        )
    checks.append(bind_chk)
    # Known third-party paths: existence only, no credential databases or broad TCC enumeration.
    for name in ("Cookies", "Network/Cookies", "Local Storage", "IndexedDB", "DIPS", "Cache", "config.json", "claude_desktop_config.json"):
        if name == "Local Storage":
            inv(name, "~/Library/Application Support/Claude/" + name,
                "只读检测 claude.ai 语言键（防 zh-Hans/zh-CN 隐形切简中）；不读取令牌/聊天内容",
                ls_locale["observed"], ls_locale["status"])
            continue
        if name == "config.json":
            inv(name, "~/Library/Application Support/Claude/" + name,
                "只读检测顶层 locale 字段（x-app-locale 请求头来源）；不读取账号或凭据",
                cfg_locale["observed"], cfg_locale["status"])
            continue
        if name == "IndexedDB":
            if bindings["ecdsa_binding"]:
                idb_obs, idb_st = "检测到 ECDSA 设备绑定存储（claude-device-binding；不读取私钥）", ("FAIL" if tainted_history else "INFO")
            elif bindings["indexeddb_present"]:
                idb_obs, idb_st = "存在；未命中 ECDSA 绑定标记" + ("（部分受限）" if bindings["limited"] else ""), "INFO"
            else:
                idb_obs, idb_st = "未发现", "PASS"
            inv(name, "~/Library/Application Support/Claude/" + name,
                "只读检测 IndexedDB ECDSA 设备绑定锚点存在性；不读取私钥材料", idb_obs, idb_st)
            continue
        if name in ("Cookies", "Network/Cookies"):
            try:
                present = _state(cdir / name) is not None
            except OSError:
                present = False
                cookie_obs, cookie_st = "不可读；未知", "INFO"
            else:
                if not present:
                    cookie_obs, cookie_st = "未发现", "PASS"
                elif cookie_names_found:
                    cookie_obs = f"存在；命中固定键名：{', '.join(cookie_names_found)}（不读值/不碰钥匙串）"
                    cookie_st = "FAIL" if (tainted_history and hard_cookies) else "INFO"
                elif cookie_db_state in ("ok", "limited"):
                    cookie_obs, cookie_st = "存在；未命中已知追踪键名（不读值）", "INFO"
                else:
                    cookie_obs, cookie_st = "存在；只检查元数据（不读值）", "INFO"
            inv(name, "~/Library/Application Support/Claude/" + name,
                "仅查询固定白名单 Cookie 键名存在性；不读取 Cookie 值或钥匙串", cookie_obs, cookie_st)
            continue
        try:
            present = _state(cdir / name) is not None
            observed, status = ("存在；只检查元数据", "INFO") if present else ("未发现", "PASS")
        except OSError:
            observed, status = "不可读；未知", "INFO"
        inv(name, "~/Library/Application Support/Claude/" + name, "本地状态存在性；不读取凭据/存储值", observed, status)
    wildcard_count, wildcard_unknown = 0, False
    for relative in ("Application Support", "Caches", "Preferences", "Logs", "HTTPStorages", "Saved Application State", "WebKit", "LaunchAgents"):
        directory = home / "Library" / relative
        try:
            if _state(directory):
                wildcard_count += sum(1 for entry in directory.iterdir() if re.search(r"claude|anthropic", entry.name, re.I))
        except OSError:
            wildcard_unknown = True
    checks.append(check("claude_system_paths", "Claude 系统路径与 CLI 状态", "INFO", f"可枚举目录中匹配 {wildcard_count} 项" + ("; 部分不可读" if wildcard_unknown else ""), "正常应用路径的存在不表示异常。不枚举 Containers、Group Containers 或废纸篓；不读取钥匙串、.credentials.json、.claude.json 内容。"))
    for name in (".claude", ".claude.json"):
        try:
            present = _state(home / name) is not None
            inv("Claude Code " + name, "~/" + name, "只检查路径存在性，不读取 Token 或账号", "存在" if present else "未发现", "INFO" if present else "PASS", "Claude Code")
        except OSError:
            inv("Claude Code " + name, "~/" + name, "只检查路径存在性", "未知（读取失败）", "UNVERIFIED", "Claude Code")
    safari = scan_safari(home)
    safari_chk = check("safari_residue", "Safari 全 Profile 与 ITP / 历史域名", safari["status"], safari["observed"], safari["detail"])
    if safari.get("incomplete"):
        safari_chk["incomplete"] = True
        safari_chk["incomplete_reasons"] = list(safari.get("incomplete_reasons") or [])
    checks.append(safari_chk)
    inv("Safari Default / Custom Profiles", "~/Library/Containers/com.apple.Safari/.../WebsiteData/{Default,Custom/*}",
        "ITP 记录防跟踪域名，无法据此判断登录状态", safari["observed"], safari["status"],
        "Safari & 浏览器", safari_metadata=safari)
    for name, relative in (
        ("Chrome", "Google/Chrome"), ("Canary", "Google/Chrome Canary"), ("Arc", "Arc"),
        ("Brave", "BraveSoftware/Brave-Browser"), ("Edge", "Microsoft Edge"),
        ("Vivaldi", "Vivaldi"), ("Chromium", "Chromium"),
    ):
        path = home / "Library/Application Support" / relative
        try:
            if _state(path):
                checks.append(scan_chromium(name, path))
        except OSError:
            checks.append(_browser_result("browser_" + name.lower(), name, set(), unknown=True))
    for name, relative in (("Firefox", "Library/Application Support/Firefox"), ("Zen", "Library/Application Support/zen"), ("Zen", ".zen")):
        try:
            path = home / relative
            if _state(path):
                checks.append(scan_firefox(name, path))
        except OSError:
            checks.append(_browser_result("browser_" + name.lower(), name, set(), unknown=True))
    orion = home / "Library/Application Support/Orion/Defaults/WebsiteData"
    try:
        if _state(orion):
            result = _scan_webkit([orion])
            checks.append(_browser_result("browser_orion", "Orion", set(result["domains"] + result["itp_domains"]), unknown=result["errors"] or result["denied"] or result["limited"]))
    except OSError:
        checks.append(_browser_result("browser_orion", "Orion", set(), unknown=True))
    return dict(title="Claude v6 与全浏览器只读审计", checks=checks, inventory=inventory)


KNOWN_MITM_CERT_KEYWORDS = (
    'regionguard', 'telemetry filter', 'restricted https ca',
    'charles', 'fiddler', 'mitmproxy', 'proxyman', 'burp',
    'whistle', 'reqable', 'http toolkit',
)


def parse_trust_settings(dump_text):
    """Parse `security dump-trust-settings` output into SSL-trusted cert records."""
    trusted_mitm, trusted_other, denied_or_non_ssl = [], [], 0
    if not dump_text:
        return dict(mitm_ssl_roots=trusted_mitm, other_ssl_roots=trusted_other, other_entries=denied_or_non_ssl)
    blocks = re.split(r'(?m)^Cert\s+\d+\s*:\s*', dump_text)
    for block in blocks[1:]:
        lines = block.splitlines()
        if not lines:
            continue
        name = lines[0].strip()[:96]
        body = "\n".join(lines[1:])
        m_num = re.search(r'Number of trust settings\s*:\s*(\d+)', body)
        num_settings = int(m_num.group(1)) if m_num else None
        ssl_root = False
        if num_settings == 0:
            # In macOS SecTrustSettings, an empty trust-settings array means always trust as root.
            ssl_root = True
        else:
            settings = re.split(r'(?m)^\s*Trust Setting\s+\d+\s*:', body)[1:]
            for item in settings:
                policy_m = re.search(r'Policy OID\s*:\s*(.+)', item)
                result_m = re.search(r'Result Type\s*:\s*(.+)', item)
                policy = policy_m.group(1).strip().upper() if policy_m else 'ALL'
                result = result_m.group(1).strip() if result_m else 'kSecTrustSettingsResultTrustRoot'
                is_ssl = (policy in ('ALL', 'SSL', 'TP_SSL')) or ('SSL' in policy)
                is_root = result in ('kSecTrustSettingsResultTrustRoot', 'kSecTrustSettingsResultTrustAsRoot')
                if is_ssl and is_root:
                    ssl_root = True
                    break
        if ssl_root:
            low = name.lower()
            if any(word in low for word in KNOWN_MITM_CERT_KEYWORDS):
                if name not in trusted_mitm:
                    trusted_mitm.append(name)
            else:
                if name not in trusted_other:
                    trusted_other.append(name)
        else:
            denied_or_non_ssl += 1
    return dict(mitm_ssl_roots=trusted_mitm, other_ssl_roots=trusted_other, other_entries=denied_or_non_ssl)


def inspect_custom_root_trust(run_cmd_fn):
    """Audit both user and admin macOS trust settings for SSL MITM / retired RegionGuard roots."""
    mitm_roots, other_roots = [], []
    readable_any = False
    for args in (['/usr/bin/security', 'dump-trust-settings'], ['/usr/bin/security', 'dump-trust-settings', '-d']):
        rc, out, err = run_cmd_fn(args, timeout=4)
        combined_err = (out + '\n' + err).lower()
        if rc == 0:
            readable_any = True
            parsed = parse_trust_settings(out)
            for name in parsed['mitm_ssl_roots']:
                if name not in mitm_roots:
                    mitm_roots.append(name)
            for name in parsed['other_ssl_roots']:
                if name not in other_roots:
                    other_roots.append(name)
        elif 'no trust settings were found' in combined_err or 'could not be found' in combined_err:
            readable_any = True
    if mitm_roots:
        c = check(
            'custom_root_trust',
            '自定义 SSL 根证书信任状态',
            'FAIL',
            f"发现 {len(mitm_roots)} 张受信任的调试/历史遗留 SSL 根证书：{'、'.join(mitm_roots[:4])}",
            '上述证书被系统信任为 SSL 根证书（即便当前未运行解密代理，残留的受信任根证书与私钥仍是严重安全风险，也会导致客户端信任链异常）。不自动修改钥匙串。',
            severity='critical',
        )
        c['fix_advice'] = '先用 security remove-trusted-cert 撤销信任，再用 security delete-certificate 删除证书，并在「钥匙串访问 -> 登录 -> 密钥」删除对应私钥。'
        c['fix_cmd'] = 'for n in "RegionGuard Telemetry Filter" "RegionGuard Restricted HTTPS CA"; do security find-certificate -c "$n" -p > /tmp/rg.pem 2>/dev/null && security remove-trusted-cert /tmp/rg.pem; done; rm -f /tmp/rg.pem'
        return c
    if other_roots:
        return check(
            'custom_root_trust',
            '自定义 SSL 根证书信任状态',
            'WARN',
            f"发现 {len(other_roots)} 张其他自定义 SSL 根证书（可能为企业或本地开发证书）",
            '未命中已知抓包代理或 RegionGuard 历史证书，但存在其他受信任的自定义 SSL 根；请自行确认是否为可信企业/开发证书。',
            severity='low',
        )
    if readable_any:
        return check(
            'custom_root_trust',
            '自定义 SSL 根证书信任状态',
            'PASS',
            '未发现受信任的调试代理或历史遗留 SSL 根证书',
            '用户级与系统管理员级信任库均未发现已知抓包代理或 RegionGuard 历史 SSL 根证书。',
            severity='low',
        )
    return check(
        'custom_root_trust',
        '自定义 SSL 根证书信任状态',
        'INFO',
        '信任设置不可读取',
        '无法读取 security dump-trust-settings 输出，请手动在钥匙串访问中核对。',
        severity='low',
    )


_COWORK_VM_LOG_RE = re.compile(r"\[VM:start\]|lam_vm_startup_failed|vpn_routing_conflict", re.I)


def inspect_macos_nc_vpn_and_cowork(run_cmd_fn, home=None):
    """Read-only check of macOS scutil --nc list VPN exposure and Cowork VM conflict logs."""
    home = _home(home)
    rc, out, _ = run_cmd_fn(["/usr/sbin/scutil", "--nc", "list"], timeout=4)
    connected = 0
    if rc == 0 and isinstance(out, str):
        for line in out.splitlines():
            if re.match(r"^\s*\*\s*\(Connected\)", line):
                connected += 1
    vm_events = 0
    for log_name in ("main.log", "cowork_vm_node.log"):
        path = home / "Library/Logs/Claude" / log_name
        try:
            if path.is_symlink() or not path.is_file():
                continue
            size = path.stat().st_size
            with open(path, "rb") as handle:
                if size > MAX_LOG_BYTES:
                    handle.seek(-MAX_LOG_BYTES, os.SEEK_END)
                raw = handle.read(MAX_LOG_BYTES)
            vm_events += len(_COWORK_VM_LOG_RE.findall(raw.decode("utf-8", errors="replace")))
        except OSError:
            continue
    if rc != 0:
        return check(
            "mac_nc_vpn_cowork",
            "系统 VPN 列表暴露面与 Cowork VM 冲突检测",
            "INFO",
            "scutil --nc list 不可读；未知",
            "未能读取 macOS NetworkExtension VPN 列表状态（不输出任何 VPN 名称或 UUID）。",
            severity="low",
        )
    if connected > 0 and vm_events > 0:
        chk = check(
            "mac_nc_vpn_cowork",
            "系统 VPN 列表暴露面与 Cowork VM 冲突检测",
            "WARN",
            f"检测到 {connected} 个 Connected 系统级 VPN，且日志含 {vm_events} 条 Cowork VM 启动/路由冲突记录",
            "Claude 桌面端 Cowork 启动时会调用 scutil --nc list 检测已连接的系统级 VPN（不输出 VPN 名称/UUID）。"
            "同时开启 TUN VPN 与本地 Cowork VM 容易引发路由冲突与异常上报；请保持 TUN 开启以防真实 IP 泄漏，并避免启动本地 Cowork VM。",
            severity="high",
        )
        chk["fix_advice"] = "保持代理 TUN 开启（切勿为规避检测而关闭 TUN），并避免在当前代理环境下启动本地 Cowork VM。"
        return chk
    if connected > 0:
        return check(
            "mac_nc_vpn_cowork",
            "系统 VPN 列表暴露面与 Cowork VM 冲突检测",
            "INFO",
            f"检测到 {connected} 个 Connected 系统级 VPN（未发现 Cowork VM 冲突日志）",
            "Claude 桌面端仅在启动 Cowork VM 时枚举 scutil --nc list（不输出 VPN 名称/UUID）。"
            "TUN 模式下出现已连接系统 VPN 属正常现象，请继续保持 TUN 开启以防直连泄漏，尽量不开启本地 Cowork VM。",
            severity="low",
        )
    return check(
        "mac_nc_vpn_cowork",
        "系统 VPN 列表暴露面与 Cowork VM 冲突检测",
        "PASS",
        "未检测到 Connected 系统级 NetworkExtension VPN",
        "scutil --nc list 未发现已连接的系统级 VPN 服务（若使用独立 TUN 守护进程仍以 TUN 路由检查为准）。",
        severity="low",
    )


def inspect_macos_claude_managed_policy(home=None, managed_dirs=None):
    """Read-only verification of Claude managed policy plist (disableAutoUpdates & 1p telemetry strip)."""
    home = _home(home)
    dirs = (
        (Path("/Library/Managed Preferences") / home.name, Path("/Library/Managed Preferences"))
        if managed_dirs is None
        else tuple(Path(d) for d in managed_dirs)
    )
    is_3p = False
    try:
        if _state(home / "Library/Application Support/Claude-3p") is not None:
            is_3p = True
    except OSError:
        pass
    if not is_3p:
        try:
            cfg_3p = read_json(home / "Library/Application Support/Claude/claude_desktop_config.json")
            if isinstance(cfg_3p, dict) and str(cfg_3p.get("deploymentMode", "")).lower() == "3p":
                is_3p = True
        except (OSError, ValueError):
            pass

    plist_data = None
    found_any = False
    unreadable = False
    for directory in dirs:
        candidate = directory / "com.anthropic.claudefordesktop.plist"
        try:
            st = _state(candidate)
            if st is None or candidate.is_symlink() or not stat.S_ISREG(st.st_mode):
                continue
            found_any = True
            with open(candidate, "rb") as handle:
                loaded = plistlib.load(handle)
            if isinstance(loaded, dict):
                plist_data = loaded
                break
        except (OSError, ValueError, plistlib.InvalidFileException):
            unreadable = True

    if not found_any and not unreadable:
        chk = check(
            "mac_claude_managed_policy",
            "Claude 托管策略（自动更新与 1p 遥测开关核验）",
            "INFO",
            "未配置系统托管策略 plist（自动更新默认开启）",
            "未检测到 /Library/Managed Preferences 下的 com.anthropic.claudefordesktop.plist。"
            "消费级 1p 客户端默认允许静默自动更新，新版本可能引入未审计的风控或网络策略变化。",
            severity="low",
        )
        chk["fix_advice"] = "如需锁定已审计版本，可在托管策略中仅设置 disableAutoUpdates=true（注意：1p 模式下所有 disable*Telemetry 键均会被客户端剥离，不生效）。"
        return chk
    if plist_data is None:
        return check(
            "mac_claude_managed_policy",
            "Claude 托管策略（自动更新与 1p 遥测开关核验）",
            "INFO",
            "托管策略 plist 存在但不可读；未知",
            "受权限或格式限制未能解析 com.anthropic.claudefordesktop.plist（仅核验白名单布尔键）。",
            severity="low",
        )

    def _classify_otlp_endpoint(value):
        if value is None:
            return "missing"
        if type(value) is not str:
            return "invalid"
        stripped = value.strip()
        if not stripped or any(ch.isspace() for ch in stripped):
            return "invalid"
        parsed = urllib.parse.urlsplit(stripped)
        if parsed.scheme.lower() in {"http", "https", "grpc", "grpcs"} and parsed.netloc:
            return "valid"
        return "invalid"

    tele_keys_all = ("disableEssentialTelemetry", "disableNonessentialTelemetry", "disableNonessentialServices")
    tele_keys = [k for k in tele_keys_all if plist_data.get(k) is True]
    invalid_bool_keys = [
        k for k in (*tele_keys_all, "disableAutoUpdates")
        if k in plist_data and type(plist_data[k]) is not bool
    ]
    raw_otlp = plist_data.get("otlp")
    otlp_dict_invalid = "otlp" in plist_data and raw_otlp is not None and not isinstance(raw_otlp, dict)
    otlp_cfg = raw_otlp if isinstance(raw_otlp, dict) else {}
    ep_states = []
    if "otlpEndpoint" in plist_data and plist_data["otlpEndpoint"] is not None:
        ep_states.append(_classify_otlp_endpoint(plist_data["otlpEndpoint"]))
    if "endpoint" in otlp_cfg and otlp_cfg["endpoint"] is not None:
        ep_states.append(_classify_otlp_endpoint(otlp_cfg["endpoint"]))
    has_otlp = "valid" in ep_states
    auth_values = [
        src[k] for src, k in ((plist_data, "otlpAuthMode"), (otlp_cfg, "authMode"))
        if k in src and src[k] is not None
    ]
    otlp_auth_invalid = any(type(v) is not str or not v.strip() for v in auth_values)
    otlp_inference_cred = any(type(v) is str and v.strip() == "inference-credential" for v in auth_values)
    has_invalid_otlp = bool(otlp_dict_invalid or ("invalid" in ep_states) or otlp_auth_invalid)
    auto_off = plist_data.get("disableAutoUpdates") is True
    auto_label = "invalid" if "disableAutoUpdates" in invalid_bool_keys else ("true" if auto_off else "false")
    mode_tag = "3p" if is_3p else "1p"

    observed_parts = []
    detail_parts = []
    advice_parts = []
    cautions = []
    if has_otlp:
        otlp_note = "；authMode=inference-credential" if otlp_inference_cred else ""
        observed_parts.append(f"托管策略已配置 OTLP 导出（仅本地静态配置{otlp_note}）")
        detail_parts.append(
            "检测到本地托管策略配置了有效格式的 OTLP 端点（不读取/展示地址或凭据；仅说明本地配置状态，不推断实际网络连接或传输）。"
            "Claude v19 在启用 OTLP 配置时可在资源属性中包含 enduser.id 与 process.owner 字段。"
        )
        advice_parts.append("若为个人设备，请核对 /Library/Managed Preferences 下的 com.anthropic.claudefordesktop.plist 是否包含不需要的 OTLP 配置。")
        cautions.append("本地托管策略配置了 OTLP 导出端点（仅反映本地静态配置）")
    if has_invalid_otlp:
        observed_parts.append("OTLP 配置字段无效（空白、类型或端点格式错误，未视为有效 OTLP 导出）")
        detail_parts.append("托管策略中的 OTLP 字段为空白、类型不符或非有效端点格式，未按已配置 OTLP 导出判定（不展示原始值）。")
        advice_parts.append("请清理或修正 com.anthropic.claudefordesktop.plist 中无效的 OTLP 字段。")
        cautions.append("本地托管策略包含空白、类型或格式无效的 OTLP 配置字段")
    if not is_3p and tele_keys:
        observed_parts.append(f"1p 模式配置了无效遥测禁用键({', '.join(tele_keys)})")
        detail_parts.append(
            "消费级 1p（claude.ai）构建的托管策略 schema 会自动剥离 disableEssentialTelemetry / disableNonessentialTelemetry / disableNonessentialServices，"
            "使其静默失效（仅企业 3p 模式生效）。请勿误以为遥测已关闭；1p 下仅 disableAutoUpdates 有效。"
        )
        advice_parts.append("切勿依赖托管策略关闭 1p 遥测，仍需保持出口 IP、语言与设备绑定纯净；保留 disableAutoUpdates=true 可锁定版本。")
        cautions.append("消费级 1p 模式下托管策略中的遥测禁用键会被自动剥离（不生效）")
    if invalid_bool_keys:
        observed_parts.append(f"存在类型无效的布尔策略键({', '.join(invalid_bool_keys)})")
        detail_parts.append("部分布尔托管策略键不是布尔类型，客户端不会按预期布尔开关解析。")
        advice_parts.append("请将托管策略中的布尔开关修正为标准布尔类型（true/false）。")
        cautions.append("本地托管策略存在非布尔类型的无效开关配置")
    if observed_parts:
        observed_parts.append(f"模式={mode_tag}，disableAutoUpdates={auto_label}")
        chk = check(
            "mac_claude_managed_policy",
            "Claude 托管策略（自动更新与 1p 遥测开关核验）",
            "WARN",
            "；".join(observed_parts),
            " ".join(detail_parts),
            severity="low",
        )
        chk["fix_advice"] = " ".join(advice_parts)
        chk["policy_cautions"] = cautions
        return chk
    if auto_off:
        return check(
            "mac_claude_managed_policy",
            "Claude 托管策略（自动更新与 1p 遥测开关核验）",
            "PASS",
            f"已锁定自动更新（disableAutoUpdates=true，模式={mode_tag}）",
            "托管策略已禁用 Claude 桌面端静默自动更新，降低静默版本升级带来的未审计风控变化风险。",
            severity="low",
        )
    return check(
        "mac_claude_managed_policy",
        "Claude 托管策略（自动更新与 1p 遥测开关核验）",
        "INFO",
        f"托管策略存在但未锁定自动更新（disableAutoUpdates=false，模式={mode_tag}）",
        "当前托管策略未禁用自动更新；如需锁定客户端版本可启用 disableAutoUpdates=true。",
        severity="low",
    )


def inspect_home_path_locale(home=None):
    """Redacted check for CJK/non-ASCII home directory name exposed via window.desktopHomePath."""
    name = _home(home).name
    has_cjk = bool(re.search(r"[\u4e00-\u9fff]", name))
    non_ascii = any(ord(ch) > 127 for ch in name)
    if has_cjk:
        chk = check(
            "mac_home_path_locale",
            "用户主目录路径特征（window.desktopHomePath 脱敏检查）",
            "WARN",
            "主目录名包含中文字符（已脱敏）",
            "Claude 桌面端 preload 会将 os.homedir() 注入渲染进程 window.desktopHomePath。含中文用户目录名存在区域语言特征暴露面（不输出目录名原文）。",
            severity="high",
        )
        chk["fix_advice"] = "建议新建纯英文 ASCII 用户名 macOS 账户运行 Claude，以消除路径层中文特征。"
        return chk
    if non_ascii:
        return check(
            "mac_home_path_locale",
            "用户主目录路径特征（window.desktopHomePath 脱敏检查）",
            "WARN",
            "主目录名包含非 ASCII 字符（已脱敏）",
            "Claude 桌面端 preload 会注入 window.desktopHomePath（不输出目录名原文）；建议使用纯英文 ASCII 用户名。",
            severity="low",
        )
    return check(
        "mac_home_path_locale",
        "用户主目录路径特征（window.desktopHomePath 脱敏检查）",
        "PASS",
        "主目录名为纯 ASCII 字符（无中文路径特征）",
        "window.desktopHomePath 路径目录名不含中文或非 ASCII 字符（不输出用户名原文）。",
        severity="low",
    )


def _extra_system_checks(run_cmd_fn, home):
    """Retain legacy environment observations, projecting only state categories."""
    checks = []
    rc, languages, _ = run_cmd_fn(['/usr/bin/defaults', 'read', '-g', 'NSLinguisticDataAssetsRequested'], timeout=3)
    has_cn = bool(re.search(r'zh[-_]?(?:Hans|CN)', languages, re.I))
    checks.append(check('linguistic_assets', '语言资源偏好', 'INFO',
                        '未知' if rc else ('存在简中语言资源偏好' if has_cn else '未发现简中特征'), '仅为本地资源偏好，不等同于网络泄漏。'))
    rc, dns, _ = run_cmd_fn(['/usr/sbin/scutil', '--dns'], timeout=4)
    domestic, private, total = 0, 0, 0
    for line in dns.splitlines():
        match = re.search(r'nameserver\[\d+\]\s*:\s*([0-9a-fA-F:.]+)', line)
        if match:
            try:
                address = ipaddress.ip_address(match.group(1))
                private += address.is_private
                domestic += cn_dns(str(address))
                total += 1
            except ValueError:
                pass
    checks.append(check('mac_dns_state', '系统解析器上游（脱敏）', 'INFO' if rc or not total else ('WARN' if domestic else 'PASS'),
                        f'解析器地址={total}; 国内公共DNS={domestic}; 私网DNS={private}', '私网解析器与物理网卡并存需结合 TUN 路由复核；不展示解析器地址。'))
    checks.append(inspect_custom_root_trust(run_cmd_fn))
    ntp_count, domestic_ntp, ntp_unknown = 0, 0, False
    try:
        with open('/etc/ntp.conf', encoding='utf-8', errors='replace') as handle:
            for line in handle:
                fields = line.split('#', 1)[0].split()
                if len(fields) >= 2 and fields[0] in {'server', 'pool'}:
                    ntp_count += 1
                    domestic_ntp += any(word in fields[1].lower() for word in ('aliyun', 'tencent', 'ntsc.ac.cn', 'cn.pool.ntp.org'))
    except FileNotFoundError:
        pass
    except OSError:
        ntp_unknown = True
    checks.append(check('ntp_config', '系统 NTP 上游配置', 'WARN' if domestic_ntp else 'INFO',
                        f'配置项={ntp_count}; 国内上游特征={domestic_ntp}' + ('; 不可读取' if ntp_unknown else ''), '不更改时间服务或时钟。'))
    launch_bad, launch_proxies, launch_unknown = 0, 0, False
    for key in ('TZ', 'LANG', 'LC_ALL', 'HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY'):
        rc, text, _ = run_cmd_fn(['/bin/launchctl', 'getenv', key], timeout=2)
        if rc:
            launch_unknown = True
        elif text.strip():
            if key.endswith('PROXY'):
                launch_proxies += 1  # never use/output the address value
            else:
                launch_bad += 'zh' in text.lower() or text.strip() in RESTRICTED_TZS
    checks.append(check('launchd_environment', 'GUI 启动环境与终端分叉', 'WARN' if launch_bad or launch_proxies else 'INFO',
                        f'受限语言/时区标记={launch_bad}; 代理变量={launch_proxies}' + ('; 部分未知' if launch_unknown else ''),
                        '仅统计状态；不回显环境变量原文，也不设置 launchd 环境。'))
    installed = 0
    for app in ('AnyDesk.app', 'TeamViewer.app', 'ToDesk.app', 'SunloginClient.app'):
        try:
            installed += _state(Path('/Applications') / app) is not None
        except OSError:
            pass
    checks.append(check('remote_apps_awareness', '远程协助软件参考', 'INFO', f'已知远程协助应用路径={installed}',
                        '仅检查固定应用路径存在性，不枚举或修改应用内容。'))
    relay_markers = sum(bool(os.environ.get(key)) for key in ('ANTHROPIC_BASE_URL', 'CLAUDE_CODE_API_KEY_HELPER'))
    checks.append(check('cli_endpoint_override', 'Claude Code 自定义端点标记', 'WARN' if relay_markers else 'INFO',
                        f'覆盖标记={relay_markers}; 值不读取/展示', '不打开可能包含 API Key/OAuth Token 的 CLI 凭据文件；请自行审阅端点来源。'))
    checks.append(inspect_macos_nc_vpn_and_cowork(run_cmd_fn, home))
    checks.append(inspect_macos_claude_managed_policy(home))
    checks.append(inspect_home_path_locale(home))
    return checks
