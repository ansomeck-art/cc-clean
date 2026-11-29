"""Pure, value-redacted scan diagnostics; no commands, files or network I/O.

Callers supply already collected platform signals.  In particular, route/DNS
counts cannot prove that the OS blocks traffic after a tunnel disappears.
HTTP durations are existing whole-request measurements, not per-phase RTTs.
"""

import math
import re


MAX_HTTP_SAMPLES = 128
MAX_POWER_TEXT = 64 * 1024
_POWER_KEYS = frozenset(("powernap", "tcpkeepalive", "womp"))
_POWER_PROFILES = frozenset(("Battery Power", "AC Power", "UPS Power"))


def _check(cid, title, status, observed, detail, advice="", severity="low"):
    return {
        "id": cid,
        "title": title,
        "status": status,
        "severity": severity,
        "observed": observed,
        "detail": detail,
        "fix_advice": advice,
        "fix_cmd": "",
    }


def _count(value):
    return value if type(value) is int and 0 <= value <= 2147483647 else None


def mac_killswitch_check(*, tun_up, non_tun_default_count=None,
                         scoped_private_dns_count=None):
    """Build a macOS check from bool-or-unknown TUN state and integer counts.

    None, negative counts, bool counts and other malformed signals stay unknown.
    This read-only route/configuration check deliberately never returns PASS:
    a real tunnel-loss firewall test is outside its evidence and scope.
    """
    tun = tun_up if type(tun_up) is bool else None
    route_count = _count(non_tun_default_count)
    dns_count = _count(scoped_private_dns_count)
    route_label = "未知" if route_count is None else "%d 项" % route_count
    dns_label = "未知" if dns_count is None else "%d 项" % dns_count
    tun_label = {True: "已观测到 TUN 接管信号", False: "未观测到 TUN 接管信号",
                 None: "TUN 状态未知"}[tun]
    observed = "%s；物理备用默认路由 %s；Scoped 私网 DNS %s" % (
        tun_label, route_label, dns_label)
    limitation = ("隧道断开后的系统级阻断尚未验证；默认路由和 DNS 配置不能证明 "
                  "Kill-Switch 生效，也不能证明 Claude 的每条连接已被接管。"
                  "进程保护与系统防火墙阻断是不同机制。")
    if tun is False:
        return _check(
            "killswitch_routes", "TUN 隧道与断流保护 (Kill-Switch) 风险", "FAIL",
            observed, "本次采样未确认 TUN 接管，应核对代理客户端状态。" + limitation,
            "在代理客户端中核对 TUN 与断网保护状态；本程序不会更改路由或防火墙。",
            "high")
    if tun is True and ((route_count or 0) > 0 or (dns_count or 0) > 0):
        return _check(
            "killswitch_routes", "TUN 隧道与断流保护 (Kill-Switch) 风险", "WARN",
            observed, "物理备用默认路由/私网 DNS 与 macOS TUN 并存属于常见配置，"
            "不能据此断言正在泄漏。" + limitation,
            "保持后台进程保护开启；如需系统级断隧道阻断，请核验代理客户端的断网保护能力。")
    detail = ("部分采样信号未知，不能把缺失值视为未发现风险。"
              if tun is None or route_count is None or dns_count is None else
              "本次未发现所检查的物理备用默认路由/私网 DNS。")
    return _check(
        "killswitch_routes", "TUN 隧道与断流保护 (Kill-Switch) 风险", "INFO",
        observed, detail + limitation,
        "仅报告只读采样；如需系统级断隧道阻断，请核验代理客户端的断网保护能力。")


def _duration_ms(value):
    if type(value) not in (int, float):
        return None
    try:
        number = float(value)
    except (OverflowError, ValueError):
        return None
    return number if math.isfinite(number) and 0 <= number <= 86400000 else None


def proxy_latency_check(domain_rows):
    """Classify existing complete-HTTP timings without adding network probes.

    ``reachable=True`` permits timing an HTTP response that lacks a valid trace;
    it is independent of exit-IP validation.  No endpoint, error or body leaves
    this function.  Missing/failed samples prevent a fast subset becoming PASS.
    """
    title = "完整 HTTP 探测耗时与超时风险"
    limitation = ("计时包含本地命令启动/调度、DNS、建连、TLS、服务器响应与传输，"
                  "并非 RTT。未采集分阶段计时，无法据此定位瓶颈、断言多重中转"
                  "或证明代理节点延迟。")
    if not isinstance(domain_rows, (list, tuple)) or not domain_rows or len(domain_rows) > MAX_HTTP_SAMPLES:
        return _check("proxy_latency", title, "INFO", "无完整可用的 HTTP 耗时样本",
                      limitation + "样本缺失或格式不可用。")
    durations = []
    for row in domain_rows:
        if not isinstance(row, dict):
            continue
        completed = row.get("reachable") is True or row.get("ok") is True
        duration = _duration_ms(row.get("latency_ms"))
        if completed and duration is not None:
            durations.append(duration)
    missing = len(domain_rows) - len(durations)
    if not durations:
        return _check("proxy_latency", title, "INFO", "有效耗时 0/%d 项" % len(domain_rows),
                      limitation + "请求未完成或耗时未知，不能判断链路速度。")
    # Divide before summing so even large but accepted values stay bounded.
    avg = sum(value / len(durations) for value in durations)
    peak = max(durations)
    observed = "完整 HTTP 平均 %.1f ms（峰值 %.1f ms）；有效耗时 %d/%d 项" % (
        avg, peak, len(durations), len(domain_rows))
    if missing:
        limitation += "另有 %d 项未完成或耗时未知，均值仅代表有效样本。" % missing
    if avg > 2500:
        return _check(
            "proxy_latency", title, "WARN", observed,
            "完整 HTTP 探测平均耗时超过 2500ms，可能影响资源加载。" + limitation,
            "可在保持配置不变时重测，并分别核对系统负载、DNS 与服务响应；确认瓶颈后再选择处理方式。",
            "high")
    if avg > 1200:
        return _check(
            "proxy_latency", title, "WARN", observed,
            "完整 HTTP 探测平均耗时超过 1200ms，资源加载可能较慢。" + limitation,
            "可在保持配置不变时重测；单次总耗时不能直接归因到代理节点。")
    if missing:
        return _check("proxy_latency", title, "INFO", observed, limitation)
    return _check("proxy_latency", title, "PASS", observed,
                  "本次已完成样本的平均 HTTP 总耗时未超过 1200ms。" + limitation)


def power_wake_check(output, readable=True):
    """Parse pmset custom output into fixed counts without returning raw text.

    A recognized enabled flag retains WARN even beside missing/bad fields.
    PASS requires all three checked keys explicitly zero in every observed
    profile.  Missing/unsupported keys and unreadable output remain INFO.
    """
    title = "Power Nap / 网络唤醒"
    limitation = ("仅检查已读取电源配置中的 powernap、tcpkeepalive、womp。"
                  "开启项是睡眠/网络唤醒环境线索，不能据此推断正在发送流量或地区泄漏。"
                  "唤醒后只读补测，不修改电源策略。")
    if readable is not True or not isinstance(output, str) or not output.strip() or len(output) > MAX_POWER_TEXT:
        return _check("power_wake", title, "INFO", "电源配置未知", limitation)
    profiles = {}
    current = None
    invalid = False
    enabled = 0
    for line in output.splitlines():
        text = line.strip()
        if not text:
            continue
        if text.endswith(":"):
            label = text[:-1]
            if label in _POWER_PROFILES:
                current = label
                profiles.setdefault(current, {})
            else:
                invalid = True
                current = None
            continue
        match = re.match(r"^(powernap|tcpkeepalive|womp)(?:\s|$)", text)
        if not match:
            continue
        key = match.group(1)
        value = re.fullmatch(r"(?:powernap|tcpkeepalive|womp)\s+([01])", text)
        if not value:
            invalid = True
            continue
        flag = int(value.group(1))
        enabled += flag
        if current is None:
            invalid = True
            continue
        fields = profiles[current]
        if key in fields:
            invalid = True
        fields[key] = flag
    complete = bool(profiles) and not invalid and all(
        set(fields) == _POWER_KEYS for fields in profiles.values())
    observed = "已识别电源配置 %d 组；已识别开启项 %d 项" % (len(profiles), enabled)
    if enabled:
        return _check("power_wake", title, "WARN", observed,
                      "已读取配置包含网络唤醒相关开启项。" + limitation,
                      "可在系统设置中核对电源策略；本程序只报告配置，不自动修改。")
    if not complete:
        return _check("power_wake", title, "INFO", observed + "；部分配置未知",
                      "缺少可识别电源配置/字段或字段格式不完整，不能把缺失值视为关闭。" + limitation)
    return _check("power_wake", title, "PASS", observed,
                  "各已读取配置中的三类检查项均明确为关闭。" + limitation)
