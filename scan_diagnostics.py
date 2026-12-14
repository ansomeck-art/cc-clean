"""Pure, value-redacted scan diagnostics; no commands, files or network I/O.

Callers supply already collected platform signals.  In particular, route/DNS
counts cannot prove that the OS blocks traffic after a tunnel disappears.
HTTP durations are existing whole-request measurements, not per-phase RTTs.
"""

import ipaddress
import math
import re


MAX_HTTP_SAMPLES = 128
MAX_POWER_TEXT = 64 * 1024
_POWER_KEYS = frozenset(("powernap", "tcpkeepalive", "womp"))
_POWER_PROFILES = frozenset(("Battery Power", "AC Power", "UPS Power"))
DOMAIN_CONSISTENCY_DOMAINS = (
    "claude.ai", "api.anthropic.com", "assets.claude.ai", "downloads.claude.ai",
    "a-api.anthropic.com", "console.anthropic.com", "platform.claude.com",
    "code.claude.com", "releases.claude.com", "sandbox.claudemcpcontent.com",
    "challenges.cloudflare.com",
)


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
    limitation = ("计时包含本地命令启动/调度、DNS、建连、TLS、服务器响应与传输，并非 RTT。")
    unprofiled = "未采集分阶段计时，无法据此定位瓶颈、断言多重中转或证明代理节点延迟。"
    if not isinstance(domain_rows, (list, tuple)) or not domain_rows or len(domain_rows) > MAX_HTTP_SAMPLES:
        return _check("proxy_latency", title, "INFO", "无完整可用的 HTTP 耗时样本",
                      limitation + unprofiled + "样本缺失或格式不可用。")
    durations, profiles = [], []
    for row in domain_rows:
        if not isinstance(row, dict):
            continue
        completed = row.get("reachable") is True or row.get("ok") is True
        duration = _duration_ms(row.get("latency_ms"))
        if completed and duration is not None:
            durations.append(duration)
            timing = row.get('timing')
            timing_keys = ('dns_ms', 'connect_ready_ms', 'tls_ready_ms', 'ttfb_ms', 'total_ms', 'local_overhead_ms')
            if (type(timing) is dict and all(_duration_ms(timing.get(key)) is not None for key in timing_keys)
                    and type(timing.get('http_code')) is int and 100 <= timing['http_code'] <= 599
                    and type(timing.get('redirects')) is int and 0 <= timing['redirects'] <= 50):
                profiles.append(timing)
    missing = len(domain_rows) - len(durations)
    if not durations:
        return _check("proxy_latency", title, "INFO", "有效耗时 0/%d 项" % len(domain_rows),
                      limitation + unprofiled + "请求未完成或耗时未知，不能判断链路速度。")
    if profiles:
        averages = {key: sum(item[key] / len(profiles) for item in profiles)
                    for key in ('dns_ms', 'connect_ready_ms', 'tls_ready_ms', 'ttfb_ms', 'total_ms', 'local_overhead_ms')}
        limitation += ('已采集 %d/%d 项已完成请求的 curl 计时：DNS %.1f ms、连接就绪 %.1f ms、'
                       'TLS 就绪 %.1f ms、首字节 %.1f ms、curl 总计 %.1f ms；本地启动/调度差额 %.1f ms。'
                       '前四项是请求开始后的累计时刻，不是各段 RTT；不能据此断言中转层数或节点延迟。') % (
                           len(profiles), len(durations), averages['dns_ms'], averages['connect_ready_ms'],
                           averages['tls_ready_ms'], averages['ttfb_ms'], averages['total_ms'], averages['local_overhead_ms'])
    else:
        limitation += unprofiled
    # Divide before summing so even large but accepted values stay bounded.
    avg = sum(value / len(durations) for value in durations)
    peak = max(durations)
    observed = "完整 HTTP 平均 %.1f ms（峰值 %.1f ms）；有效耗时 %d/%d 项" % (
        avg, peak, len(durations), len(domain_rows))
    # Subtract consecutive curl timestamps only for complete, single-hop
    # measurements. Redirects and missing phases make the intervals ambiguous.
    if avg > 1200 and len(profiles) == len(durations) and all(
            p["redirects"] == 0 and 0 < p["dns_ms"] <= p["connect_ready_ms"] <= p["tls_ready_ms"]
            <= p["ttfb_ms"] <= p["total_ms"] for p in profiles):
        stages = (
            ("DNS 解析", averages["dns_ms"]),
            ("连接建立", averages["connect_ready_ms"] - averages["dns_ms"]),
            ("连接建立至 TLS 就绪", averages["tls_ready_ms"] - averages["connect_ready_ms"]),
            ("TLS 就绪至首字节", averages["ttfb_ms"] - averages["tls_ready_ms"]),
            ("首字节至传输结束", averages["total_ms"] - averages["ttfb_ms"]),
            ("本地启动和调度", averages["local_overhead_ms"]),
        )
        label, duration = max(stages, key=lambda pair: pair[1])
        observed += f" · 平均耗时最长的阶段为{label}（{duration:.1f} ms）"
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


def _trace_country(value):
    if type(value) is str and re.fullmatch(r"[A-Z]{2}", value) and value not in {"XX", "ZZ"}:
        return value
    return None


def _trace_address(value):
    if type(value) is not str or len(value) > 45 or "%" in value:
        return None
    try:
        address = ipaddress.ip_address(value)
        if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
            address = address.ipv4_mapped
        if (address.is_global and not address.is_multicast and not address.is_unspecified
                and not address.is_loopback and not address.is_link_local and not address.is_reserved):
            return address
    except ValueError:
        pass
    return None


_EDNS_TARGETS = frozenset(('US', 'SG', 'JP', 'GB', 'TW', 'AU', 'CA', 'DE'))
_EDNS_RESTRICTED = frozenset(('CN', 'HK', 'MO'))
_EDNS_COUNTRY_NAMES = {
    'US': ('United States of America', 'United States', 'USA', 'US'),
    'SG': ('Singapore', 'SG'),
    'JP': ('Japan', 'JP'),
    'GB': ('United Kingdom', 'Great Britain', 'Britain', 'England', 'UK', 'GB'),
    'TW': ('Taiwan', 'TW'),
    'AU': ('Australia', 'AU'),
    'CA': ('Canada', 'CA'),
    'DE': ('Germany', 'DE'),
    'CN': ("People's Republic of China", 'China', 'PRC', 'CN'),
    'HK': ('Hong Kong', 'HK'),
    'MO': ('Macao', 'Macau', 'MO'),
}


def _edns_country(value, *, prefix=False):
    """Recognize fixed country labels, never ISP/city/substring guesses."""
    if type(value) is not str or not value or len(value) > 512:
        return None
    value = value.strip()
    for country, labels in _EDNS_COUNTRY_NAMES.items():
        for label in labels:
            tail = r'(?:$|\s*[-,;/|(\[])' if prefix else r'$'
            if re.match(re.escape(label) + tail, value, re.IGNORECASE):
                return country
    # Explicit structured country-code fields may report another country. This
    # cannot produce PASS because only the supported target codes are accepted.
    if not prefix:
        return _trace_country(value.upper())
    return None


def edns_check(ok, data, egress_ip='', target_code='US', *, http_trace=None):
    """Classify this public DNS test without echoing addresses or provider text.

    A resolver's country report concerns only the tested lookup, not all DNS or
    Claude traffic. Invalid/missing input remains unverified; a confirmed
    CN/HK/MO label wins over target-country text or equal exit addresses.
    """
    title = 'DNS 出口 / EDNS 防泄漏测试'
    limitation = ('仅代表本次公开测试中权威端报告的解析出口；'
                  '不能证明所有 DNS、Claude 连接或断隧道后的流量均无泄漏。')
    advice = '可在保持配置不变时重测；本程序不会修改 DNS、路由或代理。'
    dns = data.get('dns') if type(data) is dict else None
    geo = dns.get('geo') if type(dns) is dict else None
    address = _trace_address(dns.get('ip')) if type(dns) is dict else None
    valid_geo = (type(geo) is str and 0 < len(geo) <= 512 and bool(geo.strip())
                 and not any(ord(char) < 32 or ord(char) == 127 for char in geo))
    if ok is not True or address is None or not valid_geo:
        return _check('edns_leak', title, 'WARN', 'DNS 探测未获有效完整结果；出口未核验',
                      '请求未完成或响应字段缺失/格式无效，不据此判断 DNS 位于中国或发生泄漏。'
                      + limitation, advice)
    countries = set()
    geo_country = _edns_country(geo, prefix=True)
    if geo_country is not None:
        countries.add(geo_country)
    malformed_country = False
    for key in ('countryCode', 'country_code', 'country'):
        if key not in dns:
            continue
        value = dns[key]
        country = _edns_country(value)
        if key != 'country' and (type(value) is not str or not re.fullmatch(r'[A-Za-z]{2}', value)):
            country = None
        if country is None:
            malformed_country = True
        else:
            countries.add(country)
    if countries.intersection(_EDNS_RESTRICTED):
        return _check('edns_leak', title, 'FAIL', '本次 DNS 测试报告明确 CN/HK/MO 地区标记',
                      '有效解析出口响应含明确受检地区国家标记；相同地址或其他目标国家词不能覆盖此证据。'
                      + limitation, '核对代理客户端的 DNS 接管配置；本程序不自动修改。', 'critical')
    if type(target_code) is not str or target_code not in _EDNS_TARGETS:
        return _check('edns_leak', title, 'WARN', '目标地区未获确认；DNS 出口未完成核验',
                      limitation, advice)
    if malformed_country or len(countries) > 1:
        return _check('edns_leak', title, 'WARN', 'DNS 地区字段无效或存在冲突；待复核',
                      '不将部分目标国家词视为全部字段已核验。' + limitation, advice)
    if countries == {target_code}:
        return _check('edns_leak', title, 'PASS', '本次测试报告的 DNS 国家与目标地区一致',
                      '有效公网解析出口及明确国家标记已核验。' + limitation)
    if countries:
        trace = http_trace if type(http_trace) is dict else {}
        same_verified_http_exit = (
            address == _trace_address(egress_ip) == _trace_address(trace.get('ip'))
            and trace.get('ok') is True and trace.get('reachable') is True
            and trace.get('trace_available') is True and trace.get('trace_state') == 'verified'
            and _trace_country(trace.get('loc')) == target_code)
        if same_verified_http_exit:
            return _check('edns_leak', title, 'INFO',
                          'DNS 与已核验 HTTP 出口为同一地址；国家标签存在分歧',
                          '本次 DNS 服务的 GeoIP 标签与同址 HTTP trace 不同，'
                          '属于地区来源分歧，不能据此认定 DNS 使用了另一公网出口。'
                          'GeoIP 一致性检查仍保留该分歧；本项不作全部 DNS 安全结论。'
                          + limitation)
        return _check('edns_leak', title, 'WARN', '本次测试报告的 DNS 国家与目标地区不同',
                      '国家差异不等于已确认中国出口，也不要求 DNS 解析器与 HTTP 使用同一地址。'
                      + limitation, advice)
    if address == _trace_address(egress_ip):
        return _check('edns_leak', title, 'INFO', '本次解析出口地址与主出口相同；国家未确认',
                      '地址一致不能替代国家核验。' + limitation)
    return _check('edns_leak', title, 'WARN', 'DNS 响应有效，但国家尚未确认',
                  '仅凭运营商名称、mobile、telecom 或地址不同不能判定中国 DNS 泄漏。'
                  + limitation, advice)


_GEOIP_SOURCES = frozenset((
    'Cloudflare (claude.ai)', 'IPinfo', 'ip-api.com', 'ipapi.is', 'ipwho.is',
    'ip2location.io', 'api.ip.sb', 'db-ip.com', 'geojs.io', 'ifconfig.co', 'RIPE MaxMind',
))
_GEOIP_SOURCE_ALIASES = {
    'Cloudflare (公共边缘)': 'Cloudflare (claude.ai)',
}
_RESTRICTED_COUNTRIES = frozenset(('CN', 'HK', 'MO', 'RU', 'BY', 'KP', 'IR', 'CU', 'SY'))
_GEOIP_COUNTRY_CODES = frozenset(('''
AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ
BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW BY BZ
CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ
DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO FR
GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY
HK HM HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO JP
KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY
MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT MU MV MW MX MY MZ
NA NC NE NF NG NI NL NO NP NR NU NZ OM
PA PE PF PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS RU RW
SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ
TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ UA UG UM US UY UZ
VA VC VE VG VI VN VU WF WS YE YT ZA ZM ZW
''').split())


def geoip_consistency_check(rows, egress_ip, target_code, restricted_countries=_RESTRICTED_COUNTRIES):
    """Compare only validated provider observations about the very same address."""
    title = '11 大 GeoIP 数据库一致性'
    target, address = _trace_country(target_code), _trace_address(egress_ip)
    if target not in _GEOIP_COUNTRY_CODES:
        target = None
    rows = rows if type(rows) in (list, tuple) else []
    observations, all_valid, seen, unknown = {}, [], set(), 0
    bounded = len(rows) <= 32
    for row in rows[:32]:
        if type(row) is not dict:
            unknown += 1
            continue
        raw_source = row.get('source')
        source = _GEOIP_SOURCE_ALIASES.get(raw_source, raw_source) if type(raw_source) is str else None
        if source is None or source not in _GEOIP_SOURCES:
            unknown += 1
            continue
        duplicate = source in seen
        seen.add(source)
        country = _trace_country(row.get('country'))
        if country not in _GEOIP_COUNTRY_CODES:
            country = None
        valid = (row.get('status') == 'OK' and address is not None
                 and _trace_address(row.get('ip')) == address and country is not None)
        if valid:
            observations.setdefault(source, country)
            all_valid.append((raw_source, country))
        if not valid or duplicate:
            unknown += 1
    unknown += len(_GEOIP_SOURCES - seen)
    restricted = [(source, country) for source, country in all_valid if country in restricted_countries]
    mismatch = [(source, country) for source, country in all_valid if target and country != target]
    matching = sum(country == target for country in observations.values())
    observed = '%d/%d 同址样本匹配目标；未核验 %d 项' % (matching, len(observations), unknown)
    limitation = ('只比较已确认属于同一出口地址的样本；数据库标签不是实际所在地或服务方准入结论。'
                  '不能仅凭国家分歧推断租赁、跨国广播、支付拒绝或账号封禁。')
    if restricted:
        labels = '、'.join(sorted({source + '=' + country for source, country in restricted}))
        return _check('geoip_consistency', title, 'FAIL', observed + '；受检地区来源：' + labels,
                      '已核验同址的来源报告受检地区标签；其他未知样本或不同来源不能覆盖此证据。'
                      + limitation, '核对来源分歧及实际服务响应；本程序不修改数据库标签。', 'critical')
    if mismatch:
        labels = '、'.join(sorted({source + '=' + country for source, country in mismatch}))
        return _check('geoip_consistency', title, 'WARN', observed + '；冲突：' + labels,
                      '不同数据库对同一出口的国家记录不一致。' + limitation,
                      '保留各来源结果；如需更正数据库归属，应由地址提供方核验并提交更正。', 'high')
    if not bounded or unknown or target is None or not observations:
        return _check('geoip_consistency', title, 'WARN' if not observations or target is None else 'INFO',
                      observed, '存在失败、异出口、缺失、重复或格式未知的样本，完整范围未获核验。'
                      + limitation)
    return _check('geoip_consistency', title, 'PASS', observed,
                  '本次固定来源的有效同址样本均匹配目标国家。' + limitation)


HISTORICAL_LOG_IDS = frozenset(('service_response_diagnostics', 'claude_service_refusal', 'claude_logs',
                              'claude_startup_proxy', 'claude_oauth_ban_signature'))


def current_scan_summary(categories):
    """Keep explicit historical findings visible without scoring them as current faults."""
    counts = dict.fromkeys(('PASS', 'WARN', 'FAIL', 'INFO'), 0)
    historical_counts = dict(counts)
    deductions, historical_findings = [], []
    critical_fail = high_fail = high_warn = low_warn = 0
    for category in categories.values():
        for check in category.get('checks', []):
            status = check.get('status')
            severity = check.get('severity', 'high' if status == 'FAIL' else 'low')
            item = dict(id=check.get('id', ''), category=category.get('title', ''),
                        title=check.get('title', ''), status=status, severity=severity,
                        observed=check.get('observed', ''), points=0)
            if check.get('evidence_scope') == 'summary':
                continue  # display-only roll-up; sub-layer checks already carry the score
            historical = (check.get('id') in HISTORICAL_LOG_IDS
                          and check.get('evidence_scope') == 'historical')
            if historical:
                if status in historical_counts:
                    historical_counts[status] += 1
                historical_findings.append(item)
                continue
            if status in counts:
                counts[status] += 1
            if status == 'FAIL':
                item['points'] = 30 if severity == 'critical' else 15
                critical_fail += severity == 'critical'
                high_fail += severity != 'critical'
            elif status == 'WARN':
                item['points'] = 6 if severity == 'high' else 2
                high_warn += severity == 'high'
                low_warn += severity != 'high'
            if item['points']:
                deductions.append(item)
    deductions.sort(key=lambda item: item['points'], reverse=True)
    penalty = critical_fail * 30 + high_fail * 15 + high_warn * 6 + low_warn * 2
    score = max(0, min(100, 100 - penalty))
    grade = ('D' if critical_fail or score < 50 else 'C' if score < 70 or high_fail
             else 'B' if score < 85 or high_warn else 'A' if score < 95 else 'S')
    return dict(counts=counts, redline_count=critical_fail, overall_score=score,
                grade=grade, total_penalty=penalty, deductions=deductions,
                historical_counts=historical_counts, historical_findings=historical_findings)


def domain_consistency_check(domain_rows, target_code):
    """Classify the fixed public-domain probe batch without emitting raw values.

    Proven differences among valid traces (or against the target country) take
    precedence over partial observations.  A failed HTTP request is uncertainty,
    never proof of a different exit.  New explicit trace_state classifications
    are honored; successful legacy fixtures may omit the added metadata flags.
    """
    expected = frozenset(DOMAIN_CONSISTENCY_DOMAINS)
    target = _trace_country(target_code)
    seen = set()
    verified = set()
    no_trace = set()
    missing_paths = set()
    unknown_domains = set()
    country_mismatch = set()
    addresses, countries = set(), set()
    unknown_count = 0
    duplicate_count = 0
    foreign_count = 0
    if not isinstance(domain_rows, (list, tuple)):
        rows = ()
        unknown_count = 1
    else:
        rows = domain_rows[:MAX_HTTP_SAMPLES]
        unknown_count = max(0, len(domain_rows) - MAX_HTTP_SAMPLES)
    for row in rows:
        if not isinstance(row, dict):
            unknown_count += 1
            continue
        domain = row.get("domain")
        if type(domain) is not str or domain not in expected:
            foreign_count += 1
            continue
        if domain in seen:
            duplicate_count += 1
        seen.add(domain)
        state = row.get("trace_state")
        explicit_state = "trace_state" in row
        state_valid = not explicit_state or (type(state) is str and state in {"verified", "missing"})
        address = _trace_address(row.get("ip"))
        country = _trace_country(row.get("loc"))
        verified_flags = (row.get("ok") is True
                          and ("reachable" not in row or row["reachable"] is True)
                          and ("trace_available" not in row or row["trace_available"] is True))
        if state_valid and state != "missing" and verified_flags and address is not None and country is not None:
            verified.add(domain)
            addresses.add(address)
            countries.add(country)
            if target is not None and country != target:
                country_mismatch.add(domain)
            continue
        # Missing HTML/unsupported endpoints are distinct from partial or bad
        # traces.  Default "off" values exist in the legacy producer, so they
        # are absence markers; any other trace payload makes the result unknown.
        absent_fields = all(type(row.get(key, "")) is str and row.get(key, "") == ""
                            for key in ("ip", "loc", "colo", "http", "tls", "sni"))
        absent_flags = all(type(row.get(key, "off")) is str and row.get(key, "off") in {"", "off"}
                           for key in ("warp", "gateway"))
        missing_flags = (row.get("ok") is False and row.get("reachable") is True
                         and row.get("trace_available") is False)
        if state_valid and state != "verified" and missing_flags and absent_fields and absent_flags:
            no_trace.add(domain)
            if row.get("probe_error_kind") == "trace_not_found":
                missing_paths.add(domain)
        else:
            unknown_count += 1
            unknown_domains.add(domain)
    missing = expected - seen
    observed = ("已核验 %d/11 域；HTTP 无 trace %d 域；未知 %d 项；"
                "缺失 %d 域；重复 %d 项；外域/无效域 %d 项") % (
                    len(verified), len(no_trace), unknown_count, len(missing), duplicate_count, foreign_count)
    title = "Anthropic / Cloudflare 全域名出口一致性"
    country_difference = bool(country_mismatch) or len(countries) > 1
    ip_difference = len(addresses) > 1
    if country_difference or ip_difference:
        reasons = []
        if country_difference:
            reasons.append("已核验 trace 的国家与目标或其他已核验域名不同")
        if ip_difference:
            reasons.append("已核验 trace 存在多个不同公网出口地址")
        affected = country_mismatch if country_mismatch and not ip_difference else verified
        detail = "；".join(reasons) + "。相关域名：" + "、".join(sorted(affected)) + "。"
        detail += ("未知/缺失样本不抹除已证实差异；该结果仅描述本批有效 trace，"
                   "不能据此确定分流原因、物理直连或未经核验域名的出口。")
        return _check("domain_consistency", title, "FAIL", observed, detail,
                      "核对已核验域名的出口选择；请求失败与未知样本需另行核实，不能当作地区证据。", "high")
    if unknown_count or missing or duplicate_count or foreign_count or target is None:
        detail = ("存在请求失败、无效/未知 trace 或不完整/重复样本，出口一致性尚未完整核验；"
                  "这些缺口不能证明不同 IP、不同国家或地区泄漏。")
        affected = unknown_domains | missing
        if affected:
            detail += "待核验域名：" + "、".join(sorted(affected)) + "。"
        return _check("domain_consistency", title, "WARN", observed, detail,
                      "保留未知，核对公开探测的连通性；本项不自动重试或更改代理配置。", "high")
    if no_trace:
        paths = ("出口查询路径返回 HTTP 404 的域名为 " + "、".join(sorted(missing_paths)) + "。"
                 if missing_paths else "")
        comparison = ("已取得的有效样本中未发现差异。" if len(verified) >= 2
                      else "可核验的域名不足两个，无法比较出口。")
        return _check("domain_consistency", title, "INFO", observed,
                      paths + ("其他未提供 trace 的域名为 " + "、".join(sorted(no_trace - missing_paths)) + "。"
                               if no_trace - missing_paths else "") +
                      "这些域名已响应，但出口仍未知。" + comparison)
    return _check("domain_consistency", title, "PASS", observed,
                  "固定 11 个域名均返回有效 trace，本批样本的公网出口及国家一致，且国家与目标一致。"
                  "该结果不代表所有 Claude 流量或未来连接的覆盖证明。")
