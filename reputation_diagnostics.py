"""Pure, source-attributed reputation diagnostics, with bounded fixed outputs.

Proxy, hosting and business allocation are different evidence dimensions. Unknown
or failed lookups are never negative votes. Inputs must already concern the same
egress address; this module never reads, returns or compares an address, hostname,
organization, registration text, geofeed URL or third-party configuration.
"""
import re


SOURCE_IDS = ("proxycheck", "ip_api", "ipapi_is", "ip2location", "blackbox", "cloudflare_warp")
SOURCE_LABELS = dict(proxycheck="proxycheck.io", ip_api="ip-api.com", ipapi_is="ipapi.is",
                     ip2location="IP2Location", blackbox="Blackbox (ipinfo.app)", cloudflare_warp="Cloudflare WARP")
NETWORK_TYPES = ("business", "residential", "wireless", "mobile", "hosting", "isp", "unknown", "other")
MAX_GEOIP_ROWS = 32
_FOOTER = "第三方分类不是 Cloudflare、Stripe 或 Anthropic 当前封禁、拒绝或内部风控结论。"
_WEAK_LABELS = {
    "business_allocation": "网络类型含企业/机构分配；不等同于托管、代理或滥用。",
    "domestic_timezone_variation": "同一国家的 GeoIP 时区字段存在差异；仅作定位精度参考。",
    "geoip_country_variation": "GeoIP 国家记录存在差异；应另看地区一致性检查，不据此认定租赁或跨国广播。",
    "ptr_missing": "已确认未发现 PTR；不单独证明代理、机房或租赁。",
    "ptr_unknown": "PTR 未确认；可能未查询、不支持或查询失败，不应写成已确认无 PTR。",
    "ptr_naming_reference": "rDNS 命名有托管关键词；仅为命名参考，不能单独证明实际用途。",
    "registration_difference": "注册地与目标地区不同；注册信息不等同于实际使用地或网络路径。",
    "privacy_company_reference": "注册实体名称启发式命中；不能据此认定隐私马甲、租赁或滥用。",
    "asn_hosting_reference": "ASN 名称启发式含托管关键词；不能单独证明该地址的实际用途。",
    "leasing_reference": "地址来源含租赁平台线索；不能据此推定机房、滥用或服务方拒绝。",
}
_UNKNOWN_SOURCE = dict(proxy="unknown", hosting="unknown", vpn="unknown", tor="unknown", abuse="unknown",
                       assessment="unknown", network_type="unknown")


def _bool(value):
    return value if type(value) is bool else None


def _vote(value):
    return "positive" if value is True else "negative" if value is False else "unknown"


def _available(value):
    if type(value) is not dict or not value:
        return False
    status = value.get("status")
    return status is None or type(status) is str and status.strip().lower() in ("ok", "success", "warning")


def _type(value):
    if type(value) is not str or not 0 < len(value.strip()) <= 32:
        return "unknown"
    normalized = value.strip().lower()
    return normalized if normalized in NETWORK_TYPES else "other"


def _source(source_id):
    return dict(id=source_id, **_UNKNOWN_SOURCE)


def _combined(values):
    return True if any(value is True for value in values) else False if all(value is False for value in values) else None


def blackbox_listing(raw):
    """The /lookup v1 flag covers multiple lists and never identifies the category."""
    if type(raw) is not str or len(raw) > 8:
        return "unknown"
    return {"Y": "listed", "N": "not_listed"}.get(raw.strip(), "unknown")


def _sources(proxycheck, ipapi, ipapi_is, ip2location, warp):
    rows = {key: _source(key) for key in SOURCE_IDS}
    if _available(proxycheck):
        value = proxycheck.get("proxy")
        proxy = value.strip().lower() == "yes" if type(value) is str and len(value) <= 8 and value.strip().lower() in ("yes", "no") else _bool(value)
        kind = _type(proxycheck.get("type"))
        rows["proxycheck"].update(proxy=_vote(proxy), assessment=_vote(proxy), network_type=kind,
                                  hosting="positive" if kind == "hosting" else "unknown")
        if proxy is True and _type(proxycheck.get("type")) == "other":
            detected = proxycheck.get("type", "").strip().lower()
            if detected == "vpn":
                rows["proxycheck"]["vpn"] = "positive"
            elif detected == "tor":
                rows["proxycheck"]["tor"] = "positive"
    if _available(ipapi):
        proxy, hosting = _bool(ipapi.get("proxy")), _bool(ipapi.get("hosting"))
        rows["ip_api"].update(proxy=_vote(proxy), assessment=_vote(proxy), hosting=_vote(hosting))
    if _available(ipapi_is):
        fields = {name: _bool(ipapi_is.get("is_" + name)) for name in ("proxy", "vpn", "tor", "abuser", "datacenter")}
        kind = _type(ipapi_is.get("company_type"))
        hosting = True if kind == "hosting" else fields["datacenter"]
        rows["ipapi_is"].update(proxy=_vote(fields["proxy"]), vpn=_vote(fields["vpn"]), tor=_vote(fields["tor"]),
                                 abuse=_vote(fields["abuser"]), hosting=_vote(hosting), network_type=kind,
                                 assessment=_vote(_combined([fields[name] for name in ("proxy", "vpn", "tor")])))
    if _available(ip2location):
        # Accept the existing normalized field or the provider's original boolean.
        proxy = _bool(ip2location.get("proxy")) if "proxy" in ip2location else _bool(ip2location.get("is_proxy"))
        rows["ip2location"].update(proxy=_vote(proxy), assessment=_vote(proxy))
    if type(warp) is str and len(warp) <= 16 and warp.strip().lower() in ("on", "plus", "off"):
        vpn = warp.strip().lower() != "off"
        # off excludes WARP only, not unrelated proxy/VPN services.
        rows["cloudflare_warp"].update(vpn=_vote(vpn), assessment="positive" if vpn else "unknown")
    return [rows[key] for key in SOURCE_IDS]


def _geoip(geoip_rows):
    if type(geoip_rows) not in (list, tuple):
        return set(), set(), True
    countries, timezones = set(), set()
    limited = len(geoip_rows) > MAX_GEOIP_ROWS
    for row in geoip_rows[:MAX_GEOIP_ROWS]:
        if type(row) is not dict or row.get("status") != "OK":
            continue
        country = row.get("country")
        if type(country) is not str or not re.fullmatch(r"[A-Za-z]{2}", country):
            continue
        countries.add(country.upper())
        timezone = row.get("timezone")
        if (type(timezone) is str and len(timezone) <= 128
                and re.fullmatch(r"[A-Za-z0-9_+-]+(?:/[A-Za-z0-9_+-]+){1,3}", timezone)):
            timezones.add(timezone)
    return countries, timezones, limited


def build_reputation_diagnostics(*, proxycheck=None, ipapi=None, ipapi_is=None, ip2location=None,
                                 blackbox=None, warp=None, geoip_rows=(), target_country=None,
                                 rdns_state="unknown", rdns_hosting=False, leasing_signal=False,
                                 asn_hosting=False, registration_mismatch=False, privacy_company_signal=False):
    """Return a make_check-ready projection plus fixed source/weak-signal evidence.

    The hard-marker policy is retained for explicit proxycheck/ipapi.is/WARP
    markers. A Blackbox v1 listing is a separate, unclassified warning.
    A positive ip-api/IP2Location marker remains
    WARN, including disagreement with a negative source. Hosting alone is WARN,
    not a proxy vote. Weak heuristics never create WARN or FAIL by themselves.

    ``rdns_state='missing'`` requires a confirmed successful negative DNS lookup;
    the legacy empty-string query result should be passed as ``unknown``. Pass
    ``warp=None`` if its public trace failed, instead of assuming ``off``.
    """
    sources = _sources(proxycheck, ipapi, ipapi_is, ip2location, warp)
    listing = blackbox_listing(blackbox)
    positive = [row["id"] for row in sources if row["assessment"] == "positive"]
    negative = [row["id"] for row in sources if row["assessment"] == "negative"]
    unknown = [row["id"] for row in sources if row["id"] != "blackbox" and row["assessment"] == "unknown"]
    hosting = [row["id"] for row in sources if row["hosting"] == "positive"]
    abuse = [row["id"] for row in sources if row["abuse"] == "positive"]
    tor = [row["id"] for row in sources if row["tor"] == "positive"]
    hard = [key for key in ("proxycheck", "ipapi_is", "cloudflare_warp") if key in positive]
    countries, timezones, limited = _geoip(geoip_rows)
    weak = []
    if any(row["network_type"] == "business" for row in sources):
        weak.append("business_allocation")
    target = target_country.upper() if type(target_country) is str and re.fullmatch(r"[A-Za-z]{2}", target_country) else None
    if len(timezones) > 1 and len(countries) == 1 and (target is None or target in countries):
        weak.append("domestic_timezone_variation")
    if len(countries) > 1:
        weak.append("geoip_country_variation")
    if rdns_state == "missing":
        weak.append("ptr_missing")
    elif rdns_state != "present":
        weak.append("ptr_unknown")
    for enabled, code in ((rdns_hosting, "ptr_naming_reference"), (leasing_signal, "leasing_reference"),
                          (asn_hosting, "asn_hosting_reference"), (registration_mismatch, "registration_difference"),
                          (privacy_company_signal, "privacy_company_reference")):
        if enabled is True:
            weak.append(code)

    codes = []
    if listing == "listed":
        codes.append("blackbox_listed")
    if positive:
        codes.append("third_party_proxy_positive")
    if positive and negative:
        codes.append("reputation_sources_disagree")
    if hosting:
        codes.append("third_party_hosting_positive")
    if abuse:
        codes.append("third_party_abuse_positive")
    if tor:
        codes.append("third_party_tor_positive")
    if hard or abuse or tor:
        status, severity = "FAIL", "critical" if abuse or tor else "high"
    elif positive or hosting or listing == "listed":
        status, severity = "WARN", "low"
    elif negative and not unknown and listing == "not_listed":
        status, severity = "PASS", "low"
    else:
        status, severity = "INFO", "low"
        codes.append("reputation_partial" if negative else "reputation_unconfirmed")

    parts = []
    for names, label in ((positive, "代理/VPN/Tor 肯定来源"), (negative, "否定来源"), (unknown, "未知来源")):
        parts.append(label + "：" + ("、".join(SOURCE_LABELS[key] for key in names) if names else "无"))
    parts.append({
        "listed": "Blackbox (ipinfo.app) v1 命中综合名单，未提供类别，结果最长可缓存 30 天",
        "not_listed": "Blackbox v1 未命中综合名单",
        "unknown": "Blackbox v1 综合名单未核实",
    }[listing])
    residential = [SOURCE_LABELS[r["id"]] for r in sources if r["network_type"] == "residential"]
    if residential:
        parts.append("、".join(residential) + " 将网络类型标为住宅宽带，实际用途需单独判断")
    if abuse:
        observed = "ipapi.is 报告滥用标记；这是第三方信誉标签"
    elif tor:
        observed = "第三方报告 Tor 出口标记"
    elif positive and negative:
        marked = "、".join(SOURCE_LABELS[key] for key in positive)
        observed = (f"来源有分歧 · {marked} 标记为代理或 VPN · "
                    f"{len(negative)} 家未标记 · {len(unknown)} 家未核实")
    elif positive:
        observed = "、".join(SOURCE_LABELS[key] for key in positive) + " 报告代理/VPN/Tor 标记"
    elif listing == "listed":
        observed = (f"Blackbox 命中综合名单，类别未知 · 代理检测 {len(negative)} 家未标记 · "
                    f"{len(unknown)} 家未核实")
        if hosting:
            observed += " · 另有托管标记"
    elif hosting:
        observed = "第三方报告托管/数据中心分类；未据此认定代理"
    elif negative:
        observed = "已响应的检测来源未报告代理/VPN/Tor；其余来源仍未确认"
    else:
        observed = "代理/VPN/Tor 检测未确认，不能据此判定无风险"
    if hosting:
        parts.append("托管/数据中心肯定来源：" + "、".join(SOURCE_LABELS[key] for key in hosting))
    if abuse:
        parts.append("滥用标记肯定来源：" + "、".join(SOURCE_LABELS[key] for key in abuse))
    parts.extend(_WEAK_LABELS[code] for code in weak)
    parts.append(_FOOTER)
    if listing == "listed" and not (positive or hosting or abuse or tor):
        advice = "仅凭此记录无法确定代理、VPN 或家宽属性。可向名单提供方核实类别与更新时间。"
    elif status in ("WARN", "FAIL"):
        advice = "保留来源分歧，核对肯定标记的来源及更新时间；实际访问限制以服务方明确响应为准。"
    elif status == "INFO":
        advice = "待检测来源可用后再核验；缺少结果不等于已确认安全。"
    else:
        advice = ""
    return dict(id="ip_reputation_signals", title="IP 网络类型与第三方信誉线索", status=status,
                severity=severity, observed=observed, detail="；".join(parts), fix_advice=advice, fix_cmd="",
                reason_codes=codes, sources=sources, weak_signals=weak,
                evidence=dict(blackbox_listing=listing, positive_source_ids=positive,
                              negative_source_ids=negative, unknown_source_ids=unknown,
                              hosting_source_ids=hosting, abuse_source_ids=abuse, hard_source_ids=hard,
                              source_conflict=bool(positive and negative), countries_observed=len(countries),
                              timezone_variants=len(timezones)),
                counts=dict(positive=len(positive), negative=len(negative), unknown=len(unknown), hosting=len(hosting),
                            abuse=len(abuse), weak=len(weak)), limited=limited)
