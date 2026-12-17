"""Local scan snapshots. Never put raw checks, identifiers or observations in a share."""
from collections import Counter, OrderedDict
from copy import deepcopy
from datetime import datetime, timezone
from ipaddress import ip_address
import re
import secrets
import threading
import time

from scan_diagnostics import current_scan_summary, HISTORICAL_LOG_IDS

SCHEMA = 1
RULES = "4.4"
TTL = 1800
CAPACITY = 16

# Only bounded observations cross the page boundary. Scores, gates and descriptions
# are never accepted from the page. These are local observations, not site access.
BROWSER = {
    "browser_ip_match": ("浏览器与后端出口对照", {"same": "pass", "different": "critical"}),
    "browser_ipv6_direct": ("浏览器 IPv6 对照", {"unavailable_local": "pass", "consistent": "info", "different": "critical"}),
    "browser_accept_lang": ("浏览器请求语言", {"consistent": "pass", "observed": "info", "secondary": "low", "conflict": "fail"}),
    "browser_nav_lang": ("浏览器脚本语言", {"consistent": "pass", "secondary": "low", "conflict": "fail"}),
    "browser_timezone": ("浏览器时区", {"consistent": "pass", "mixed_sources": "info", "offset": "critical",
                                    "region": "fail", "clock": "high", "difference": "low"}),
    "browser_webrtc": ("浏览器 WebRTC 对照", {"consistent": "pass", "lan": "low", "different": "critical"}),
    "browser_geolocation": ("本地体检页定位权限", {"granted": "critical", "denied": "pass", "prompt": "info"}),
    "browser_intl_format": ("浏览器格式", {"consistent": "pass", "difference": "low"}),
    "browser_us_preferences": ("浏览器地区偏好", {"consistent": "pass", "difference": "low"}),
    "browser_speech_voices": ("语音偏好", {"consistent": "pass", "unavailable": "info", "difference": "high"}),
    "browser_cjk_fonts": ("字体信息", {"observed": "info", "consistent": "pass", "difference": "low"}),
    "browser_permissions_matrix": ("本地体检页权限列表", {"observed": "info", "allowed": "low"}),
    "browser_webgl_automation": ("浏览器图形环境", {"observed": "info", "platform": "fail", "automation": "critical", "software": "low", "inconsistent": "high"}),
    "browser_canvas_audio_fp": ("图形与音频采样", {"observed": "info"}),
    "browser_webgpu_storage": ("图形与存储环境", {"observed": "info", "difference": "fail"}),
}
LEVELS = {"pass": ("PASS", "low"), "info": ("INFO", "low"), "low": ("WARN", "low"),
          "high": ("WARN", "high"), "fail": ("FAIL", "high"), "critical": ("FAIL", "critical")}
LABELS = {"cf_trace": "后端出口", "network_mode_consistency": "网络模式",
          "auto_timezone": "根据当前位置自动设置时区", "location_services": "系统定位服务",
          **{key: val[0] for key, val in BROWSER.items()}}
REQUIRED = ("cf_trace", "network_mode_consistency", "auto_timezone", "location_services",
            "browser_ip_match", "browser_ipv6_direct", "browser_accept_lang", "browser_nav_lang",
            "browser_timezone", "browser_webrtc", "browser_geolocation")
WEBRTC_GAPS = {"rtc_unsupported": "当前窗口未提供 WebRTC 接口",
               "rtc_timeout": "WebRTC 候选采集超时",
               "rtc_failed": "WebRTC 候选采集未完成",
               "rtc_empty": "采集已结束，未获得可对照的公网候选地址"}
GAPS = {**WEBRTC_GAPS, "exit_timeout": "出口核验超时", "exit_http": "HTTP 响应未提供有效出口",
        "exit_unknown": "出口信息未核实", "exit_changed": "出口参考发生变化，请重新全面扫描",
        "pending": "等待浏览器采样", "timeout": "采样超时", "missing": "缺少结果",
        "unavailable": "无法读取或核对", "conflict": "证据冲突", "failed": "采样中断"}
BROWSER_BLOCK = {"browser_ip_match", "browser_ipv6_direct", "browser_webrtc", "browser_geolocation",
                 "browser_accept_lang", "browser_nav_lang"}
PRIVACY = {
    "permission": {"allowed", "denied", "prompt", "record_allowed", "record_denied"},
    "read": {"observed"}, "transfer": {"sent", "received"},
    "original_ip": {"match", "different", "no_reference"},
}
RISK = {"allowed", "record_allowed", "observed", "sent", "received", "match"}


def privacy_summary(evidence=()):
    """Only for evidence already attributed to the same target and observation window."""
    evidence = [row for row in evidence if row.get("target_type", "desktop") == "desktop" and row.get("current", True) is True]
    states, risks = {}, []
    for key, options in PRIVACY.items():
        facts = {row.get(key) for row in evidence if row.get(key) in options}
        if facts.intersection(RISK):
            risks.append(key)
        states[key] = ("conflict" if len(facts) > 1 else next(iter(facts), "unknown"))
    return dict(target_type="desktop", source="target" if any(v != "unknown" for v in states.values()) else "none",
                states=states, risks=risks)


def _gap(key, reason):
    return dict(id=key, title=LABELS[key], status="UNVERIFIED", severity="low",
                reason_code=reason, observed=GAPS[reason], detail="未核实，不能视为通过。")


def _browser_checks(samples, end, has_reference):
    checks = []
    for key, (title, allowed) in BROWSER.items():
        reading = samples.get(key)
        if key == "browser_permissions_matrix" and samples.get("browser_geolocation") == "granted":
            reading = "allowed"
        if reading is None and key not in REQUIRED:
            continue
        if reading is None:
            checks.append(_gap(key, "missing" if end == "complete" else end))
        elif key == "browser_webrtc" and reading in WEBRTC_GAPS:
            checks.append(_gap(key, reading))
        elif reading == "unknown" or (key in ("browser_ip_match", "browser_webrtc") and not has_reference):
            checks.append(_gap(key, "unavailable"))
        else:
            status, severity = LEVELS[allowed[reading]]
            checks.append(dict(id=key, title=title, status=status, severity=severity, observed=reading))
    return dict(title="本地浏览器实测", checks=checks)


def _validate(samples, end):
    if end not in ("complete", "timeout", "failed") or not isinstance(samples, dict):
        raise ValueError("invalid browser sample")
    for key, value in samples.items():
        if key == "browser_webrtc" and isinstance(value, str) and value in WEBRTC_GAPS:
            continue
        if key not in BROWSER or not isinstance(value, str) or (value != "unknown" and value not in BROWSER[key][1]):
            raise ValueError("unsupported observation")


def _category(key):
    if key in ("claude_tainted_device_binding", "claude_device_binding"):
        return "local_records"
    if key in ("auto_timezone", "location_services", "browser_geolocation", "browser_permissions_matrix"):
        return "privacy"
    if key in ("browser_ip_match", "browser_ipv6_direct", "browser_webrtc", "cf_trace", "network_mode_consistency",
               "killswitch_routes", "edns_leak", "udp_stun_leak", "split_dns_divergence",
               "mac_physical_ipv6", "mac_ipv6_disabled", "dns_leak", "ipv6_leak", "tun_route"):
        return "network"
    if key in ("browser_nav_lang", "browser_accept_lang", "browser_timezone", "claude_config_locale",
               "sys_country", "sys_timezone",
               "claude_local_storage_locale", "system_timezone", "system_region"):
        return "locale"
    if key in ("custom_root_trust", "mitm_trust_certs"):
        return "trust"
    if key in ("third_party_matrix", "stripe_connectivity", "payment_route", "payment_proxy_route",
               "risk_beacon_proxy_route", "third_party_endpoints"):
        return "connectivity"
    return "other"


def verdict_for(summary, status):
    labels = dict(local_records="历史记录与本地数据", privacy="定位与隐私", network="网络出口与路由",
                  locale="语言与时区", trust="证书信任", connectivity="组件连通性", other="环境检查")
    causes = list(dict.fromkeys(labels[_category(d["id"])] for d in summary["deductions"] if d["status"] == "FAIL"))
    title = {"BLOCK": "本次环境预检阻断", "CAUTION": "本次环境需要复核",
             "INCOMPLETE": "环境核验尚未完成", "GO": "本次环境必检项已通过"}[status]
    if status == "GO" and summary["counts"]["FAIL"]:
        title = "必检门禁通过，另有检查故障需复核"
    return dict(title=title, description="、".join(causes) or "仅表示本次环境检查结果，目标应用证据单独列示。")


def compose(raw, gate_fn, samples=None, end="pending", evidence=()):
    pending = samples is None
    if not pending:
        _validate(samples, end)
    samples = samples or {}
    report = deepcopy(raw)
    categories = report["categories"]
    by_id = {}
    for category in categories.values():
        for row in category["checks"]:
            key = row.get("id")
            if row.get("evidence_scope") == "summary" or (
                    row.get("evidence_scope") == "historical" and key in HISTORICAL_LOG_IDS):
                continue
            by_id[key] = row
    try:
        ip_address(str(report.get("egress_summary", {}).get("ip", "")))
        has_reference = True
    except ValueError:
        has_reference = False
    for key in REQUIRED:
        if key in BROWSER:
            continue
        row = by_id.get(key)
        if not row:
            by_id[key] = _gap(key, "missing")
            categories.setdefault("required", dict(title="必检缺项", checks=[]))["checks"].append(by_id[key])
        elif key == "cf_trace" and not has_reference and row.get("status") in ("PASS", "INFO"):
            row.update(_gap(key, "unavailable"))
        elif key in ("auto_timezone", "location_services"):
            state = row.get("switch_state")
            if key == "auto_timezone" and state == "on" and row.get("status") in ("FAIL", "WARN"):
                # Accept the old collector's WARN only with an explicit positive reading.
                row.update(status="FAIL", severity="critical")
            elif state not in ("on", "off") or row.get("status") != ("WARN" if state == "on" else "PASS"):
                row.update(status="UNVERIFIED", reason_code="conflict" if state in ("on", "off") else "unavailable")
    browser = _browser_checks(samples, end, has_reference)
    by_id.update((row["id"], row) for row in browser["checks"])
    gaps = []
    for key in REQUIRED:
        row = by_id[key]
        if (row.get("status") not in ("PASS", "FAIL", "WARN", "INFO")
                or (key == "cf_trace" and (not has_reference or row.get("requires_full_scan")))
                or (key == "network_mode_consistency" and row.get("status") == "INFO")):
            code = row.get("reason_code")
            gaps.append(dict(id=key, title=LABELS[key], reason=code if code in GAPS else "unavailable"))
    # Sampling progress is lifecycle state, not an additional measured fact.
    for gap in gaps:
        gap["description"] = GAPS[gap["reason"]]
    total = len(REQUIRED)
    verified = total - len(gaps)
    summary = current_scan_summary({**categories, "browser_live": browser})
    gate = gate_fn(categories, report.get("egress_summary", {}), report.get("third_party_matrix", []))
    blocks, cautions = gate["block_reasons"], gate["caution_reasons"]
    for row in browser["checks"]:
        if row["status"] != "FAIL":
            continue
        key = row["id"]
        if key == "browser_geolocation":
            blocks.append("本地体检页已获定位权限，目标应用的授权和访问情况仍未知")
        elif key in BROWSER_BLOCK or (key == "browser_timezone" and row["severity"] == "critical"):
            blocks.append(row["title"] + "存在异常")
        elif key == "browser_timezone":
            cautions.append("浏览器时区与目标地区不一致")
    provisional = bool(pending or end != "complete" or gaps or not verified)
    status = "BLOCK" if blocks else "CAUTION" if cautions else "INCOMPLETE" if provisional else "GO"
    gate["status"] = status
    if not verified:
        summary.update(overall_score=None, grade=None)
    stored = report.get("target_permissions") or {}
    evidence = list(evidence) + [{"permission": state} for state in stored.get("records", ())
                                 if state in ("record_allowed", "record_denied")]
    report.update(summary, browser_live=browser, phase="PENDING" if pending else "FINAL", sample_state=end,
                  provisional=provisional, preflight_gate=gate, privacy=privacy_summary(evidence),
                  coverage=dict(required=total, verified=verified, gaps=gaps),
                  verdict=verdict_for(summary, status))
    return report

SHARE_IDS = frozenset(LABELS) | {
    "sys_country", "sys_timezone", "killswitch_routes", "edns_leak", "udp_stun_leak",
    "split_dns_divergence", "payment_proxy_route", "risk_beacon_proxy_route", "third_party_endpoints",
    "claude_config_locale", "claude_local_storage_locale", "claude_tainted_device_binding",
    "mac_physical_ipv6", "mac_ipv6_disabled", "custom_root_trust", "mitm_trust_certs", "third_party_matrix",
    "ip_reputation_signals", "geoip_consistency", "system_timezone", "system_region", "proxy_latency",
    "timezone_reboot", "power_wake", "dns_leak", "ipv6_leak", "tun_route", "stripe_connectivity", "payment_route",
}


def share(report):
    """Build every nested value from bounded fields. Never export free-form strings."""
    if report["phase"] != "FINAL":
        raise Conflict()
    coverage = report["coverage"]
    gate = report["preflight_gate"]
    privacy = report["privacy"]
    # Refuse malformed reports instead of inadvertently serializing arbitrary text
    # through a normally numeric or enumerated field.
    numbers = (coverage["required"], coverage["verified"], report["redline_count"], report["total_penalty"])
    if (any(type(n) is not int or n < 0 for n in numbers)
            or coverage["verified"] + len(coverage["gaps"]) != coverage["required"]
            or report["sample_state"] not in ("complete", "timeout", "failed")
            or type(report["provisional"]) is not bool
            or report["grade"] not in (None, "S", "A", "B", "C", "D")
            or (report["overall_score"] is not None and type(report["overall_score"]) is not int)
            or gate["status"] not in ("GO", "CAUTION", "BLOCK", "INCOMPLETE")
            or privacy["source"] not in ("none", "target")
            or any(privacy["states"][k] not in options | {"unknown", "conflict"} for k, options in PRIVACY.items())
            or any(g["id"] not in SHARE_IDS or g["reason"] not in GAPS for g in coverage["gaps"])):
        raise ValueError("invalid share fields")
    rows = Counter()
    for item in report["deductions"]:
        if item["status"] not in ("FAIL", "WARN") or item["points"] not in (2, 6, 15, 30):
            raise ValueError("invalid deduction")
        key = item["id"] if item["id"] in SHARE_IDS else "unclassified"
        severity = item["severity"] if item["severity"] in ("critical", "high", "low") else "unknown"
        rows[key, severity, item["status"], item["points"]] += 1
    return dict(schema_version=SCHEMA, rules_version=RULES, phase="FINAL", sample_state=report["sample_state"],
                observation_day=datetime.fromtimestamp(report["created_at"], timezone.utc).date().isoformat(),
                overall_score=report["overall_score"], grade=report["grade"], provisional=report["provisional"],
                preflight_gate=dict(status=gate["status"], blocks=len(gate["block_reasons"]), cautions=len(gate["caution_reasons"])),
                redline_count=report["redline_count"], total_penalty=report["total_penalty"],
                coverage=dict(required=coverage["required"], verified=coverage["verified"],
                              gaps=[dict(id=g["id"], reason=g["reason"]) for g in coverage["gaps"]]),
                privacy=dict(target_type="desktop", source=privacy["source"],
                             states={k: privacy["states"][k] for k in PRIVACY},
                             risks=[k for k in PRIVACY if k in privacy["risks"]]),
                deductions=[dict(id=key, category=_category(key), severity=severity, status=status,
                                 points=points, count=n) for (key, severity, status, points), n in rows.items()])


class Conflict(Exception):
    """Expired, superseded or incompatible scan."""


class Busy(Exception):
    """All slots are in use."""


class Snapshots:
    def __init__(self, clock=time.monotonic):
        self.clock = clock
        self.lock = threading.RLock()
        self.items = OrderedDict()

    def invalidate(self):
        with self.lock:
            self.items.clear()

    def discard(self, sid):
        with self.lock:
            self.items.pop(sid, None)

    def exit_state(self, target):
        """Only a bounded display state leaves the snapshot store. No guard actions."""
        with self.lock:
            now = self.clock()
            for item in reversed(self.items.values()):
                config = item["meta"]["config"]
                if "final" not in item or config["target"] != target:
                    continue
                if item["expires"] <= now:
                    continue
                checks = item["final"]["categories"].get("ip_reputation", {}).get("checks", [])
                row = next((c for c in checks if c["id"] == "cf_trace"), {})
                if row.get("status") == "FAIL":
                    return "mismatch"
                if row.get("status") == "UNVERIFIED" or row.get("requires_full_scan"):
                    return "unverified"
                if row.get("status") == "WARN":
                    return "review"
                if row.get("recovered"):
                    return "recovered"
                break
        return ""

    def recheck_exit(self, identity, revision, refresh, gate_fn):
        """Recheck one opted-in final snapshot. Never hold the lock during HTTP."""
        if (not isinstance(identity, dict) or set(identity) != {"scan_id", "window_id", "schema_version", "rules_version"}
                or type(identity.get("scan_id")) is not str or type(identity.get("schema_version")) is not int):
            raise ValueError("invalid recheck identity")
        sid = identity["scan_id"]
        with self.lock:
            item = self._get(sid, revision)
            if ("final" not in item or item.get("rechecking")
                    or item["meta"]["config"].get("probe_anthropic") is not True
                    or any(item["meta"][key] != value for key, value in identity.items())):
                raise Conflict()
            raw = deepcopy(item["raw"])
            request = deepcopy(item["request"])
            item["rechecking"] = True
        try:
            refresh(raw)
            # Old submissions and exports must never silently return a different score.
            new_sid = secrets.token_hex(16)
            meta = dict(item["meta"], scan_id=new_sid)
            raw.update(meta)
            request["scan_id"] = new_sid
            final = compose(raw, gate_fn, request["samples"], request["sample_state"])
            with self.lock:
                if self._get(sid, revision) is not item:
                    raise Conflict()
                self.items.pop(sid)
                self.items[new_sid] = dict(raw=raw, final=final, meta=meta, request=request, expires=item["expires"])
                return final
        finally:
            with self.lock:
                item.pop("rechecking", None)

    def reserve(self, window, config):
        if not re.fullmatch(r"[a-zA-Z0-9_-]{8,80}", window):
            raise ValueError("invalid window id")
        with self.lock:
            now = self.clock()
            for sid, item in list(self.items.items()):
                if item["expires"] <= now or item["meta"]["window_id"] == window:
                    self.discard(sid)
            if len(self.items) >= CAPACITY:
                oldest = next((sid for sid, item in self.items.items() if "final" in item), None)
                if not oldest:
                    raise Busy()
                self.discard(oldest)
            sid = secrets.token_hex(16)
            stamp = time.time()
            meta = dict(scan_id=sid, window_id=window, schema_version=SCHEMA, rules_version=RULES,
                        config=dict(config), created_at=stamp, expires_at=stamp+TTL)
            self.items[sid] = dict(meta=meta, expires=now+TTL)
            return sid

    def _get(self, sid, revision):
        item = self.items.get(sid)
        if (not item or item["expires"] <= self.clock()
                or item["meta"]["config"]["revision"] != revision):
            self.discard(sid)
            raise Conflict()
        return item

    def attach(self, sid, raw, revision, gate_fn):
        with self.lock:
            item = self._get(sid, revision)
            item["raw"] = dict(raw, **item["meta"])
            return compose(item["raw"], gate_fn)

    def submit(self, body, revision, gate_fn, export=False):
        fields = {"window_id", "scan_id", "schema_version", "rules_version"}
        if not export:
            fields.update(("samples", "sample_state"))
        if (not isinstance(body, dict) or set(body) != fields or not isinstance(body["scan_id"], str)
                or type(body["schema_version"]) is not int):
            raise ValueError("invalid scan submission")
        with self.lock:
            sid = body["scan_id"]
            item = self._get(sid, revision)
            if "raw" not in item or any(body[k] != item["meta"][k] for k in ("window_id", "schema_version", "rules_version")):
                raise Conflict()
            if export:
                if "final" not in item:
                    raise Conflict()
                return share(item["final"])
            if "final" in item:
                if item["request"] != body:
                    raise Conflict()
            else:
                if body["samples"] is None:
                    raise ValueError("missing samples")
                item["final"] = compose(item["raw"], gate_fn, body["samples"], body["sample_state"])
                item["request"] = deepcopy(body)
                self.items.move_to_end(sid)
            return item["final"]
