"""Read-only Hako runtime evidence, projected to public hosts and transport types."""
import http.client
import json
import os
from pathlib import Path
import socket
import stat
import threading
import time

PAYMENT_HOSTS = ("js.stripe.com", "api.stripe.com", "m.stripe.network")
BEACON_HOSTS = ("s-cdn.anthropic.com", "a-api.anthropic.com", "assets-proxy.anthropic.com",
                "js.hcaptcha.com", "api.hcaptcha.com")
CLAUDE_HOSTS = ("claude.ai", "api.anthropic.com", "claude.com")
TRANSPORTS = {"vless", "vmess", "trojan", "shadowsocks", "shadowsocksr", "socks5",
              "http", "wireguard", "hysteria", "hysteria2", "tuic", "snell", "ssh"}


class HakoRuntime:
    """No controller discovery, tokens, writes, remote sockets or raw state in reports."""
    def __init__(self, home=None):
        self.path = (Path(home) if home is not None else Path.home()) / (
            "Library/Group Containers/group.com.hako.network/clash.sock")

    def read(self, endpoint):
        if endpoint not in {"/configs", "/proxies", "/connections"}:
            raise ValueError("unsupported read-only endpoint")
        info = self.path.lstat()
        if not stat.S_ISSOCK(info.st_mode) or info.st_uid != os.getuid():
            raise OSError("untrusted local controller socket")
        connection = http.client.HTTPConnection("localhost", timeout=.5)
        try:
            connection.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            connection.sock.settimeout(.5)
            connection.sock.connect(str(self.path))
            connection.request("GET", endpoint)
            response = connection.getresponse()
            data = response.read(4 * 1024 * 1024 + 1)
            if response.status != 200 or len(data) > 4 * 1024 * 1024:
                raise OSError("local controller response unavailable or too large")
            result = json.loads(data)
            if not isinstance(result, dict):
                raise ValueError("invalid local controller response")
            return result
        finally:
            connection.close()

    def tun_state(self):
        try:
            cfg = self.read("/configs")
            tun = cfg.get("tun") or {}
            v6 = cfg.get("ipv6")
            return {"enabled": tun.get("enable") is True,
                    "packet_flow": tun.get("device") == "clash-packet-flow",
                    "ipv6": v6 if type(v6) is bool else None}
        except (OSError, ValueError, TypeError, AttributeError, http.client.HTTPException):
            return {}


def classify_payment_route(connection, proxies, role="支付接口"):
    """Never copy node names, addresses, process paths or identifiers to the result."""
    chains = connection.get("chains") or []
    if not isinstance(chains, list) or not chains or not all(isinstance(n, str) for n in chains):
        return {"status": "INFO", "label": "未取得支付路由证据" if role == "支付接口" else f"未取得{role}路由证据"}
    types = [str((proxies.get(name) or {}).get("type", "")).lower() for name in chains]
    if any(name.upper() == "DIRECT" for name in chains) or "direct" in types:
        return {"status": "FAIL", "label": f"{role}正在直连", "transport": "DIRECT"}
    if any(name.upper().startswith("REJECT") for name in chains) or any(t.startswith("reject") for t in types):
        return {"status": "FAIL", "label": f"{role}被规则阻断", "transport": "REJECT"}
    transports = sorted({t for t in types if t in TRANSPORTS})
    if transports:
        transport = "/".join(t.upper() for t in transports)
        return {"status": "PASS", "label": "实时路由：代理 " + transport,
                "transport": transport, "evidence": "live_connection"}
    return {"status": "INFO", "label": "路由类型未知，未确认代理接管"}


def _resolve_proxy_leaf(chains, proxies):
    """Resolve concrete outbound proxy leaf internally for equality checks only.

    The returned node name is strictly internal and must never leave this module.
    """
    if not isinstance(chains, list) or not chains or not all(isinstance(n, str) for n in chains):
        return None
    for name in chains:
        current = name
        seen = set()
        for _ in range(16):
            if not isinstance(current, str) or not current or current in seen:
                break
            seen.add(current)
            info = proxies.get(current) if isinstance(proxies, dict) else None
            ptype = str((info or {}).get("type", "")).lower()
            if ptype in TRANSPORTS:
                return (current, ptype.upper())
            nxt = (info or {}).get("now")
            if isinstance(nxt, str) and nxt:
                current = nxt
            else:
                break
    return None


class PaymentRouteObserver:
    """Watch new Stripe, Sift/hCaptcha/asset beacons, and Claude connections during this scan."""
    def __init__(self, runtime=None):
        self.runtime = runtime or HakoRuntime()
        self.proxies = {}
        self.existing_ids = set()
        self.routes = {}
        self.beacon_routes = {}
        self._claude_leaves = set()
        self._payment_leaves = {}
        self._beacon_leaves = {}
        self._global_leaf = None
        self.stop_event = threading.Event()
        self.thread = None

    def start(self):
        try:
            self.proxies = self.runtime.read("/proxies").get("proxies") or {}
            self.existing_ids = {row.get("id") for row in
                                 self.runtime.read("/connections").get("connections", [])}
            try:
                configs = self.runtime.read("/configs")
                if isinstance(configs, dict) and str(configs.get("mode", "")).lower() == "global":
                    self._global_leaf = _resolve_proxy_leaf(["GLOBAL"], self.proxies)
            except (OSError, ValueError, TypeError, AttributeError, http.client.HTTPException):
                self._global_leaf = None
        except (OSError, ValueError, TypeError, AttributeError, http.client.HTTPException):
            return self
        self.thread = threading.Thread(target=self._watch, name="payment-route-audit", daemon=True)
        self.thread.start()
        return self

    def _reconcile_group(self, route_map, leaf_map, role_label, ref_leaves, ct_label):
        for host, route in list(route_map.items()):
            if route.get("status") != "PASS":
                continue
            leaf = leaf_map.get(host)
            if not leaf or not leaf[0]:
                continue
            pay_leaf, pay_transport = leaf
            if not any(pay_leaf == c_leaf for c_leaf, _ in ref_leaves):
                if ct_label and ct_label != pay_transport:
                    label = f"与 claude.ai 出口分裂（{role_label} {pay_transport} ≠ Claude {ct_label}）"
                else:
                    label = f"与 claude.ai 分流到不同代理节点（{pay_transport}）"
                route_map[host] = {
                    "status": "FAIL",
                    "split": True,
                    "label": label,
                    "transport": pay_transport,
                    "evidence": "live_connection_split",
                }

    def _reconcile_splits(self):
        ref_leaves = self._claude_leaves or ({self._global_leaf} if self._global_leaf else set())
        if not ref_leaves:
            return
        claude_transports = sorted({transport for _, transport in ref_leaves if transport})
        ct_label = "/".join(claude_transports)
        self._reconcile_group(self.routes, self._payment_leaves, "支付", ref_leaves, ct_label)
        self._reconcile_group(self.beacon_routes, self._beacon_leaves, "风控域", ref_leaves, ct_label)

    def sample(self):
        for row in self.runtime.read("/connections").get("connections", []):
            host = (row.get("metadata") or {}).get("host", "")
            if not row.get("id") or row["id"] in self.existing_ids:
                continue
            if host in CLAUDE_HOSTS:
                leaf = _resolve_proxy_leaf(row.get("chains") or [], self.proxies)
                if leaf:
                    self._claude_leaves.add(leaf)
                continue
            if host in PAYMENT_HOSTS:
                target_routes, target_leaves, role = self.routes, self._payment_leaves, "支付接口"
            elif host in BEACON_HOSTS:
                target_routes, target_leaves, role = self.beacon_routes, self._beacon_leaves, "风控/资源域名"
            else:
                continue
            result = classify_payment_route(row, self.proxies, role=role)
            previous = target_routes.get(host, {})
            # A subsequent successful request must not erase an observed bypass or split.
            if previous.get("status") != "FAIL":
                target_routes[host] = result
                leaf = _resolve_proxy_leaf(row.get("chains") or [], self.proxies)
                if leaf:
                    target_leaves[host] = leaf
        self._reconcile_splits()

    def _watch(self):
        deadline = time.monotonic() + 12
        while not self.stop_event.is_set() and time.monotonic() < deadline:
            try:
                self.sample()
            except (OSError, ValueError, TypeError, AttributeError, http.client.HTTPException):
                break
            if self.stop_event.wait(.12):
                break

    def finish(self):
        self.stop_event.set()
        if self.thread is not None:
            self.thread.join(1)
        self._reconcile_splits()
        return dict(self.routes)

    def finish_beacons(self):
        self._reconcile_splits()
        return dict(self.beacon_routes)


def payment_route_check(routes):
    rows = [routes.get(host, {"status": "INFO", "label": "本次未捕获实时连接"})
            for host in PAYMENT_HOSTS]
    failed = any(row["status"] == "FAIL" for row in rows)
    split_count = sum(1 for row in rows if row.get("split"))
    bypass_count = sum(1 for row in rows if row["status"] == "FAIL" and not row.get("split"))
    passed = sum(row["status"] == "PASS" for row in rows)
    reasons = []
    if split_count:
        reasons.append(f"与 claude.ai 出口分裂 {split_count} 项")
    if bypass_count:
        reasons.append(f"发现直连/阻断 {bypass_count} 项")
    suffix = ("；" + "、".join(reasons)) if reasons else ""
    advice = ""
    if split_count:
        advice = "移除代理配置中针对 stripe.com / stripe.network / stripecdn.com 的独立分流规则，确保支付/风控与 claude.ai 走同一个代理出口节点。"
    elif failed:
        advice = "检查 Stripe 专用分流规则，禁止 Stripe 域名走 DIRECT 或 REJECT。"
    return {"id": "payment_proxy_route", "title": "支付接口 VPN / 代理实时分流",
            "status": "FAIL" if failed else ("PASS" if passed == len(rows) else "INFO"),
            "severity": "critical" if failed else "low",
            "observed": f"{passed}/{len(rows)} 已观察经代理" + suffix,
            "detail": "；".join(host + "：" + row["label"] for host, row in zip(PAYMENT_HOSTS, rows)) +
                      "。已同时对照 claude.ai 实时出口节点（节点名已脱敏）；不代表支付获批。",
            "fix_advice": advice, "fix_cmd": ""}


def beacon_route_check(beacon_routes):
    rows = [beacon_routes.get(host, {"status": "INFO", "label": "本次未捕获实时连接"})
            for host in BEACON_HOSTS]
    failed = any(row["status"] == "FAIL" for row in rows)
    split_count = sum(1 for row in rows if row.get("split"))
    bypass_count = sum(1 for row in rows if row["status"] == "FAIL" and not row.get("split"))
    passed = sum(row["status"] == "PASS" for row in rows)
    reasons = []
    if split_count:
        reasons.append(f"与 claude.ai 出口分裂 {split_count} 项")
    if bypass_count:
        reasons.append(f"发现直连/阻断 {bypass_count} 项")
    suffix = ("；" + "、".join(reasons)) if reasons else ""
    advice = ""
    if split_count or bypass_count:
        advice = "确保 s-cdn.anthropic.com（Sift 反欺诈）、a-api.anthropic.com、assets-proxy.anthropic.com 与 hcaptcha.com 100% 与 claude.ai 同走同一个代理节点，禁止直连或分流。"
    return {"id": "risk_beacon_proxy_route", "title": "Sift / hCaptcha / 静态资源实时同出口校验",
            "status": "FAIL" if failed else ("PASS" if passed == len(rows) else "INFO"),
            "severity": "critical" if failed else "low",
            "observed": f"{passed}/{len(rows)} 已观察与 Claude 同路" + suffix,
            "detail": "；".join(host + "：" + row["label"] for host, row in zip(BEACON_HOSTS, rows)) +
                      "。已对照 claude.ai 实时出口节点（节点名已脱敏），防范 Sift/hCaptcha 出口分裂或漏走直连。",
            "fix_advice": advice, "fix_cmd": ""}
