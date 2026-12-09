"""Router/side-router (gateway) network mode: no local TUN must not be treated as a leak."""
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from protection import FastProtector  # noqa: E402
from test_protection import Clock, FakeProcesses, FakeTelemetry  # noqa: E402
import server  # noqa: E402


class PhysicalRouteNetwork:
    """A Mac proxied by a router: default route on en0, no utun at all."""
    events = None

    def __init__(self, reasons=("ipv4_bypass",)):
        self.reasons = list(reasons)

    def sample(self):
        return dict(safe=not self.reasons, reasons=list(self.reasons), interfaces=[])


class GatewayProtectionTests(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        self.network = PhysicalRouteNetwork()
        self.processes = FakeProcesses()
        self.guard = FastProtector(supported=True, clock=self.clock, telemetry_factory=FakeTelemetry,
                                   kill_policy="hard_leak")
        self.guard._network, self.guard._processes = self.network, self.processes
        self.guard._telemetry = FakeTelemetry()
        self.guard.configure("US", True)
        self.guard._state["running"] = True

    def pulse(self, **extra):
        event = dict(target="US", ok=True, loc="US", colo="DFW", utun_up=False, changed_ip=False)
        event.update(extra)
        self.guard.observe_pulse(event, self.clock())

    def test_local_tun_mode_still_kills_on_physical_route(self):
        self.processes.available = [1]
        self.pulse()
        self.guard._step()
        self.assertEqual(self.processes.terminated, [1])
        self.assertIn("ipv4_bypass", self.guard.status()["reason_codes"])

    def test_gateway_mode_physical_route_and_no_utun_is_safe(self):
        self.guard.set_network_mode("gateway")
        self.processes.available = [1]
        self.pulse()
        self.guard._step()
        status = self.guard.status()
        self.assertEqual(self.processes.terminated, [])
        self.assertEqual(status["status"], "safe")
        self.assertNotIn("tun_down", status["reason_codes"])
        self.assertNotIn("ipv4_bypass", status["reason_codes"])
        self.assertEqual(status["network_mode"], "gateway")

    def test_gateway_mode_still_kills_on_restricted_egress(self):
        self.guard.set_network_mode("gateway")
        self.processes.available = [7]
        self.pulse(loc="CN")
        self.guard._step()
        self.assertEqual(self.processes.terminated, [7])
        self.assertIn("restricted_egress", self.guard.status()["reason_codes"])

    def test_gateway_mode_keeps_physical_ipv6_bypass(self):
        self.network.reasons = ["ipv4_bypass", "ipv6_bypass"]
        self.guard.set_network_mode("gateway")
        self.pulse()
        self.guard._step()
        codes = self.guard.status()["reason_codes"]
        self.assertIn("ipv6_bypass", codes)
        self.assertNotIn("ipv4_bypass", codes)

    def test_unknown_mode_rejected(self):
        with self.assertRaises(ValueError):
            self.guard.set_network_mode("vpn")


class GatewayServerTests(unittest.TestCase):
    def test_prefs_validate_network_mode(self):
        self.assertEqual(server.PREFS_DEFAULTS["network_mode"], "local_tun")
        self.assertEqual(server._validate_prefs({"network_mode": "gateway"})["network_mode"], "gateway")
        with self.assertRaises(ValueError):
            server._validate_prefs({"network_mode": "bogus"})

    def test_apply_gateway_mode_relaxes_only_local_tun_checks(self):
        cats = {
            "routing_leaks": {"checks": [
                {"id": "killswitch_routes", "status": "FAIL", "severity": "high", "observed": "x", "detail": "d"},
                {"id": "ipv6_leak", "status": "FAIL", "severity": "critical", "observed": "x", "detail": "d"},
                {"id": "udp_stun_leak", "status": "FAIL", "severity": "critical", "observed": "x", "detail": "d"},
            ]},
            "os_system": {"checks": [
                {"id": "mac_nwi_priority", "status": "FAIL", "severity": "high", "observed": "x", "detail": "d"},
                {"id": "mac_ipv6_disabled", "status": "FAIL", "severity": "high", "observed": "x", "detail": "d"},
            ]},
            "clash_proxy": {"checks": [
                {"id": "proxy_0_ipv6", "status": "WARN", "severity": "high", "observed": "x", "detail": "d"},
                {"id": "clash_tun_cfg", "status": "WARN", "severity": "high", "observed": "x", "detail": "d"},
            ]},
        }
        server._apply_gateway_mode(cats)
        by_id = {c["id"]: c for cat in cats.values() for c in cat["checks"]}
        for relaxed in ("killswitch_routes", "mac_nwi_priority", "proxy_0_ipv6", "clash_tun_cfg"):
            self.assertEqual(by_id[relaxed]["status"], "INFO", relaxed)
        # Real exit/leak checks are never relaxed
        for kept in ("ipv6_leak", "udp_stun_leak", "mac_ipv6_disabled"):
            self.assertEqual(by_id[kept]["status"], "FAIL", kept)
        self.assertEqual(cats["routing_leaks"]["checks"][0]["id"], "network_mode")
        gate = server.build_preflight_gate(cats, {"loc": "US"}, [])
        self.assertFalse(any("未走 TUN 虚拟网卡" in r for r in gate["block_reasons"]))
        self.assertTrue(any("UDP STUN" in r for r in gate["block_reasons"]))  # real leaks still block

    def test_pulse_gateway_mode_no_tun_offline_anomaly(self):
        trace = {"ok": True, "ip": "8.8.8.8", "loc": "US", "colo": "DFW"}
        with patch.object(server, "_trace_neutral_cloudflare", return_value=trace), \
             patch.object(server, "_check_tun_cross_platform", return_value=(False, [], [], [])), \
             patch.object(server, "_append_pulse_log"), \
             patch.object(server, "get_prefs", return_value={**server.PREFS_DEFAULTS, "network_mode": "gateway"}):
            event = server._run_pulse("US")["event"]
        self.assertNotIn("TUN隧道离线", event["anomaly_reasons"])
        self.assertEqual(event["network_mode"], "gateway")

    def test_detect_recommends_local_tun_when_proxy_process_runs(self):
        ps_out = ("/Applications/Clash.app/Contents/MacOS/Clash\n"
                  "/Applications/RegionGuard.app/Contents/MacOS/RegionGuard\n/usr/sbin/cfprefsd\n")
        with patch.object(server, "IS_WINDOWS", False), patch.object(server, "IS_MACOS", True), \
             patch.object(server, "run_cmd", return_value=(0, ps_out, "")), \
             patch.object(server.mac_platform, "mac_check_tun_details", return_value={"tun_up": True}):
            det = server.detect_network_mode()
        self.assertEqual(det["recommended"], "local_tun")
        self.assertEqual(det["proxy_clients"], ["Clash"])
        self.assertNotIn("/Applications", str(det))  # no paths leak

    def test_detect_recommends_gateway_when_nothing_local(self):
        with patch.object(server, "IS_WINDOWS", False), patch.object(server, "IS_MACOS", True), \
             patch.object(server, "run_cmd", return_value=(0, "/usr/sbin/cfprefsd\n/sbin/launchd\n", "")), \
             patch.object(server.mac_platform, "mac_check_tun_details", return_value={"tun_up": False}):
            det = server.detect_network_mode()
        self.assertEqual(det["recommended"], "gateway")
        self.assertFalse(det["local_proxy_running"])

    def test_consistency_check_flags_wrong_mode(self):
        running = {"local_proxy_running": True, "reason": "检测到本机正在运行 Clash"}
        idle = {"local_proxy_running": False, "reason": "本机未发现代理"}
        self.assertEqual(server.network_mode_consistency_check("gateway", running)["status"], "WARN")
        self.assertEqual(server.network_mode_consistency_check("local_tun", idle)["status"], "INFO")
        self.assertEqual(server.network_mode_consistency_check("local_tun", running)["status"], "PASS")
        self.assertEqual(server.network_mode_consistency_check("gateway", idle)["status"], "PASS")


if __name__ == "__main__":
    unittest.main()
