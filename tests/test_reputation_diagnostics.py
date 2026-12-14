"""Synthetic source opinions only; no real IP, DNS, configuration or requests."""
import builtins
import json
from pathlib import Path
import socket
import subprocess
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from reputation_diagnostics import (MAX_GEOIP_ROWS, NETWORK_TYPES, SOURCE_IDS,
                                    build_reputation_diagnostics as diagnose)


def row(result, source_id):
    return next(item for item in result["sources"] if item["id"] == source_id)


class ReputationDiagnosticsTests(unittest.TestCase):
    def test_current_source_disagreement_remains_warn_with_correct_attribution(self):
        result = diagnose(proxycheck={"proxy": "no", "type": "Business"},
                          ipapi={"status": "OK", "proxy": True, "hosting": False},
                          ipapi_is={"status": "ERR"}, warp="off")
        self.assertEqual(result["status"], "WARN")
        self.assertEqual(result["evidence"]["positive_source_ids"], ["ip_api"])
        self.assertEqual(result["evidence"]["negative_source_ids"], ["proxycheck"])
        self.assertIn("ipapi_is", result["evidence"]["unknown_source_ids"])
        self.assertEqual(row(result, "proxycheck")["network_type"], "business")
        self.assertEqual(row(result, "proxycheck")["hosting"], "unknown")
        self.assertEqual(row(result, "ip_api")["hosting"], "negative")
        self.assertIn("reputation_sources_disagree", result["reason_codes"])
        self.assertIn("肯定来源：ip-api.com", result["detail"])
        self.assertIn("否定来源：proxycheck.io", result["detail"])
        self.assertIn("Business".lower(), row(result, "proxycheck")["network_type"])
        self.assertNotIn("极易", result["detail"])

    def test_business_allocation_is_not_a_hosting_or_proxy_positive(self):
        result = diagnose(proxycheck={"proxy": "no", "type": "Business"}, rdns_state="present")
        self.assertEqual(result["status"], "INFO")
        self.assertIn("business_allocation", result["weak_signals"])
        self.assertEqual(result["counts"]["positive"], 0)
        self.assertEqual(result["counts"]["hosting"], 0)
        self.assertNotIn("third_party_proxy_positive", result["reason_codes"])

    def test_business_without_a_proxy_verdict_does_not_become_pass(self):
        result = diagnose(proxycheck={"type": "Business"})
        self.assertEqual(result["status"], "INFO")
        self.assertEqual(result["counts"]["negative"], 0)

    def test_no_valid_source_is_unknown_info_never_pass(self):
        for kwargs in ({}, {"proxycheck": {}}, {"ipapi": {"status": "ERR"}},
                       {"ipapi_is": {"status": "error", "is_proxy": True}},
                       {"proxycheck": {"status": "denied", "proxy": "yes"}},
                       {"warp": "unknown"}):
            with self.subTest(kwargs=kwargs):
                result = diagnose(**kwargs)
                self.assertEqual(result["status"], "INFO")
                self.assertEqual(result["counts"]["unknown"], len(SOURCE_IDS) - 1)
                self.assertNotIn("blackbox", result["evidence"]["unknown_source_ids"])
                self.assertEqual(result["counts"]["positive"], 0)

    def test_hosting_only_warn_is_not_a_proxy_hit(self):
        result = diagnose(ipapi={"status": "OK", "proxy": False, "hosting": True})
        self.assertEqual(result["status"], "WARN")
        self.assertEqual(result["evidence"]["positive_source_ids"], [])
        self.assertEqual(result["evidence"]["hosting_source_ids"], ["ip_api"])
        self.assertEqual(row(result, "ip_api")["proxy"], "negative")
        self.assertNotIn("third_party_proxy_positive", result["reason_codes"])

    def test_proxy_and_hosting_opinions_stay_independent(self):
        result = diagnose(ipapi={"status": "OK", "proxy": True, "hosting": False})
        self.assertEqual(row(result, "ip_api")["proxy"], "positive")
        self.assertEqual(row(result, "ip_api")["hosting"], "negative")
        self.assertEqual(result["status"], "WARN")

    def test_legacy_ipapi_is_combined_proxy_alias_is_not_used_as_proxy_evidence(self):
        result = diagnose(ipapi_is={"status": "OK", "proxy": True, "is_datacenter": True,
                                    "is_proxy": False, "is_vpn": False, "is_tor": False})
        self.assertEqual(result["status"], "WARN")
        self.assertEqual(row(result, "ipapi_is")["assessment"], "negative")
        self.assertEqual(result["evidence"]["positive_source_ids"], [])
        self.assertEqual(result["evidence"]["hosting_source_ids"], ["ipapi_is"])

    def test_explicit_existing_hard_proxy_markers_keep_fail_policy(self):
        for kwargs, source_id in (({"proxycheck": {"proxy": "yes", "type": "VPN"}}, "proxycheck"),
                                  ({"warp": "on"}, "cloudflare_warp"),
                                  ({"warp": "plus"}, "cloudflare_warp"),
                                  ({"ipapi_is": {"status": "OK", "is_proxy": True}}, "ipapi_is"),
                                  ({"ipapi_is": {"status": "OK", "is_vpn": True}}, "ipapi_is")):
            with self.subTest(source=source_id):
                result = diagnose(**kwargs)
                self.assertEqual(result["status"], "FAIL")
                self.assertIn(source_id, result["evidence"]["hard_source_ids"])
                self.assertIn("不是", result["detail"])
                self.assertNotIn("极易", result["detail"])

    def test_explicit_tor_and_abuse_keep_critical_policy(self):
        for field in ("is_tor", "is_abuser"):
            result = diagnose(ipapi_is={"status": "OK", field: True})
            self.assertEqual(result["status"], "FAIL")
            self.assertEqual(result["severity"], "critical")

    def test_abuse_fail_observation_names_the_actual_non_proxy_reason(self):
        result = diagnose(ipapi_is={"status": "OK", "is_abuser": True, "is_proxy": False,
                                    "is_vpn": False, "is_tor": False, "is_datacenter": False})
        self.assertEqual(result["status"], "FAIL")
        self.assertIn("滥用", result["observed"])
        self.assertNotIn("未报告代理", result["observed"])
        self.assertEqual(result["evidence"]["positive_source_ids"], [])
        self.assertEqual(result["evidence"]["abuse_source_ids"], ["ipapi_is"])

    def test_partial_negative_coverage_is_info_not_a_green_full_verification(self):
        result = diagnose(proxycheck={"proxy": "no"})
        self.assertEqual(result["status"], "INFO")
        self.assertIn("reputation_partial", result["reason_codes"])
        self.assertGreater(result["counts"]["unknown"], 0)
        self.assertIn("未确认", result["observed"])

    def test_hard_positive_is_not_erased_by_another_source_negative(self):
        result = diagnose(proxycheck={"proxy": "yes"}, ipapi={"status": "OK", "proxy": False})
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(result["evidence"]["source_conflict"])

    def test_blackbox_listing_with_three_negative_proxy_results_is_an_independent_warning(self):
        result = diagnose(blackbox="Y", proxycheck={"proxy": "no", "type": "Residential"},
                          ipapi={"status": "OK", "proxy": False},
                          ip2location={"status": "OK", "proxy": False}, warp="off")
        self.assertEqual((result["status"], result["severity"]), ("WARN", "low"))
        self.assertEqual(result["evidence"]["blackbox_listing"], "listed")
        self.assertIn("blackbox_listed", result["reason_codes"])
        self.assertNotIn("third_party_proxy_positive", result["reason_codes"])
        self.assertFalse(result["evidence"]["source_conflict"])
        self.assertFalse(result["evidence"]["positive_source_ids"])
        self.assertFalse(result["evidence"]["hard_source_ids"])
        self.assertEqual(row(result, "blackbox")["proxy"], "unknown")
        self.assertIn("Blackbox", result["observed"])
        self.assertIn("住宅", result["detail"])
        self.assertIn("3 家未标记", result["observed"])
        self.assertIn("2 家未核实", result["observed"])

    def test_blackbox_non_hit_and_failures_cannot_clear_proxy_or_imply_conflict(self):
        for raw, listing in [("N", "not_listed"), ("E", "unknown"), ("", "unknown"),
                             ("YSECRET", "unknown"), (True, "unknown"), (None, "unknown")]:
            with self.subTest(raw=raw):
                result = diagnose(blackbox=raw)
                self.assertEqual(result["status"], "INFO")
                self.assertEqual(result["evidence"]["blackbox_listing"], listing)
                self.assertFalse(result["evidence"]["negative_source_ids"])
                self.assertNotIn("YSECRET", str(result))
                flagged = diagnose(blackbox=raw, proxycheck={"proxy": "yes"})
                self.assertFalse(flagged["evidence"]["source_conflict"])
                self.assertEqual(flagged["status"], "FAIL")

    def test_blackbox_does_not_mask_explicit_positive_or_invent_proxy_plus_hosting(self):
        result = diagnose(blackbox="Y", proxycheck={"proxy": "yes"}, ipapi={"proxy": False})
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(result["evidence"]["positive_source_ids"], ["proxycheck"])
        self.assertIn("proxycheck.io", result["observed"])
        self.assertIn("Blackbox", result["detail"])
        self.assertTrue(result["evidence"]["source_conflict"])
        self.assertNotIn("third_party_proxy_positive", diagnose(
            blackbox="Y", ipapi={"hosting": True})["reason_codes"])
        self.assertEqual(diagnose(blackbox="Y")["status"], "WARN")

    def test_ip2location_positive_remains_warn(self):
        for field in ("proxy", "is_proxy"):
            result = diagnose(ip2location={"status": "OK", field: True})
            self.assertEqual(result["status"], "WARN")
            self.assertEqual(result["evidence"]["positive_source_ids"], ["ip2location"])

    def test_unknown_and_string_false_do_not_become_positive_or_negative_facts(self):
        result = diagnose(ipapi={"status": "OK", "proxy": "false", "hosting": "false"},
                          ipapi_is={"status": "OK", "is_proxy": "false", "is_datacenter": "true"},
                          ip2location={"status": "OK", "proxy": 1})
        self.assertEqual(result["status"], "INFO")
        self.assertTrue(all(item["assessment"] == "unknown" for item in result["sources"]))
        self.assertFalse(result["evidence"]["hosting_source_ids"])

    def test_partial_ipapi_is_negatives_are_not_a_full_no_proxy_vpn_tor_verdict(self):
        result = diagnose(ipapi_is={"status": "OK", "is_proxy": False})
        self.assertEqual(row(result, "ipapi_is")["proxy"], "negative")
        self.assertEqual(row(result, "ipapi_is")["assessment"], "unknown")
        self.assertEqual(result["status"], "INFO")

    def test_warp_off_only_rules_out_warp_not_other_proxies(self):
        result = diagnose(ipapi={"status": "OK", "proxy": True}, warp="off")
        self.assertEqual(row(result, "cloudflare_warp")["vpn"], "negative")
        self.assertEqual(row(result, "cloudflare_warp")["assessment"], "unknown")
        self.assertFalse(result["evidence"]["source_conflict"])
        self.assertEqual(diagnose(warp="off")["status"], "INFO")

    def test_domestic_us_timezone_differences_are_only_reference(self):
        rows = [{"status": "OK", "country": "US", "timezone": zone} for zone in
                ("America/Los_Angeles", "America/New_York", "America/Detroit")]
        result = diagnose(proxycheck={"proxy": "no", "type": "Business"}, geoip_rows=rows,
                          target_country="US", rdns_state="missing")
        self.assertEqual(result["status"], "INFO")
        self.assertIn("domestic_timezone_variation", result["weak_signals"])
        self.assertIn("ptr_missing", result["weak_signals"])
        self.assertEqual(result["evidence"]["timezone_variants"], 3)
        self.assertEqual(result["counts"]["positive"], 0)

    def test_geo_country_conflicts_do_not_turn_into_leasing_or_proxy_verdicts(self):
        rows = [{"status": "OK", "country": "US", "timezone": "America/New_York"},
                {"status": "OK", "country": "CA", "timezone": "America/Toronto"}]
        result = diagnose(geoip_rows=rows, target_country="US")
        self.assertEqual(result["status"], "INFO")
        self.assertIn("geoip_country_variation", result["weak_signals"])
        self.assertNotIn("domestic_timezone_variation", result["weak_signals"])
        self.assertEqual(result["counts"]["positive"], 0)

    def test_ptr_unknown_is_not_asserted_to_be_missing(self):
        for state in ("unknown", None, "unsupported", "lookup_failed"):
            result = diagnose(rdns_state=state)
            self.assertIn("ptr_unknown", result["weak_signals"])
            self.assertNotIn("ptr_missing", result["weak_signals"])
            self.assertEqual(result["status"], "INFO")

    def test_all_weak_heuristics_alone_remain_informational(self):
        result = diagnose(rdns_state="missing", rdns_hosting=True, leasing_signal=True,
                          asn_hosting=True, registration_mismatch=True, privacy_company_signal=True)
        self.assertEqual(result["status"], "INFO")
        for key in ("ptr_missing", "ptr_naming_reference", "leasing_reference", "asn_hosting_reference",
                    "registration_difference", "privacy_company_reference"):
            self.assertIn(key, result["weak_signals"])
        self.assertFalse(result["evidence"]["positive_source_ids"])

    def test_heuristic_truthy_strings_are_not_booleans(self):
        result = diagnose(rdns_hosting="yes", asn_hosting=1, privacy_company_signal="true", leasing_signal=[])
        self.assertEqual(result["weak_signals"], ["ptr_unknown"])

    def test_untrusted_values_names_ip_ptr_and_geofeed_never_leave_output(self):
        secret = "secret-fixture-identity"
        result = diagnose(proxycheck={"proxy": "no", "type": secret, "ip": secret, "org": secret, "hostname": secret},
                          ipapi={"status": "OK", "proxy": False, "org": secret, "query": secret},
                          ipapi_is={"status": "ERR", "company_type": secret, "geofeed": secret},
                          geoip_rows=[{"status": "OK", "country": "US", "timezone": secret, "city": secret, "ip": secret}],
                          rdns_state=secret)
        serialized = json.dumps(result, ensure_ascii=False)
        self.assertNotIn(secret, serialized)
        self.assertNotIn('"ip":', serialized)
        self.assertNotIn('"org":', serialized)
        self.assertNotIn('"hostname":', serialized)
        self.assertNotIn('"geofeed":', serialized)
        self.assertEqual(row(result, "proxycheck")["network_type"], "other")

    def test_fixed_shape_and_enum_only_source_fields(self):
        result = diagnose()
        self.assertEqual([item["id"] for item in result["sources"]], list(SOURCE_IDS))
        for source in result["sources"]:
            self.assertEqual(set(source), {"id", "proxy", "hosting", "vpn", "tor", "abuse", "assessment", "network_type"})
            self.assertIn(source["network_type"], NETWORK_TYPES)
            for key in ("proxy", "hosting", "vpn", "tor", "abuse", "assessment"):
                self.assertIn(source[key], ("positive", "negative", "unknown"))

    def test_geoip_bounds_fail_closed_without_raw_fields_or_io(self):
        result = diagnose(geoip_rows=[{"status": "OK", "country": "US", "timezone": "America/New_York"}] * (MAX_GEOIP_ROWS + 1))
        self.assertTrue(result["limited"])
        self.assertEqual(result["evidence"]["countries_observed"], 1)
        self.assertTrue(diagnose(geoip_rows="not rows")["limited"])

    def test_pure_function_never_opens_files_network_or_processes(self):
        with patch.object(builtins, "open", side_effect=AssertionError("unexpected file IO")), \
                patch.object(socket, "socket", side_effect=AssertionError("unexpected network")), \
                patch.object(subprocess, "Popen", side_effect=AssertionError("unexpected process")):
            result = diagnose(ipapi={"status": "OK", "proxy": True, "hosting": False},
                              proxycheck={"proxy": "no", "type": "Business"})
        self.assertEqual(result["status"], "WARN")


if __name__ == "__main__":
    unittest.main()
