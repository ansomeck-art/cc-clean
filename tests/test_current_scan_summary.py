"""Current scoring stays separate from three views of historical log evidence."""
import copy
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from scan_diagnostics import current_scan_summary


HISTORICAL_IDS = ('service_response_diagnostics', 'claude_service_refusal', 'claude_logs')
STATES = ('PASS', 'WARN', 'FAIL', 'INFO')


def finding(identifier, status='FAIL', severity='high', **extra):
    return dict(id=identifier, title='Synthetic check', status=status, severity=severity,
                observed='SYNTHETIC-HISTORICAL-EVIDENCE' if extra.get('evidence_scope') == 'historical'
                else 'Synthetic current observation', **extra)


def category(*checks):
    return dict(title='Synthetic category', checks=list(checks))


class CurrentScanSummaryTests(unittest.TestCase):
    def summary(self, categories):
        result = current_scan_summary(categories)
        self.assertTrue({'counts', 'redline_count', 'overall_score', 'grade', 'total_penalty',
                         'deductions', 'historical_counts', 'historical_findings'} <= result.keys())
        self.assertEqual(set(result['counts']), set(STATES))
        self.assertEqual(set(result['historical_counts']), set(STATES))
        self.assertGreaterEqual(result['overall_score'], 0)
        self.assertLessEqual(result['overall_score'], 100)
        return result

    def history(self):
        return [finding(HISTORICAL_IDS[0], 'FAIL', 'critical', evidence_scope='historical'),
                finding(HISTORICAL_IDS[1], 'FAIL', 'high', evidence_scope='historical'),
                finding(HISTORICAL_IDS[2], 'WARN', 'high', evidence_scope='historical')]

    def test_empty_scan_has_no_penalty_or_hidden_historical_findings(self):
        result = self.summary({})
        self.assertEqual(result['counts'], dict.fromkeys(STATES, 0))
        self.assertEqual(result['historical_counts'], dict.fromkeys(STATES, 0))
        self.assertEqual((result['redline_count'], result['total_penalty'], result['overall_score'], result['grade']),
                         (0, 0, 100, 'S'))
        self.assertEqual(result['deductions'], [])
        self.assertEqual(result['historical_findings'], [])

    def test_existing_current_penalties_and_redline_rules_are_preserved(self):
        result = self.summary({'current': category(
            finding('critical_current', 'FAIL', 'critical'), finding('high_current', 'FAIL', 'high'),
            finding('warn_high', 'WARN', 'high'), finding('warn_low', 'WARN', 'low'),
            finding('pass_current', 'PASS', 'low'), finding('info_current', 'INFO', 'low'))})
        self.assertEqual(result['counts'], dict(PASS=1, WARN=2, FAIL=2, INFO=1))
        self.assertEqual((result['total_penalty'], result['overall_score'], result['redline_count'], result['grade']),
                         (53, 47, 1, 'D'))
        self.assertEqual([row['points'] for row in result['deductions']], [30, 15, 6, 2])

    def test_three_historical_views_do_not_count_or_deduct_current_risk(self):
        historical = self.history()
        result = self.summary({'logs': category(*historical)})
        self.assertEqual(result['counts'], dict.fromkeys(STATES, 0))
        self.assertEqual(result['historical_counts'], dict(PASS=0, WARN=1, FAIL=2, INFO=0))
        self.assertEqual((result['total_penalty'], result['overall_score'], result['redline_count'], result['grade']),
                         (0, 100, 0, 'S'))
        self.assertEqual(result['deductions'], [])
        self.assertEqual(len(result['historical_findings']), 3)
        by_id = {row['id']: row for row in result['historical_findings']}
        for original in historical:
            for key in ('status', 'severity', 'observed'):
                self.assertEqual(by_id[original['id']][key], original[key])
            self.assertEqual(by_id[original['id']]['points'], 0)

    def test_historical_pass_and_info_remain_visible_without_becoming_current_counts(self):
        historical = [finding('claude_logs', 'INFO', 'low', evidence_scope='historical'),
                      finding('claude_service_refusal', 'PASS', 'low', evidence_scope='historical')]
        result = self.summary({'logs': category(*historical)})
        self.assertEqual(result['counts'], dict.fromkeys(STATES, 0))
        self.assertEqual(result['historical_counts'], dict(PASS=1, WARN=0, FAIL=0, INFO=1))
        self.assertEqual((result['total_penalty'], result['overall_score'], result['grade']), (0, 100, 'S'))
        self.assertEqual(result['deductions'], [])
        self.assertEqual(len(result['historical_findings']), 2)
        self.assertTrue(all(row['points'] == 0 for row in result['historical_findings']))
        self.assertEqual({row['status'] for row in result['historical_findings']}, {'PASS', 'INFO'})

    def test_historical_views_across_categories_do_not_reappear_as_current_deductions(self):
        historical = self.history()
        result = self.summary({'one': category(historical[0]), 'two': category(historical[1]),
                               'three': category(historical[2], finding('current_warning', 'WARN', 'low'))})
        self.assertEqual(result['counts'], dict(PASS=0, WARN=1, FAIL=0, INFO=0))
        self.assertEqual(result['total_penalty'], 2)
        self.assertEqual(result['overall_score'], 98)
        self.assertEqual([row['id'] for row in result['deductions']], ['current_warning'])
        self.assertEqual(len(result['historical_findings']), 3)

    def test_matching_log_id_without_historical_scope_still_deducts(self):
        for identifier in HISTORICAL_IDS:
            with self.subTest(identifier=identifier):
                result = self.summary({'current': category(finding(identifier, 'FAIL', 'critical'))})
                self.assertEqual(result['counts']['FAIL'], 1)
                self.assertEqual(result['redline_count'], 1)
                self.assertEqual(result['total_penalty'], 30)
                self.assertEqual(result['grade'], 'D')
                self.assertEqual(result['historical_findings'], [])

    def test_current_unknown_or_malformed_scope_cannot_bypass_a_critical_risk(self):
        for scope in (None, 'current', 'unknown', '', 'Historical', 'historical ', True, [], {}):
            with self.subTest(scope=scope):
                result = self.summary({'current': category(finding(
                    'claude_logs', 'FAIL', 'critical', evidence_scope=scope))})
                self.assertEqual(result['counts']['FAIL'], 1)
                self.assertEqual((result['total_penalty'], result['redline_count'], result['grade']), (30, 1, 'D'))
                self.assertEqual(result['historical_findings'], [])

    def test_historical_marker_on_non_allowlisted_id_cannot_bypass_current_failure(self):
        for identifier in ('ip_reputation_signals', 'geoip_consistency', 'edns_leak',
                           'claude_logs_extra', 'CLAUDE_LOGS', 'unknown_check'):
            with self.subTest(identifier=identifier):
                result = self.summary({'current': category(finding(
                    identifier, 'FAIL', 'critical', evidence_scope='historical'))})
                self.assertEqual(result['counts']['FAIL'], 1)
                self.assertEqual((result['total_penalty'], result['redline_count']), (30, 1))
                self.assertEqual(result['historical_findings'], [])

    def test_category_or_nested_historical_marker_does_not_reclassify_a_check(self):
        check = finding('claude_logs', 'FAIL', 'critical', evidence={'scope': 'historical'})
        logs = category(check)
        logs['evidence_scope'] = 'historical'
        result = self.summary({'logs': logs})
        self.assertEqual(result['counts']['FAIL'], 1)
        self.assertEqual((result['total_penalty'], result['redline_count']), (30, 1))
        self.assertEqual(result['historical_findings'], [])

    def test_live_reputation_failure_stays_current_beside_historical_refusal(self):
        result = self.summary({'live': category(finding('ip_reputation_signals', 'FAIL', 'high')),
                               'logs': category(*self.history())})
        self.assertEqual(result['counts'], dict(PASS=0, WARN=0, FAIL=1, INFO=0))
        self.assertEqual((result['total_penalty'], result['overall_score'], result['redline_count'], result['grade']),
                         (15, 85, 0, 'C'))
        self.assertEqual([row['id'] for row in result['deductions']], ['ip_reputation_signals'])

    def test_historical_and_current_instances_of_same_log_id_are_not_conflated(self):
        result = self.summary({'logs': category(
            finding('claude_logs', 'FAIL', 'critical', evidence_scope='historical'),
            finding('claude_logs', 'WARN', 'high', evidence_scope='current'))})
        self.assertEqual(result['counts'], dict(PASS=0, WARN=1, FAIL=0, INFO=0))
        self.assertEqual(result['historical_counts']['FAIL'], 1)
        self.assertEqual((result['total_penalty'], result['redline_count']), (6, 0))
        self.assertEqual(len(result['deductions']), 1)
        self.assertEqual(len(result['historical_findings']), 1)

    def test_grade_semantics_for_current_risks_remain_unchanged(self):
        cases = (
            ([finding('low_1', 'WARN', 'low')], 98, 'S'),
            ([finding('low_%s' % i, 'WARN', 'low') for i in range(3)], 94, 'A'),
            ([finding('high', 'WARN', 'high')], 94, 'B'),
            ([finding('low_%s' % i, 'WARN', 'low') for i in range(8)], 84, 'B'),
            ([finding('fail', 'FAIL', 'high')], 85, 'C'),
            ([finding('critical', 'FAIL', 'critical')], 70, 'D'),
        )
        for checks, score, grade in cases:
            with self.subTest(score=score, grade=grade, count=len(checks)):
                result = self.summary({'current': category(*checks)})
                self.assertEqual((result['overall_score'], result['grade']), (score, grade))

    def test_total_penalty_is_retained_but_score_clamps_at_zero(self):
        result = self.summary({'current': category(*[
            finding('fail_%s' % i, 'FAIL', 'high') for i in range(10)])})
        self.assertEqual((result['total_penalty'], result['overall_score'], result['grade']), (150, 0, 'D'))
        self.assertEqual(result['counts']['FAIL'], 10)

    def test_summary_does_not_modify_original_historical_observations(self):
        categories = {'logs': category(*self.history()), 'current': category(finding('live', 'WARN', 'high'))}
        before = copy.deepcopy(categories)
        with patch('builtins.open', side_effect=AssertionError('unexpected file IO')), \
                patch('socket.socket', side_effect=AssertionError('unexpected network IO')), \
                patch('subprocess.run', side_effect=AssertionError('unexpected subprocess')):
            self.summary(categories)
        self.assertEqual(categories, before)

    def test_startup_proxy_history_requires_scope_and_does_not_describe_current_route(self):
        historical = finding('claude_startup_proxy', 'WARN', 'high', evidence_scope='historical')
        result = self.summary({'logs': category(historical)})
        self.assertEqual((result['overall_score'], result['counts']['WARN']), (100, 0))
        self.assertEqual(result['historical_findings'][0]['status'], 'WARN')
        self.assertEqual(result['historical_findings'][0]['points'], 0)
        historical.pop('evidence_scope')
        result = self.summary({'logs': category(historical)})
        self.assertEqual((result['overall_score'], result['counts']['WARN']), (94, 1))


if __name__ == '__main__':
    unittest.main()
