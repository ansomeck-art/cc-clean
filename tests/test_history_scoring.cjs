const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');

const source = fs.readFileSync(require.resolve('../static/app.js'), 'utf8');
const boot = '  // Boot\n  initManualChecklist();\n  refreshMonitorStatus();\n  runFullScan();';
assert.ok(source.includes(boot));

function harness() {
  const elements = new Map();
  const element = (id) => {
    if (!elements.has(id)) elements.set(id, { value: 'US', innerHTML: '', textContent: '',
      style: {}, className: '', addEventListener() {},
      classList: { add() {}, remove() {}, toggle() {} } });
    return elements.get(id);
  };
  const context = { document: { getElementById: element, querySelectorAll: () => [] },
    setInterval() {}, clearInterval() {},
    fetch: async () => ({ ok: true, json: async () => ({}) }) };
  vm.runInNewContext(source.replace(boot, `  globalThis.renderFixture = (report, browser = null, filter = "all") => {
    lastReport = report; browserCategory = browser; currentFilter = filter;
    renderSummary(report, browser); renderCategories();
  };`), context);
  return {element, render(input, browser = null, filter = 'all') {
    const all = {...input.categories, ...(browser ? {browser_live: browser} : {})};
    const summary = JSON.parse(require('node:child_process').execFileSync(process.env.REGIONGUARD_TEST_PYTHON || (process.platform === 'win32' ? 'python' : 'python3'),
      ['-B','-c','import json,sys;from scan_diagnostics import current_scan_summary;from scan_report import verdict_for;s=current_scan_summary(json.load(sys.stdin));print(json.dumps(dict(s,verdict=verdict_for(s,"GO"))))'],
      {input: JSON.stringify(all), cwd: require('node:path').resolve(__dirname, '..')}));
    context.renderFixture({...input, ...summary, provisional: false, preflight_gate: {status:"GO"}}, browser, filter);
  }};
}

function check(id, status, severity = 'low', extra = {}) {
  return { id, title: id, status, severity, observed: `${id}: region=2; banned=1; telemetry=8`,
    detail: `Details for ${id}`, ...extra };
}
function report(checks, extra = {}) {
  return { target: { code: 'US', name: 'United States' }, egress_summary: { loc: 'US' },
    categories: { fixture: { title: 'Fixture category', checks } }, ...extra };
}
const historical = [
  check('service_response_diagnostics', 'WARN', 'low', { evidence_scope: 'historical' }),
  check('claude_service_refusal', 'FAIL', 'critical', { evidence_scope: 'historical' }),
  check('claude_logs', 'FAIL', 'high', { evidence_scope: 'historical' }),
];

let cases = 0;
function test(name, run) {
  try { run(); cases += 1; }
  catch (error) { error.message = `${name}: ${error.message}`; throw error; }
}

test('historical FAIL/WARN stay visible but do not affect current score or red verdict', () => {
  const h = harness();
  const input = report(historical, { counts: { FAIL: 99, WARN: 99 }, overall_score: 0, grade: 'D' });
  const before = JSON.stringify(input);
  h.render(input);
  assert.equal(h.element('scoreValue').textContent, '100');
  assert.equal(h.element('cntFail').textContent, '0');
  assert.equal(h.element('cntWarn').textContent, '0');
  assert.match(h.element('redlinePill').textContent, /当前致命红线: 0/);
  assert.match(h.element('gradeBadge').textContent, /当前 S 级/);
  assert.equal(h.element('scoreRingFill').style.stroke, 'var(--pass)');
  assert.match(h.element('verdictDesc').textContent, /历史提示 3 项.*原 FAIL 2.*WARN 1/);
  assert.match(h.element('verdictDesc').textContent, /历史项扣分 0/);
  assert.doesNotMatch(h.element('verdictTitle').textContent, /致命|故障/);
  for (const item of historical) {
    assert.match(h.element('deductionBody').innerHTML, new RegExp(item.id));
    assert.match(h.element('categoriesContainer').innerHTML, new RegExp(item.detail));
    assert.match(h.element('categoriesContainer').innerHTML, /region=2; banned=1; telemetry=8/);
  }
  assert.match(h.element('deductionBody').innerHTML, /badge fail/);
  assert.match(h.element('deductionBody').innerHTML, /badge warn/);
  assert.match(h.element('deductionBody').innerHTML, /历史红码/);
  assert.equal((h.element('deductionBody').innerHTML.match(/0（历史）/g) || []).length, 3);
  assert.doesNotMatch(h.element('deductionBody').innerHTML, /所有已检维度全部通过/);
  assert.match(h.element('deductionBody').innerHTML, /未验证项不等于全部通过/);
  const header = h.element('categoriesContainer').innerHTML.split('check-item')[0];
  assert.match(header, /当前 <span class="badge info">INFO/);
  assert.equal(JSON.stringify(input), before, 'rendering must not rewrite historical statuses or counts');
});

test('current high and low WARN still deduct while history does not', () => {
  const h = harness();
  h.render(report([...historical, check('proxy_latency', 'WARN', 'high'), check('power_wake', 'WARN')]));
  assert.equal(h.element('scoreValue').textContent, '92');
  assert.equal(h.element('cntWarn').textContent, '2');
  assert.equal(h.element('cntFail').textContent, '0');
  assert.match(h.element('scoreFormulaText').textContent, /总扣 8 分/);
  assert.match(h.element('scoreFormulaText').textContent, /历史项扣分 0/);
  assert.match(h.element('gradeBadge').textContent, /B 级/);
  assert.equal(h.element('scoreRingFill').style.stroke, 'var(--warn)');
});

test('a current critical FAIL still produces the original deduction and red verdict', () => {
  const h = harness();
  h.render(report([...historical, check('ipv6_leak', 'FAIL', 'critical')]));
  assert.equal(h.element('scoreValue').textContent, '70');
  assert.equal(h.element('cntFail').textContent, '1');
  assert.match(h.element('redlinePill').textContent, /当前致命红线: 1/);
  assert.match(h.element('gradeBadge').textContent, /D 级/);
  assert.equal(h.element('scoreRingFill').style.stroke, 'var(--fail)');
  assert.match(h.element('deductionBody').innerHTML, /-30/);
  assert.match(h.element('deductionBody').innerHTML, /历史红码/);
});

test('a current noncritical FAIL still affects grade even when score remains high', () => {
  const h = harness();
  h.render(report([...historical, check('domain_consistency', 'FAIL', 'high')]));
  assert.equal(h.element('scoreValue').textContent, '85');
  assert.equal(h.element('cntFail').textContent, '1');
  assert.match(h.element('gradeBadge').textContent, /C 级/);
  assert.match(h.element('verdictTitle').textContent, /故障/);
});

test('missing or unknown scope on any historical-view id retains the original risk rules', () => {
  for (const id of ['service_response_diagnostics', 'claude_service_refusal', 'claude_logs']) {
    for (const scope of [undefined, null, false, 'Historical', 'current', 'unknown', [], {}]) {
      const h = harness();
      h.render(report([check(id, 'FAIL', 'critical', { evidence_scope: scope })]));
      assert.equal(h.element('scoreValue').textContent, '70', `${id} must not suppress unknown scope`);
      assert.equal(h.element('cntFail').textContent, '1');
      assert.doesNotMatch(h.element('scoreFormulaText').textContent, /历史提示/);
    }
  }
});

test('an unapproved id cannot bypass current scoring by claiming a historical scope', () => {
  const h = harness();
  h.render(report([check('restricted_egress', 'FAIL', 'critical', { evidence_scope: 'historical' })]));
  assert.equal(h.element('scoreValue').textContent, '70');
  assert.equal(h.element('cntFail').textContent, '1');
});

test('current browser checks remain part of the score', () => {
  const h = harness();
  const browser = { title: 'Live browser', checks: [check('browser_webrtc', 'FAIL', 'critical')] };
  h.render(report(historical), browser);
  assert.equal(h.element('scoreValue').textContent, '70');
  assert.equal(h.element('cntFail').textContent, '1');
  assert.match(h.element('deductionBody').innerHTML, /browser_webrtc/);
});

test('issue and FAIL filters preserve original historical entries', () => {
  const h = harness();
  h.render(report(historical), null, 'issues');
  assert.match(h.element('categoriesContainer').innerHTML, /service_response_diagnostics/);
  assert.match(h.element('categoriesContainer').innerHTML, /claude_service_refusal/);
  assert.match(h.element('categoriesContainer').innerHTML, /claude_logs/);
  h.render(report(historical), null, 'fail');
  assert.doesNotMatch(h.element('categoriesContainer').innerHTML, /service_response_diagnostics/);
  assert.match(h.element('categoriesContainer').innerHTML, /claude_service_refusal/);
  assert.match(h.element('categoriesContainer').innerHTML, /claude_logs/);
  assert.match(h.element('categoriesContainer').innerHTML, /历史提示 2 项/);
  assert.match(h.element('categoriesContainer').innerHTML, /badge fail/);
  assert.equal(h.element('scoreValue').textContent, '100');
});

test('historical details are escaped and the original code/count text remains visible', () => {
  const h = harness();
  h.render(report([check('claude_logs', 'FAIL', 'critical', { evidence_scope: 'historical',
    title: '<script>history</script>', observed: '<img src=x onerror=boom> banned=1',
    detail: 'region_blocked: historical only' })]));
  for (const id of ['deductionBody', 'categoriesContainer']) {
    assert.doesNotMatch(h.element(id).innerHTML, /<script>|<img /);
    assert.match(h.element(id).innerHTML, /&lt;script&gt;/);
    assert.match(h.element(id).innerHTML, /banned=1/);
  }
  assert.match(h.element('categoriesContainer').innerHTML, /region_blocked: historical only/);
});

test('historical PASS and INFO are also separate from current check counters', () => {
  const h = harness();
  h.render(report([check('claude_logs', 'INFO', 'low', { evidence_scope: 'historical' }),
    check('service_response_diagnostics', 'PASS', 'low', { evidence_scope: 'historical' }),
    check('current_info', 'INFO'), check('current_pass', 'PASS')]));
  assert.equal(h.element('cntInfo').textContent, '1');
  assert.equal(h.element('cntPass').textContent, '1');
  assert.match(h.element('scoreFormulaText').textContent, /历史提示 2 项/);
});

test('legacy historical-view WARN without an explicit scope still deducts', () => {
  const h = harness();
  h.render(report([check('claude_logs', 'WARN')]));
  assert.equal(h.element('scoreValue').textContent, '98');
  assert.equal(h.element('cntWarn').textContent, '1');
  assert.doesNotMatch(h.element('deductionBody').innerHTML, /0（历史）/);
});

test('startup proxy history is visible without becoming current route evidence', () => {
  const h = harness();
  h.render(report([check('claude_startup_proxy', 'WARN', 'high', { evidence_scope: 'historical' })]));
  assert.equal(h.element('scoreValue').textContent, '100');
  assert.equal(h.element('cntWarn').textContent, '0');
  assert.match(h.element('deductionBody').innerHTML, /claude_startup_proxy/);
  assert.match(h.element('deductionBody').innerHTML, /0（历史）/);
  h.render(report([check('claude_startup_proxy', 'WARN', 'high')]));
  assert.equal(h.element('scoreValue').textContent, '94');
});

console.log(`Historical scoring: ${cases} fixture groups passed; original statuses visible, current risks still deduct`);
