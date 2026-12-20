// Offline only. The VM cannot access a real endpoint, process or user directory.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const source = fs.readFileSync(require.resolve('../static/app.js'), 'utf8');
const html = fs.readFileSync(require.resolve('../static/index.html'), 'utf8');
const tick = () => new Promise(resolve => setImmediate(resolve));
const response = (data, status = 200) => ({ok: status === 200, status, json: async () => data});
function deferred() {
  let resolve;
  const promise = new Promise(done => { resolve = done; });
  return {promise, resolve};
}

function preview(n, extra = {}) {
  return response({
    supported: true, platform: 'macos', summary: '预览 ' + n, expires_in_sec: 300, confirm_token: 'sample-' + n,
    selected_count: 1, retained_count: 2, unverified_count: 0, manual_boundaries: [],
    process_state: 'running', running_process_names: ['应用甲'],
    groups: [{ title: '示例组', items: [
      { label: '<示例>', unit: 'records', disposition: 'selected', count: 3 },
      { label: '项目记忆', unit: 'files', disposition: 'retained', count: 2 }
    ] }],
    categories: [{ id: 'preferences', title: '偏好设置', impact: '个性设置将重置', count: 1 }],
    ...extra,
  });
}
const complete = {
  status: 'DONE_RETAINED', summary: '已按所选范围完成，含保留项', exited_apps: ['应用甲'],
  counts: {selected: 1, verified_done: 1, failed: 0, skipped: 0, unverified: 0, retained: 2, unreadable_scopes: 0},
  units: {files: 0, directories: 0, records: 3, system: 0},
};
async function harness(hash = '') {
  const calls = [];
  const elements = new Map();
  let categories = [];
  function el(id) {
    if (elements.has(id)) return elements.get(id);
    const tag = html.match(new RegExp('<[^>]*id="' + id + '"[^>]*>'))?.[0] || '';
    if (/^(cleanup|topCleanup)/.test(id)) assert.ok(tag, 'missing markup for ' + id);
    const classes = new Set((tag.match(/class="(.*?)"/)?.[1] || '').split(' '));
    const handlers = {};
    const control = {
      checked: /\bchecked\b/.test(tag), disabled: /\bdisabled\b/.test(tag), value: 'US', textContent: '',
      style: {}, focus() {}, setAttribute() {},
      classList: {add: k => classes.add(k), remove: k => classes.delete(k),
        toggle: (k, on) => on ? classes.add(k) : classes.delete(k), contains: k => classes.has(k)},
      get innerHTML() { return this.markup || ''; },
      set innerHTML(v) {
        this.markup = v;
        if (id === 'cleanupCategories') categories = [...v.matchAll(/data-category="(.*?)"(.*?)>/g)]
          .map(m => ({dataset: {category: m[1]}, checked: m[2].includes('checked')}));
      },
      addEventListener: (event, callback) => { handlers[event] = callback; },
      fire: (event = 'click') => { assert.ok(handlers[event], id + ' ' + event); handlers[event](); },
    };
    elements.set(id, control);
    return control;
  }
  const h = {el, calls, get categories() { return categories; },
    count: action => calls.filter(c => c.action === action).length,
    last: action => calls.filter(c => c.action === action).at(-1)?.body,
    respond: () => undefined,
  };
  const context = {
    location: {hash},
    document: {getElementById: el, querySelectorAll: selector => selector.startsWith('#cleanupCategories') ? categories : []},
    setTimeout(fn, ms) {
      if (ms === 300000) { h.expire = fn; return -1; }
      return setTimeout(fn, ms);
    },
    clearTimeout, setInterval() {}, clearInterval() {}, AbortController,
    fetch: async (path, options) => {
      if (!path.startsWith('/api/cleanup/')) return response({}, 503);
      const action = path.split('/').pop();
      const body = JSON.parse(options.body);
      calls.push({action, body, options});
      return h.respond(action, body) || (action === 'preview' ? preview(h.count('preview')) : response({status: 'CANCELLED'}));
    },
  };
  // Keep actual boot and full scan logic, replacing only the browser probe with a local sample.
  const app = source.replace('  // Boot', `  runBrowserLiveAudit = async () => ({checks: []});
  // Boot`);
  vm.runInNewContext(app, context);
  await tick();
  return h;
}
function confirm(h) {
  h.el('cleanupTriggerBtn').fire();
  assert.equal(h.el('cleanupConfirmBar').classList.contains('hidden'), false);
  assert.equal(h.el('cleanupConfirmBtn').disabled, false);
}
async function open(h) {
  h.el('topCleanupBtn').fire();
  await tick();
}

(async () => {
  assert.doesNotMatch(html, /还原至首次安装|环境已干净/);
  for (const id of ['topCleanupBtn','nmCleanupBtn','cleanupHeading']) {
    assert.match(html, new RegExp('id="' + id + '"[^>]*>一键清理环境<'));
  }
  assert.match(html, /RegionGuard 自身的 LaunchAgent.*Claude 启动项需要单独授权/);
  assert.doesNotMatch(source.slice(source.indexOf('async function runFullScan()'), source.indexOf('  // Event bindings')),
    /refreshCleanupPreview\(|\/api\/cleanup\//);
  {
    const h = await harness();
    h.respond = action => action === 'preview' ? preview(1, {
      process_state:'stopped', running_process_names:[],
      groups:[{title:'浏览器', items:[{label:'Safari ITP', unit:'records', count:2, disposition:'selected',
        availability:'ready', availability_detail:'未见占用，执行前会复查 <test>'}]}]
    }) : undefined;
    await open(h);
    assert.match(h.el('cleanupPreviewList').innerHTML, /执行前会复查 &lt;test&gt;/);
    confirm(h);
    assert.match(h.el('cleanupConfirmItems').textContent, /Safari ITP.*执行前会复查/);
    assert.equal(h.count('execute'), 0);
  }
  {
    const h = await harness('#cleanupCard');
    h.el('scanBtn').fire();
    await tick();
    assert.equal(h.calls.length, 0);
    assert.equal(h.el('cleanupCard').classList.contains('hidden'), false);
    h.el('cleanupRefreshBtn').fire();
    await tick();
    assert.equal(h.count('preview'), 1);
    assert.equal(h.el('cleanupConfirmBar').classList.contains('hidden'), true);
  }
  {
    const h = await harness();
    assert.equal(h.calls.length, 0);
    await open(h);
    assert.deepEqual(h.last('preview'), {include_cli: true, include_keychain: true, include_browsers: true, authorized: [], allow_quit: false});
    assert.match(h.el('cleanupPreviewList').innerHTML, /&lt;示例&gt; · 3条记录/);
    assert.match(h.el('cleanupPreviewList').innerHTML, /保留.*项目记忆/);
    assert.equal(h.categories[0].checked, false);
    confirm(h);
    h.categories[0].checked = true;
    h.el('cleanupCategories').fire('change');
    assert.equal(h.el('cleanupConfirmBtn').disabled, true);
    assert.deepEqual(h.last('cancel'), {confirm: 'sample-1'});
    await tick();
    assert.deepEqual(h.last('preview').authorized, ['preferences']);
    h.el('cleanupAllowQuit').checked = true;
    h.el('cleanupAllowQuit').fire('change');
    await tick();
    confirm(h);
    assert.match(h.el('cleanupConfirmText').textContent, /个性设置将重置/);
    assert.match(h.el('cleanupConfirmText').textContent, /正常退出 应用甲/);
    const pending = deferred();
    h.respond = action => action === 'execute' ? pending.promise : undefined;
    h.el('cleanupConfirmBtn').fire();
    h.el('cleanupConfirmBtn').fire();
    assert.equal(h.count('execute'), 1);
    assert.deepEqual(h.last('execute'), {...h.last('preview'), confirm: 'sample-3'});
    assert.equal(h.last('execute').allow_quit, true);
    assert.equal(h.el('cleanupRefreshBtn').disabled, true);
    pending.resolve(response(complete));
    await tick();
    assert.match(h.el('cleanupResultBox').textContent, /已退出的应用有 应用甲/);
    assert.match(h.el('cleanupResultBox').textContent, /已复核完成 3条记录/);
    assert.equal(h.el('cleanupTriggerBtn').disabled, true);
    for (const call of h.calls) {
      assert.equal(call.options.method, 'POST');
      assert.equal(call.options.headers['X-Region-Guard'], '1');
      assert.equal(call.options.headers['Content-Type'], 'application/json');
    }
  }
  {
    const h = await harness();
    await open(h);
    confirm(h);
    const slow = deferred();
    h.respond = action => action === 'preview' ? slow.promise : undefined;
    h.el('cleanupIncludeCli').checked = false;
    h.el('cleanupIncludeCli').fire('change');
    assert.equal(h.el('cleanupTriggerBtn').disabled, true);
    assert.equal(h.el('cleanupConfirmBar').classList.contains('hidden'), true);
    h.respond = action => action === 'preview' ? response({error: '读取受限'}, 409) : undefined;
    h.el('cleanupRefreshBtn').fire();
    await tick();
    slow.resolve(preview(2));
    await tick();
    assert.equal(h.el('cleanupBadge').textContent, '读取受限');
    assert.deepEqual(h.last('cancel'), {confirm: 'sample-2'});
    h.el('cleanupConfirmBtn').fire();
    assert.equal(h.count('execute'), 0);
    h.respond = () => undefined;
    h.el('cleanupRefreshBtn').fire();
    await tick();
    confirm(h);
    h.el('cleanupCancelBtn').fire();
    h.el('cleanupConfirmBtn').fire();
    assert.equal(h.count('execute'), 0);
    assert.deepEqual(h.last('cancel'), {confirm: 'sample-4'});
    h.el('cleanupRefreshBtn').fire();
    h.el('cleanupCloseBtn').fire();
    await tick();
    assert.deepEqual(h.last('cancel'), {confirm: 'sample-5'});
    assert.equal(h.el('cleanupTriggerBtn').disabled, true);
  }
  {
    const h = await harness();
    h.respond = () => preview(1, {selected_count: 0, confirm_token: '', unverified_count: 1,
      summary: '还有未核实范围', browser_denied_apps: ['Orion'], browser_tcc_denied: false});
    await open(h);
    assert.match(h.el('cleanupWarnings').textContent, /Orion.*未核实/);
    assert.doesNotMatch(h.el('cleanupWarnings').textContent, /Safari/);
    assert.match(h.el('cleanupBoundaries').textContent, /Orion/);
  }
  {
    const h = await harness();
    h.respond = () => preview(1, {selected_count: 0, confirm_token: '', unverified_count: 1,
      summary: '还有未核实范围', browser_tcc_denied: true, process_state: 'unknown', running_process_names: []});
    await open(h);
    assert.match(h.el('cleanupBoundaries').textContent, /Safari.*未核实/);
    assert.match(h.el('cleanupWarnings').textContent, /Safari/);
    assert.match(h.el('cleanupProcesses').textContent, /无法确认/);
    assert.equal(h.el('cleanupTriggerBtn').disabled, true);
    assert.equal(h.el('cleanupQuitWrap').classList.contains('hidden'), true);
  }
  {
    const h = await harness();
    await open(h);
    confirm(h);
    h.respond = action => {
      if (action === 'execute') throw new Error('模拟断开');
      if (action === 'cancel') return response({status: 'RUNNING', summary: '已请求停止后续操作'});
      if (action === 'status') return response({...complete, status: 'UNVERIFIED', summary: '未核实',
        counts: {...complete.counts, unverified: 1, verified_done: 0}});
    };
    h.el('cleanupConfirmBtn').fire();
    await tick();
    assert.match(h.el('cleanupResultBox').textContent, /请勿重复提交/);
    h.el('cleanupStopBtn').fire();
    await tick();
    assert.deepEqual(h.last('cancel'), {confirm: 'sample-1'});
    h.el('cleanupStatusBtn').fire();
    await tick();
    assert.deepEqual(h.last('status'), {confirm: 'sample-1'});
    assert.equal(h.count('execute'), 1);
    assert.equal(h.count('preview'), 1);
    assert.match(h.el('cleanupResultBox').textContent, /未核实 1 项/);
    assert.doesNotMatch(h.el('cleanupResultBox').className, /pass/);
  }
  {
    const h = await harness();
    await open(h);
    confirm(h);
    h.expire();
    h.el('cleanupConfirmBtn').fire();
    assert.deepEqual(h.last('cancel'), {confirm: 'sample-1'});
    assert.equal(h.count('execute'), 0);
    assert.equal(h.el('cleanupConfirmBtn').disabled, true);
    assert.match(h.el('cleanupBadge').textContent, /重新预览/);
    assert.equal(h.el('cleanupRefreshBtn').textContent, '重新预览');
    assert.match(h.el('cleanupNextStep').textContent, /预览已过期/);
    h.el('cleanupRefreshBtn').fire();
    await tick();
    assert.equal(h.count('preview'), 2);
    assert.equal(h.count('execute'), 0);
    h.el('cleanupRefreshBtn').fire();
    await tick();
    confirm(h);
    h.respond = action => action === 'execute' ? response({error: '清单变化，请重新预览'}, 409) : undefined;
    h.el('cleanupConfirmBtn').fire();
    await tick();
    assert.match(h.el('cleanupResultBox').textContent, /重新预览/);
    assert.equal(h.el('cleanupTriggerBtn').disabled, true);
  }
  {
    const h = await harness();
    await open(h);
    confirm(h);
    const pending = deferred();
    h.respond = () => pending.promise;
    h.el('cleanupConfirmBtn').fire();
    h.el('cleanupCloseBtn').fire();
    pending.resolve(response(complete));
    await tick();
    await open(h);
    assert.match(h.el('cleanupResultBox').textContent, /已按所选范围完成/);
    assert.equal(h.count('preview'), 1, 'reopening should preserve the completed result');
  }
  {
    // Ordinary cache needs no additional category or application-exit permission.
    const h = await harness('#cleanupCard');
    h.el('cleanupRefreshBtn').fire();
    await tick();
    assert.match(h.el('cleanupNextStep').textContent, /无需勾选/);
    assert.equal(h.el('cleanupSelected').textContent, '1');
    assert.equal(h.el('cleanupExtras').open, false);
    assert.equal(h.el('cleanupDetails').open, false);
    assert.equal(h.el('cleanupTriggerBtn').disabled, false);
    h.el('topCleanupBtn').fire();
    assert.equal(h.el('cleanupCard').classList.contains('hidden'), false);
    assert.equal(h.count('preview'), 1, 'reveal should not replace a valid preview');
    confirm(h);
    assert.match(h.el('cleanupConfirmItems').textContent, /<示例> · 3条记录/);
    assert.doesNotMatch(h.el('cleanupConfirmItems').textContent, /项目记忆/);
    assert.equal(h.count('execute'), 0);
    assert.equal(h.el('cleanupReview').classList.contains('hidden'), true);
    h.el('cleanupCancelBtn').fire();
    assert.equal(h.el('cleanupReview').classList.contains('hidden'), false);
    assert.equal(h.el('cleanupTriggerBtn').disabled, true);
  }
  {
    const h = await harness();
    h.respond = (action, body) => action === 'preview' && !body.authorized.length ?
      preview(1, {selected_count: 0, confirm_token: null}) : undefined;
    await open(h);
    assert.equal(h.el('cleanupExtras').open, true);
    assert.equal(h.el('cleanupTriggerBtn').disabled, true);
    assert.match(h.el('cleanupNextStep').textContent, /没有可清理的默认缓存/);
    h.categories[0].checked = true;
    h.el('cleanupCategories').fire('change');
    await tick();
    assert.equal(h.el('cleanupTriggerBtn').disabled, false);
    assert.equal(h.el('cleanupAllowQuit').checked, false);
    assert.equal(h.count('execute'), 0);
  }
  {
    // The second in-flight preview must still compare the apps last shown on screen.
    const h = await harness();
    await open(h);
    const lag = deferred();
    h.respond = action => action === 'preview' ? lag.promise : undefined;
    h.el('cleanupAllowQuit').checked = true;
    h.el('cleanupAllowQuit').fire('change');
    h.respond = () => undefined;
    h.categories[0].checked = true;
    h.el('cleanupCategories').fire('change');
    assert.equal(h.el('cleanupTriggerBtn').disabled, true);
    await tick();
    lag.resolve(preview(2));
    await tick();
    assert.equal(h.el('cleanupTriggerBtn').disabled, false);
    assert.equal(h.categories[0].checked, true);
    assert.deepEqual(h.last('cancel'), {confirm:'sample-2'});
    confirm(h);
    h.respond = action => action === 'preview' ? preview(4, {running_process_names:['应用乙']}) : undefined;
    h.categories[0].checked = false;
    h.el('cleanupCategories').fire('change');
    await tick();
    assert.match(h.el('cleanupBadge').textContent, /授权范围已变化/);
    assert.equal(h.el('cleanupAllowQuit').checked, false);
    assert.equal(h.el('cleanupConfirmBtn').disabled, true);
    assert.equal(h.count('execute'), 0);
  }
  {
    // Issue 4: Retained unselected apps (e.g. Safari) are informational only and must not enable quit or appear in quit confirm text.
    const h = await harness();
    h.respond = action => action === 'preview' ? preview(1, {
      process_state: 'stopped', running_process_names: [], retained_process_names: ['Safari'],
    }) : undefined;
    await open(h);
    assert.match(h.el('cleanupProcesses').textContent, /未选保留项另有 Safari 在运行，本次不会请求退出/);
    assert.equal(h.el('cleanupQuitWrap').classList.contains('hidden'), true);
    confirm(h);
    assert.doesNotMatch(h.el('cleanupConfirmText').textContent, /正常退出.*Safari/);
    assert.match(h.el('cleanupConfirmText').textContent, /不请求退出应用/);
  }
  {
    // Non-quittable background helpers must not expose the quit checkbox or claim GUI exit in confirm text.
    const h = await harness();
    h.respond = action => action === 'preview' ? preview(1, {
      process_state: 'running', running_process_names: [],
      background_process_names: ['Claude Native Host'],
    }) : undefined;
    await open(h);
    assert.match(h.el('cleanupProcesses').textContent, /Claude Native Host.*不支持请求窗口退出/);
    assert.equal(h.el('cleanupQuitWrap').classList.contains('hidden'), true);
    confirm(h);
    assert.doesNotMatch(h.el('cleanupConfirmText').textContent, /正常退出.*Claude Native Host/);
    assert.match(h.el('cleanupConfirmText').textContent, /不请求退出应用/);
  }
  {
    // Select-All button checks scopes, categories, and (after running apps refresh) allow_quit without mismatch.
    const h = await harness();
    h.respond = (action, body) => {
      if (action !== 'preview') return undefined;
      const cats = [{id: 'browser', title: '浏览器', impact: '清站点', count: 1},
                    {id: 'desktop', title: '桌面端', impact: '清存储', count: 1}];
      const running = body.authorized.includes('browser') ? ['Safari'] : [];
      return preview(h.count('preview'), {
        categories: cats,
        process_state: running.length ? 'running' : 'stopped',
        running_process_names: running,
        selected_count: body.authorized.length ? 2 : 1,
      });
    };
    await open(h);
    assert.equal(h.el('cleanupSelectAllBtn').classList.contains('hidden'), false);
    h.el('cleanupSelectAllBtn').fire('click');
    await tick(); await tick(); await tick();
    assert.deepEqual(h.last('preview').authorized, ['browser', 'desktop']);
    assert.equal(h.last('preview').allow_quit, true);
    assert.equal(h.el('cleanupSelectAllBtn').classList.contains('hidden'), true);
    assert.equal(h.count('execute'), 0);
    confirm(h);
    assert.match(h.el('cleanupConfirmText').textContent, /正常退出 Safari/);
    h.el('cleanupCancelBtn').fire();
    assert.equal(h.el('cleanupSelectAllBtn').classList.contains('hidden'), true);
  }
  console.log('Offline cleanup UI checks passed.');
})().catch(error => { console.error(error); process.exitCode = 1; });
