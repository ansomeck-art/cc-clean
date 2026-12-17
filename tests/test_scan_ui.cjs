// Offline end-to-end properties using real Python reports and the production page.
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const { execFileSync } = require("node:child_process");
const source = fs.readFileSync(require.resolve("../static/app.js"), "utf8");
const boot = "  // Boot\n  initManualChecklist();\n  refreshMonitorStatus();\n  runFullScan();";

const cases = require("./scan_cases.json");
const [fixtures, matrix] = JSON.parse(execFileSync(process.env.REGIONGUARD_TEST_PYTHON || (process.platform === "win32" ? "python" : "python3"), ["-B", "-c", `
import tempfile,os,sys,json
with tempfile.TemporaryDirectory() as tmp:
    os.environ.update(HOME=tmp,APPDATA=tmp,LOCALAPPDATA=tmp,REGIONGUARD_DATA_DIR=os.path.join(tmp, "RegionGuard"))
    sys.path.insert(0, "tests")
    from test_scan_report import snapshot, reports, observations, server, raw_scan
    rows = []
    for example in ("clean","blocked","timezone","permission","timeout","target","missing"):
        store = reports.Snapshots()
        raw = raw_scan()
        if example == "timezone":
            raw["categories"]["os_system"]["checks"][0].update(switch_state="on", status="WARN")
        if example == "missing":
            raw["categories"]["os_system"]["checks"].pop(0)
        pending, ident = snapshot(store, raw=raw)
        readings = observations()
        if example == "blocked":
            readings["browser_ipv6_direct"] = "different"
        if example == "permission":
            readings.update(browser_geolocation="granted", browser_permissions_matrix="allowed")
        if example == "timeout":
            readings = {}
        body = dict(ident, sample_state="timeout" if example == "timeout" else "complete", samples=readings)
        final = store.submit(body, 0, server.build_preflight_gate)
        if example == "target":
            final["privacy"] = reports.privacy_summary([dict(transfer="sent", original_ip="match")])
        rows.append([example, pending, final, store.submit(ident, 0, server.build_preflight_gate, export=True)])
    # v4's reduced four-fact fixture uses a server comparison for early
    # blocks, and a browser comparison for pending/timeout cases.
    matrix = []
    with open("tests/scan_cases.json", encoding="utf-8") as f:
        cases = json.load(f)
    for case in cases:
        raw = raw_scan()
        o = case["observations"]
        early = o.get("comparison") == "BLOCK_FAIL"
        comparison = "cf_trace" if early else "browser_ip_match"
        reports.REQUIRED = () if case["scope"] == "NONE" else (
            "auto_timezone", "location_services", comparison, "browser_geolocation")
        checks = raw["categories"]["os_system"]["checks"]
        if early:
            checks[2].update(status="FAIL", severity="critical")
        if o.get("system_location") == "ERROR":
            checks[1].update(status="UNVERIFIED", switch_state="unknown")
        if o.get("auto_timezone") == "MISSING":
            checks.pop(0)
        elif o.get("auto_timezone") == "ERROR":
            checks[0].update(status="UNVERIFIED", switch_state="unknown")
        elif o.get("auto_timezone") == "ON":
            checks[0].update(status="FAIL", severity="critical", switch_state="on")
        if not reports.REQUIRED:
            checks.clear()
        store = reports.Snapshots()
        pending, ident = snapshot(store, raw=raw)
        readings = {}
        if o.get("comparison") == "PASS":
            readings["browser_ip_match"] = "same"
        if o.get("local_permission") in ("PASS","GRANTED"):
            readings["browser_geolocation"] = "granted" if o["local_permission"] == "GRANTED" else "prompt"
        end = "timeout" if o.get("comparison") == "TIMEOUT" else "complete"
        body = dict(ident, samples=readings, sample_state=end)
        final = store.submit(body, 0, server.build_preflight_gate)
        facts = {k: {"GRANTED":"allowed","SENT_ONLY":"sent"}.get(v,v.lower())
                 for k,v in case["target"].items() if v != "UNKNOWN"}
        if facts:
            # Supply synthetic evidence only on the test server, never through the UI.
            final["privacy"] = reports.privacy_summary([facts])
        matrix.append([case["id"], pending, final, store.submit(ident, 0, server.build_preflight_gate, export=True)])
    print(json.dumps([rows, matrix]))
`], {cwd: path.resolve(__dirname, "..")}));

const prefs = {target:"US", network_mode:"local_tun", scan_revision:0};
function page(input, request) {
  const elements = new Map();
  function el(key) {
    if (!elements.has(key)) elements.set(key, {
      textContent:"", innerHTML:"", style:{}, checked:false, disabled:false,
      classList:{add(){},remove(){},toggle(){},contains(){return false;}},
      setAttribute(){}, addEventListener(){}, click(){}, dataset:{}
    });
    return elements.get(key);
  }
  const downloads = [];
  const respond = value => ({ok:true, json: async () => structuredClone(value)});
  const context = {document:{getElementById:el, querySelectorAll:()=>[], createElement:()=>el("download")},
    setInterval(){},clearInterval(){},setTimeout(fn, ms) {const t = setTimeout(fn, ms);t.unref();return t;},
    clearTimeout, performance, Blob, URL:{createObjectURL(blob){downloads.push(blob); return "blob:local";},revokeObjectURL(){}},
    fetch:async (url, options) => {
      if (url === "/api/prefs") return respond(prefs);
      if (!url.startsWith("/api/scan")) return respond({});
      if (request) return request(url,options,respond);
      if (url === "/api/scan/export") return respond(input[3]);
      if (url === "/api/scan/evaluate") return respond(input[2]);
      return respond(input[1]);
    }};
  const inject = `  runBrowserLiveAudit = async (_t, _r, rows) => {
      rows.push({id:"browser_geolocation",observed:"prompt", detail:"private data"});
    };
    globalThis.ui = {runFullScan, exportReport, applyPreferences, submitSamples, collectWithDeadline, browserSamples,
      displayReport, renderClaudeInventory, renderCleanupResult, compareTimezoneSources, recheckExit, webRtcCheck, runWebRtcProbe,
      setFilter:(f)=>{currentFilter=f;renderCategories();}, getReport:()=>lastReport};`;
  vm.runInNewContext(source.replace(boot, inject),context);
  return {ui:context.ui, el, downloads, context};
}

async function testWebRtc() {
  const {ui, context} = page(fixtures[0]);
  const blank = {supported:true, complete:true, srflx:[], host:[], mdns:[], relay:[]};
  const sample = (values, hasReference=true) => {
    const check = ui.webRtcCheck({...blank, ...values}, ip => ip === "192.0.2.7", hasReference);
    assert.doesNotMatch(JSON.stringify(check), /192\.0\.2\.|192\.168\./);
    return ui.browserSamples([check]).browser_webrtc;
  };
  context.window = {};
  assert.equal(sample(await ui.runWebRtcProbe()), "rtc_unsupported");
  assert.equal(sample({}), "rtc_empty");
  assert.equal(sample({complete:false, finish:"failed"}), "rtc_failed");
  assert.equal(sample({srflx:["192.0.2.7"]}, false), "unknown");
  assert.equal(sample({host:["192.168.0.1"]}), "lan");
  assert.equal(sample({srflx:["192.0.2.8"], complete:false, finish:"timeout"}), "different");
  let closed = 0;
  class Peer {
    createDataChannel() {}
    createOffer() {return Promise.resolve({});}
    setLocalDescription() {
      this.onicecandidate({candidate:{candidate:"candidate:1 1 udp 111 192.0.2.7 4200 typ srflx"}});
      this.iceGatheringState = "complete";
      this.onicegatheringstatechange();
      this.onicecandidate({candidate:null});
    }
    close() { closed++; }
  }
  context.window.RTCPeerConnection = Peer;
  assert.equal(sample(await ui.runWebRtcProbe()), "consistent");
  assert.equal(closed, 1);
  context.window.RTCPeerConnection = class extends Peer {
    setLocalDescription() { this.onicecandidate({candidate:null}); }
  };
  assert.equal(sample(await ui.runWebRtcProbe()), "rtc_empty");
  assert.equal(closed, 2);
  let timer, cleared = false;
  context.setTimeout = (fn, ms) => {assert.equal(ms, 10000); timer=fn; return 123;};
  context.clearTimeout = id => {cleared = id === 123;};
  context.window.RTCPeerConnection = class extends Peer {
    createOffer() {return new Promise(() => {});}
  };
  const pending = ui.runWebRtcProbe();
  timer();
  assert.equal(sample(await pending), "rtc_timeout");
  assert.equal(closed, 3);
  assert.equal(cleared, true);
}

// Exercise the same production renderer and download path for E01–E18.
function compareCase(test, view, backend, exported) {
  const {el, ui} = view;
  const c = test.current;
  const visible = ui.getReport();
  assert.equal(el("exportBtn").disabled, !test.allow_export, test.id);
  if (["E02","E06"].includes(test.id)) {
    assert.match(el("preflightBadge").className, /fail/);
    assert.match(el("preflightReasons").innerHTML, /自动设置时区/);
    assert.match(el("deductionBody").innerHTML, /row-danger/);
    assert.match(el("deductionBody").innerHTML, /-30/);
    assert.equal(exported.deductions.filter(d => d.id === "auto_timezone" && d.points === 30).length, 1);
  }
  if (!c) {
    assert.equal(visible, null, test.id);
    assert.equal(el("scoreValue").textContent, "--", test.id);
    return;
  }
  const states = Object.fromEntries(["permission","read","transfer","original_ip"].map(k =>
    [k, ({GRANTED:"allowed", SENT_ONLY:"sent"})[c[k]] || c[k].toLowerCase()]));
  for (const report of [backend, visible, ...(exported ? [exported] : [])]) {
    const {coverage, privacy} = report;
    assert.deepEqual([coverage.verified,coverage.required,coverage.gaps.length,report.overall_score,
      report.grade,report.provisional,report.preflight_gate.status,Boolean(privacy.risks.length)],
      [c.verified,c.required,c.gaps,c.score,c.grade,c.provisional,c.gate,c.risk_visible],test.id);
    assert.deepEqual({...privacy.states},states,test.id);
    assert.deepEqual(report.coverage.gaps.map(g=>g.id),backend.coverage.gaps.map(g=>g.id),test.id);
  }
  assert.equal(el("scoreValue").textContent,c.score == null?"暂无":String(c.score),test.id);
  assert.ok(el("gradeBadge").textContent.includes(c.grade ? c.grade+" 级" : "暂无有效评分"),test.id);
  if (c.grade) assert.equal(el("gradeBadge").textContent.includes("暂定"),c.provisional,test.id);
  assert.ok(el("preflightTitle").textContent.includes(c.required ?
    c.verified+"/"+c.required+" 项 · "+c.gaps+" 项未核实" : "缺少必检范围"),test.id);
  assert.equal(el("preflightBadge").textContent,
    {GO:"本次环境通过",BLOCK:"预检阻断",CAUTION:"需要复核",INCOMPLETE:"待核实"}[c.gate],test.id);
  const text = el("privacyEvidence").innerHTML;
  const labels = {unknown:"当前无法核实",allowed:"目标已获授权",denied:"本次核实为拒绝",
    observed:"有本次读取证据",sent:"观察到发送，接收未核实",match:"本次目标所见地址与原始公网地址一致"};
  const fields = ["目标定位授权","位置读取","位置传输","原始公网 IP 对照"];
  Object.values(states).forEach((value,i) => {
    const row = text.split("</div>").find(r => r.includes(fields[i]));
    assert.ok(row && row.includes(labels[value]),test.id + " " + fields[i]);
  });
  assert.equal(text.includes("privacy-risk"), c.risk_visible, test.id);
}

async function checkMatrix() {
  assert.equal(matrix.length,18);
  for (const [index, test] of cases.entries()) {
    const input = matrix[index];
    assert.equal(input[0],test.id);
    let observePending = false;
    const view = page(input,(url,_options,respond)=>{
      if (url.endsWith("/export")) return respond(input[3]);
      if (url.endsWith("/evaluate")) {
        if (test.phase === "SUBMIT_UNKNOWN") throw Error("lost response");
        if (test.phase === "PENDING") {
          observePending = true;
          compareCase(test,view,input[1]);
          observePending = "checked";
        }
        return respond(input[2]);
      }
      return respond(test.phase === "INCOMPATIBLE" ? {...input[1],schema_version:0} : input[1]);
    });
    await view.ui.runFullScan();
    if (test.phase === "PENDING") {
      assert.equal(observePending,"checked",test.id);
      continue;
    }
    if (test.phase === "STALE") {
      view.ui.applyPreferences({...prefs,scan_revision:1});
      view.ui.applyPreferences({...prefs,scan_revision:2});
    }
    await view.ui.exportReport();
    assert.equal(view.downloads.length, test.allow_export ? 1 : 0,test.id);
    const exported = view.downloads.length ? JSON.parse(await view.downloads[0].text()) : null;
    compareCase(test,view,test.phase === "SUBMIT_UNKNOWN" ? input[1] : input[2],exported);
  }
}

(async () => {
  const activeScan = structuredClone(fixtures[0]);
  for (const report of activeScan.slice(1,3)) {
    report.config.probe_anthropic = true;
    report.categories.ip_reputation = {title:"IP",checks:[
      {id:"cf_trace",title:"出口",status:"UNVERIFIED",observed:"超时",severity:"low"}]};
  }
  const exitRequests = [];
  const manual = page(activeScan, (url, options, respond) => {
    if (url === "/api/scan/evaluate") return respond(activeScan[2]);
    if (url === "/api/scan/recheck-exit") {
      exitRequests.push(JSON.parse(options.body));
      const revised = structuredClone(activeScan[2]);
      revised.scan_id = "fresh";
      revised.exit_recheck_at = "2026-12-14T02:20:00";
      Object.assign(revised.categories.ip_reputation.checks[0], {status:"INFO",observed:"单项复测成功"});
      return respond(revised);
    }
    return respond(activeScan[1]);
  });
  manual.el("probeAnthropicToggle").checked = true;
  await manual.ui.runFullScan();
  assert.equal(manual.el("exitRecheckPanel").hidden, false);
  assert.equal(manual.el("egressBadge").textContent, "出口待核实");
  await Promise.all([manual.ui.recheckExit(),manual.ui.recheckExit()]);
  assert.equal(exitRequests.length, 1);
  assert.deepEqual(Object.keys(exitRequests[0]).sort(),["rules_version","scan_id","schema_version","window_id"]);
  assert.equal(manual.ui.getReport().scan_id, "fresh");
  assert.match(manual.el("exitRecheckResult").textContent, /单项复测成功/);
  assert.equal(manual.el("exportBtn").disabled, false);
  manual.el("probeAnthropicToggle").checked = false;
  await manual.ui.recheckExit();
  assert.equal(exitRequests.length, 1);
  await testWebRtc();
  const inventory = page(fixtures[0]);
  const ny = "America/New_York", chi = "America/Chicago", den = "America/Denver";
  const compare = (zones, domestic=true) => inventory.ui.compareTimezoneSources(
    {timezone:zones[0], timezone_candidates:zones}, chi, [ny, chi, den], domestic);
  assert.equal(compare([ny,chi]).status, "INFO");
  assert.equal(compare([chi,ny]).status, "INFO");
  assert.equal(compare([ny,chi]).label, ny+"、"+chi);
  assert.equal(compare([ny,chi],false).status, "WARN");
  assert.equal(compare([ny,chi,"Europe/London"]).status, "WARN");
  assert.equal(compare([ny,den]).status, "WARN");
  assert.equal(compare([ny]).status, "WARN");
  assert.equal(compare([chi]).status, "PASS");
  assert.equal(inventory.ui.browserSamples([{id:"browser_timezone",status:"INFO"}]).browser_timezone, "mixed_sources");
  const badge = inventory.el("inventoryBadge");
  const show = rows => inventory.ui.renderClaudeInventory({claude_file_inventory: rows});
  const safari = {status:"INFO", itp_domain_count:2};
  show([...Array(17).fill({status:"PASS"}), {status:"INFO"}, safari]);
  assert.equal(badge.className, "badge info");
  assert.match(badge.textContent, /19 项.*2 项提示.*17 项通过.*Safari.*2 个域名/);
  assert.doesNotMatch(badge.textContent, /全部干净/);
  show([{...safari, incomplete:true}, {status:"UNKNOWN"}]);
  assert.match(badge.textContent, /2 项未核实.*至少/);
  show([{status:"FAIL"}, {status:"WARN"}, safari]);
  assert.equal(badge.className, "badge fail");
  assert.match(badge.textContent, /1 项高危.*1 项警告.*1 项提示/);
  show([{status:"PASS"}]);
  assert.equal(badge.className, "badge pass");
  assert.equal(badge.textContent, "已查 1 项 · 1 项通过");
  show([]);
  assert.equal(badge.className, "badge info");
  assert.equal(badge.textContent, "清单未核实");
  const example = structuredClone(fixtures[0][2]);
  const zone = {id:"browser_timezone", title:"浏览器时区", status:"WARN", severity:"low", observed:"difference"};
  example.browser_live.checks = [zone];
  example.deductions = [{...zone, category:"浏览器", points:2}];
  inventory.ui.displayReport(example, [{...zone, observed:"浏览器 Chicago · IP 参考 New York <test>"}]);
  assert.match(inventory.el("deductionBody").innerHTML, /Chicago .*New York &lt;test&gt;/);
  assert.equal(example.deductions[0].observed, "difference");
  await checkMatrix();
  for (const input of fixtures) {
    const [name,,result,share] = input;
    const {ui, el, downloads} = page(input);
    await ui.runFullScan();
    assert.equal(ui.getReport()?.phase, "FINAL", name + " " + el("alertBanner").textContent);
    assert.equal(el("scoreValue").textContent, String(share.overall_score));
    assert.ok(el("gradeBadge").textContent.includes(share.grade + " 级"));
    assert.equal(el("gradeBadge").textContent.includes("暂定"),share.provisional);
    assert.ok(el("preflightTitle").textContent.includes(share.coverage.verified+"/"+share.coverage.required));
    assert.equal(el("preflightBadge").textContent, {GO:"本次环境通过", BLOCK:"预检阻断", CAUTION:"需要复核",
      INCOMPLETE:"待核实"}[share.preflight_gate.status]);
    assert.equal(el("exportBtn").disabled, false);
    if (name === "target") {
      assert.match(el("privacyEvidence").innerHTML, /观察到发送，接收未核实/);
      assert.match(el("privacyEvidence").innerHTML, /privacy-risk/);
    } else assert.match(el("privacyEvidence").innerHTML, /当前无法核实/);
    if (name === "permission") {
      assert.equal(share.overall_score,68);
      assert.doesNotMatch(el("verdictDesc").textContent,/IP 泄漏/);
    }
    assert.equal(result.preflight_gate.status,share.preflight_gate.status);
    await ui.exportReport();
    assert.deepEqual(JSON.parse(await downloads[0].text()),share);
    ui.applyPreferences({...prefs,scan_revision:2});
    assert.equal(ui.getReport(),null);
    assert.equal(el("exportBtn").disabled,true);
    assert.equal(el("scoreValue").textContent,"--");
    await ui.exportReport();
    assert.equal(downloads.length,1);
  }
  const sample = fixtures[0];
  const submissions = [];
  const h = page(sample,(url,options,respond) => {
    if (url.endsWith("evaluate")) {
      submissions.push(options.body);
      if (submissions.length===1) throw Error("lost response");
      return respond(sample[2]);
    }
    if (url.endsWith("export")) return {ok:false,status:409};
    return respond(sample[1]);
  });
  await h.ui.runFullScan();
  assert.equal(h.ui.getReport().phase, "SUBMIT_UNKNOWN");
  assert.equal(h.el("exportBtn").disabled, true);
  assert.doesNotMatch(submissions[0], /private data|192\.0\.2|overall_score|severity/);
  await h.ui.submitSamples();
  assert.equal(submissions[0], submissions[1]);
  assert.equal(h.ui.getReport().phase, "FINAL");
  await h.ui.exportReport();
  assert.equal(h.downloads.length,0);
  assert.equal(h.ui.getReport(),null);
  for (const t of [39999,40000,40001]) {
    let clock=0;
    assert.equal(await h.ui.collectWithDeadline(async () => {clock=t;},()=>clock), t<40000?"complete":"timeout");
  }
  const bad = page(sample,(_url, _opts, respond)=>respond({...sample[1],schema_version:0}));
  await bad.ui.runFullScan();
  assert.equal(bad.ui.getReport(),null);
  assert.equal(bad.el("exportBtn").disabled,true);

  // Issue 3 & new Issue 4: Post-cleanup snapshot invalidates current export without auto-scanning,
  // and an immediate manual rescan within <1s already uses the new scan_revision without hitting 409.
  {
    let scanCalls = 0;
    let serverRevision = 0;
    const seenRevisionHeaders = [];
    const cleaned = page(sample, (url, opts, respond) => {
      if (url === "/api/prefs") return respond({...prefs, scan_revision: serverRevision});
      if (url.startsWith("/api/scan?")) {
        scanCalls++;
        seenRevisionHeaders.push(opts?.headers?.["X-Scan-Revision"]);
        if (String(opts?.headers?.["X-Scan-Revision"]) !== String(serverRevision)) {
          return {ok: false, status: 409, json: async () => ({error: "stale revision"})};
        }
        const nextPending = structuredClone(sample[1]);
        nextPending.config.revision = serverRevision;
        return respond(nextPending);
      }
      if (url === "/api/scan/export") return respond(sample[3]);
      if (url === "/api/scan/evaluate") {
        const nextFinal = structuredClone(sample[2]);
        nextFinal.config.revision = serverRevision;
        return respond(nextFinal);
      }
      return respond(sample[1]);
    });
    await cleaned.ui.applyPreferences({...prefs, scan_revision: 0});
    await cleaned.ui.runFullScan();
    assert.equal(scanCalls, 1);
    assert.equal(cleaned.el("exportBtn").disabled, false);
    // Unmodified cancellation keeps report exportable
    cleaned.ui.renderCleanupResult({
      status: "CANCELLED", mutated: false,
      counts: {selected: 1, verified_done: 0, failed: 0, skipped: 1, unverified: 0, retained: 0, unreadable_scopes: 0},
    });
    assert.equal(cleaned.ui.getReport().phase, "FINAL");
    assert.equal(cleaned.el("exportBtn").disabled, false);
    // Actual cleanup mutation bumps backend revision to 1, converts report into pre-cleanup snapshot and blocks export
    serverRevision = 1;
    cleaned.ui.renderCleanupResult({
      status: "DONE_RETAINED", summary: "清理完成", scan_revision: 1,
      counts: {selected: 1, verified_done: 1, failed: 0, skipped: 0, unverified: 0, retained: 1, unreadable_scopes: 0},
    });
    assert.equal(cleaned.ui.getReport().phase, "PRE_CLEANUP_SNAPSHOT");
    assert.equal(cleaned.ui.getReport().pre_cleanup_snapshot, true);
    assert.equal(cleaned.el("exportBtn").disabled, true);
    assert.equal(cleaned.el("preflightBadge").textContent, "清理前快照");
    await cleaned.ui.exportReport();
    assert.equal(cleaned.downloads.length, 0);
    assert.equal(scanCalls, 1, "cleanup must never auto-start a network scan");
    // Immediate manual rescan (<1s before polling) sends updated X-Scan-Revision: "1" and succeeds
    await cleaned.ui.runFullScan();
    assert.equal(scanCalls, 2);
    assert.equal(seenRevisionHeaders.at(-1), "1");
    assert.equal(cleaned.ui.getReport().phase, "FINAL");
  }

  // Issue 5, 7, 8: Recheck timeout button visibility, incomplete Safari row/filter alignment, and egressBadge WARN/PASS/FAIL/UNVERIFIED/rescan
  {
    const view = page(sample);
    const rep = structuredClone(sample[2]);
    rep.config.probe_anthropic = true;
    rep.exit_recheck_at = "2026-12-16T10:00:00";
    rep.categories.ip_reputation = {title: "IP", checks: [{
      id: "cf_trace", title: "出口", status: "FAIL", severity: "high",
      observed: "国家 JP · 接入机房 NRT", detail: "不一致",
      recheck_unverified: true, recheck_observed: "本次复测超时，未能确认是否变化（连续 3 次超时，出口未核实）。原异常保留。",
    }]};
    view.ui.displayReport(rep);
    assert.equal(view.el("exitRecheckBtn").hidden, false);
    assert.match(view.el("exitRecheckResult").textContent, /本次复测超时，未能确认是否变化/);
    assert.doesNotMatch(view.el("exitRecheckResult").textContent, /出口参考有变化/);
    assert.equal(view.el("egressBadge").className, "badge fail");

    // Issue 8: WARN colo review renders yellow warn badge, PASS renders green pass badge, UNVERIFIED/rescan render warn
    rep.egress_summary.colo = "ANC";
    rep.categories.ip_reputation.checks[0] = {id: "cf_trace", title: "出口", status: "WARN", severity: "low", observed: "国家 US · 接入机房 ANC", detail: "机房待复核"};
    view.ui.displayReport(rep);
    assert.equal(view.el("egressBadge").className, "badge warn");
    assert.equal(view.el("egressBadge").textContent, "CF: US / ANC");

    rep.categories.ip_reputation.checks[0] = {id: "cf_trace", title: "出口", status: "PASS", severity: "low", observed: "国家 US · 接入机房 IAD", detail: "正常"};
    view.ui.displayReport(rep);
    assert.equal(view.el("egressBadge").className, "badge pass");

    rep.categories.ip_reputation.checks[0] = {id: "cf_trace", title: "出口", status: "UNVERIFIED", severity: "low", observed: "超时", detail: "未核实"};
    view.ui.displayReport(rep);
    assert.equal(view.el("egressBadge").className, "badge warn");
    assert.equal(view.el("egressBadge").textContent, "出口待核实");

    rep.categories.ip_reputation.checks[0] = {id: "cf_trace", title: "出口", status: "UNVERIFIED", requires_full_scan: true, severity: "low", observed: "出口变化", detail: "重扫"};
    view.ui.displayReport(rep);
    assert.equal(view.el("egressBadge").className, "badge warn");
    assert.equal(view.el("egressBadge").textContent, "需重新全面扫描");

    // Issue 7: Safari incomplete row renders 未核实 badge in both summary and table row, and appears in "issues" filter
    rep.claude_file_inventory = [{
      module: "Safari & 浏览器", name: "Safari Default / Custom Profiles", path: "~/Library/...",
      purpose: "ITP", observed: "站点域=0; 部分读取未获验证（TCC）", status: "INFO", incomplete: true,
    }];
    rep.categories.safari_cat = {title: "浏览器残留", checks: [{
      id: "safari_residue", title: "Safari 全 Profile", status: "INFO", incomplete: true,
      observed: "部分读取未获验证（TCC）", detail: "TCC",
    }]};
    view.ui.displayReport(rep);
    assert.match(view.el("inventoryBadge").textContent, /已查 1 项 · 1 项未核实/);
    assert.match(view.el("inventoryBody").innerHTML, /未核实/);
    assert.doesNotMatch(view.el("inventoryBody").innerHTML, />INFO</);
    view.ui.setFilter("issues");
    assert.match(view.el("categoriesContainer").innerHTML, /Safari 全 Profile/);
  }
  console.log("PASS report rendering, redacted export, invalidation, retries, deadlines and incompatible versions");
})().catch(err=>{console.error(err);process.exitCode=1;});
