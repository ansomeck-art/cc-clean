"""Real Chromium renderer against a local, isolated fixture. No live diagnostic traffic."""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import threading
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
DRIVER = """
<script>
const original = window.fetch.bind(window);
let saved = false, requested=false, previews=0, unexpected=false, scans=0, detections=0;
const fromMenu = location.hash === "#cleanupCard";
window.fetch = async (url, opts) => {
  const u = new URL(url,location.origin);
  if (u.origin !== location.origin) {
    return Response.json({ip:"192.0.2.13"});
  }
  if (u.pathname.startsWith("/api/cleanup")) {
    if (requested && u.pathname === "/api/cleanup/preview") {
      previews++;
      if (fromMenu) {
        const items = Array.from({length:135}, (_,i)=>({label:i<9?"测试缓存 "+(i+1):"保留资料 "+(i+1),
          unit:"files",count:1,disposition:i<9?"selected":"retained"}));
        return Response.json({supported:true, platform:"macos",summary:"部分范围未核实",
          selected_count:9,retained_count:126,total_items:135,unverified_count:1,
          groups:[{title:"测试资料",items}],process_state:"running",running_process_names:["示例应用"],
          categories:[{id:"preferences",title:"应用偏好",impact:"所选偏好将被重置。",count:2}],
          browser_tcc_denied:true,manual_boundaries:[],confirm_token:"mock-only",expires_in_sec:300});
      }
      return Response.json({supported:true,platform:"macos",summary:"fixture",selected_count:0,
        groups:[], categories:[], manual_boundaries:[],process_state:"stopped",running_process_names:[],
        retained_count:0,unverified_count:0});
    }
    unexpected=true;
    return Response.json({}, {status:409});
  }
  if (u.pathname === "/api/network/detect") { detections++; return Response.json({verified:false}); }
  if (u.pathname === "/api/scan") scans++;
  if (!["/api/scan","/api/scan/evaluate","/api/scan/export","/api/prefs","/api/monitor/status","/api/headers"].includes(u.pathname))
    return Response.json({});
  if(u.pathname === "/api/scan/export") document.body.dataset.exporting = "1";
  return original(url,opts);
};
window.RTCPeerConnection = window.webkitRTCPeerConnection = undefined;
URL.createObjectURL = blob => {
  document.body.dataset.exporting = "2";
  blob.text().then(raw=>{
    document.body.dataset.exporting = "3";
    const data = JSON.parse(raw);
    saved = data.phase === "FINAL" && data.privacy.states.permission === "record_allowed"
      && data.privacy.states.transfer === "unknown" && data.preflight_gate.status === "BLOCK"
      && data.deductions.some(row => row.id === "auto_timezone" && row.status === "FAIL" && row.points === 30)
      && !raw.includes("192.0.2.") && !raw.includes("scan_id");
  });
  return "#fixture";
};
HTMLAnchorElement.prototype.click = function() {};
window.addEventListener("load", ()=>{
  const el = id=>document.getElementById(id);
  const hidden = id => el(id).classList.contains("hidden");
  const check = (condition, reason) => {
    if (!condition) {
      document.body.dataset.failure = reason;
      throw Error(reason);
    }
  };
  if (fromMenu) {
    setTimeout(()=>{
      check(!detections && !scans && !previews && !unexpected, "tray-auto-request");
      check(hidden("networkModeModal") && !hidden("cleanupCard"), "tray-covered");
      check(document.activeElement === el("cleanupCard"), "focus");
      el("cleanupCloseBtn").click();
      check(!location.hash && hidden("cleanupCard") && document.activeElement === el("topCleanupBtn"), "close");
      location.hash = "cleanupCard";
      setTimeout(()=>{
        check(!hidden("cleanupCard") && !scans && !previews && !unexpected, "hash");
        requested=true;
        el("cleanupRefreshBtn").click();
        setTimeout(()=>{
          for (const id of ["monitorStateBadge", "protectionStatus"]) {
            el(id).textContent = "测试告警 · " + "本次监控仍有需要复核的项目，".repeat(4);
          }
          const card=el("cleanupCard");
          const fits=()=>document.documentElement.scrollWidth<=innerWidth+1 &&
            card.scrollWidth<=card.clientWidth+1 && card.getBoundingClientRect().right<=innerWidth+1;
          const btn=el("cleanupTriggerBtn");
          check(previews===1 && !btn.disabled && btn.textContent.includes("9 项"), "cache-count");
          check(!el("cleanupDetails").open && !el("cleanupExtras").open, "long-list-collapsed");
          check(!el("cleanupAllowQuit").checked && !card.querySelector("[data-category]").checked,"extra-opt-in");
          check(!hidden("cleanupWarnings") && el("cleanupWarnings").textContent.includes("Safari"), "partial");
          check(fits() && btn.getBoundingClientRect().bottom<=innerHeight &&
            btn.getBoundingClientRect().top>=0 && btn.getBoundingClientRect().height>=40, "primary-visible");
          el("cleanupDetails").open=true;
          el("cleanupExtras").open=true;
          check(fits() && el("cleanupPreviewList").querySelectorAll("li").length===135, "details-width");
          el("cleanupDetails").open=false;
          el("cleanupExtras").open=false;
          btn.click();
          check(fits() && !hidden("cleanupConfirmBar") && !el("cleanupConfirmBtn").disabled &&
            el("cleanupConfirmItems").textContent.includes("测试缓存 9") &&
            !el("cleanupConfirmItems").textContent.includes("保留资料") && !unexpected,"review-only");
          document.body.dataset.verified="yes";
        },350);
      },300);
    },500);
    return;
  }
  const rect=el("nmCleanupBtn").getBoundingClientRect();
  check(!hidden("networkModeModal") && rect.top >= 0 && rect.bottom < innerHeight, "entry-clipped");
  el("nmCleanupBtn").click();
  check(!hidden("cleanupCard") && hidden("networkModeModal"), "entry");
  let step=-1;
  const timer = setInterval(()=>{
    if (step === -1) {
      check(!previews && !scans && !unexpected, "entry-auto-request");
      el("cleanupCloseBtn").click();
      el("scanBtn").click();
      step=0;
    }
    if (!step && !el("nmConfirm").disabled) {
      document.querySelector('input[name=nmMode][value=local_tun]').click();
      el("nmConfirm").click(); step++;
    } else if (step===1 && !el("exportBtn").disabled) {
      el("probeResults").open=true;
      if (!el("privacyEvidence").textContent.includes("发现允许记录") ||
          !el("probeRows").textContent.includes("网页 · GeoJS") ||
          !el("probeRows").textContent.includes("超时") ||
          !el("preflightBadge").classList.contains("fail") ||
          !el("preflightReasons").textContent.includes("自动设置时区")) throw Error("invalid report");
      const zone = Array.from(el("deductionBody").rows)
        .filter(row => row.querySelector("strong")?.textContent === "自动设置时区");
      check(zone.length === 1 && zone[0].querySelector(".redline") &&
        zone[0].cells[0].textContent === "-30", "timezone-deduction");
      const [red, green, blue] = getComputedStyle(zone[0].cells[0]).color.match(/[0-9]+/g).map(Number);
      check(red > green && red > blue, "timezone-color");
      el("exportBtn").click(); step++;
    } else if (step===2 && saved) {
      document.body.dataset.exporting = "4";
      requested=true;
      el("topCleanupBtn").click();
      step++;
    } else if (step===3 && previews===1) {
      if (!unexpected && scans===1 && !hidden("cleanupCard") && el("cleanupTriggerBtn").disabled &&
          el("cleanupBadge").textContent==="fixture" && el("cleanupNextStep").textContent.includes("没有可清理项")) {
        document.body.dataset.verified="yes"; clearInterval(timer);
      }
    }
    document.body.dataset.step=String(step);
  },100);
});
</script>
"""


def main():
    chrome = (os.environ.get("REGIONGUARD_CHROME") or shutil.which("google-chrome") or
              shutil.which("chromium") or "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")
    with tempfile.TemporaryDirectory(prefix="regionguard-test-browser-") as temporary:
        root = Path(temporary)
        os.environ.update(REGIONGUARD_DATA_DIR=temporary, APPDATA=temporary, LOCALAPPDATA=temporary)
        from test_scan_report import server, raw_scan
        html = (ROOT / "static/index.html").read_text(encoding="utf-8")
        (root / "index.html").write_text(html.replace("</head>", DRIVER + "</head>"), encoding="utf-8")
        permissions = root / "Preferences"
        permissions.write_text('{"profile":{"content_settings":{"exceptions":{"geolocation":{"https://claude.ai,*":{"setting":1}}}}}}')
        raw = raw_scan()
        raw.update(target_permissions=server.privacy_evidence.desktop_permissions(root),
                   probe_scope=dict(server.probe_plan(False), component_attempts=1, conditional_started=False,
                                    results=[{"name":"test", "state":"timeout"}]))
        raw["categories"]["os_system"]["checks"][0].update(
            title="自动设置时区", switch_state="on", status="FAIL", severity="critical")
        static = server.RegionGuardHandler._send_static

        def send(handler, filename):
            if filename == "index.html":
                data = (root / filename).read_bytes()
                handler.send_response(200)
                handler.send_header("Content-Type", "text/html; charset=utf-8")
                handler.send_header("Content-Security-Policy", "connect-src 'self'; img-src 'self' data:; font-src 'self' data:")
                handler.send_header("Content-Length", str(len(data)))
                handler.end_headers()
                handler.wfile.write(data)
            else:
                static(handler, filename)
        with patch.object(server, "run_full_scan", return_value=raw), patch.object(server.RegionGuardHandler, "_send_static", send):
            httpd, port = server.create_http_server(preferred_port=0)
            thread = threading.Thread(target=httpd.serve_forever, daemon=True)
            thread.start()
            try:
                for fragment, size in (("", "720,480"), ("#cleanupCard", "320,600"), ("#cleanupCard", "390,844"), ("#cleanupCard", "720,480"), ("#cleanupCard", "1280,800")):
                    run = subprocess.run([chrome, "--headless", "--use-mock-keychain", "--no-first-run", "--no-default-browser-check",
                        "--disable-background-networking", "--disable-sync", "--disable-component-update",
                        "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1", "--disable-extensions",
                        "--user-data-dir=" + str(root / "browser"), "--virtual-time-budget=14000", "--dump-dom",
                        f"--window-size={size}", f"http://127.0.0.1:{port}/{fragment}"], timeout=45, capture_output=True)
                    if run.returncode or b'data-verified="yes"' not in run.stdout:
                        import re
                        step = re.search(rb'data-step="(\d+)"', run.stdout)
                        print("milestones", re.findall(rb'data-(?:exporting|step|failure)="[a-z0-9-]+"',run.stdout))
                        raise AssertionError(f"Chromium exit {run.returncode}, step {step[1] if step else 'unavailable'}")
                    print("PASS real Chrome", size, fragment or "first launch, resume scan, timezone block, export, preview")
            finally:
                httpd.shutdown()
                httpd.server_close()
                thread.join(5)


if __name__ == "__main__":
    main()
