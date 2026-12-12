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
let saved = false, requested=false, previews=0, unexpected=false;
window.fetch = async (url, opts) => {
  const u = new URL(url,location.origin);
  if (u.origin !== location.origin) {
    return Response.json({ip:"192.0.2.13"});
  }
  if (u.pathname.startsWith("/api/cleanup")) {
    if (requested && u.pathname === "/api/cleanup/preview") {
      previews++;
      return Response.json({supported:true,platform:"macos",summary:"fixture",selected_count:0,
        groups:[], categories:[], manual_boundaries:[],process_state:"exited",retained_count:0,unverified_count:0});
    }
    unexpected=true;
    return Response.json({}, {status:409});
  }
  if (u.pathname === "/api/network/detect") return Response.json({verified:false});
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
      && data.privacy.states.transfer === "unknown" && data.preflight_gate.status !== "GO"
      && !raw.includes("192.0.2.") && !raw.includes("scan_id");
  });
  return "#fixture";
};
HTMLAnchorElement.prototype.click = function() {};
window.addEventListener("load", ()=>{
  const el = id=>document.getElementById(id);
  let step=0;
  const timer = setInterval(()=>{
    if (!step && !el("nmConfirm").disabled) {
      document.querySelector('input[name=nmMode][value=local_tun]').click();
      el("nmConfirm").click(); step++;
    } else if (step===1 && !el("exportBtn").disabled) {
      el("probeResults").open=true;
      if (!el("privacyEvidence").textContent.includes("发现允许记录") ||
          !el("probeRows").textContent.includes("网页 · GeoJS") ||
          !el("probeRows").textContent.includes("超时") ||
          el("preflightBadge").textContent.includes("通过")) throw Error("invalid report");
      el("exportBtn").click(); step++;
    } else if (step===2 && saved) {
      document.body.dataset.exporting = "4";
      requested=true;
      el("topCleanupBtn").click();
      step++;
    } else if (step===3 && previews===1) {
      if (!unexpected && !el("cleanupCard").classList.contains("hidden") && el("cleanupTriggerBtn").disabled) {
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
        raw["categories"]["os_system"]["checks"][0].update(switch_state="on", status="WARN")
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
                run = subprocess.run([chrome, "--headless", "--use-mock-keychain", "--no-first-run", "--no-default-browser-check",
                    "--disable-background-networking", "--disable-sync", "--disable-component-update",
                    "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1", "--disable-extensions",
                    "--user-data-dir=" + str(root / "browser"), "--virtual-time-budget=14000", "--dump-dom",
                    f"http://127.0.0.1:{port}/"], timeout=45, capture_output=True)
                if run.returncode or b'data-verified="yes"' not in run.stdout:
                    import re
                    step = re.search(rb'data-step="(\d+)"', run.stdout)
                    print("milestones", re.findall(rb'data-(?:exporting|step)="[0-9]+"',run.stdout))
                    raise AssertionError(f"Chromium exit {run.returncode}, step {step[1] if step else 'unavailable'}")
                print("PASS real Chrome · manual mode, sampling, missing evidence, local grant, request rows, export blob, cleanup panel")
            finally:
                httpd.shutdown()
                httpd.server_close()
                thread.join(5)


if __name__ == "__main__":
    main()
