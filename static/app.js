(() => {
  const TARGET_PROFILES = {
    SG: { code: "SG", name: "新加坡 (Singapore)", timezones: ["Asia/Singapore"], jsOffsets: [-480], langs: ["en-sg", "en-us", "en"] },
    US: { code: "US", name: "美国 (United States)", timezones: ["America/Los_Angeles", "America/New_York", "America/Chicago", "America/Denver", "America/Phoenix", "America/Detroit", "America/Indiana/Indianapolis", "America/Kentucky/Louisville", "America/Boise", "America/Anchorage", "America/Juneau", "Pacific/Honolulu"], jsOffsets: [600, 540, 480, 420, 360, 300, 240], langs: ["en-us", "en"] },
    JP: { code: "JP", name: "日本 (Japan)", timezones: ["Asia/Tokyo"], jsOffsets: [-540], langs: ["ja-jp", "ja", "en-us", "en"] },
    GB: { code: "GB", name: "英国 (United Kingdom)", timezones: ["Europe/London"], jsOffsets: [0, -60], langs: ["en-gb", "en-us", "en"] },
    TW: { code: "TW", name: "台湾 (Taiwan)", timezones: ["Asia/Taipei"], jsOffsets: [-480], langs: ["zh-tw", "zh-hant", "en-us", "en"] },
    AU: { code: "AU", name: "澳大利亚 (Australia)", timezones: ["Australia/Sydney", "Australia/Melbourne", "Australia/Brisbane", "Australia/Perth", "Australia/Adelaide", "Australia/Hobart", "Australia/Darwin"], jsOffsets: [-660, -630, -600, -570, -480], langs: ["en-au", "en-us", "en"] },
    CA: { code: "CA", name: "加拿大 (Canada)", timezones: ["America/Toronto", "America/Vancouver", "America/Edmonton", "America/Montreal", "America/Winnipeg", "America/Halifax", "America/Regina", "America/St_Johns"], jsOffsets: [480, 420, 360, 300, 240, 210, 180, 150], langs: ["en-ca", "fr-ca", "en-us", "en"] },
    DE: { code: "DE", name: "德国 (Germany)", timezones: ["Europe/Berlin"], jsOffsets: [-60, -120], langs: ["de-de", "de", "en-us", "en"] },
  };

  let lastReport = null;
  let browserCategory = null;
  let currentFilter = "all";
  let monitorPollTimer = null;
  let monitorRunning = false;
  let pulseEvents = [];
  let historyCursor = null;
  let pulseAnomalyCount = 0;
  let pulseJumpCount = 0;
  let pulseWakeCount = 0;
  let prefsReady = Promise.resolve();
  const SCAN_RULES = "4.4";
  let networkModeGate = Promise.resolve();
  let cancelModeDialog = null;
  let cleanupOnly = false;
  const desktop = typeof window !== "undefined" && window.webkit?.messageHandlers?.section &&
    new URLSearchParams(location.search).get("desktop") === "1";
  const NM_REMEMBER_KEY = "region_guard_network_mode_remember_v1";
  let preferenceVersion = 0;
  let preferenceQueue = Promise.resolve();
  let preferenceSaving = false;
  let confirmedPreferences = null;
  let protectionAvailable = null;
  let failedProtectionDisable = false;
  let monitorStatusRequest = null;
  let monitorMutationVersion = 0;
  let monitorDisplayVersion = 0;
  let scanGeneration = 0;
  let pendingSubmission = null;
  let scanConfig = null;
  let probePlans = null;
  let expiryTimer = null;
  const windowId = typeof crypto !== "undefined" && crypto.getRandomValues
    ? Array.from(crypto.getRandomValues(new Uint8Array(16)), x => x.toString(16).padStart(2, "0")).join("") : "";
  let activeScanError = "";
  let activeMonitorAlert = "";
  const postHeaders = { "X-Region-Guard": "1", "Content-Type": "application/json" };

  let historyReadIssue = false;
  function renderPersistence(state) {
    if (!state) return;
    const notice = $("storageNotice");
    historyReadIssue = ["read_error","recovery_pending"].includes(state.history);
    if (!notice) return;
    const labels = {
      recovery_pending:"部分内容损坏或截断，仅加载可读部分。下次写入前会备份原文件。",
      recovered:"已保留 .recovery-*.bak 恢复副本并重新保存。清空心跳记录不会删除副本。",
      read_error:"读取失败，已阻止覆盖。请检查读取权限后重新启动。",
      write_error:"写入失败，最近的更改可能没有保存。"
    };
    notice.textContent = [["preferences","偏好设置"],["history","心跳记录"]]
      .filter(([key]) => labels[state[key]]).map(([key,name]) => name + " · " + labels[state[key]]).join(" ");
    notice.hidden = !notice.textContent;
  }

  function applyPreferences(prefs) {
    if (!prefs) return;
    renderPersistence(prefs.persistence);
    if (prefs.probe_plans) {
      probePlans = prefs.probe_plans;
      if (!lastReport) renderProbeNotice();
    }
    if (scanConfig && (prefs.target !== scanConfig.target || prefs.network_mode !== scanConfig.network_mode ||
        prefs.scan_revision !== scanConfig.revision)) invalidateReport("配置已变更或系统已唤醒，请重新扫描");
    confirmedPreferences = { ...prefs };
    if (TARGET_PROFILES[prefs.target]) $("targetSelect").value = prefs.target;
    if ([15, 30, 60].includes(prefs.interval_sec)) $("pulseInterval").value = String(prefs.interval_sec);
    if ($("autoStartMonitor") && typeof prefs.auto_start_monitor === "boolean") $("autoStartMonitor").checked = prefs.auto_start_monitor;
    const notify = $("notifyEnabled");
    if (notify && typeof prefs.notify_enabled === "boolean") notify.checked = prefs.notify_enabled;
    const protection = $("protectionEnabled");
    if (protection && typeof prefs.protection_enabled === "boolean" && protectionAvailable !== false) {
      protection.checked = prefs.protection_enabled;
      protection.indeterminate = false;
    }
    if (failedProtectionDisable && prefs.protection_enabled === false) {
      failedProtectionDisable = false;
      if ($("prefsStatus")) $("prefsStatus").textContent = "已确认自动终止关闭";
    }
    const localInterval = $("localGuardInterval");
    if (localInterval && [50, 100, 250, 500].includes(prefs.local_interval_ms)) localInterval.value = String(prefs.local_interval_ms);
    const protectionMode = $("protectionMode");
    if (protectionMode && ["alert", "hard_leak"].includes(prefs.protection_mode)) protectionMode.value = prefs.protection_mode;
    const networkMode = $("networkMode");
    if (networkMode && ["local_tun", "gateway"].includes(prefs.network_mode)) networkMode.value = prefs.network_mode;
    if ($("nmRemember") && typeof prefs.network_mode_remembered === "boolean" && !cancelModeDialog) {
      $("nmRemember").checked = prefs.network_mode_remembered;
    }
    const mode = $("runModeBadge");
    if (mode) mode.textContent = prefs.run_mode === "menubar" ? "菜单栏常驻模式" : "CLI 终端模式";
  }

  async function refreshPreferences() {
    const version = preferenceVersion;
    if (preferenceSaving) return;
    try {
      const prefs = await requestLocalJson("/api/prefs");
      if (version !== preferenceVersion || preferenceSaving) return;
      applyPreferences(prefs);
    } catch (_) {}
  }

  function savePreferences(changes) {
    const version = ++preferenceVersion;
    preferenceSaving = true;
    monitorMutationVersion += 1;
    if (changes.protection_enabled === true) failedProtectionDisable = false;
    const send = async () => {
      try {
        const prefs = await requestLocalJson("/api/prefs", { method: "POST", headers: postHeaders, body: JSON.stringify(changes) });
        // FIFO means even an older successful write is the last confirmed server state;
        // remember it for rollback without overwriting a newer user's selection.
        confirmedPreferences = { ...prefs };
        if (version === preferenceVersion) {
          failedProtectionDisable = false;
          applyPreferences(prefs);
          if ($("prefsStatus")) $("prefsStatus").textContent = "偏好已同步";
        }
        return true;
      } catch (_) {
        if (version === preferenceVersion) {
          const disableUnconfirmed = changes.protection_enabled === false &&
            (!confirmedPreferences || confirmedPreferences.protection_enabled !== false);
          if (confirmedPreferences) applyPreferences(confirmedPreferences);
          if (disableUnconfirmed) {
            failedProtectionDisable = true;
            if ($("prefsStatus")) $("prefsStatus").textContent = "关闭未生效或未获确认，原保护可能仍运行；请重试";
            markMonitorUnknown("关闭保护尚未确认，原保护可能仍运行");
          } else if ($("prefsStatus")) {
            $("prefsStatus").textContent = "偏好保存失败，已恢复到最近确认值；请重试";
          }
        }
        return false;
      } finally {
        if (version === preferenceVersion) preferenceSaving = false;
      }
    };
    // Keep rapid target/interval/notification edits ordered on the server as well as in the UI.
    const pending = preferenceQueue.then(send, send);
    preferenceQueue = pending.then(() => {});
    return pending;
  }

  async function requestLocalJson(path, options = {}, timeoutMs = 2500) {
    const controller = typeof AbortController === "function" ? new AbortController() : null;
    let timer = null;
    const settings = { cache: "no-store", ...options };
    if (controller) settings.signal = controller.signal;
    const request = Promise.resolve().then(() => fetch(path, settings)).then((response) => {
      if (!response.ok) throw Object.assign(new Error(`HTTP ${response.status}`), { status: response.status });
      return response.json();
    });
    // The VM regression harness intentionally has no timers/AbortController.
    if (typeof setTimeout !== "function") return request;
    const deadline = new Promise((_, reject) => {
      timer = setTimeout(() => {
        if (controller) controller.abort();
        reject(new Error("local service timeout"));
      }, timeoutMs);
    });
    try {
      return await Promise.race([request, deadline]);
    } finally {
      if (timer !== null && typeof clearTimeout === "function") clearTimeout(timer);
    }
  }

  function markMonitorUnknown(message = "无法连接后台，保护状态未知") {
    const status = $("protectionStatus");
    if (status) {
      status.className = "badge fail";
      status.textContent = "无法确认保护有效；后台连接异常";
    }
    const badge = $("monitorStateBadge");
    if (badge) {
      badge.className = "badge err";
      badge.textContent = "后台连接异常 · 保护状态未知";
    }
    const protection = $("protectionEnabled");
    if (protection && protectionAvailable !== false) protection.indeterminate = true;
    renderLocalTelemetry({ state: "unknown", tone: "warn", label: "后台连接异常，状态未知" });
    renderTrafficObservation(null, { unavailable: true, message: "后台连接异常，当前关联已撤销" });
    activeMonitorAlert = message;
    renderAlerts();
  }

  function renderAlerts() {
    const banner = $("alertBanner");
    banner.textContent = [activeScanError, activeMonitorAlert].filter(Boolean).join("\n");
    banner.classList.toggle("hidden", !banner.textContent);
  }

  function withDeadline(promise, timeoutMs, fallback = null) {
    return new Promise((resolve) => {
      const timer = setTimeout(() => resolve(fallback), timeoutMs);
      Promise.resolve(promise).then((value) => { clearTimeout(timer); resolve(value); },
        () => { clearTimeout(timer); resolve(fallback); });
    });
  }

  async function fetchJsonWithTimeout(url, timeoutMs = 5000, entry) {
    if (entry) entry.state = "pending";
    const ctrl = new AbortController();
    const tid = setTimeout(() => ctrl.abort(), timeoutMs);
    try {
      const r = await fetch(url, { cache: "no-store", signal: ctrl.signal });
      if (!r.ok) {
        if (entry) entry.state = "failed";
        return null;
      }
      const data = await r.json();
      if (entry) entry.state = data?.ip ? "completed" : "failed";
      return data;
    } catch (_) {
      if (entry) entry.state = ctrl.signal.aborted ? "timeout" : "failed";
      return null;
    } finally {
      clearTimeout(tid);
    }
  }

  const $ = (id) => document.getElementById(id);

  function escapeHtml(value) {
    return String(value == null ? "" : value)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function showToast(msg) {
    const el = $("toast");
    el.textContent = msg;
    el.classList.remove("hidden");
    setTimeout(() => el.classList.add("hidden"), 1800);
  }

  function badgeHtml(status) {
    const st = String(status || "INFO").toUpperCase();
    const cls = st === "PASS" ? "pass" : ["WARN","UNVERIFIED"].includes(st) ? "warn" : st === "FAIL" ? "fail" : st === "ERR" ? "err" : "info";
    return `<span class="badge ${cls}">${st === "UNVERIFIED" ? "未核实" : escapeHtml(st)}</span>`;
  }

  function isPrivateLanIp(ip) {
    const clean = String(ip || "").trim().replace(/^\[|\]$/g, "");
    return (
      /^192\.168\./.test(clean) ||
      /^10\./.test(clean) ||
      /^172\.(1[6-9]|2\d|3[0-1])\./.test(clean) ||
      /^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\./.test(clean) ||
      /^169\.254\./.test(clean) ||
      /^f[cd][0-9a-f]{2}:/i.test(clean) ||
      /^fe[89ab][0-9a-f]:/i.test(clean)
    );
  }

  function runWebRtcProbe() {
    return new Promise((resolve) => {
      const RTCPeer = window.RTCPeerConnection || window.webkitRTCPeerConnection;
      if (!RTCPeer) {
        resolve({ supported: false, srflx: [], host: [], mdns: [], relay: [] });
        return;
      }
      let finished = false;
      const srflx = new Set();
      const host = new Set();
      const mdns = new Set();
      const relay = new Set();
      let pc = null;
      let timer = null;

      const done = (complete = false, finish = "failed") => {
        if (finished) return;
        finished = true;
        if (timer !== null) clearTimeout(timer);
        try {
          if (pc) pc.close();
        } catch (_) {}
        resolve({
          supported: true, complete, finish,
          srflx: Array.from(srflx),
          host: Array.from(host),
          mdns: Array.from(mdns),
          relay: Array.from(relay),
        });
      };

      try {
        pc = new RTCPeer({
          iceServers: [
            { urls: "stun:stun.l.google.com:19302" },
            { urls: "stun:stun.cloudflare.com:3478" },
          ],
        });
        pc.createDataChannel("rg-probe");
        pc.onicegatheringstatechange = () => {
          if (pc.iceGatheringState === "complete") done(true, "completed");
        };
        pc.onicecandidate = (evt) => {
          if (finished || !evt) return;
          if (evt.candidate === null) {
            done(true, "completed");
            return;
          }
          const cand = evt.candidate?.candidate || "";
          const parts = cand.split(/\s+/);
          const addr = parts[4] || "";
          const typIdx = parts.indexOf("typ");
          const typ = typIdx >= 0 && parts[typIdx + 1] ? parts[typIdx + 1] : "";
          if (!addr) return;
          if (addr.endsWith(".local")) {
            mdns.add(addr);
          } else if (typ === "srflx") {
            srflx.add(addr);
          } else if (typ === "relay") {
            relay.add(addr);
          } else if (typ === "host") {
            host.add(addr);
          }
        };
        timer = setTimeout(() => done(false, "timeout"), 10000);
        pc.createOffer()
          .then((offer) => finished ? undefined : pc.setLocalDescription(offer))
          .catch(() => done());
      } catch (_) {
        done();
      }
    });
  }

  function webRtcCheck(rtc, isTrustedEgressIp, hasReference) {
    const base = {id:"browser_webrtc", title:"浏览器 WebRTC ICE 实测", severity:"low",
      observed:`公网反射候选 ${rtc.srflx.length} 个 · 本机候选 ${rtc.host.length} 个 · mDNS ${rtc.mdns.length} 个`,
      fix_advice:"", fix_cmd:""};
    const gap = (reason_code) => ({...base, status:"UNVERIFIED", reason_code});
    if (!rtc.supported) return gap("rtc_unsupported");
    if (!hasReference) return gap("unknown");
    const publicLeaks = rtc.srflx.filter((ip) => !isTrustedEgressIp(ip));
    if (publicLeaks.length) {
      return {...base, status:"FAIL", severity:"critical",
        detail:`有 ${publicLeaks.length} 个公网反射候选与本次出口对照不同，无法由此识别原始地址。`};
    }
    if (!rtc.complete) return gap(rtc.finish === "timeout" ? "rtc_timeout" : "rtc_failed");
    if (rtc.host.some(isPrivateLanIp)) {
      return {...base, status:"WARN", detail:"本次浏览器采样包含未混淆的局域网地址。"};
    }
    if (!rtc.srflx.length) return gap("rtc_empty");
    return {...base, status:"PASS", detail:"本次采集到的公网反射候选与已核验的出口对照一致。"};
  }

  function applyPlatformUi(report) {
    if (!report) return;
    const plat = report.platform || "macos";
    const label = report.platform_label || (plat === "windows" ? "Windows" : "macOS");
    const pb = $("platformBadge");
    if (pb) {
      pb.className = "badge info";
      pb.textContent = label;
    }
    const invSub = $("inventorySubtitle");
    if (invSub) {
      if (plat === "windows") {
        invSub.textContent =
          "覆盖 Desktop 深度遥测与指纹文件（传统 %APPDATA%\\Claude 与 MSIX Roaming/Local 容器、ant-did / sentry\\scope_v3.json / fcache / Cookies / cowork-svc 进程 / 日志）、Claude Code CLI、凭据管理器、AppData/Temp/IDE 与全浏览器站点残留（纯只读脱敏）";
      } else {
        invSub.textContent =
          "覆盖 ant-device-* 设备状态、Sentry/CLF、CLI 路径存在性与 Safari 全 Profile、Chromium、Firefox/Zen/Orion 站点元数据；不读取凭据，不枚举 TCC 敏感父目录";
      }
    }
    const chkProf = $("chkProfileText");
    const chkReb = $("chkRebootText");
    if (plat === "windows") {
      if (chkProf) {
        chkProf.textContent =
          "已清理 Chrome / Edge / Firefox 站点数据（claude / anthropic / hcaptcha / stripe / stripe.network），或已为新号新建完全独立的 Chrome/Edge Profile";
      }
      if (chkReb) {
        chkReb.textContent =
          "系统级修改（Windows 区域 GeoID / 计算机名 / 时区 / 快速启动 / 定位）完成后已完整重启电脑，并按 Win+Space 切到 ENG 英文键盘再登录";
      }
    } else {
      if (chkProf) {
        chkProf.textContent =
          "已清理 Safari Manage Website Data（claude / anthropic / hcaptcha / stripe），或已为新号新建独立的 Safari Profile（全新 Cookies / WebsiteData / DeviceIdHashSalts）";
      }
      if (chkReb) {
        chkReb.textContent =
          "系统级修改（Country / 主机名 / 时区 / Power Nap / 定位）完成后已完整重启 Mac，并切到 ABC 英文键盘再登录";
      }
    }
  }

  function probeSpeechVoices() {
    return new Promise((resolve) => {
      if (!window.speechSynthesis || typeof window.speechSynthesis.getVoices !== "function") {
        resolve([]);
        return;
      }
      const initial = window.speechSynthesis.getVoices() || [];
      if (initial.length > 0) {
        resolve(initial);
        return;
      }
      let done = false;
      const finish = () => {
        if (done) return;
        done = true;
        try {
          resolve(window.speechSynthesis.getVoices() || []);
        } catch (_) {
          resolve([]);
        }
      };
      try {
        window.speechSynthesis.onvoiceschanged = finish;
      } catch (_) {}
      setTimeout(finish, 450);
    });
  }

  function probeChineseFonts() {
    const testFonts = [
      "Microsoft YaHei",
      "SimSun",
      "SimHei",
      "DengXian",
      "FangSong",
      "KaiTi",
      "PingFang SC",
      "Hiragino Sans GB",
      "Source Han Sans CN",
    ];
    const detected = [];
    try {
      const canvas = document.createElement("canvas");
      const ctx = canvas.getContext("2d");
      if (!ctx) return detected;
      const sample = "mmmmmmmmmmlli测试字体123";
      ctx.font = "72px monospace";
      const baseMono = ctx.measureText(sample).width;
      ctx.font = "72px sans-serif";
      const baseSans = ctx.measureText(sample).width;
      for (const f of testFonts) {
        ctx.font = `72px "${f}", monospace`;
        const wMono = ctx.measureText(sample).width;
        ctx.font = `72px "${f}", sans-serif`;
        const wSans = ctx.measureText(sample).width;
        if (Math.abs(wMono - baseMono) > 0.5 || Math.abs(wSans - baseSans) > 0.5) {
          detected.push(f);
        }
      }
    } catch (_) {}
    return detected;
  }

  function getExpectedOffsetForTz(tz) {
    try {
      const now = new Date();
      const parts = new Intl.DateTimeFormat("en-US", {
        timeZone: tz,
        timeZoneName: "shortOffset",
      }).formatToParts(now);
      const tzPart = parts.find((p) => p.type === "timeZoneName");
      if (!tzPart) return null;
      const m = /^GMT([+-])(\d{1,2})(?::?(\d{2}))?$/.exec(tzPart.value.trim());
      if (!m) return tzPart.value.trim() === "GMT" ? 0 : null;
      const sign = m[1] === "+" ? 1 : -1;
      const mins = sign * (parseInt(m[2], 10) * 60 + parseInt(m[3] || "0", 10));
      return -mins; // JS getTimezoneOffset() has inverted sign
    } catch (_) {
      return null;
    }
  }

  function normalizeIpForCompare(raw) {
    if (!raw || typeof raw !== "string") return "";
    const s = raw.trim().replace(/^\[|\]$/g, "").toLowerCase();
    if (!s) return "";
    if (!s.includes(":")) return s;
    const parts = s.split("::");
    if (parts.length > 2) return s;
    const left = parts[0] ? parts[0].split(":").filter(Boolean) : [];
    const right = parts.length === 2 && parts[1] ? parts[1].split(":").filter(Boolean) : [];
    const missing = parts.length === 2 ? (8 - left.length - right.length) : 0;
    if (missing < 0 || (parts.length === 1 && left.length !== 8)) return s;
    const groups = [...left, ...Array(missing).fill("0"), ...right];
    if (groups.length !== 8 || groups.some((g) => !/^[0-9a-f]{1,4}$/.test(g))) return s;
    return groups.map((g) => g.padStart(4, "0")).join(":");
  }

  function compareTimezoneSources(summary, jsTz, targetZones, domesticSplit) {
    const first = summary?.timezone || "";
    const zones = new Set([first, ...(Array.isArray(summary?.timezone_candidates)
      ? summary.timezone_candidates : [])].filter(Boolean));
    const label = [...zones].join("、") || "未知";
    if (domesticSplit && zones.size > 1 && zones.has(jsTz) &&
        [...zones].every(zone => targetZones.includes(zone))) {
      return {status:"INFO", label};
    }
    return {status: first && first !== jsTz ? "WARN" : "PASS", label};
  }

  async function runBrowserLiveAudit(targetCode, backendReport, checks = [], tasks = []) {
    const targetCfg = TARGET_PROFILES[targetCode] || TARGET_PROFILES.SG;
    const isWin = (backendReport && backendReport.platform) === "windows";
    const egressIp = (backendReport && backendReport.egress_summary && backendReport.egress_summary.ip) || "";
    const egressIpv6 = (backendReport && backendReport.egress_summary && backendReport.egress_summary.ipv6) || "";
    const egressIpv6Loc = String((backendReport && backendReport.egress_summary && backendReport.egress_summary.ipv6_loc) || "").toUpperCase();
    const egressTz = (backendReport && backendReport.egress_summary && backendReport.egress_summary.timezone) || "";

    // 0. Browser Direct Egress IP & IPv6-Only Probe vs Backend curl IP Cross-Check
    const [geojsDirect, ipifyV4Direct, ipify64Direct, ipifyV6Only] = await Promise.all([
      fetchJsonWithTimeout("https://get.geojs.io/v1/ip/geo.json", 5000, tasks[0]),
      fetchJsonWithTimeout("https://api.ipify.org?format=json", 5000, tasks[1]),
      fetchJsonWithTimeout("https://api64.ipify.org?format=json", 5000, tasks[2]),
      fetchJsonWithTimeout("https://api6.ipify.org?format=json", 3500, tasks[3]),
    ]);
    const browserIp = (geojsDirect && geojsDirect.ip) || (ipifyV4Direct && ipifyV4Direct.ip) || "";
    const browserIp64 = (ipify64Direct && ipify64Direct.ip) || "";
    const browserV6Only = (ipifyV6Only && ipifyV6Only.ip && ipifyV6Only.ip.includes(":")) ? ipifyV6Only.ip : "";
    const osChecks = (backendReport && backendReport.categories && backendReport.categories.os_system && backendReport.categories.os_system.checks) || [];
    const localV6Off = osChecks.some((c) => c.id === "mac_ipv6_disabled" && c.status === "PASS")
      && osChecks.some((c) => c.id === "mac_physical_ipv6" && c.status === "PASS");
    const trustedProxyIps = new Set();
    if (egressIp) trustedProxyIps.add(normalizeIpForCompare(egressIp));
    if (egressIpv6 && egressIpv6Loc === String(targetCode || "").toUpperCase()) {
      trustedProxyIps.add(normalizeIpForCompare(egressIpv6));
    }
    if (localV6Off && browserV6Only) {
      trustedProxyIps.add(normalizeIpForCompare(browserV6Only));
    }
    const isTrustedEgressIp = (ip) => {
      const norm = normalizeIpForCompare(ip);
      return Boolean(norm && trustedProxyIps.has(norm));
    };

    const seenBrowserIps = Array.from(new Set([browserIp, browserIp64].filter(Boolean)));
    let ipMatchStatus = "PASS";
    let ipMatchSev = "low";
    let ipMatchObs = `浏览器=${seenBrowserIps.join(" / ") || "超时"} | 后端=${egressIp || "-"}${egressIpv6 ? ` / ${egressIpv6}` : ""}`;
    let ipMatchDetail = "本次浏览器样本与后端出口对照一致。其他应用和连接未核实。";
    let ipMatchFix = "";
    if (!seenBrowserIps.length || !egressIp) {
      ipMatchStatus = "UNVERIFIED";
      ipMatchSev = "low";
      ipMatchDetail = "缺少浏览器或后端出口对照，无法判断是否一致。";
    } else if (egressIp && seenBrowserIps.some((ip) => !isTrustedEgressIp(ip))) {
      ipMatchStatus = "FAIL";
      ipMatchSev = "critical";
      ipMatchDetail = isWin
        ? `致命分叉！浏览器直出 IP (${seenBrowserIps.join(", ")}) 与后端 curl IP (${egressIp}) 不一致！Windows 上常见原因为：仅开启了系统代理而未开启 TUN 虚拟网卡（导致 CLI/curl 直连），或浏览器装了独立代理插件/DoH/QUIC 分叉。`
        : `致命分叉！浏览器直出 IP (${seenBrowserIps.join(", ")}) 与后端 curl IP (${egressIp}) 不一致！通常由 iCloud Private Relay、浏览器代理扩展、单独开启 DoH 或 QUIC 直连引起。`;
      ipMatchFix = isWin
        ? "在 Clash Verge / Mihomo Party 中开启 TUN 模式接管全局，并禁用浏览器独立代理扩展。"
        : "关闭 Safari 的 iCloud Private Relay / 隐藏 IP，并禁用浏览器独立代理插件，确保全部走系统 Clash TUN。";
    }
    checks.push({
      id: "browser_ip_match",
      title: "浏览器直出 IP 与后端代理一致性 (防系统代理/扩展/Private Relay 分叉)",
      status: ipMatchStatus,
      severity: ipMatchSev,
      observed: ipMatchObs,
      detail: ipMatchDetail,
      fix_advice: ipMatchFix,
      fix_cmd: "",
    });

    // 0b. Browser IPv6-Only Direct Leak Check (distinguish dual-stack proxy node via fake-ip vs real local IPv6 leak)
    if (browserV6Only) {
      const proxyV6Verified = Boolean(
        egressIpv6
        && egressIpv6Loc === String(targetCode || "").toUpperCase()
        && normalizeIpForCompare(browserV6Only) === normalizeIpForCompare(egressIpv6)
      );
      if (localV6Off || proxyV6Verified) {
        checks.push({
          id: "browser_ipv6_direct",
          title: "浏览器 IPv6 通道实测 (api6.ipify.org)",
          status: "INFO",
          severity: "low",
          observed: `远端代理节点双栈出口 IPv6: ${browserV6Only}${localV6Off ? "（本机物理网卡 IPv6 已关闭）" : `（后端已核验归属 ${egressIpv6Loc}）`}`,
          detail: localV6Off
            ? "本机物理网卡已关闭 IPv6 且无公网 IPv6；浏览器是通过 Clash fake-ip 走代理隧道由远端节点连出 IPv6，不属于本机宽带 IPv6 直连泄漏。"
            : `浏览器获取到的 IPv6 与后端代理隧道经 Cloudflare 核验的目标地区 (${egressIpv6Loc}) IPv6 出口一致，不属于本机宽带 IPv6 直连泄漏。`,
          fix_advice: "",
          fix_cmd: "",
        });
      } else {
        checks.push({
          id: "browser_ipv6_direct",
          title: "浏览器 IPv6 直出泄漏实测 (api6.ipify.org)",
          status: "FAIL",
          severity: "critical",
          observed: `浏览器可直连 IPv6: ${browserV6Only}`,
          detail: "浏览器通过 IPv6 协议栈获取到了公网 IPv6 出口，且本机物理网卡未确认关闭 IPv6（现代浏览器的 Happy Eyeballs / QUIC 可能优先尝试 IPv6 直连，存在暴露真实宽带位置的风险）。",
          fix_advice: isWin
            ? "在 Windows 网络适配器属性中取消勾选「Internet 协议版本 6 (TCP/IPv6)」，并在 Clash 中设 ipv6: false。"
            : "在 macOS 网络设置中关闭 IPv6，并在 Clash 中设 ipv6: false。",
          fix_cmd: "",
        });
      }
    } else {
      checks.push({
        id: "browser_ipv6_direct",
        title: "浏览器 IPv6 直出泄漏实测 (api6.ipify.org)",
        status: localV6Off ? "PASS" : "UNVERIFIED",
        severity: "low",
        observed: "本次浏览器 IPv6 端点未返回地址",
        detail: localV6Off ? "本地检查同时确认 IPv6 已关闭。" : "仅凭端点无响应无法判断 IPv6 状态。",
        fix_advice: "",
        fix_cmd: "",
      });
    }

    // 1. Real HTTP Accept-Language via /api/headers (+ Consistency with navigator.language)
    let hdrs = {};
    const clientBeforeMs = Date.now();
    try {
      const r = await fetch("/api/headers", { cache: "no-store" });
      hdrs = await r.json();
    } catch (_) {}
    const clientAfterMs = Date.now();

    const acceptLang = hdrs.accept_language || "";
    const alLow = acceptLang.toLowerCase();
    const navLang = navigator.language || "";
    const navLangs = Array.isArray(navigator.languages) ? navigator.languages : [];
    const alPrimary = (alLow.split(",")[0] || "").split(";")[0].trim();
    const navPrimary = navLang.toLowerCase().trim();
    const langHeaderJsMismatch = Boolean(
      alPrimary && navPrimary && alPrimary.split("-")[0] !== navPrimary.split("-")[0]
    );

    let alStatus = "PASS";
    let alSev = "low";
    let alDetail = "HTTP Accept-Language 请求头不含简体中文特征，且与 JS navigator.language 主语言一致。";
    let alFix = "";
    if (!acceptLang) {
      alStatus = "UNVERIFIED";
      alDetail = "未收到 Accept-Language 请求头。";
    } else if (/^zh(?:[-_](?:cn|hans))?(?:$|[,;])/i.test(alLow) || alLow.includes("zh-cn") || alLow.includes("zh-hans")) {
      alStatus = targetCode === "TW" ? "INFO" : "FAIL";
      alSev = alStatus === "FAIL" ? "high" : "low";
      alDetail = `当前浏览器在 HTTP 请求头里直接发送了 ${acceptLang}，服务端与 Cloudflare 每次请求都能直接看到中文偏好。`;
      alFix = "在浏览器语言设置中将 English (Singapore) / English (US) 置顶，并移除中文首选项。";
    } else if (langHeaderJsMismatch) {
      alStatus = "FAIL";
      alSev = "high";
      alDetail = `HTTP Accept-Language 主语言 (${alPrimary}) 与 JS navigator.language (${navPrimary}) 矛盾！这是典型的伪装扩展/指纹插件穿帮特征。`;
      alFix = "移除或关闭篡改语言的浏览器扩展，统一在浏览器与系统原生设置中修改语言。";
    } else if (alLow.includes("zh")) {
      alStatus = targetCode === "TW" ? "PASS" : "WARN";
      alDetail = `HTTP Accept-Language 次选语言包含中文 (${acceptLang})。`;
      alFix = "如需更纯净指纹，可从浏览器首选语言列表移除中文。";
    }
    checks.push({
      id: "browser_accept_lang",
      title: "浏览器 HTTP Accept-Language 请求头与 JS 一致性",
      status: alStatus,
      severity: alSev,
      observed: acceptLang || "<empty>",
      detail: alDetail,
      fix_advice: alFix,
      fix_cmd: "",
    });

    // 2. navigator.language & navigator.languages
    const navJoined = navLangs.join(", ");
    const navLow = navLang.toLowerCase();
    let navStatus = "PASS";
    let navSev = "low";
    let navDetail = "JS navigator.language(s) 与目标环境兼容。";
    let navFix = "";
    if (navLow.startsWith("zh-cn") || navLow === "zh") {
      navStatus = "FAIL";
      navSev = "high";
      navDetail = `JS 首选语言为 ${navLang}（完整列表: ${navJoined}），前端脚本（Stripe / hCaptcha / Claude）可直接读取。`;
      navFix = "将浏览器界面与系统首选语言改为目标地区英文，并重启浏览器。";
    } else if (navLangs.some((l) => /^zh/i.test(l)) && targetCode !== "TW") {
      navStatus = "WARN";
      navDetail = `首选语言正常 (${navLang})，但次选列表包含中文 (${navJoined})。`;
      navFix = "可在浏览器语言列表中移除中文项。";
    }
    checks.push({
      id: "browser_nav_lang",
      title: "JS navigator.language / languages",
      status: navLang ? navStatus : "UNVERIFIED",
      severity: navSev,
      observed: `${navLang} | [${navJoined}]`,
      detail: navDetail,
      fix_advice: navFix,
      fix_cmd: "",
    });

    // 3. JS TimeZone, Localized Date String, Offset Anti-Spoof Math & Browser Clock Drift
    const RESTRICTED_TZS = new Set([
      "Asia/Shanghai", "Asia/Chongqing", "Asia/Harbin", "Asia/Urumqi",
      "Asia/Kashgar", "Asia/Hong_Kong", "Asia/Macau", "PRC", "Hongkong",
    ]);
    const resolved = Intl.DateTimeFormat().resolvedOptions();
    const jsTz = resolved.timeZone || "";
    const jsOffset = new Date().getTimezoneOffset();
    const dateStr = new Date().toString();
    const isRestrictedTz =
      RESTRICTED_TZS.has(jsTz) ||
      /China Standard Time|Hong Kong Standard Time|中国标准时间|香港标准时间|澳门标准时间|北京/i.test(dateStr);
    const expectedOffset = jsTz ? getExpectedOffsetForTz(jsTz) : null;
    const tzSpoofBroken = expectedOffset !== null && expectedOffset !== jsOffset;
    const matchTargetTz = jsTz
      ? (targetCfg.timezones.includes(jsTz) && !isRestrictedTz)
      : (targetCfg.jsOffsets.includes(jsOffset) && !isRestrictedTz);

    const srvUtcMs = hdrs.server_utc_ms;
    const clientMidMs = (clientBeforeMs + clientAfterMs) / 2;
    const browserClockDriftSec = Number.isFinite(srvUtcMs) && srvUtcMs > 0
      ? Math.round((clientMidMs - srvUtcMs) / 100) / 10 : null;
    const clockReading = browserClockDriftSec === null ? "未核实" : `${browserClockDriftSec} 秒`;
    const splitTimezones = backendReport?.categories?.ip_reputation?.checks?.some(
      row => row.id === "ip_reputation_signals" && row.weak_signals?.includes("domestic_timezone_variation")
    );
    const reference = compareTimezoneSources(backendReport?.egress_summary, jsTz, targetCfg.timezones, splitTimezones);

    let tzStatus = "PASS";
    let tzSev = "low";
    let tzDetail = `浏览器时区 ${jsTz} 符合目标预设。` + (egressTz
      ? "与选用的 IP 时区参考值一致。" : "未获取到 IP 时区参考值。");
    let tzFix = "";
    if (tzSpoofBroken) {
      tzStatus = "FAIL";
      tzSev = "critical";
      tzDetail = `时区伪装穿帮！Intl.timeZone=${jsTz} 对应理论偏移为 ${expectedOffset}，但 Date.getTimezoneOffset() 实际返回 ${jsOffset}（典型劣质改时区插件穿帮）！`;
      tzFix = "卸载改时区浏览器插件，直接修改操作系统原生时区并重启浏览器。";
    } else if (!matchTargetTz) {
      tzStatus = "FAIL";
      tzSev = isRestrictedTz ? "critical" : "high";
      tzDetail = isRestrictedTz
        ? `致命暴露！浏览器 JS 时区仍暴露受限地区 ${jsTz}（即使同为 UTC+8，Asia/Shanghai / China Standard Time / 中国标准时间 也会被前端脚本直接读取）！`
        : `不一致！当前浏览器 JS 时区为 ${jsTz} (getTimezoneOffset=${jsOffset})，与目标 ${targetCfg.name} 不符。`;
      tzFix = isWin
        ? "修改 Windows 系统时区为目标地区后务必完整重启浏览器与电脑，否则已打开的浏览器进程会继续缓存旧时区！"
        : "修改系统时区为目标地区后务必完整重启浏览器与 Mac，否则已打开的浏览器进程会继续缓存旧时区！";
    } else if (browserClockDriftSec !== null && Math.abs(browserClockDriftSec) > 5) {
      tzStatus = "WARN";
      tzSev = "high";
      tzDetail = `浏览器与本机监测服务的读数相差 ${browserClockDriftSec} 秒。`;
      tzFix = "请复测浏览器和本机服务的时间读数。";
    } else if (reference.status === "INFO") {
      tzStatus = "INFO";
      tzDetail = `浏览器时区 ${jsTz} 符合目标预设，且有同一出口的数据库支持。无需根据单一来源调整系统时区。`;
    } else if (reference.status === "WARN") {
      tzStatus = "WARN";
      tzSev = "low";
      tzDetail = `浏览器时区 ${jsTz} 符合目标预设，与选用的 IP 时区参考值 ${egressTz} 不同。`;
      tzFix = "按实际需要设置系统时区。切换时区无法校正时钟偏差。";
    }
    if (splitTimezones) tzDetail += "多个数据库对同一出口的时区标注有分歧。";
    tzDetail += "外部授时偏差请查看「本机 UTC 时钟同步误差」。";
    checks.push({
      id: "browser_timezone",
      title: "浏览器 JS 时区、偏移防穿帮与出口 IP 时区对齐",
      status: jsTz ? tzStatus : "UNVERIFIED",
      severity: tzSev,
      observed: `浏览器 ${jsTz || "未知"} (offset=${jsOffset}) | IP 参考 ${reference.label}${splitTimezones ? "（来源有分歧）" : ""} | 浏览器与本机服务时差 ${clockReading}`,
      detail: tzDetail,
      fix_advice: tzFix,
      fix_cmd: "",
    });

    // 4. WebRTC ICE Candidate Leak Probe
    if (tasks[4]) tasks[4].state = "pending";
    const rtc = await runWebRtcProbe();
    if (tasks[4]) tasks[4].state = !rtc.supported ? "skipped" : rtc.complete ? "completed" : rtc.finish || "failed";
    checks.push(webRtcCheck(rtc, isTrustedEgressIp, Boolean(egressIp)));

    // 5. Geolocation Permission State
    let geoState = "unknown";
    if (navigator.permissions && navigator.permissions.query) {
      try {
        const perm = await withDeadline(navigator.permissions.query({ name: "geolocation" }), 1200);
        if (perm && perm.state) geoState = perm.state;
      } catch (_) {}
    }
    let geoStatus = "UNVERIFIED";
    let geoSev = "low";
    let geoDetail = "无法查询浏览器地理位置权限状态。";
    let geoFix = "";
    if (geoState === "denied") {
      geoStatus = "PASS";
      geoDetail = "本地体检页的定位权限已拒绝。此结果仅限当前页面来源。";
    } else if (geoState === "prompt") {
      geoStatus = "INFO";
      geoDetail = "地理位置权限为 prompt（默认询问），当前网站尚未获授权；此状态不表示正在泄漏物理位置。";
    } else if (geoState === "granted") {
      geoStatus = "FAIL";
      geoSev = "critical";
      geoDetail = "本地体检页已获定位授权。本次未请求坐标，无法据此判断其他站点或桌面应用权限。";
      geoFix = "立即在浏览器网站权限中撤销定位授权。";
    }
    checks.push({
      id: "browser_geolocation",
      title: "本地体检页 Geolocation 定位权限",
      status: geoStatus,
      severity: geoSev,
      observed: geoState,
      detail: geoDetail,
      fix_advice: geoFix,
      fix_cmd: "",
    });

    // 6. Deep Intl Format, Collator, RelativeTimeFormat & Calendar Consistency
    const numResolved = Intl.NumberFormat().resolvedOptions();
    const colLocale = (() => {
      try { return Intl.Collator().resolvedOptions().locale || ""; } catch (_) { return ""; }
    })();
    const rtfLocale = (() => {
      try { return new Intl.RelativeTimeFormat().resolvedOptions().locale || ""; } catch (_) { return ""; }
    })();
    const intlLocale = resolved.locale || "";
    const numLocale = numResolved.locale || "";
    const cal = resolved.calendar || "";
    const numSys = resolved.numberingSystem || "";
    const hourCycle = resolved.hourCycle || "";
    const hasCnIntl =
      /zh[-_]cn|zh[-_]hans/i.test(intlLocale) ||
      /zh[-_]cn|zh[-_]hans/i.test(numLocale) ||
      /zh[-_]cn|zh[-_]hans/i.test(colLocale) ||
      /zh[-_]cn|zh[-_]hans/i.test(rtfLocale) ||
      String(cal).toLowerCase() === "chinese";
    checks.push({
      id: "browser_intl_format",
      title: "Intl 深度区域格式 (Date / Number / Collator / Calendar)",
      status: hasCnIntl && targetCode !== "TW" ? "WARN" : "PASS",
      observed: `Date=${intlLocale} | Num=${numLocale} | Collator=${colLocale || "-"} | RTF=${rtfLocale || "-"} | Cal=${cal}`,
      detail: hasCnIntl
        ? "浏览器区域格式、排序器或历法包含中国区/农历特征（即使伪造了 navigator.language 也容易在此穿帮）。"
        : `日期、数字、排序器与历法无异常中国区特征 (NumSys=${numSys}, Hour=${hourCycle})。`,
      fix_advice: hasCnIntl ? "将系统及浏览器首选语言与地区格式设为目标地区。" : "",
      fix_cmd: "",
    });

    const usPreferences = { targetCode, navLang, acceptLang,
      intlLocales: { Date: intlLocale, Number: numLocale, Collator: colLocale, RelativeTime: rtfLocale } };
    const usCheck = typeof RegionGuardLocaleChecks !== "undefined"
      ? RegionGuardLocaleChecks.buildUsRegionCheck(usPreferences)
      : targetCode === "US" ? {
          id: "browser_us_preferences", title: "美国语言与地区偏好（严格 en-US 核验）",
          status: [navLang, acceptLang.split(",")[0].split(";")[0].trim(), intlLocale, numLocale, colLocale, rtfLocale]
            .every((value) => String(value || "").replace(/_/g, "-").toLowerCase() === "en-us") ? "PASS" : "WARN",
          severity: "low", observed: `语言=${navLang}; 区域=${intlLocale}/${numLocale}/${colLocale}/${rtfLocale}`,
          detail: "仅比较 en-US 语言偏好；网络出口需单独核验。", fix_advice: "", fix_cmd: ""
        } : null;
    if (usCheck) checks.push(usCheck);

    // 7. SpeechSynthesis Voices Hidden Chinese OS Leak Probe
    const voices = await probeSpeechVoices();
    const defaultVoice = typeof RegionGuardLocaleChecks !== "undefined"
      ? RegionGuardLocaleChecks.selectDefaultVoice(voices) : voices.find((v) => v.default === true) || null;
    const cnVoices = voices.filter((v) => /^zh[-_]cn/i.test(v.lang || "") || /huihui|kangkang|yaoyao|tingting|xiaoxiao|yunxi/i.test(v.name || ""));
    const defaultIsCn = Boolean(
      defaultVoice &&
        (/^zh[-_]cn/i.test(defaultVoice.lang || "") || /huihui|kangkang|yaoyao|tingting/i.test(defaultVoice.name || ""))
    );
    let voiceStatus = defaultVoice ? "PASS" : "INFO";
    let voiceSev = "low";
    let voiceObs = defaultVoice
      ? `默认语音=${defaultVoice.name} (${defaultVoice.lang}) | 共${voices.length}语音 (zh-CN=${cnVoices.length})`
      : `未报告默认语音 | 共${voices.length}语音`;
    let voiceDetail = defaultVoice ? "speechSynthesis 默认系统语音不含简体中文特征。" : "浏览器未标记默认语音，无法据此判定系统默认语言。";
    let voiceFix = "";
    if (defaultIsCn && targetCode !== "TW") {
      voiceStatus = "WARN";
      voiceSev = "high";
      voiceDetail =
        "隐蔽指纹泄漏！即便浏览器已改英文，speechSynthesis.getVoices() 的默认语音仍暴露为简体中文（如 Microsoft Huihui / Tingting）——hCaptcha 与 Stripe Radar 常读取此 API 识别中文操作系统！";
      voiceFix = isWin
        ? "在 Windows 设置 -> 时间和语言 -> 语音 中将默认语音改为 English (United States / Singapore)，并重启浏览器。"
        : "在 macOS System Settings -> Accessibility -> Spoken Content 中将 System Voice 改为英文语音。";
    } else if (cnVoices.length > 0 && targetCode !== "TW") {
      voiceStatus = "INFO";
      voiceDetail = `默认语音正常，但系统语音包中仍安装了 ${cnVoices.length} 个简体中文语音（${cnVoices.slice(0, 3).map((v) => v.name).join(", ")}），属于轻度 OS 特征参考信号。`;
    }
    checks.push({
      id: "browser_speech_voices",
      title: "speechSynthesis 系统语音指纹泄漏检测 (隐藏中文 OS 特征)",
      status: voiceStatus,
      severity: voiceSev,
      observed: voiceObs,
      detail: voiceDetail,
      fix_advice: voiceFix,
      fix_cmd: "",
    });

    // 8. CJK System Font Fingerprint Probe
    const cnFonts = probeChineseFonts();
    const winExclusiveCnFonts = cnFonts.filter((f) =>
      ["Microsoft YaHei", "SimSun", "SimHei", "DengXian", "FangSong", "KaiTi"].includes(f)
    );
    let fontStatus = "INFO";
    let fontDetail =
      cnFonts.length > 0
        ? isWin
          ? `检测到 Windows 中文字体 (${cnFonts.join(", ")})。说明系统安装了简体中文 SKU 或东亚字体包，属于 Canvas/DOM 字体指纹维度（通常单独存在不会封号，但与中文时区/语音叠加会放大风控分）。`
          : `检测到中文字体 (${cnFonts.join(", ")})。注：macOS 全球出厂默认自带 PingFang SC / Hiragino，属于正常系统基线。`
        : "未检测到常见简体中文系统字体。";
    checks.push({
      id: "browser_cjk_fonts",
      title: "中文字体指纹特征探测 (Canvas 文本测量)",
      status: isWin && winExclusiveCnFonts.length >= 4 && targetCode !== "TW" ? "INFO" : fontStatus,
      severity: "low",
      observed: cnFonts.length ? `命中 ${cnFonts.length} 个: ${cnFonts.join(", ")}` : "未命中常见中文字体",
      detail: fontDetail,
      fix_advice: isWin && winExclusiveCnFonts.length >= 4 ? "纯英文系统镜像最干净；如不便重装，务必保证 IP、时区、Accept-Language、语音与 Profile 全部对齐。" : "",
      fix_cmd: "",
    });

    // 9. hCaptcha-style Permissions Matrix Probe
    const permNames = ["geolocation", "notifications", "camera", "microphone", "persistent-storage", "clipboard-read"];
    const permStates = [];
    if (navigator.permissions && navigator.permissions.query) {
      for (const pname of permNames) {
        if (pname === "geolocation") { permStates.push(`geolocation=${geoState}`); continue; }
        try {
          const p = await withDeadline(navigator.permissions.query({ name: pname }), 1200);
          permStates.push(`${pname}=${p && p.state ? p.state : "timeout"}`);
        } catch (_) {
          permStates.push(`${pname}=unsupported`);
        }
      }
    }
    const permObs = permStates.length ? permStates.join(" | ") : "Permissions API 不可用";
    const hasGrantedSensitive = permStates.some((s) => s.startsWith("geolocation=granted") || s.startsWith("notifications=granted"));
    checks.push({
      id: "browser_permissions_matrix",
      title: "本地体检页权限列表",
      status: hasGrantedSensitive ? "WARN" : "INFO",
      observed: permObs,
      detail: "仅查询当前来源的权限状态，不能说明其他站点的权限或服务端用途。",
      fix_advice: hasGrantedSensitive ? "建议收回非必要的定位或通知授权。" : "",
      fix_cmd: "",
    });

    // 10. Automation Flags, Prototype Tamper, WebGL Software/VM GPU & UA-CH High-Entropy Consistency
    let webglStr = "不可用";
    try {
      const canvas = document.createElement("canvas");
      const gl = canvas.getContext("webgl") || canvas.getContext("experimental-webgl");
      if (gl) {
        const dbg = gl.getExtension("WEBGL_debug_renderer_info");
        if (dbg) {
          const vendor = gl.getParameter(dbg.UNMASKED_VENDOR_WEBGL) || "";
          const renderer = gl.getParameter(dbg.UNMASKED_RENDERER_WEBGL) || "";
          webglStr = `${vendor} / ${renderer}`.trim();
        } else {
          webglStr = String(gl.getParameter(gl.RENDERER) || "WebGL enabled");
        }
      }
    } catch (_) {}

    const botArtifacts = [];
    if (navigator.webdriver) botArtifacts.push("navigator.webdriver=true");
    if (window.__playwright || window.__pw_manual) botArtifacts.push("__playwright");
    if (window.__puppeteer_evaluation_script__) botArtifacts.push("__puppeteer");
    if (window.domAutomation || window.domAutomationController) botArtifacts.push("domAutomation");
    if (window._phantom || window.callPhantom) botArtifacts.push("PhantomJS");
    try {
      const cdcKey = Object.keys(window).find((k) => /^cdc_[a-zA-Z0-9]+/.test(k));
      if (cdcKey) botArtifacts.push(`chromedriver(${cdcKey.slice(0, 12)})`);
    } catch (_) {}

    const tamperHits = [];
    try {
      const fnCanvas = Function.prototype.toString.call(HTMLCanvasElement.prototype.toDataURL);
      if (!fnCanvas.includes("[native code]")) tamperHits.push("Canvas.toDataURL被Hook");
    } catch (_) {}
    try {
      const fnIntl = Function.prototype.toString.call(Intl.DateTimeFormat.prototype.resolvedOptions);
      if (!fnIntl.includes("[native code]")) tamperHits.push("Intl.resolvedOptions被Hook");
    } catch (_) {}

    const isVmOrSoftwareGpu = /swiftshader|llvmpipe|microsoft basic render|vmware|virtualbox|parallels|qemu|mesa offscreen|subzero/i.test(webglStr);

    let uachInfo = "-";
    let uaPlatMismatch = false;
    try {
      if (navigator.userAgentData && navigator.userAgentData.getHighEntropyValues) {
        const he = await withDeadline(navigator.userAgentData.getHighEntropyValues(["platform", "platformVersion", "architecture", "bitness"]), 1200, {});
        uachInfo = `${he.platform || "-"} ${he.platformVersion || ""} (${he.architecture || "-"}/${he.bitness || "-"})`.trim();
        const uaLow = (navigator.userAgent || "").toLowerCase();
        const pLow = String(he.platform || "").toLowerCase();
        if (
          (pLow.includes("windows") && !uaLow.includes("windows")) ||
          (pLow.includes("mac") && !uaLow.includes("mac os"))
        ) {
          uaPlatMismatch = true;
        }
      }
    } catch (_) {}

    const secUa = hdrs.sec_ch_ua || "-";
    const secPlat = hdrs.sec_ch_ua_platform || "-";
    const hwIssues = [];
    if (botArtifacts.length) hwIssues.push(`自动化特征: ${botArtifacts.join(", ")}`);
    if (tamperHits.length) hwIssues.push(`指纹反检测Hook穿帮: ${tamperHits.join(", ")}`);
    if (uaPlatMismatch) hwIssues.push(`UA 与 Sec-CH-UA 平台冲突 (UA-CH=${uachInfo})`);
    if (isVmOrSoftwareGpu) hwIssues.push(`软件渲染/虚拟机显卡 (${webglStr})`);

    const hwStatus = botArtifacts.length || uaPlatMismatch ? "FAIL" : (tamperHits.length || isVmOrSoftwareGpu ? "WARN" : "INFO");
    const hwSev = botArtifacts.length ? "critical" : (uaPlatMismatch || tamperHits.length ? "high" : "low");
    const hwObs = `自动化=${botArtifacts.length ? botArtifacts.join(",") : "无"} | CPU=${navigator.hardwareConcurrency || "-"} | Mem=${navigator.deviceMemory || "-"}GB | Screen=${window.screen.width}x${window.screen.height} | WebGL=${webglStr}`;
    checks.push({
      id: "browser_webgl_automation",
      title: "自动化标记、Hook 反检测穿帮、WebGL 显卡与 UA-CH 硬件指纹",
      status: hwStatus,
      severity: hwSev,
      observed: hwObs,
      detail:
        (hwIssues.length ? `⚠️ ${hwIssues.join("；")}。` : "未检测到自动化框架、Hook 篡改或 UA-CH 冲突。") +
        ` UA-CH=${uachInfo} | Sec-CH-UA=${secUa} | Platform=${secPlat} | DNT=${navigator.doNotTrack || "unset"} | UA=${navigator.userAgent}`,
      fix_advice: botArtifacts.length
        ? "检测到自动化浏览器标识，极易触发 Cloudflare Turnstile / hCaptcha 封禁，请改用原生手动浏览器。"
        : (tamperHits.length || uaPlatMismatch
          ? "检测到篡改 Canvas/Intl/UA 的扩展，反而会触发 Cloudflare 与 Stripe 的异常熵风控，建议在纯净无插件 Profile 中登录 Claude。"
          : (isVmOrSoftwareGpu
            ? "当前为虚拟显卡或软件渲染（SwiftShader/VM），请开启浏览器硬件加速，或优先在宿主机原生环境登录。"
            : "")),
      fix_cmd: "",
    });

    // 11. Canvas 2D & AudioContext Fingerprint Stability (Detects Noisy Anti-Fingerprinting Extensions)
    const fnv1aHex = (str) => {
      let h = 0x811c9dc5;
      for (let i = 0; i < str.length; i++) {
        h ^= str.charCodeAt(i);
        h = Math.imul(h, 0x01000193);
      }
      return (h >>> 0).toString(16).padStart(8, "0");
    };
    const renderCanvasHash = () => {
      try {
        const c = document.createElement("canvas");
        c.width = 240;
        c.height = 50;
        const ctx = c.getContext("2d");
        if (!ctx) return "";
        ctx.textBaseline = "top";
        ctx.font = "14px Arial, sans-serif";
        ctx.fillStyle = "#f60";
        ctx.fillRect(10, 8, 90, 22);
        ctx.fillStyle = "#069";
        ctx.fillText("RegionGuard-FP-2026!", 14, 14);
        ctx.strokeStyle = "rgba(102,204,0,0.7)";
        ctx.beginPath();
        ctx.arc(180, 25, 16, 0, Math.PI * 2);
        ctx.stroke();
        return fnv1aHex(c.toDataURL());
      } catch (_) {
        return "";
      }
    };
    const renderAudioHash = async () => {
      try {
        const OAC = window.OfflineAudioContext || window.webkitOfflineAudioContext;
        if (!OAC) return "";
        const ctx = new OAC(1, 4410, 44100);
        const osc = ctx.createOscillator();
        const comp = ctx.createDynamicsCompressor();
        osc.type = "triangle";
        osc.frequency.value = 10000;
        comp.threshold.value = -50;
        comp.knee.value = 40;
        comp.ratio.value = 12;
        comp.attack.value = 0;
        comp.release.value = 0.25;
        osc.connect(comp);
        comp.connect(ctx.destination);
        osc.start(0);
        const buf = await withDeadline(ctx.startRendering(), 1800);
        if (!buf) return "";
        const ch = buf.getChannelData(0);
        let sum = 0;
        for (let i = 2000; i < 2500; i++) sum += Math.abs(ch[i]);
        return fnv1aHex(sum.toFixed(10));
      } catch (_) {
        return "";
      }
    };
    const canvasH1 = renderCanvasHash();
    const canvasH2 = renderCanvasHash();
    const audioH1 = await renderAudioHash();
    const audioH2 = await renderAudioHash();
    const fingerprintInput = { canvasHashes: [canvasH1, canvasH2], audioHashes: [audioH1, audioH2] };
    checks.push(typeof RegionGuardFingerprintChecks !== "undefined"
      ? RegionGuardFingerprintChecks.buildFingerprintCheck(fingerprintInput)
      : { id: "browser_canvas_audio_fp", title: "Canvas / AudioContext 采样一致性", status: "INFO", severity: "low",
          observed: `Canvas=${canvasH1 || "不可用"}/${canvasH2 || "不可用"} | Audio=${audioH1 || "不可用"}/${audioH2 || "不可用"}`,
          detail: "只记录两次采样；浏览器隐私保护可影响一致性，不能据此判断恶意篡改或 IP 泄漏。", fix_advice: "", fix_cmd: "" });

    // 12. WebGPU Adapter vs WebGL Cross-Check & Storage/Cookie Readiness
    let webgpuStr = "不支持/未启用";
    let webgpuMismatch = false;
    let webgpuHybridNote = false;
    try {
      if (navigator.gpu && navigator.gpu.requestAdapter) {
        const adapter = await withDeadline(navigator.gpu.requestAdapter(), 1200);
        if (adapter) {
          const info = adapter.info || (adapter.requestAdapterInfo ? await withDeadline(adapter.requestAdapterInfo(), 1200, {}) : {}) || {};
          const v = info.vendor || "";
          const arch = info.architecture || "";
          const desc = info.description || info.device || "";
          webgpuStr = [v, arch, desc].filter(Boolean).join(" / ") || "WebGPU Adapter";
          const glLow = webglStr.toLowerCase();
          const gpuLow = webgpuStr.toLowerCase();
          const glVendor = glLow.includes("nvidia") ? "nvidia"
            : (glLow.includes("amd") || glLow.includes("radeon") ? "amd"
              : (glLow.includes("intel") ? "intel"
                : (glLow.includes("apple") ? "apple" : "")));
          const gpuVendor = gpuLow.includes("nvidia") ? "nvidia"
            : (gpuLow.includes("amd") || gpuLow.includes("radeon") ? "amd"
              : (gpuLow.includes("intel") ? "intel"
                : (gpuLow.includes("apple") ? "apple" : "")));
          if (glVendor && gpuVendor && glVendor !== gpuVendor) {
            // Intel iGPU + AMD/NVIDIA dGPU is normal hybrid dual-GPU laptop switching, not a spoofing plugin
            const isHybridLaptop = (glVendor === "intel" && (gpuVendor === "amd" || gpuVendor === "nvidia"))
              || (gpuVendor === "intel" && (glVendor === "amd" || glVendor === "nvidia"));
            if (isHybridLaptop) {
              webgpuHybridNote = true;
            } else {
              webgpuMismatch = true;
            }
          }
        }
      }
    } catch (_) {}
    let quotaMb = "";
    try {
      if (navigator.storage && navigator.storage.estimate) {
        const est = await withDeadline(navigator.storage.estimate(), 1200);
        if (est && est.quota) quotaMb = `${Math.round(est.quota / (1024 * 1024))} MB`;
      }
    } catch (_) {}
    checks.push({
      id: "browser_webgpu_storage",
      title: "WebGPU 显卡交叉核验与浏览器存储配额",
      status: webgpuMismatch ? "FAIL" : "INFO",
      severity: webgpuMismatch ? "high" : "low",
      observed: `WebGPU=${webgpuStr} | StorageQuota=${quotaMb || "-"}`,
      detail: webgpuMismatch
        ? `WebGPU 显卡 (${webgpuStr}) 与 WebGL (${webglStr}) 厂商不一致！说明存在 WebGL 伪装插件穿帮。`
        : (webgpuHybridNote
          ? `检测到双显卡笔记本切换（WebGPU=${webgpuStr}，WebGL=${webglStr}），属于正常硬件双卡调度而非插件伪装。`
          : "WebGPU 与 WebGL 硬件栈一致（提示：无痕模式配额极小且每次重启清空验证令牌，新号建议使用独立常规 Profile 保持连续可信会话）。"),
      fix_advice: webgpuMismatch ? "关闭修改 WebGL 的指纹插件，保持原生显卡栈一致。" : "",
      fix_cmd: "",
    });

    return { title: "浏览器实时指纹实测 (当前浏览器直采)", checks };
  }

  // Finite observations only. Keep raw addresses and diagnostics on this page.
  function browserSamples(checks) {
    const samples = {};
    for (const c of checks) {
      const values = {
        browser_ip_match: { PASS: "same", FAIL: "different" },
        browser_ipv6_direct: { PASS: "unavailable_local", INFO: "consistent", FAIL: "different" },
        browser_accept_lang: { PASS: "consistent", WARN: "secondary", INFO: "observed", FAIL: "conflict" },
        browser_nav_lang: { PASS: "consistent", WARN: "secondary", FAIL: "conflict" },
        browser_timezone: { PASS: "consistent", INFO: "mixed_sources", WARN: c.severity === "high" ? "clock" : "difference",
          FAIL: c.severity === "critical" ? "offset" : "region" },
        browser_webrtc: { PASS: "consistent", WARN: "lan", FAIL: "different",
          UNVERIFIED: ["rtc_unsupported", "rtc_empty", "rtc_failed", "rtc_timeout"].includes(c.reason_code)
            ? c.reason_code : "unknown" },
        browser_intl_format: { PASS: "consistent", WARN: "difference" },
        browser_us_preferences: { PASS: "consistent", WARN: "difference" },
        browser_speech_voices: { PASS: "consistent", INFO: "unavailable", WARN: "difference" },
        browser_cjk_fonts: { INFO: "observed" },
        browser_permissions_matrix: { INFO: "observed", WARN: "allowed" },
        browser_webgl_automation: { INFO: "observed", FAIL: c.severity === "critical" ? "automation" : "platform",
          WARN: c.severity === "high" ? "inconsistent" : "software" },
        browser_canvas_audio_fp: { INFO: "observed" },
        browser_webgpu_storage: { INFO: "observed", FAIL: "difference" }
      };
      if (c.id === "browser_geolocation") {
        samples[c.id] = ["granted", "prompt", "denied"].includes(c.observed) ? c.observed : "unknown";
      } else if (Object.hasOwnProperty.call(values, c.id)) {
        samples[c.id] = values[c.id][c.status] || "unknown";
      }
    }
    return samples;
  }

  function renderPrivacy(report) {
    const el = $("privacyEvidence");
    if (!el) return;
    const { states, risks, source } = report.privacy;
    const names = { permission: "目标定位授权", read: "位置读取", transfer: "位置传输", original_ip: "原始公网 IP 对照" };
    const labels = { unknown: "当前无法核实", conflict: "证据冲突，待复核", allowed: "目标已获授权",
      record_allowed: "发现允许记录，生效状态未知", record_denied: "发现拒绝记录，生效状态未知",
      denied: "本次核实为拒绝", prompt: "访问时需询问", observed: "有本次读取证据",
      sent: "观察到发送，接收未核实", received: "有接收证据", match: "本次目标所见地址与原始公网地址一致",
      different: "本次观测不一致", no_reference: "有目标侧地址，缺少可靠对照" };
    const order = (k) => risks.includes(k) ? 0 : ["unknown", "conflict"].includes(states[k]) ? 1 : 2;
    el.innerHTML = Object.keys(names).sort((a,b) => order(a)-order(b)).map((key) =>
      `<div><span>${names[key]}</span><strong class="${risks.includes(key) ? "privacy-risk" : ""}">${labels[states[key]] || labels.unknown}</strong></div>`).join("");
    const local = report.target_permissions;
    const scope = {observed:"发现站点定位决定，当前是否生效未知", missing:"未找到偏好文件",
      no_record:"未见匹配的站点定位决定", changed:"读取期间记录有变动", unsupported:"当前系统不支持读取",
      unavailable:"偏好文件读取或解析失败", partial:"部分定位决定无法识别"};
    const detail = local ? `桌面端默认配置 · claude.ai · ${scope[local.status] || "未核实"}`
      : source === "none" ? "缺少可归属的目标证据" : "本次目标证据";
    $("privacySource").textContent = `Claude Desktop · ${local?.observed_at || report.timestamp || ""} · ${detail}。静态记录不能证明位置访问或传输。本地页权限和测试服务所见地址仅限自身。`;
  }

  function renderPreflightGate(report) {
    const box = $("preflightGate");
    const base = report.preflight_gate;
    const [tone, label] = { BLOCK: ["fail", "预检阻断"], CAUTION: ["warn", "需要复核"],
      INCOMPLETE: ["info", "待核实"], GO: ["pass", "本次环境通过"] }[base.status];
    box.classList.remove("hidden", "gate-go", "gate-caution", "gate-block", "gate-incomplete");
    box.classList.add("gate-" + base.status.toLowerCase());
    $("preflightBadge").className = "badge " + tone;
    $("preflightBadge").textContent = label;
    const {verified, required, gaps} = report.coverage;
    const progress = {pending:"正在采样", timeout:"采样超时", failed:"采样中断"}[report.sample_state];
    const summary = required ? `已核验 ${verified}/${required} 项 · ${gaps.length} 项未核实` : "缺少必检范围";
    $("preflightTitle").textContent = progress ? `${summary} · ${progress}` : summary;
    const list = (title, rows) => rows.length ? `<strong>${title}</strong><ul>${rows.map((r) => `<li>${escapeHtml(r)}</li>`).join("")}</ul>` : "";
    $("preflightReasons").innerHTML = list("阻断原因", base.block_reasons) + list("提醒", base.caution_reasons) +
      list("未核实", gaps.map((g) => `${g.title} · ${g.description}`));
    $("preflightNote").textContent = base.note;
    renderPrivacy(report);
  }

  function isHistoricalCheck(check) {
    return Boolean(check && check.evidence_scope === "historical" &&
      ["service_response_diagnostics", "claude_service_refusal", "claude_logs",
       "claude_startup_proxy", "claude_oauth_ban_signature"].includes(check.id));
  }

  function renderSummary(report, browser) {
    const {counts, redline_count: criticalFail, historical_counts: historicalCounts,
      overall_score: score, total_penalty: penalty, grade, provisional, verdict} = report;
    const timezone = browser?.checks?.find(row => row.id === "browser_timezone");
    const viewRow = (d) => ({
      ...d, pts: d.points, catTitle: d.category, critical: d.severity === "critical" && d.status === "FAIL",
      observed: d.id === "browser_timezone" && timezone?.status === d.status ? timezone.observed : d.observed
    });
    const deductions = report.deductions.map(viewRow);
    const historyEntries = report.historical_findings.map(viewRow);
    const historyNote = historyEntries.length
      ? `历史提示 ${historyEntries.length} 项（原 FAIL ${historicalCounts.FAIL} · WARN ${historicalCounts.WARN}），这些历史项扣分 0，不能据此判断当前仍在失败。` : "";
    const tone = counts.FAIL || report.preflight_gate.status === "BLOCK" ? "fail" :
      provisional || report.preflight_gate.status !== "GO" || grade === "B" ? "warn" : "pass";
    $("scoreValue").textContent = score == null ? "暂无" : String(score);
    const gradeBadge = $("gradeBadge");
    if (gradeBadge) {
      gradeBadge.className = "badge " + tone;
      gradeBadge.textContent = grade ? `${provisional ? "暂定" : "当前"} ${grade} 级 (${score}分)` : "暂无有效评分";
    }
    const formulaEl = $("scoreFormulaText");
    if (formulaEl) formulaEl.textContent = `本次总扣 ${penalty} 分。${provisional ? "核验未完成，分数与等级暂定。" : ""}${historyNote}`;

    const dedBadge = $("deductionCountBadge");
    if (dedBadge) {
      dedBadge.className = deductions.length ? (counts.FAIL ? "badge fail" : "badge warn") : historyEntries.length || provisional ? "badge info" : "badge pass";
      dedBadge.textContent = deductions.length ? `当前 ${deductions.length} 项扣分 (-${penalty} 分)` : "当前环境 0 扣分";
    }

    const dedBody = $("deductionBody");
    if (dedBody) {
      if (!deductions.length) {
        dedBody.innerHTML = `<tr><td colspan="5" class="empty-cell">当前环境无扣分项；INFO 或未验证项不等于全部通过。</td></tr>`;
      } else {
        deductions.sort((a, b) => b.pts - a.pts);
        dedBody.innerHTML = deductions
          .map((d) => {
            const rowCls = d.status === "FAIL" ? "row-danger" : "row-conflict";
            const ptsCls = d.status === "FAIL" ? "deduct-pts" : "deduct-pts warn";
            const lvlBadge = d.critical
              ? `<span class="badge redline">致命红线</span>`
              : badgeHtml(d.status);
            return `<tr class="${rowCls}">
              <td class="${ptsCls}">-${d.pts}</td>
              <td>${lvlBadge}</td>
              <td>${escapeHtml(d.catTitle)}</td>
              <td><strong>${escapeHtml(d.title)}</strong></td>
              <td class="mono wrap-cell">${escapeHtml(d.observed)}</td>
            </tr>`;
          })
          .join("");
      }
      dedBody.innerHTML += historyEntries.map((entry) => `<tr class="${entry.status === "FAIL" ? "row-danger" : entry.status === "WARN" ? "row-conflict" : ""}">
        <td class="mono">0（历史）</td>
        <td>${entry.critical ? `<span class="badge redline">历史红码</span>` : ""}${badgeHtml(entry.status)}</td>
        <td>${escapeHtml(entry.catTitle)}</td>
        <td><strong>${escapeHtml(entry.title)}</strong><div>历史提示 · 不计当前环境分</div></td>
        <td class="mono wrap-cell">${escapeHtml(entry.observed)}</td>
      </tr>`).join("");
    }

    const circumference = 326.7;
    const offset = circumference * (1 - score / 100);
    const ring = $("scoreRingFill");
    ring.style.strokeDashoffset = String(offset);

    const redlineEl = $("redlinePill");
    if (redlineEl) {
      redlineEl.className = "redline-banner " + tone;
      redlineEl.textContent = `当前致命红线: ${criticalFail} 项${provisional ? "（暂定）" : ""}`;
    }
    ring.style.stroke = `var(--${tone})`;
    $("verdictTitle").textContent = verdict.title;
    $("verdictDesc").textContent = `${verdict.description} ${historyNote}`;
    $("cntPass").textContent = String(counts.PASS);
    $("cntWarn").textContent = String(counts.WARN);
    $("cntFail").textContent = String(counts.FAIL);
    $("cntInfo").textContent = String(counts.INFO);

    const eg = report.egress_summary || {};
    $("egressIp").textContent = eg.ip || "--";
    const targetCode = report.target ? report.target.code : "SG";
    const badge = $("egressBadge");
    const exit = exitCheck(report);
    if (exit?.requires_full_scan) {
      badge.className = exit.status === "FAIL" ? "badge fail" : "badge warn";
      badge.textContent = "需重新全面扫描";
    } else if (!eg.loc || !exit || exit.status === "UNVERIFIED") {
      badge.className = "badge warn";
      badge.textContent = "出口待核实";
    } else if (exit.status === "FAIL" || eg.loc !== targetCode) {
      badge.className = "badge fail";
      badge.textContent = `CF: ${eg.loc || "?"} / ${eg.colo || "-"}`;
    } else if (exit.status === "WARN") {
      badge.className = "badge warn";
      badge.textContent = `CF: ${eg.loc} / ${eg.colo || "-"}`;
    } else if (exit.status === "INFO") {
      badge.className = "badge info";
      badge.textContent = `CF: ${eg.loc} / ${eg.colo || "-"}`;
    } else {
      badge.className = "badge pass";
      badge.textContent = `CF: ${eg.loc} / ${eg.colo || "-"}`;
    }
    const zoneLabel = eg.timezone_candidates?.join("、") || eg.timezone || "-";
    $("egressMeta").textContent = `${eg.asn || "未知 ASN"} · 时区参考 ${zoneLabel} · rDNS: ${eg.rdns || "无"}`;

    $("scanTimestamp").textContent = (report.timestamp || "").replace("T", " ");
    $("scanDuration").textContent = `后端耗时 ${report.duration_ms || 0} ms · 目标: ${report.target ? report.target.name : targetCode}`;
  }

  function renderGeoipMatrix(report) {
    const eg = report.egress_summary || {};
    $("whoisSummaryBar").innerHTML =
      `<strong>WHOIS / 归属线索：</strong>注册国家=<span class="mono">${escapeHtml(eg.whois_countries || "-")}</span>` +
      ` · 机构=<span class="mono">${escapeHtml(eg.whois_orgs || "-")}</span>` +
      ` · Geofeed=<span class="mono">${escapeHtml(eg.geofeed || "无")}</span>` +
      ` · rDNS=<span class="mono">${escapeHtml(eg.rdns || "无")}</span>` +
      ` · 网络类型参考=<span class="mono">${escapeHtml(eg.proxy_type || "-")}</span>` +
      (eg.network_type_source ? `（${escapeHtml(eg.network_type_source)}）` : "") +
      ` · 滥用分=<span class="mono">${escapeHtml(eg.abuser_score || "-")}</span>`;

    const rows = report.geoip_matrix || [];
    if (!rows.length) {
      $("geoipBody").innerHTML = `<tr><td colspan="7" class="empty-cell">暂无数据</td></tr>`;
      return;
    }

    $("geoipBody").innerHTML = rows
      .map((r) => {
        const rowCls = r.match === "FAIL" ? "row-danger" : r.match === "WARN" ? "row-conflict" : "";
        const place = [r.region, r.city].filter(Boolean).join(" / ") || "-";
        const proxyStr = r.proxy === true ? "是 (Risk)" : r.proxy === false ? "否" : "-";
        return `<tr class="${rowCls}">
          <td>${escapeHtml(r.source)}</td>
          <td class="mono">${escapeHtml(r.country || r.error || "-")}</td>
          <td class="wrap-cell">${escapeHtml(place)}</td>
          <td class="mono">${escapeHtml(r.timezone || "-")}</td>
          <td class="wrap-cell">${escapeHtml(r.org || "-")}</td>
          <td>${escapeHtml(proxyStr)}</td>
          <td>${badgeHtml(r.match || "ERR")}</td>
        </tr>`;
      })
      .join("");
  }

  function renderDomainMatrix(report) {
    const rows = report.domain_matrix || [];
    const tpRows = report.third_party_matrix || [];
    const targetCode = report.target ? report.target.code : "SG";
    if (!rows.length && !tpRows.length) {
      $("domainBody").innerHTML = `<tr><td colspan="6" class="empty-cell">暂无数据</td></tr>`;
      return;
    }
    const domainHtml = rows
      .map((r) => {
        const isCnProbe = r.colo === "CN-test";
        let st = r.trace_state === "unavailable" ? "UNVERIFIED" : "ERR";
        if (r.ok === true && (!r.trace_state || r.trace_state === "verified")) {
          if (isCnProbe) {
            st = r.ip === (report.egress_summary && report.egress_summary.ip) ? "PASS" : "INFO";
          } else {
            st = r.loc === targetCode ? "PASS" : "FAIL";
          }
        } else if (r.reachable === true && r.trace_available === false) {
          st = !r.trace_state || r.trace_state === "missing" ? "INFO" : "WARN";
        }
        const rowCls = st === "FAIL" ? "row-danger" : "";
        return `<tr class="${rowCls}">
          <td class="mono">${escapeHtml(r.domain)}</td>
          <td class="mono">${escapeHtml(r.ip || r.error || "-")}</td>
          <td>${escapeHtml(r.loc || "-")}</td>
          <td class="mono">${escapeHtml(r.colo || "-")}</td>
          <td class="mono">${escapeHtml(r.latency_ms ? `${r.latency_ms}ms` : "-")}</td>
          <td>${badgeHtml(st)}</td>
        </tr>`;
      })
      .join("");

    const tpHtml = tpRows
      .map((r) => {
        let st = r.status || (r.ok ? "PASS" : (["telemetry", "legacy"].includes(r.category) ? "WARN" : "FAIL"));
        if (r.cf_challenge) st = "INFO";
        if (r.blocked) st = "FAIL";
        if (r.route && r.route.status === "FAIL") st = "FAIL";
        const rowCls = st === "FAIL" ? "row-danger" : (st === "WARN" ? "row-conflict" : "");
        const col2 = r.skipped_stealth ? "已跳过" : (r.http_code ? `HTTP ${r.http_code}` : (r.error || "ERR"));
        const responseNote = r.note || (r.redirect_url
          ? `-> ${r.redirect_url}`
          : (r.cf_challenge ? "自动探测遇到 CF 挑战，浏览器准入待核验" : (r.ok ? "HTTP 可达" : (r.error || "不可达"))));
        const col3 = r.route ? `${responseNote} · ${r.route.label}` : responseNote;
        const tag = r.category === "edge" ? "准入校验" : (r.category === "critical" ? "关键风控/支付" : (r.category === "legacy" ? "旧版辅助" : "遥测/客服"));
        return `<tr class="${rowCls}">
          <td class="mono">${escapeHtml(`${r.name} (${r.domain})`)}</td>
          <td class="mono">${escapeHtml(col2)}</td>
          <td class="wrap-cell">${escapeHtml(col3)}</td>
          <td>${escapeHtml(tag)}</td>
          <td class="mono">${escapeHtml(r.latency_ms ? `${r.latency_ms}ms` : "-")}</td>
          <td>${badgeHtml(st)}</td>
        </tr>`;
      })
      .join("");

    $("domainBody").innerHTML = domainHtml + tpHtml;
  }

  function effectiveRowStatus(row) {
    const status = ["FAIL", "WARN", "INFO", "PASS", "UNVERIFIED"].includes(row?.status) ? row.status : "UNVERIFIED";
    return row?.incomplete && (status === "INFO" || status === "PASS") ? "UNVERIFIED" : status;
  }

  function renderClaudeInventory(report) {
    const rows = Array.isArray(report.claude_file_inventory) ? report.claude_file_inventory : [];
    const tbody = $("inventoryBody");
    const badge = $("inventoryBadge");
    if (!tbody) return;
    if (!rows.length) {
      if (badge) {
        badge.className = "badge info";
        badge.textContent = "清单未核实";
      }
      tbody.innerHTML = `<tr><td colspan="6" class="empty-cell">暂无文件清单数据</td></tr>`;
      return;
    }
    if (badge) {
      const counts = {FAIL: 0, WARN: 0, INFO: 0, PASS: 0, UNVERIFIED: 0};
      for (const row of rows) {
        counts[effectiveRowStatus(row)]++;
      }
      const parts = [`已查 ${rows.length} 项`];
      for (const [key, label] of [["FAIL", "高危"], ["WARN", "警告"], ["UNVERIFIED", "未核实"], ["INFO", "提示"], ["PASS", "通过"]]) {
        if (counts[key]) parts.push(`${counts[key]} 项${label}`);
      }
      const safari = rows.find(row => Number.isSafeInteger(row.itp_domain_count) && row.itp_domain_count > 0);
      if (safari) parts.push(`Safari 防跟踪记录${safari.incomplete ? "至少" : ""}涉及 ${safari.itp_domain_count} 个域名`);
      badge.className = "badge " + (counts.FAIL ? "fail" : counts.WARN ? "warn" :
        counts.UNVERIFIED || counts.INFO ? "info" : "pass");
      badge.textContent = parts.join(" · ");
    }
    tbody.innerHTML = rows
      .map((r) => {
        const st = effectiveRowStatus(r);
        const rowCls = st === "FAIL" ? "row-danger" : (st === "WARN" || st === "UNVERIFIED") ? "row-conflict" : "";
        return `<tr class="${rowCls}">
          <td>${escapeHtml(r.module)}</td>
          <td><strong>${escapeHtml(r.name)}</strong></td>
          <td class="mono wrap-cell">${escapeHtml(r.path)}</td>
          <td class="wrap-cell">${escapeHtml(r.purpose)}</td>
          <td class="wrap-cell">${escapeHtml(r.observed)}</td>
          <td>${badgeHtml(st)}</td>
        </tr>`;
      })
      .join("");
  }

  function renderCategories() {
    if (!lastReport) return;
    const allCats = [
      ...(browserCategory ? [["browser_live", browserCategory]] : []),
      ...Object.entries(lastReport.categories || {}),
    ];

    const html = allCats
      .map(([, cat]) => {
        const checks = (cat.checks || []).filter((c) => {
          const st = effectiveRowStatus(c);
          if (currentFilter === "issues") return st === "FAIL" || st === "WARN" || st === "UNVERIFIED";
          if (currentFilter === "fail") return st === "FAIL";
          return true;
        });
        if (!checks.length) {
          return `<div class="card cat-card">
            <div class="cat-head"><h3>${escapeHtml(cat.title)}</h3>${badgeHtml("INFO")}</div>
            <div class="check-detail">当前筛选条件下无匹配项。</div>
          </div>`;
        }
        const currentChecks = checks.filter((check) => !isHistoricalCheck(check));
        const historicalChecks = checks.filter(isHistoricalCheck);
        const failCnt = currentChecks.filter((c) => effectiveRowStatus(c) === "FAIL").length;
        const warnCnt = currentChecks.filter((c) => effectiveRowStatus(c) === "WARN").length;
        const catBadge = failCnt ? "FAIL" : warnCnt ? "WARN" : currentChecks.length && currentChecks.every((check) => effectiveRowStatus(check) === "PASS") ? "PASS" : "INFO";

        const itemsHtml = checks
          .map((c) => {
            const historical = isHistoricalCheck(c);
            const st = effectiveRowStatus(c);
            const stCls = `status-${String(st || "info").toLowerCase()}`;
            let fixBlock = "";
            if (c.fix_advice || c.fix_cmd) {
              fixBlock = `<div class="check-fix">
                ${c.fix_advice ? `<div>💡 建议：${escapeHtml(c.fix_advice)}</div>` : ""}
                ${
                  c.fix_cmd
                    ? `<div class="cmd-row"><code>${escapeHtml(c.fix_cmd)}</code><button class="copy-btn" data-cmd="${escapeHtml(c.fix_cmd)}">复制命令</button></div>`
                    : ""
                }
              </div>`;
            }
            const redBadge = c.severity === "critical" && st === "FAIL" ? `<span class="badge redline">${historical ? "历史红码" : "红线"}</span>` : "";
            return `<div class="check-item ${stCls}">
              <div class="check-top">
                <span class="check-title">${escapeHtml(c.title)}</span>
                <div class="check-badges">${redBadge}${badgeHtml(st)}</div>
              </div>
              ${historical ? `<div class="check-detail">历史提示 · 当前 0 扣分；原状态与计数保留，不代表当前仍在失败。</div>` : ""}
              <div class="check-observed">${escapeHtml(c.observed)}</div>
              <div class="check-detail">${escapeHtml(c.detail)}</div>
              ${fixBlock}
            </div>`;
          })
          .join("");

        return `<div class="card cat-card">
          <div class="cat-head">
            <div><h3>${escapeHtml(cat.title)}</h3>${historicalChecks.length ? `<div class="check-detail">历史提示 ${historicalChecks.length} 项 · 0 扣分</div>` : ""}</div>
            <div>当前 ${badgeHtml(catBadge)}</div>
          </div>
          ${itemsHtml}
        </div>`;
      })
      .join("");

    $("categoriesContainer").innerHTML = html;

    document.querySelectorAll(".copy-btn").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const cmd = btn.getAttribute("data-cmd") || "";
        try {
          await navigator.clipboard.writeText(cmd);
          showToast("修复命令已复制到剪贴板");
        } catch (_) {
          showToast("复制失败，请手动选中复制");
        }
      });
    });
  }

  function clearReport(message) {
    if (expiryTimer !== null) clearTimeout(expiryTimer);
    expiryTimer = null;
    pendingSubmission = lastReport = browserCategory = scanConfig = null;
    lastBrowserLog = [];
    if ($("exitRecheckPanel")) $("exitRecheckPanel").hidden = true;
    renderProbeNotice();
    $("exportBtn").disabled = true;
    if ($("probeResults")) $("probeResults").hidden = true;
    $("preflightGate").className = "preflight-gate gate-incomplete";
    $("preflightBadge").className = "badge info";
    $("preflightBadge").textContent = "待核实";
    $("preflightTitle").textContent = message;
    $("preflightReasons").innerHTML = "";
    $("preflightNote").textContent = "";
    if ($("retryScanSubmit")) $("retryScanSubmit").hidden = true;
    for (const id of ["categoriesContainer", "privacyEvidence", "privacySource", "geoipBody", "domainBody", "deductionBody", "inventoryBody", "whoisSummaryBar",
      "verdictDesc", "scoreFormulaText", "egressMeta", "scanTimestamp", "scanDuration", "cntPass", "cntFail", "cntWarn", "cntInfo"]) {
      if ($(id)) $(id).textContent = "";
    }
    for (const id of ["gradeBadge", "deductionCountBadge", "egressBadge", "redlinePill", "inventoryBadge"]) {
      if ($(id)) { $(id).className = "badge info"; $(id).textContent = "待核实"; }
    }
    $("verdictTitle").textContent = message;
    $("scoreValue").textContent = $("egressIp").textContent = "--";
    const ring = $("scoreRingFill");
    if (ring && ring.style) ring.style.strokeDashoffset = "326.7";
  }

  function invalidateReport(message) {
    scanGeneration++;
    clearReport(message);
    $("scanBtn").disabled = false;
    $("scanBtn").textContent = "重新全面扫描";
    activeScanError = message;
    renderAlerts();
  }

  function scanIdentity(report) {
    const { scan_id, window_id, schema_version, rules_version } = report;
    return { scan_id, window_id, schema_version, rules_version };
  }

  function checkSnapshot(report, phase, isRecheck = false) {
    const c = report.config;
    const coverage = report.coverage;
    const gate = report.preflight_gate;
    if (report.schema_version !== 1 || report.rules_version !== SCAN_RULES || report.phase !== phase ||
        !report.scan_id || !report.window_id || (windowId && report.window_id !== windowId) ||
        !c || !scanConfig || c.revision !== scanConfig.revision || c.network_mode !== scanConfig.network_mode ||
        c.target !== scanConfig.target || c.probe_anthropic !== scanConfig.probe_anthropic ||
        !coverage || !Array.isArray(coverage.gaps) || !Number.isInteger(coverage.required) ||
        !Number.isInteger(coverage.verified) || coverage.verified < 0 || coverage.required !== coverage.gaps.length + coverage.verified ||
        !(phase === "PENDING" ? report.sample_state === "pending" : ["complete", "timeout", "failed"].includes(report.sample_state)) ||
        (!coverage.verified && (report.overall_score !== null || report.grade !== null)) ||
        !gate || !["BLOCK", "CAUTION", "INCOMPLETE", "GO"].includes(gate.status) ||
        !Array.isArray(gate.block_reasons) || !Array.isArray(gate.caution_reasons) ||
        (gate.status === "GO" && (phase !== "FINAL" || report.provisional || coverage.gaps.length || !coverage.verified)) ||
        typeof report.provisional !== "boolean" || !report.privacy?.states || !Array.isArray(report.privacy.risks) ||
        !report.verdict || !report.counts || !report.historical_counts || !Array.isArray(report.deductions) ||
        !Array.isArray(report.historical_findings) || !Array.isArray(report.browser_live?.checks) ||
        !Object.hasOwnProperty.call(report, "overall_score") || !Object.hasOwnProperty.call(report, "grade") ||
        !Number.isFinite(report.expires_at) || Date.now() >= report.expires_at * 1000 ||
        (lastReport && (isRecheck
          ? lastReport.scan_id === report.scan_id || lastReport.window_id !== report.window_id ||
            lastReport.expires_at !== report.expires_at
          : lastReport.scan_id !== report.scan_id))) {
      throw Object.assign(new Error("报告版本不兼容或已失效"), {status: 409});
    }
  }

  let lastBrowserLog = [];
  function exitCheck(report) {
    return report?.categories?.ip_reputation?.checks?.find(row => row.id === "cf_trace");
  }

  function renderExitRecheck(report) {
    const panel = $("exitRecheckPanel"), button = $("exitRecheckBtn");
    if (!panel || !button) return;
    const check = exitCheck(report);
    panel.hidden = !check || report.phase !== "FINAL" || report.config?.probe_anthropic !== true;
    if (panel.hidden) return;
    button.disabled = false;
    button.hidden = Boolean(check.requires_full_scan);
    const timestamp = report.exit_recheck_at?.replace("T", " ");
    const prefix = timestamp ? `单项复测 ${timestamp} · 其他检查保留原采样时间。` : "";
    $("exitRecheckResult").textContent = prefix + (check.recheck_observed || (check.requires_full_scan
      ? "出口参考有变化，请重新全面扫描。" : check.observed));
  }

  async function recheckExit() {
    const old = lastReport, generation = scanGeneration, button = $("exitRecheckBtn");
    if (!button || button.disabled || old?.phase !== "FINAL" || !old.config?.probe_anthropic ||
        !$("probeAnthropicToggle")?.checked || !exitCheck(old) || exitCheck(old).requires_full_scan) return;
    button.disabled = $("exportBtn").disabled = $("scanBtn").disabled = true;
    $("exitRecheckResult").textContent = "正在单独核验 claude.ai 出口，超时后最多再试两次…";
    try {
      const report = await requestLocalJson("/api/scan/recheck-exit",
        {method:"POST", headers:postHeaders, body:JSON.stringify(scanIdentity(old))}, 48000);
      if (generation !== scanGeneration || old !== lastReport) return;
      checkSnapshot(report, "FINAL", true);
      displayReport(report, browserCategory?.checks || []);
      activeScanError = "";
      renderAlerts();
    } catch (err) {
      if (generation !== scanGeneration) return;
      invalidateReport("复测结果未确认，请重新全面扫描");
    } finally {
      if (generation === scanGeneration) {
        button.disabled = $("exportBtn").disabled = $("scanBtn").disabled = false;
      }
    }
  }

  function displayReport(report, localChecks = []) {
    lastReport = report;
    renderProbeNotice(report);
    renderProbeResults(report, lastBrowserLog);
    renderExitRecheck(report);
    const local = new Map(localChecks.map((row) => [row.id, row]));
    browserCategory = { title: report.browser_live.title, checks: report.browser_live.checks.map((row) => {
      const detail = local.get(row.id);
      if (!detail || row.status === "UNVERIFIED") return row;
      return {...row, observed: detail.observed, detail: detail.detail, fix_advice: detail.fix_advice};
    }) };
    applyPlatformUi(report);
    renderPreflightGate(report);
    renderSummary(report, browserCategory);
    renderGeoipMatrix(report);
    renderDomainMatrix(report);
    renderClaudeInventory(report);
    renderCategories();
  }

  async function submitSamples() {
    const job = pendingSubmission;
    if (!job || job.busy || job.generation !== scanGeneration) return;
    job.busy = true;
    if ($("retryScanSubmit")) $("retryScanSubmit").hidden = true;
    try {
      const report = await requestLocalJson("/api/scan/evaluate",
        {method: "POST", headers: postHeaders, body: job.body}, 8000);
      if (job.generation !== scanGeneration) return;
      checkSnapshot(report, "FINAL");
      lastBrowserLog = job.browserLog;
      displayReport(report, job.checks);
      pendingSubmission = null;
      activeScanError = "";
      $("exportBtn").disabled = false;
    } catch (error) {
      if (job.generation !== scanGeneration) return;
      if (error.status === 409 || error.status === 400) {
        invalidateReport("报告过期、版本不符或提交冲突，请重新扫描");
        return;
      }
      lastReport.phase = "SUBMIT_UNKNOWN";
      activeScanError = "浏览器采样提交结果未知，当前只显示暂定结果。可重试原提交。";
      $("preflightTitle").textContent = $("preflightTitle").textContent.replace("正在采样", "合成结果未确认");
      if ($("retryScanSubmit")) $("retryScanSubmit").hidden = false;
    } finally {
      job.busy = false;
      renderAlerts();
    }
  }

  function collectWithDeadline(collect, now = () => performance.now()) {
    const until = now() + 40000;
    return withDeadline(Promise.resolve().then(collect).then(
      () => now() < until ? "complete" : "timeout",
      () => now() < until ? "failed" : "timeout"), 40000, "timeout");
  }

  async function runFullScan() {
    if (cleanupOnly) return;
    const gate = networkModeGate;
    await prefsReady;
    if (await gate === false || cleanupOnly) return;
    await preferenceQueue;
    if (cleanupOnly || gate !== networkModeGate) return;
    const generation = ++scanGeneration;
    clearReport("正在核验本次环境");
    const btn = $("scanBtn");
    const target = $("targetSelect").value;
    const active = Boolean($("probeAnthropicToggle") && $("probeAnthropicToggle").checked);
    const prefs = confirmedPreferences || {};
    scanConfig = {target, network_mode: prefs.network_mode, revision: prefs.scan_revision, probe_anthropic: active};
    btn.disabled = true;
    btn.textContent = active ? "优先核验 claude.ai 出口…" : "正在全面扫描...";
    activeScanError = "";
    renderAlerts();
    try {
      const headers = {"X-Scan-Schema": "1", "X-Scan-Rules": SCAN_RULES};
      if (windowId) headers["X-Scan-Window"] = windowId;
      if (prefs.scan_revision != null) headers["X-Scan-Revision"] = String(prefs.scan_revision);
      const report = await requestLocalJson(`/api/scan?target=${encodeURIComponent(target)}${active ? "&probe_anthropic=1" : ""}`,
        {headers}, active ? 165000 : 120000);
      if (generation !== scanGeneration) return;
      checkSnapshot(report, "PENDING");
      displayReport(report);
      expiryTimer = setTimeout(() => {
        if (generation === scanGeneration) invalidateReport("报告已满 30 分钟，请重新扫描");
      }, Math.max(0, report.expires_at * 1000 - Date.now()));
      btn.textContent = "浏览器实时检测...";
      const checks = [];
      const tasks = ["GeoJS", "ipify v4", "ipify 双栈", "ipify v6", "WebRTC 候选采集"]
        .map(name => ({name:"网页 · " + name, state:"skipped"}));
      const sampleState = await collectWithDeadline(() => runBrowserLiveAudit(target, report, checks, tasks));
      if (generation !== scanGeneration) return;
      const captured = checks.slice();
      const browserLog = tasks.map(({name,state}) => ({name,
        state: state === "pending" ? (sampleState === "timeout" ? "timeout" : "failed") : state}));
      pendingSubmission = {generation, checks: captured, browserLog, body: JSON.stringify({
        ...scanIdentity(report), sample_state: sampleState, samples: browserSamples(captured)})};
      await submitSamples();
    } catch (err) {
      if (generation !== scanGeneration) return;
      clearReport("本次扫描未完成");
      activeScanError = err.status === 409 ? "配置已变更或报告不兼容，请重新扫描" : `扫描失败: ${err.message || err}`;
      renderAlerts();
    } finally {
      if (generation === scanGeneration) {
        btn.disabled = false;
        btn.textContent = "立即全面扫描";
      }
    }
  }

  function renderPulseTable() {
    $("kpiTotal").textContent = historyReadIssue ? "待核实" : String(pulseEvents.length);
    $("kpiAnomaly").textContent = String(pulseAnomalyCount);
    $("kpiJump").textContent = String(pulseJumpCount);
    if ($("kpiWake")) $("kpiWake").textContent = String(pulseWakeCount);

    if (!pulseEvents.length) {
      $("kpiLatency").textContent = "--";
      $("kpiLatest").textContent = "--";
      $("pulseBody").innerHTML = `<tr><td colspan="7" class="empty-cell">${historyReadIssue ? "历史记录未完整读取，数量待核实" : "暂无监控记录，开启后台持续监控后将显示心跳结果"}</td></tr>`;
      return;
    }

    const latest = pulseEvents[pulseEvents.length - 1];
    $("kpiLatency").textContent = `${latest.latency_ms || 0} ms`;
    $("kpiLatest").textContent = `${latest.ip} (${latest.loc}/${latest.colo})`;

    const rows = pulseEvents
      .slice()
      .reverse()
      .map((ev) => {
        const st = ev.exit_unverified_only ? "UNVERIFIED" : ev.anomaly ? "FAIL" : "PASS";
        const rowCls = ev.exit_unverified_only ? "row-conflict" : ev.anomaly ? "row-danger" : "";
        const tunTxt = ev.network_mode === "gateway" ? "网关模式" : (ev.utun_up ? "已核实" : "连接或路由未核实");
        const reasonTxt = ev.anomaly_reasons && ev.anomaly_reasons.length ? ev.anomaly_reasons.join("；") : "正常";
        return `<tr class="${rowCls}">
          <td class="mono">${escapeHtml((ev.timestamp || "").replace("T", " "))}</td>
          <td>${badgeHtml(st)}</td>
          <td class="mono">${escapeHtml(ev.ip)}</td>
          <td class="mono">${escapeHtml(`${ev.loc} / ${ev.colo}`)}</td>
          <td>${escapeHtml(tunTxt)}</td>
          <td class="mono">${escapeHtml(`${ev.latency_ms} ms`)}</td>
          <td>${escapeHtml(reasonTxt)}</td>
        </tr>`;
      })
      .join("");
    $("pulseBody").innerHTML = rows;
  }

  const trafficGroupNames = { ClaudeDesktop: "Claude 主程序", ClaudeHelper: "Claude Helper" };
  const trafficIngressNames = { tun: "TUN", local_proxy: "本地代理", unknown: "未知" };
  const trafficTransportNames = { proxy: "代理", direct: "DIRECT", unknown: "未知" };
  const trafficRouteNames = { tun: "隧道路由", physical_bypass: "物理绕行", blocked: "阻断路由", local: "本地", unknown: "未知" };
  let trafficHistoryCache = null;
  let trafficCurrentDeadline = null;

  function trafficCounter(value) { return Number.isSafeInteger(value) && value >= 0; }

  function checkedTrafficHistory(raw) {
    const keys = ["observed_connection_total", "new_connection_total", "direct_connection_total", "unknown_connection_total", "physical_bypass_connection_total"];
    if (!raw || !Array.isArray(raw.groups) || raw.groups.length !== 2 ||
        typeof raw.direct_observed !== "boolean" || typeof raw.limited !== "boolean" || !trafficCounter(raw.dedupe_evictions)) return null;
    const groups = raw.groups.map((group, index) => {
      if (!group || group.id !== Object.keys(trafficGroupNames)[index] || !keys.every((key) => trafficCounter(group[key]))) return null;
      return { id: group.id, ...Object.fromEntries(keys.map((key) => [key, group[key]])) };
    });
    return groups.every(Boolean) ? { groups, direct_observed: raw.direct_observed, limited: raw.limited, dedupe_evictions: raw.dedupe_evictions } : null;
  }

  function checkedTrafficGroups(raw) {
    const keys = ["process_count", "socket_count", "matched_count", "new_connection_delta", "physical_bypass_connection_delta"];
    if (!Array.isArray(raw) || raw.length !== 2) return null;
    const groups = raw.map((group, index) => {
      if (!group || group.id !== Object.keys(trafficGroupNames)[index] || !keys.every((key) => trafficCounter(group[key])) ||
          group.matched_count > group.socket_count || group.new_connection_delta > group.socket_count ||
          !validClassCounters(group.ingress_counts, trafficIngressNames) ||
          !validClassCounters(group.transport_counts, trafficTransportNames) || !validClassCounters(group.route_counts, trafficRouteNames)) return null;
      const dimensions = [[group.ingress_counts, trafficIngressNames], [group.transport_counts, trafficTransportNames], [group.route_counts, trafficRouteNames]];
      if (dimensions.some(([counts, names]) => Object.keys(names).reduce((sum, key) => sum + counts[key], 0) !== group.socket_count) ||
          group.physical_bypass_connection_delta > group.route_counts.physical_bypass) return null;
      return { id: group.id, ...Object.fromEntries(keys.map((key) => [key, group[key]])),
        ...Object.fromEntries([["ingress_counts", trafficIngressNames], ["transport_counts", trafficTransportNames], ["route_counts", trafficRouteNames]]
          .map(([key, names]) => [key, Object.fromEntries(Object.keys(names).map((name) => [name, group[key][name]]))])) };
    });
    return groups.every(Boolean) ? groups : null;
  }

  function trafficDimension(counts, names) {
    return Object.entries(names).map(([key, name]) => `${name} ${counts[key]}`).join(" · ");
  }

  function renderTrafficObservation(data, { unavailable = false, message = "" } = {}) {
    const status = $("trafficObservationStatus");
    if (!status) return;
    const backends = { native: "原生只读接口", lsof_fallback: "进程限定 lsof 回退", injected: "隔离测试后端",
      none: data && data.state === "not_running" ? "等待 Claude 进程" : "读取后端待确认" };
    const valid = data && typeof data.running === "boolean" && ["checking", "observed", "unknown", "not_running", "stopped"].includes(data.state) &&
      trafficCounter(data.interval_ms) && data.interval_ms > 0 && data.interval_ms <= 60000 && trafficCounter(data.samples) && trafficCounter(data.event_seq) &&
      Number.isFinite(data.stale_after_ms) && data.stale_after_ms > 0 && Object.hasOwn(backends, data.backend) && data.all_traffic_covered === false;
    const history = valid ? checkedTrafficHistory(data.history) : null;
    if (history) trafficHistoryCache = history;
    const historyNow = history || trafficHistoryCache;
    const groups = valid && data.evidence && data.evidence.all_traffic_covered === false ? checkedTrafficGroups(data.evidence.groups) : null;
    const threshold = valid ? Math.min(data.stale_after_ms, Math.max(1500, data.interval_ms * 3 + 500)) : 0;
    const ageValid = valid && Number.isFinite(data.last_check_age_ms) && data.last_check_age_ms >= 0;
    const stale = valid && (!ageValid || data.last_check_age_ms > threshold);
    const current = !unavailable && monitorRunning && valid && data.running && data.backend !== "none" &&
      data.state === "observed" && !stale && Boolean(groups);
    const partial = current && groups.some((group) => group.matched_count < group.socket_count ||
      group.ingress_counts.unknown || group.transport_counts.unknown || group.route_counts.unknown);
    const bypass = current ? groups.reduce((sum, group) => sum + group.route_counts.physical_bypass, 0) : 0;
    const direct = current ? groups.reduce((sum, group) => sum + group.transport_counts.direct, 0) : 0;
    const pending = !unavailable && monitorRunning && valid && data.running && Array.isArray(data.action_reason_codes) &&
      data.action_reason_codes.includes("connection_route_bypass");
    trafficCurrentDeadline = current ? Date.now() + Math.max(0, threshold - data.last_check_age_ms) : null;
    let label = message;
    if (!label) label = !monitorRunning ? "监控已暂停，当前关联已撤销"
      : !valid ? "当前后台未提供有效连接观察，尚未确认"
        : !data.running || data.state === "stopped" ? "观察已停止，当前关联已撤销"
          : data.state === "not_running" ? "未发现已验证的 Claude 进程"
            : data.state === "checking" ? "正在取得当前连接样本"
              : stale ? "连接样本已陈旧，当前关联已撤销"
                : bypass ? "当前目的路由存在物理绕行样本"
                  : current ? partial ? "部分连接可关联，其余仍未知" : "当前样本可关联，覆盖有限"
                    : "当前连接关联未知，仅作观察提示";
    status.textContent = `后台连接观察：${label}`;
    const paused = !unavailable && (!monitorRunning || valid && (!data.running || ["stopped", "not_running"].includes(data.state)));
    status.className = `badge ${bypass ? "fail" : paused ? "info" : unavailable || !valid || stale || partial ||
      (valid && (data.state === "unknown" || data.state === "observed" && !current)) ? "warn" : "info"}`;
    const details = $("trafficObservationDetails");
    if (details) details.textContent = valid
      ? `后端周期 ${data.interval_ms}ms · ${backends[data.backend]} · 已采样 ${data.samples} 次${ageValid ? ` · 结果距今 ${Math.round(data.last_check_age_ms)}ms` : " · 结果年龄未确认"}${Number.isFinite(data.last_sample_ms) && data.last_sample_ms >= 0 ? ` · 采样耗时 ${Math.round(data.last_sample_ms)}ms` : ""} · 界面约每 1 秒刷新`
      : "当前证明已撤销；历史累计只作为历史参考，不能证明当前连接状态。";
    const body = $("trafficObservationBody");
    if (body) body.innerHTML = Object.entries(trafficGroupNames).map(([id, name]) => {
      const group = current && groups.find((item) => item.id === id);
      const total = historyNow && historyNow.groups.find((item) => item.id === id);
      const cells = [name, group ? `进程 ${group.process_count} · socket ${group.socket_count}` : "未确认 / —",
        group ? `已匹配 ${group.matched_count} · 未匹配 ${group.socket_count - group.matched_count}` : "未确认 / —",
        group ? `新连接 ${group.new_connection_delta} · 绕行 ${group.physical_bypass_connection_delta}` : "—",
        total ? `关联 ${total.observed_connection_total} · 新增 ${total.new_connection_total} · DIRECT ${total.direct_connection_total} · 未知 ${total.unknown_connection_total} · 物理绕行 ${total.physical_bypass_connection_total}` : "历史未确认",
        group ? trafficDimension(group.ingress_counts, trafficIngressNames) : "未确认 / —",
        group ? trafficDimension(group.transport_counts, trafficTransportNames) : "未确认 / —",
        group ? trafficDimension(group.route_counts, trafficRouteNames) : "未确认 / —"];
      return `<tr>${cells.map((cell) => `<td>${escapeHtml(cell)}</td>`).join("")}</tr>`;
    }).join("");
    const route = $("trafficRouteHint");
    if (route) {
      const config = current && data.evidence.route_evidence;
      const flag = (value) => value === true ? "已启用" : value === false ? "未启用" : "未确认";
      route.textContent = current ? `控制器配置：TUN ${flag(config && config.tun_enabled)} · Global ${flag(config && config.global_mode)}。当前控制器 DIRECT ${direct} 个，内核目的路由物理绕行 ${bypass} 个；两者是不同证据。DIRECT 不等同物理直连或中国出口。`
        : "当前控制器与目的路由关联未确认；历史 DIRECT 或绕行次数不作为本轮路由证据。";
      route.className = `section-sub${bypass ? " text-danger" : direct ? " text-warn" : ""}`;
    }
    const action = $("trafficActionStatus");
    if (action) action.textContent = pending ? "已观察待处理：曾记录明确目的路由绕行事件；它是锁存事件，不等同当前新鲜样本或已完成进程终止。"
      : unavailable ? "当前事件处理状态未确认；历史绕行统计不代表当前仍待处理。" : "";
    const note = $("trafficHistoryNote");
    if (note) note.textContent = `${history ? "本次监控累计" : "上次有效监控累计"}仅为历史，暂停后保留、下次启动重置。增量是最近后端样本，不是两次界面刷新之间的总数；新连接首次样本仅建基线，首样本已有明确绕行仍处理。短连接或采样间隙仍可能读不到。${historyNow && (historyNow.limited || historyNow.dedupe_evictions) ? "统计与去重范围有界，各类历史可能重叠，不相加推算总连接或请求数。" : ""}普通关联未知不自动触发强退，明确公网目的路由绕过 TUN 由既有网络保护处理。`;
  }

  function expireTrafficObservation() {
    if (trafficCurrentDeadline !== null && Date.now() > trafficCurrentDeadline) {
      renderTrafficObservation(null, { unavailable: true, message: "连接样本已陈旧，当前关联已撤销" });
    }
  }

  const fileSources = [
    { id: "sentry_scope", name: "Sentry 文化与地区", mode: "fields" },
    { id: "sentry_queue", name: "Sentry 离线队列", mode: "metadata" },
    { id: "app_config", name: "应用配置", mode: "fields" },
    { id: "electron_preferences", name: "Electron 偏好", mode: "fields" },
    { id: "desktop_config", name: "桌面 / MCP 配置", mode: "metadata" },
    { id: "cookie_store", name: "Cookie 存储", mode: "metadata" },
    { id: "installation_id", name: "安装与设备标识", mode: "metadata" },
    { id: "claude_logs", name: "Claude 日志码", mode: "log_codes" },
  ];
  const fileFieldNames = { country: "国家/地区", locale: "区域语言", timezone: "时区" };
  const fileLogNames = { region: "地区", banned: "封禁", evicted: "会话移除", telemetry: "遥测", device: "设备", stripe: "支付", network: "网络" };
  const serviceDiagnosticNames = { region_denied: "服务地区拒绝", permission_denied: "服务权限拒绝", ip_restricted: "IP 限制",
    edge_challenge: "边缘验证", account_banned: "账号封禁", network_timeout: "网络超时",
    http_forbidden_unknown: "403 原因未明", network_error: "网络错误", http_error: "其他 HTTP 错误" };
  const cnFileReasons = ["telemetry_cn_country", "telemetry_cn_locale", "telemetry_cn_timezone"];

  function validClassCounters(value, names) {
    return value && Object.keys(names).every((key) => Number.isSafeInteger(value[key]) && value[key] >= 0);
  }

  function fileSourceViews(rawSources, { paused = false, riskIds = [], intervalMs = 100 } = {}) {
    return fileSources.map((spec) => {
      const matching = Array.isArray(rawSources) ? rawSources.filter((item) => item && item.id === spec.id)
        : rawSources && Object.hasOwn(rawSources, spec.id) ? [rawSources[spec.id]] : [];
      const raw = matching.length === 1 ? matching[0] : null;
      const valid = raw && raw.id === spec.id && raw.mode === spec.mode &&
        ["safe", "risk", "unknown", "missing", "observed", "checking", "stopped"].includes(raw.state) &&
        Array.isArray(raw.field_types) && raw.field_types.every((field) => Object.hasOwn(fileFieldNames, field)) &&
        ["change_count", "file_count", "total_bytes", "files_checked"].every((key) => Number.isSafeInteger(raw[key]) && raw[key] >= 0) &&
        typeof raw.limited === "boolean" && (spec.mode !== "log_codes" ||
          validClassCounters(raw.counters, fileLogNames) || validClassCounters(raw.diagnostics, serviceDiagnosticNames));
      let state = paused ? "stopped" : valid ? raw.state : "unknown";
      const reasons = valid && Array.isArray(raw.reason_codes) ? raw.reason_codes : [];
      const explicitCn = !paused && valid && (riskIds.includes(spec.id) || reasons.some((code) => cnFileReasons.includes(code)));
      if (explicitCn) state = "risk";
      else if (state === "risk") state = "unknown";
      if (["safe", "observed"].includes(state) && (!Number.isFinite(raw.last_check_age_ms) || raw.last_check_age_ms < 0 ||
          raw.last_check_age_ms > Math.max(500, intervalMs * 3 + 250))) state = "unknown";
      if (["safe", "observed"].includes(state) && spec.mode !== "fields") state = "observed";
      const awaitingFields = state === "observed" && spec.mode === "fields" &&
        (spec.id === "sentry_scope" || !raw.field_types.length);
      const labels = { risk: "明确中国大陆字段风险", unknown: "未核验，仅作提示", missing: "未发现，待观察",
        checking: "核验中，仅作提示", stopped: "已暂停" };
      const label = labels[state] || (spec.mode === "metadata" ? "仅观察元数据，地区未核验"
        : spec.mode === "log_codes" ? "已观察日志码，仅作提示"
          : !raw.field_types.length ? "缺少地区字段，待观察" : awaitingFields ? "文化字段暂缺，待观察" : "受检字段未见指定风险");
      const tone = state === "risk" ? "fail" : awaitingFields || ["unknown", "missing", "checking"].includes(state) ? "warn" : "info";
      const modeLabel = spec.mode === "fields" ? "地区字段检查" : spec.mode === "metadata" ? "仅元数据" : "日志码（仅提示）";
      const fields = valid ? [...new Set(raw.field_types)].map((field) => fileFieldNames[field]) : [];
      let detail = spec.mode === "metadata" ? "不读取正文或标识值" : spec.mode === "fields"
        ? `字段类型：${fields.length ? fields.join("、") : "暂无可判定字段"}` : "尚无本观察周期的日志码计数";
      if (valid && spec.mode === "log_codes" && validClassCounters(raw.diagnostics, serviceDiagnosticNames)) {
        detail = Object.entries(serviceDiagnosticNames).map(([key, label]) => `${label} ${raw.diagnostics[key]}`).join(" · ");
      } else if (valid && spec.mode === "log_codes" && validClassCounters(raw.counters, fileLogNames)) {
        detail = Object.entries(fileLogNames).map(([key, label]) => `${label} ${raw.counters[key]}`).join(" · ");
      }
      const counts = !valid || paused ? "—" : `变化 ${raw.change_count} 次 · 文件 ${raw.file_count} 个 · ${raw.total_bytes} B${raw.limited ? " · 有界观察" : " · 范围内快照"}`;
      return { id: spec.id, name: spec.name, mode: spec.mode, state, tone, label, modeLabel,
        detail: paused ? "暂停期间不使用历史结果证明当前状态" : detail, counts, valid: Boolean(valid) };
    });
  }

  function localTelemetryView(guard) {
    const unknown = { state: "unknown", tone: "warn", label: "当前后台未提供文件观察，未验证" };
    if (!guard || typeof guard.supported !== "boolean") return unknown;
    if (!guard.supported) return { state: "stopped", tone: "info", label: "此平台未启用文件守护" };
    if (!monitorRunning || !guard.enabled || (!guard.running && guard.status !== "error")) {
      return { state: "stopped", tone: "info", label: "观察已暂停，不再执行终止动作" };
    }
    if (typeof guard.telemetry_backend_available !== "boolean") return unknown;
    if (!guard.telemetry_backend_available) {
      return { state: "unknown", tone: "warn", label: "文件观察不可用，尚未验证" };
    }
    const item = guard.telemetry;
    const labels = {
      checking: ["warn", "正在核验受检文件"],
      safe: ["info", "受检字段未见指定风险，覆盖有限"],
      observed: ["warn", "地区字段待观察，不据此强退"],
      risk: ["fail", "受检文件出现明确中国大陆字段"],
      unknown: ["warn", "文件未核验，仅作提示"],
      missing: ["warn", "未发现受检文件，尚未验证"],
      stopped: ["warn", "文件观察未运行，尚未验证"],
    };
    if (!item || !Object.hasOwn(labels, item.state) || !Array.isArray(item.field_types) ||
        item.field_types.some((field) => !["country", "locale", "timezone"].includes(field))) return unknown;
    const riskIds = Array.isArray(item.risk_source_ids) ? item.risk_source_ids.filter((id) => fileSources.some((source) => source.id === id)) : [];
    const sources = fileSourceViews(item.sources, { riskIds, intervalMs: Number(guard.poll_interval_ms) || 100 });
    let state = item.state;
    const codes = Array.isArray(item.reason_codes) ? item.reason_codes : [];
    const explicitCn = codes.some((code) => cnFileReasons.includes(code)) || sources.some((source) => source.state === "risk");
    if (explicitCn) state = "risk";
    else if (state === "risk") state = "unknown";
    else if (codes.includes("telemetry_file_stale")) state = "unknown";
    else if (codes.includes("telemetry_file_unknown")) state = "unknown";
    else if (codes.includes("telemetry_file_pending")) state = "checking";
    if (state === "safe" && !item.field_types.length) state = "observed";
    if (["safe", "observed"].includes(state) && (!Number.isFinite(item.last_check_age_ms) || item.last_check_age_ms < 0)) state = "unknown";
    const stale = Number.isFinite(item.last_check_age_ms) &&
      item.last_check_age_ms > Math.max(500, (Number(guard.poll_interval_ms) || 100) * 3 + 250);
    if (stale && state !== "risk") state = "unknown";
    const sourceContractComplete = Array.isArray(item.sources) && item.sources.length === fileSources.length &&
      item.sources.every((source, index) => source && source.id === fileSources[index].id);
    const unverifiedSources = !sourceContractComplete || sources.some((source) =>
      !source.valid || ["unknown", "missing", "checking", "stopped"].includes(source.state));
    if (["safe", "observed"].includes(state) && unverifiedSources) state = "unknown";
    const [tone, label] = labels[state];
    return { state, tone, label: state !== "risk" && (stale || codes.includes("telemetry_file_stale")) ? "观察结果已过期，仅提示未核验"
      : state === "unknown" && unverifiedSources ? "部分来源尚未验证，请查看覆盖列表" : label, item, sources };
  }

  function renderLocalTelemetry(view) {
    const status = $("localTelemetryStatus");
    if (status) {
      status.textContent = `本地文件：${view.label}`;
      status.className = `badge ${view.tone}`;
    }
    const sourceBody = $("fileSourcesBody");
    if (sourceBody) {
      const sources = view.sources || fileSourceViews(null, { paused: view.state === "stopped" });
      sourceBody.innerHTML = sources.map((source) => `<tr><td>${escapeHtml(source.name)}</td><td>${escapeHtml(source.modeLabel)}</td>` +
        `<td><span class="badge ${source.tone}">${escapeHtml(source.label)}</span></td><td>${escapeHtml(source.counts)}</td><td>${escapeHtml(source.detail)}</td></tr>`).join("");
    }
    const details = $("localTelemetryDetails");
    if (!details) return;
    const item = view.item;
    if (!item) {
      details.textContent = view.state === "stopped" ? "暂停期间不使用上次文件结果证明当前安全。" : "未获当前文件观察结果；上次结果不能证明当前安全。";
      return;
    }
    const fields = [...new Set(item.field_types)].map((field) => fileFieldNames[field]);
    const backendNames = { kqueue: "文件事件", "kqueue+poll": "文件事件 + 周期检查", poll: "周期检查",
      stat: "周期状态检查", "kqueue+stat": "文件事件 + 周期状态检查", none: "观察后端未就绪" };
    const metrics = [`字段类型：${fields.length ? fields.join("、") : "暂无"}`];
    if (Number.isSafeInteger(item.files_checked) && item.files_checked >= 0) metrics.push(`本轮解析 ${item.files_checked} 次`);
    if (Number.isFinite(item.last_check_age_ms) && item.last_check_age_ms >= 0) metrics.push(`结果距今 ${Math.round(item.last_check_age_ms)}ms`);
    if (Number.isFinite(item.last_scan_ms) && item.last_scan_ms >= 0) metrics.push(`文件检查 ${Math.round(item.last_scan_ms)}ms`);
    if (Object.hasOwn(backendNames, item.backend)) metrics.push(backendNames[item.backend]);
    details.textContent = metrics.join(" · ");
  }

  function renderProtection(guard) {
    const telemetry = localTelemetryView(guard);
    renderLocalTelemetry(telemetry);
    const status = $("protectionStatus");
    if (!status) return;
    const checkbox = $("protectionEnabled");
    const interval = $("localGuardInterval");
    const modeSelect = $("protectionMode");
    const action = $("protectionAction");
    if (!guard || typeof guard.supported !== "boolean") {
      protectionAvailable = false;
      status.textContent = "当前后台未提供进程保护；请退出旧版后启动新版";
      status.className = "badge warn";
      if (checkbox) {
        checkbox.disabled = true;
        checkbox.checked = false;
        checkbox.indeterminate = false;
      }
      if (interval) interval.disabled = true;
      if (modeSelect) modeSelect.disabled = true;
      if (action) action.textContent = "";
      return;
    }
    protectionAvailable = guard.supported;
    if (checkbox) {
      checkbox.disabled = !guard.supported;
      checkbox.indeterminate = false;
      if (!guard.supported) checkbox.checked = false;
      else if (!preferenceSaving && typeof guard.enabled === "boolean") checkbox.checked = guard.enabled;
    }
    if (interval) interval.disabled = !guard.supported;
    if (modeSelect) {
      modeSelect.disabled = !guard.supported;
      if (!preferenceSaving && ["alert", "hard_leak"].includes(guard.kill_policy)) modeSelect.value = guard.kill_policy;
    }
    if (!guard.supported) {
      status.textContent = "此平台保留只读监测，未启用自动终止";
      status.className = "badge info";
      if (action) action.textContent = "";
      return;
    }
    if (guard.enabled && guard.status === "error") {
      status.textContent = guard.running ? "进程保护发生错误，自动退出效果待核对" : "保护失效：线程已停止，自动退出不可用";
      status.className = "badge fail";
    } else if (!monitorRunning || !guard.running || !guard.enabled) {
      status.textContent = !monitorRunning ? "本次后台监控已暂停" : guard.enabled ? "本地守护未运行" : "本地守护已关闭";
      status.className = "badge info";
    } else {
      const blocked = guard.status === "blocked";
      const policyTag = guard.kill_policy === "alert" ? "仅告警" : guard.kill_policy === "hard_leak" ? "明确泄漏时强退" : guard.kill_policy === "fail_closed" ? "严格退出策略" : "生效策略待核实";
      const processUnconfirmed = blocked && (guard.reason_codes || []).some((code) =>
        code === "process_unknown" || code === "termination_denied");
      const condition = processUnconfirmed ? "进程处理未确认，请手动退出 Claude"
        : telemetry.state === "risk" ? "受检文件命中明确中国大陆字段"
          : blocked ? (guard.kill_policy === "alert" ? "检测到异常（仅告警，未强退）" : "网络或进程保护条件未满足")
            : guard.status === "safe" ? "网络已复核；文件未知仅待观察" : "网络条件校验中";
      status.className = `badge ${blocked || telemetry.state === "risk" ? "fail" : guard.status === "safe" ? "info" : "warn"}`;
      status.textContent = `本地 ${guard.poll_interval_ms}ms · ${policyTag} · ${condition} · 最近采样 ${guard.last_sample_ms || 0}ms`;
    }
    if (action) action.textContent = `${(guard.reasons || []).join("；")}${guard.terminated_total ? ` · 累计强退指令 ${guard.terminated_total} 次` : ""}`;
  }

  function applyMonitorStatus(data) {
    if (!data) return;
    renderPersistence(data.prefs?.persistence);
    monitorDisplayVersion += 1;
    monitorRunning = Boolean(data.running);
    renderProtection(data.protection);
    renderTrafficObservation(data.traffic);
    pulseEvents = Array.isArray(data.items) ? data.items : [];
    historyCursor = typeof data.history_cursor === "string" ? data.history_cursor : null;
    pulseAnomalyCount = data.anomaly_count != null ? data.anomaly_count : pulseEvents.filter((e) => e.anomaly).length;
    pulseJumpCount = data.jump_count != null ? data.jump_count : pulseEvents.filter((e) => e.changed_ip).length;
    pulseWakeCount = data.wake_count != null ? data.wake_count : pulseEvents.filter((e) => e.wake_detected).length;

    const btn = $("monitorToggleBtn");
    const badge = $("monitorStateBadge");
    if (monitorRunning) {
      btn.textContent = "停止后台监控";
      btn.classList.add("active");
      if (data.interval_sec && ["15", "30", "60"].includes(String(data.interval_sec))) {
        $("pulseInterval").value = String(data.interval_sec);
      }
      if (badge) {
        const guard = data.protection;
        const telemetry = localTelemetryView(guard);
        const protecting = guard && guard.supported && guard.enabled;
        const exitState = data.scan_exit_state;
        const exitLabel = {mismatch:"出口或机房异常", review:"机房待复核", unverified:"出口未核实",
          recovered:"出口复测恢复"}[exitState];
        const alarm = (protecting && ["blocked", "error"].includes(guard.status)) ||
          telemetry.state === "risk" || exitState === "mismatch" || data.monitor_error ||
          (data.latest?.anomaly && !data.latest.exit_unverified_only);
        const review = ["unverified", "review"].includes(exitState) || data.latest?.exit_unverified_only ||
          data.latest?.latency_ms > 1200 || data.latest?.wake_detected;
        badge.className = `badge ${alarm ? "fail" : !review && protecting && guard.running && guard.status === "safe" ? "info" : "warn"}`;
        const cadence = guard && guard.enabled && guard.running
          ? `本地 ${guard.poll_interval_ms}ms / 公网 ${data.interval_sec || 30}s` : `公网 ${data.interval_sec || 30}s`;
        badge.textContent = `后台监控中 (${data.target || "US"} · ${cadence} · 关网页继续运行)` +
          (exitLabel ? " · 体检" + exitLabel : "");
      }
    } else {
      btn.textContent = "开启后台持续监控";
      btn.classList.remove("active");
      if (badge) {
        badge.className = "badge err";
        badge.textContent = "未开启";
      }
    }

    const latest = data.latest;
    activeMonitorAlert = latest && latest.anomaly && monitorRunning
      ? `⚠️ 后台守护告警 (${(latest.timestamp || "").replace("T", " ")}): ${(latest.anomaly_reasons || []).join("；")}` : "";
    if (data.monitor_error && monitorRunning) activeMonitorAlert = `后台守护告警: ${data.monitor_error}`;
    const protection = data.protection;
    if (monitorRunning && protection && protection.enabled && ["blocked", "error"].includes(protection.status)) {
      activeMonitorAlert = `Claude 进程保护: ${(protection.reasons || []).join("；")}`;
      if ((protection.reason_codes || []).some((code) => code === "process_unknown" || code === "termination_denied")) {
        activeMonitorAlert += "；进程处理未确认，请手动退出 Claude";
      }
      if (protection.last_action && protection.last_action.terminated && protection.last_action.event_seq === protection.event_seq) activeMonitorAlert += `；已对 ${protection.last_action.terminated} 个进程发送强退指令`;
    }
    renderAlerts();
    renderPulseTable();
  }

  function refreshMonitorStatus() {
    expireTrafficObservation();
    if (monitorStatusRequest) return monitorStatusRequest;
    const mutation = monitorMutationVersion;
    const displayed = monitorDisplayVersion;
    monitorStatusRequest = (async () => {
      try {
        const data = await requestLocalJson("/api/monitor/status");
        if (!data || typeof data.running !== "boolean") throw new Error("invalid monitor response");
        if (mutation === monitorMutationVersion) applyMonitorStatus(data);
      } catch (_) {
        // A preferences write is not a fresh monitor-status proof. Only a newer
        // applied status may supersede this failure (for example a confirmed stop).
        if (displayed === monitorDisplayVersion) markMonitorUnknown();
      }
    })().finally(() => { monitorStatusRequest = null; });
    return monitorStatusRequest;
  }

  async function toggleMonitor() {
    const btn = $("monitorToggleBtn");
    btn.disabled = true;
    monitorMutationVersion += 1;
    try {
      if (monitorRunning) {
        renderTrafficObservation(null, { unavailable: true, message: "暂停请求待确认，当前关联已撤销" });
        applyMonitorStatus(await requestLocalJson("/api/monitor/stop", { method: "POST", headers: postHeaders }));
      } else {
        const target = $("targetSelect").value;
        const intervalSec = Number($("pulseInterval").value) || 30;
        applyMonitorStatus(await requestLocalJson(
          `/api/monitor/start?target=${encodeURIComponent(target)}&interval=${encodeURIComponent(intervalSec)}`,
          { method: "POST", headers: postHeaders }
        ));
      }
    } catch (_) {
      markMonitorUnknown("启动或暂停请求未确认，保护状态未知");
    } finally {
      btn.disabled = false;
    }
  }

  async function clearHistory() {
    const btn = $("clearHistoryBtn");
    const feedback = $("historyFeedback");
    if (btn.disabled) return;
    const cursor = historyCursor;
    const count = pulseEvents.length;
    if (historyReadIssue && !count) {
      if (feedback) feedback.textContent = "历史记录读取不完整，无法确认清空范围";
      return;
    }
    if (!cursor || !count) {
      if (feedback) feedback.textContent = cursor ? "暂无可清空的心跳记录" : "记录范围尚未核实，请先刷新";
      return;
    }
    if (!confirm(`清空当前这 ${count} 条心跳记录？新增记录、守护事件和偏好将保留。`)) return;
    btn.disabled = true;
    monitorMutationVersion++;
    let confirmed = false;
    try {
      const result = await requestLocalJson("/api/history/clear", {
        method: "POST", headers: postHeaders, body: JSON.stringify({history_cursor: cursor})
      });
      confirmed = result.ok === true;
    } catch (_) { /* A lost reply does not prove anything was cleared. */ }
    const version = ++monitorMutationVersion;
    try {
      const status = await requestLocalJson("/api/monitor/status");
      if (version !== monitorMutationVersion || !Array.isArray(status.items)) throw new Error("unconfirmed");
      applyMonitorStatus(status);
      if (feedback) feedback.textContent = confirmed
        ? `已清空此前的心跳记录，当前 ${status.items.length} 条`
        : `未确认清空成功，重新读取到 ${status.items.length} 条记录`;
    } catch (_) {
      if (feedback) feedback.textContent = "未能复核当前记录，请稍后刷新";
    } finally {
      btn.disabled = false;
    }
  }

  async function exportReport() {
    const report = lastReport;
    if (!report || report.phase !== "FINAL") return;
    $("exportBtn").disabled = true;
    try {
      const data = await requestLocalJson("/api/scan/export", {
        method: "POST", headers: postHeaders, body: JSON.stringify(scanIdentity(report))
      }, 8000);
      if (lastReport !== report) return;
      checkSnapshot(report, "FINAL");
      if (data.phase !== "FINAL" || data.schema_version !== report.schema_version || data.rules_version !== report.rules_version ||
          data.overall_score !== report.overall_score || data.grade !== report.grade || data.preflight_gate.status !== report.preflight_gate.status) {
        throw new Error("分享摘要不匹配");
      }
      if (desktop) {
        window.webkit.messageHandlers.report.postMessage(JSON.stringify(data, null, 2));
        activeScanError = "";
        return;
      }
      const url = URL.createObjectURL(new Blob([JSON.stringify(data, null, 2)], { type: "application/json" }));
      try {
        const a = document.createElement("a");
        a.href = url;
        a.download = "region-guard-summary.json";
        a.click();
      } finally { URL.revokeObjectURL(url); }
      activeScanError = "";
    } catch (error) {
      if (lastReport !== report) return;
      if (error.status === 409) return invalidateReport("报告已失效，请重新扫描后导出");
      activeScanError = "脱敏摘要生成失败，未导出任何数据。";
    } finally {
      if (lastReport === report) $("exportBtn").disabled = false;
      renderAlerts();
    }
  }

  let telemetryPoll = null;
  let telemetryPollRound = 0;
  let clientVersionCache = null;
  let clientVersionPoll = null;
  let clientVersionBusy = false;
  let clientVersionMutation = 0;
  let clientVersionDisplay = 0;
  let clientVersionFeedback = "";
  let clientVersionReviewUnconfirmed = false;
  const telemetryCounters = ["checked", "blocked", "held", "unattributed", "tls_requests"];

  function checkedClientVersion(data) {
    if (!data || !["unverified", "unknown", "missing", "changed", "observed"].includes(data.state) ||
        typeof data.review_required !== "boolean" || !Array.isArray(data.versions) || data.versions.length > 2 ||
        data.versions.some((version) => typeof version !== "string" || version.length > 48 || !/^[0-9]{1,10}(?:\.[0-9]{1,10}){1,4}$/.test(version)) ||
        data.versions.some((version, index) => index > 0 && data.versions[index - 1] >= version) ||
        data.current_version !== (data.versions[0] || "")) throw new Error("invalid client version cache");
    return { state: data.state, versions: [...data.versions], current_version: data.current_version, review_required: data.review_required };
  }

  function paintClientVersion() {
    const status = $("clientVersionStatus");
    const button = $("clientVersionReview");
    if (!status && !button) return;
    const pending = Boolean(clientVersionCache && clientVersionCache.review_required);
    const canReview = pending && clientVersionCache.versions.length > 0;
    if (status) {
      const versions = clientVersionCache && clientVersionCache.versions.join(" / ");
      const unverified = !clientVersionCache || ["unverified", "unknown", "missing"].includes(clientVersionCache.state);
      status.textContent = (pending ? `客户端版本 ${versions || "未确认"}：变化提醒待复核（仅提醒）`
        : versions && !unverified ? `客户端版本 ${versions}：当前无待复核提醒；不代表兼容性已全验证。`
          : "客户端版本尚未核验；请等待后台监控或完成一次全面扫描。") + (clientVersionFeedback ? ` ${clientVersionFeedback}` : "");
    }
    if (button) {
      button.hidden = !canReview;
      if (button.classList) button.classList.toggle("hidden", !canReview);
      button.disabled = clientVersionBusy || !canReview;
      button.textContent = clientVersionBusy ? "正在确认…" : "已复核版本变化";
    }
  }

  function renderClientVersion(data, { acknowledged = false } = {}) {
    if (!$("clientVersionStatus") && !$("clientVersionReview")) return;
    const next = checkedClientVersion(data);
    if (clientVersionReviewUnconfirmed && clientVersionCache &&
        next.versions.join("|") !== clientVersionCache.versions.join("|")) {
      clientVersionReviewUnconfirmed = false;
      clientVersionFeedback = "";
    }
    // A failed POST cannot be presented as confirmed merely because its reply
    // was lost. Retain this tuple's reminder until a successful explicit retry.
    if (!acknowledged && clientVersionReviewUnconfirmed && clientVersionCache && clientVersionCache.review_required &&
        !next.review_required && next.versions.join("|") === clientVersionCache.versions.join("|")) {
      paintClientVersion();
      return;
    }
    clientVersionCache = next;
    clientVersionDisplay += 1;
    paintClientVersion();
  }

  function refreshClientVersionStatus() {
    if ((!$("clientVersionStatus") && !$("clientVersionReview")) || clientVersionPoll) return clientVersionPoll;
    const mutation = clientVersionMutation;
    clientVersionPoll = (async () => {
      try {
        const data = await requestLocalJson("/api/client-version/status");
        if (mutation !== clientVersionMutation) return;
        if (!clientVersionReviewUnconfirmed && !clientVersionBusy) clientVersionFeedback = "";
        renderClientVersion(data);
      } catch (_) {
        if (mutation !== clientVersionMutation) return;
        clientVersionFeedback = clientVersionCache && clientVersionCache.review_required
          ? "无法读取最新版本缓存，原提醒仍保留。" : "旧后台未提供版本缓存或连接失败，尚未核验。";
        paintClientVersion();
      }
    })().finally(() => { clientVersionPoll = null; });
    return clientVersionPoll;
  }

  async function reviewClientVersion() {
    if (clientVersionBusy || !clientVersionCache || !clientVersionCache.review_required || !clientVersionCache.versions.length) return false;
    const expected = [...clientVersionCache.versions];
    const displayed = clientVersionDisplay;
    clientVersionBusy = true;
    clientVersionMutation += 1;
    clientVersionFeedback = "";
    paintClientVersion();
    try {
      const data = checkedClientVersion(await requestLocalJson("/api/client-version/review", {
        method: "POST", headers: postHeaders, body: JSON.stringify({ expected_versions: expected }),
      }));
      clientVersionMutation += 1;
      const newerTuple = displayed !== clientVersionDisplay && clientVersionCache.versions.join("|") !== expected.join("|");
      const confirmsExpected = !data.review_required && data.versions.join("|") === expected.join("|");
      clientVersionReviewUnconfirmed = false;
      if (!newerTuple && (data.review_required || confirmsExpected)) renderClientVersion(data, { acknowledged: true });
      clientVersionFeedback = newerTuple || !confirmsExpected
        ? "版本记录已变化，最新待复核提醒已保留。" : "已确认复核；仅更新 RegionGuard 自身版本基线。";
      return !newerTuple && confirmsExpected;
    } catch (_) {
      clientVersionMutation += 1;
      clientVersionReviewUnconfirmed = true;
      clientVersionFeedback = "复核提交未获确认，提醒仍保留；请重试。";
      return false;
    } finally {
      clientVersionBusy = false;
      paintClientVersion();
      if (clientVersionPoll) await clientVersionPoll;
      await refreshClientVersionStatus();
    }
  }

  function validTelemetryCounters(stats) {
    return stats && telemetryCounters.every((key) => Number.isSafeInteger(stats[key]) && stats[key] >= 0);
  }

  function renderTelemetry(data) {
    if (!data || typeof data.running !== "boolean") throw new Error("invalid retired status");
    const retired = data.running === false && (data.state === "retired" || data.retired === true);
    $("telemetryStatus").textContent = retired ? "HTTPS 正文解密已停用" : "解密入口已退役，后台待确认";
    $("telemetryStatus").className = `badge ${retired ? "info" : "warn"}`;
    const history = $("telemetryHistoryCounts");
    if (history) {
      const validCounts = validTelemetryCounters(data.stats);
      history.textContent = retired && validCounts && telemetryCounters.every((key) => data.stats[key] === 0)
        ? "退役状态仅提供兼容零计数；不作为当前覆盖或旧版历史已读取的证据。"
        : validCounts ? `旧版历史累计（不代表当前正文检查或流量覆盖）：放行 ${data.stats.checked} · 拦截 ${data.stats.blocked} · 格式待确认 ${data.stats.held} · 归属未确认 ${data.stats.unattributed} · HTTPS 请求 ${data.stats.tls_requests}`
          : "未提供旧版历史计数；不用于判断当前连接或流量覆盖。";
    }
    const message = $("telemetryMessage");
    if (message) message.textContent = data.running
      ? "当前后台仍报告旧版服务运行；请正常退出旧版 RegionGuard 后打开 3.4.0。此页面不会控制旧服务。"
      : retired ? "未检查上传正文；不安装或移除已有证书。Claude 可按正常方式打开。"
        : "当前后台未提供退役确认；此页面不提供启用、证书操作或筛选启动入口。";
  }

  async function refreshTelemetry() {
    if (telemetryPoll || !$("telemetryStatus")) return;
    telemetryPoll = (async () => {
      const versionRefresh = refreshClientVersionStatus();
      try {
        renderTelemetry(await requestLocalJson("/api/telemetry/status"));
      } catch (_) {
        $("telemetryStatus").textContent = "解密已退役，后台状态未确认";
        $("telemetryStatus").className = "badge warn";
        if ($("telemetryHistoryCounts")) $("telemetryHistoryCounts").textContent = "历史统计未获确认，不用于当前覆盖判断。";
        if ($("telemetryMessage")) $("telemetryMessage").textContent = "无法读取后台退役状态；此页面不会启动解密服务或修改证书。";
      }
      await versionRefresh;
    })().finally(() => { telemetryPoll = null; });
    return telemetryPoll;
  }

  // Event bindings
  if ($("clientVersionReview")) $("clientVersionReview").addEventListener("click", reviewClientVersion);
  $("scanBtn").addEventListener("click", () => {
    if (cleanupOnly) {
      cleanupOnly = false;
      desktopSection("scan");
      clearCleanupLink();
      if (typeof location !== "undefined" && location?.hash === "#autostart-guide" && typeof history !== "undefined") {
        history.replaceState(history.state, "", location.pathname + location.search);
      }
      networkModeGate = initNetworkModeGate();
    }
    return runFullScan();
  });
  $("exportBtn").addEventListener("click", exportReport);
  if ($("exitRecheckBtn")) $("exitRecheckBtn").addEventListener("click", recheckExit);
  $("monitorToggleBtn").addEventListener("click", toggleMonitor);
  // A preview belongs to one exact set of choices. Submitted operations are
  // tracked separately so an interrupted request can only be queried or stopped.
  let cleanupGeneration = 0;
  let cleanupPreview = null;
  let cleanupOperation = null;
  let cleanupConfirming = false;
  const cleanupScopes = ["cleanupIncludeCli", "cleanupIncludeKeychain", "cleanupIncludeBrowsers"];
  const cleanupChecks = () => Array.from(document.querySelectorAll("#cleanupCategories input[data-category]"));
  const cleanupUnitLabels = { files: "个文件", directories: "个目录", records: "条记录", system: "个系统项" };

  function cleanupRequest(action, body) {
    const request = fetch(`/api/cleanup/${action}`, {
      method: "POST", cache: "no-store", headers: postHeaders, body: JSON.stringify(body)
    }).then(async (response) => {
      const data = await response.json();
      if (response.ok) return data;
      if (response.status >= 500) return null;
      return { error: data.error || "请求未获接受，请重新预览" };
    });
    // On timeout, the server may still be finishing a write. Never resend it.
    return withDeadline(request, action === "execute" ? 120000 : 30000);
  }

  function cleanupOptions() {
    return {
      include_cli: $("cleanupIncludeCli").checked,
      include_keychain: $("cleanupIncludeKeychain").checked,
      include_browsers: $("cleanupIncludeBrowsers").checked,
      authorized: cleanupChecks().filter(i => i.checked).map(i => i.dataset.category).sort(),
      allow_quit: $("cleanupAllowQuit").checked,
    };
  }

  function cleanupBadge(text, style = "info") {
    $("cleanupBadge").className = "badge " + style;
    $("cleanupBadge").textContent = text;
  }

  function cleanupMessage(text, style = "warn") {
    $("cleanupResultBox").className = text ? "cleanup-result " + style : "cleanup-result hidden";
    $("cleanupResultBox").textContent = text;
  }

  // Keep the last displayed application list across overlapping read-only requests.
  // Revoking a ticket immediately must not erase what the user actually saw.
  let displayedCleanupApps = null;

  function describeCleanupScope() {
    const labels = ["Claude 桌面端"];
    if ($("cleanupIncludeBrowsers").checked) labels.push("浏览器");
    if ($("cleanupIncludeCli").checked) labels.push("Claude Code");
    if ($("cleanupIncludeKeychain").checked && !$("cleanupKeychainWrap").classList.contains("hidden")) {
      labels.push("钥匙串");
    }
    $("cleanupScopeLabel").textContent = labels.join("、");
  }

  function clearCleanupChoices() {
    displayedCleanupApps = null;
    $("cleanupPermissions").classList.add("hidden");
    $("cleanupCategories").innerHTML = "";
    $("cleanupAllowQuit").checked = false;
    $("cleanupDetails").open = false;
    $("cleanupExtras").open = false;
    $("cleanupCounts").classList.add("hidden");
    const selectAllBtn = $("cleanupSelectAllBtn");
    if (selectAllBtn) {
      selectAllBtn.classList.add("hidden");
      selectAllBtn.disabled = false;
    }
    $("cleanupTriggerBtn").classList.add("hidden");
    $("cleanupRefreshBtn").className = "btn btn-primary";
    $("cleanupRefreshBtn").textContent = "预览可清理项";
    $("cleanupPreviewList").innerHTML = "";
    $("cleanupBoundaries").classList.add("hidden");
    $("cleanupBoundaries").textContent = "";
    $("cleanupWarnings").textContent = "";
    $("cleanupProcesses").textContent = "";
  }

  function revokePreview(data) {
    if (data?.confirm_token) cleanupRequest("cancel", { confirm: data.confirm_token });
  }

  function invalidateCleanupPreview(consumed = false) {
    cleanupGeneration++;
    if (cleanupPreview?.expiryTimer != null) clearTimeout(cleanupPreview.expiryTimer);
    $("cleanupRefreshBtn").disabled = false;
    if (!consumed) revokePreview(cleanupPreview?.data);
    cleanupPreview = null;
    cleanupConfirming = false;
    $("cleanupConfirmBar").classList.add("hidden");
    $("cleanupConfirmText").textContent = "";
    $("cleanupConfirmItems").textContent = "";
    if ($("cleanupSelectAllBtn")) $("cleanupSelectAllBtn").disabled = true;
    $("cleanupTriggerBtn").disabled = true;
    $("cleanupConfirmBtn").disabled = true;
    $("cleanupReview").classList.remove("hidden");
  }

  function cleanupOverview(data) {
    return `已选 ${data.selected_count} 项，保留 ${data.retained_count} 项，未核实范围 ${data.unverified_count} 个`;
  }

  function renderCleanupPreview(data, options) {
    $("cleanupKeychainWrap").classList.toggle("hidden", data.platform !== "macos");
    describeCleanupScope();
    const denied = ["Safari", "Orion"].filter(name => data.browser_denied_apps?.includes(name) ||
      (name === "Safari" && data.browser_tcc_denied));
    const partial = denied.length > 0 || data.unverified_count > 0 || data.process_state === "unknown";
    cleanupBadge(data.summary, partial ? "warn" : "info");
    const disposition = { selected: "已选", retained: "保留", unverified: "未核实" };
    $("cleanupPreviewList").innerHTML = data.groups.filter(g => g.items.length).map(group => {
      const rows = group.items.map(item => {
        const unit = cleanupUnitLabels[item.unit] || "项";
        const amount = Number.isInteger(item.count) && item.count >= 0 ? item.count + unit : "数量未知";
        const state = item.availability === "busy" ? "已选 · 占用中" :
          item.availability === "unknown" ? "已选 · 占用待核实" : disposition[item.disposition] || "未核实";
        const detail = item.availability_detail ? " · " + escapeHtml(item.availability_detail) : "";
        return `<li><strong>${state}</strong> · ${escapeHtml(item.label)} · ${amount}${detail}</li>`;
      }).join("");
      return `<div class="cleanup-group"><div class="cleanup-group-head">${escapeHtml(group.title)}</div><ul>${rows}</ul></div>`;
    }).join("");
    const notes = [...(data.manual_boundaries || [])];
    for (const name of denied) {
      if (!notes.some(note => note.includes(name))) notes.unshift(name + " 读取权限不足，相关数据未核实。");
    }
    $("cleanupBoundaries").textContent = notes.join("\n");
    $("cleanupBoundaries").classList.toggle("hidden", !notes.length);
    $("cleanupWarnings").classList.toggle("hidden", !partial);
    $("cleanupWarnings").textContent = denied.length
      ? denied.join("、") + " 部分数据读取被拒，相关范围未核实。" +
        (desktop ? "请在上方「权限中心」检查目录，返回后刷新清单。" : "请查看清单明细。")
      : partial ? "部分范围无法核实，不会按已清理处理。请查看清单明细。" : "";

    const focused = document.activeElement?.dataset?.category;
    $("cleanupCategories").innerHTML = data.categories.map(category =>
      `<label class="notify-toggle"><input type="checkbox" autocomplete="off" data-category="${escapeHtml(category.id)}"${options.authorized.includes(category.id) ? " checked" : ""}>
      <span>${escapeHtml(category.title)}（${escapeHtml(category.count)} 项）<small>${escapeHtml(category.impact)}</small></span></label>`
    ).join("");
    if (focused) cleanupChecks().find(c => c.dataset.category === focused)?.focus?.({preventScroll:true});
    const running = data.process_state === "running" && data.running_process_names.length > 0;
    const bgNames = Array.isArray(data.background_process_names) && data.background_process_names.length > 0
      ? data.background_process_names.join("、") : "";
    const retainedRunning = Array.isArray(data.retained_process_names) && data.retained_process_names.length > 0
      ? `（未选保留项另有 ${data.retained_process_names.join("、")} 在运行，本次不会请求退出。）` : "";
    displayedCleanupApps = data.running_process_names.slice();
    $("cleanupProcesses").textContent = (running
      ? "正在运行的关联应用有 " + data.running_process_names.join("、") + "。" +
        (bgNames ? `（另有后台辅助进程 ${bgNames}，主应用退出后若仍驻留将跳过占用项。）` : "")
      : data.process_state === "stopped" ? "未检测到正在运行的关联应用。"
      : data.process_state === "unknown" ? "无法确认应用是否退出，将跳过相关操作。"
      : bgNames ? `有关联后台服务正在运行（${bgNames}，不支持请求窗口退出，仍被占用的项目将跳过）。`
      : "有关联服务正在运行，仍被占用的项目将跳过。") + retainedRunning;
    $("cleanupProcessBox").classList.toggle("hidden", data.process_state === "stopped" && !retainedRunning);
    $("cleanupQuitWrap").classList.toggle("hidden", !running);
    $("cleanupPermissions").classList.remove("hidden");
    $("cleanupExtras").classList.toggle("hidden", !data.categories.length);
    const extras = options.authorized.length;
    $("cleanupExtraLabel").textContent = extras ? `已选 ${extras} / ${data.categories.length} 类` : "可选，默认保留";
    if (!data.selected_count && data.categories.length) $("cleanupExtras").open = true;
    $("cleanupDetailLabel").textContent = Number.isSafeInteger(data.total_items) ? `共 ${data.total_items} 项` : "";
    $("cleanupSelected").textContent = String(data.selected_count);
    $("cleanupRetained").textContent = String(data.retained_count);
    $("cleanupUnverified").textContent = String(data.unverified_count);
    $("cleanupCounts").classList.remove("hidden");
    const selectAllBtn = $("cleanupSelectAllBtn");
    if (selectAllBtn) {
      const hasUnselected = data.categories.some(c => !options.authorized.includes(c.id))
        || cleanupScopes.some(id => $(id) && !$(id).checked);
      selectAllBtn.classList.toggle("hidden", !hasUnselected);
      selectAllBtn.disabled = false;
    }
    $("cleanupTriggerBtn").classList.remove("hidden");
    $("cleanupTriggerBtn").disabled = !data.confirm_token || !(data.selected_count > 0);
    $("cleanupTriggerBtn").textContent = data.selected_count ? `核对清单（${data.selected_count} 项）` : "暂无已选项目";
    $("cleanupRefreshBtn").className = "btn btn-secondary";
    $("cleanupRefreshBtn").textContent = extras || options.allow_quit ? "刷新并重选" : "刷新清单";
    $("cleanupNextStep").textContent = data.selected_count > 0
      ? extras ? "已包含额外类别，请核对每项影响。确认后才会删除。" : "已选缓存，可直接核对清单。无需勾选其他类别或退出应用。"
      : data.categories.length ? "没有可清理的默认缓存。请按需选择下方类别，无需全选。"
      : partial ? "部分范围无法核实。目前没有可确认清理的项目。" : "所选范围内没有可清理项。";
  }

  async function refreshCleanupPreview(reset = false) {
    if (cleanupOperation || $("cleanupCard").classList.contains("hidden")) return;
    invalidateCleanupPreview();
    if (reset) clearCleanupChoices();
    describeCleanupScope();
    $("cleanupTriggerBtn").textContent = "正在核对…";
    $("cleanupReview").setAttribute("aria-busy", "true");
    $("cleanupDetails").classList.add("hidden");
    $("cleanupCounts").classList.add("hidden");
    cleanupMessage("");
    cleanupBadge("正在读取清单…");
    $("cleanupNextStep").textContent = "正在生成本次清单，尚未执行清理。";
    $("cleanupRefreshBtn").disabled = true;
    const generation = cleanupGeneration;
    const options = cleanupOptions();
    const data = await cleanupRequest("preview", options);
    if (generation !== cleanupGeneration) {
      revokePreview(data);
      return false;
    }
    $("cleanupRefreshBtn").disabled = false;
    $("cleanupReview").setAttribute("aria-busy", "false");
    $("cleanupDetails").classList.remove("hidden");
    const fail = (message) => {
      revokePreview(data);
      clearCleanupChoices();
      cleanupBadge(message, "warn");
      $("cleanupRefreshBtn").textContent = "重新预览";
      $("cleanupNextStep").textContent = "本次清单不可用，请点击「重新预览」。";
      return false;
    };
    if (!data || data.error) return fail(data?.error || "无法读取清单，请重新预览");
    if (!data.supported) return fail("当前平台不支持本机数据清理");
    if (!Array.isArray(data.categories) || !Array.isArray(data.groups) || !Array.isArray(data.running_process_names) ||
        ![data.selected_count, data.retained_count, data.unverified_count].every(n => Number.isSafeInteger(n) && n >= 0) ||
        (data.selected_count > 0 && (typeof data.confirm_token !== "string" || !data.confirm_token ||
          !Number.isFinite(data.expires_in_sec) || data.expires_in_sec <= 0))) {
      return fail("清单不完整，请刷新页面后重新预览");
    }
    if (options.authorized.some(id => !data.categories.some(c => c.id === id)) ||
        (options.allow_quit && (data.process_state !== "running" || !data.running_process_names.length ||
        JSON.stringify(displayedCleanupApps) !== JSON.stringify(data.running_process_names)))) {
      return fail("授权范围已变化，请重新预览");
    }
    renderCleanupPreview(data, options);
    cleanupPreview = { data, options };
    if (data.confirm_token) {
      const delay = data.expires_in_sec * 1000;
      cleanupPreview.expiresAt = Date.now() + delay;
      cleanupPreview.expiryTimer = setTimeout(() => {
        if (generation === cleanupGeneration) discardCleanupPreview();
      }, delay);
    }
    return true;
  }

  function canConfirmCleanup() {
    if (!cleanupPreview?.data.confirm_token || !cleanupPreview.data.selected_count || cleanupOperation) return false;
    if (Date.now() >= cleanupPreview.expiresAt || JSON.stringify(cleanupOptions()) !== JSON.stringify(cleanupPreview.options)) {
      discardCleanupPreview();
      return false;
    }
    return true;
  }

  function showCleanupConfirm() {
    if (!canConfirmCleanup()) return;
    const { data, options } = cleanupPreview;
    const lines = [cleanupOverview(data)];
    const items = [];
    for (const group of data.groups) {
      for (const item of group.items) {
        if (item.disposition !== "selected") continue;
        const amount = Number.isSafeInteger(item.count) ? item.count + (cleanupUnitLabels[item.unit] || "项") : "数量未知";
        const note = item.availability_detail ? `（${item.availability_detail}）` :
          item.availability === "busy" ? "（占用中，仍被占用将跳过）" :
          item.availability === "unknown" ? "（占用状态待核实）" : "";
        items.push(`• ${item.label} · ${amount}${note}`);
      }
    }
    for (const c of data.categories) {
      if (options.authorized.includes(c.id)) lines.push(`${c.title} · ${c.impact}`);
    }
    lines.push(options.allow_quit && data.running_process_names.length
      ? "允许请求正常退出 " + data.running_process_names.join("、")
      : "不请求退出应用，占用的项目将跳过。");
    $("cleanupConfirmItems").textContent = items.join("\n");
    $("cleanupConfirmItems").scrollTop = 0;
    $("cleanupConfirmText").textContent = lines.join("\n");
    $("cleanupReview").classList.add("hidden");
    $("cleanupConfirmBar").classList.remove("hidden");
    $("cleanupConfirmBtn").disabled = false;
    cleanupConfirming = true;
    $("cleanupCancelBtn").focus({preventScroll:true});
    $("cleanupConfirmBar").scrollIntoView?.({block:"start"});
  }

  function discardCleanupPreview(reason = "expired") {
    invalidateCleanupPreview();
    clearCleanupChoices();
    $("cleanupReview").setAttribute("aria-busy", "false");
    const expired = reason === "expired";
    cleanupBadge(expired ? "清单已失效，请重新预览" : "尚未预览");
    $("cleanupRefreshBtn").textContent = expired ? "重新预览" : "预览可清理项";
    $("cleanupNextStep").textContent = expired
      ? "预览已过期。请点击「重新预览」并重新选择类别，未执行删除。"
      : "点击「预览可清理项」查看本机清单。";
  }

  function setCleanupOperation(operation) {
    cleanupOperation = operation;
    $("cleanupRefreshBtn").textContent = operation ? "正在处理…" : "重新预览";
    $("cleanupNextStep").textContent = operation ? "本次操作已提交，请等待结果。" : "查看本次结果。如要再次清理，请重新预览。";
    for (const id of [...cleanupScopes, "cleanupRefreshBtn"]) $(id).disabled = !!operation;
    if ($("cleanupSelectAllBtn")) $("cleanupSelectAllBtn").disabled = !!operation;
    $("cleanupProgress").classList.toggle("hidden", !operation);
    $("cleanupStopBtn").disabled = false;
    $("cleanupStatusBtn").disabled = false;
  }

  function cleanupDidMutate(data) {
    if (!data || ["RECONFIRM", "EMPTY", "RETAINED_ONLY", "RUNNING", "READY"].includes(data.status)) return false;
    if (typeof data.mutated === "boolean") return data.mutated;
    const c = data.counts;
    return Boolean(data.exited_apps?.length || (c && (c.verified_done > 0 || c.failed > 0 || c.unverified > 0)));
  }

  function markReportPreCleanupSnapshot(data) {
    scanGeneration++;
    if (expiryTimer !== null) clearTimeout(expiryTimer);
    expiryTimer = null;
    pendingSubmission = null;
    scanConfig = null;
    if (Number.isInteger(data?.scan_revision)) {
      if (confirmedPreferences) {
        confirmedPreferences = { ...confirmedPreferences, scan_revision: data.scan_revision };
      }
    } else {
      prefsReady = refreshPreferences();
    }
    $("exportBtn").disabled = true;
    if ($("exitRecheckPanel")) $("exitRecheckPanel").hidden = true;
    if ($("retryScanSubmit")) $("retryScanSubmit").hidden = true;
    $("scanBtn").disabled = false;
    $("scanBtn").textContent = "重新全面扫描";
    if (lastReport) {
      const baseStamp = (lastReport.original_timestamp || lastReport.timestamp || "").replace("T", " ");
      lastReport = {
        ...lastReport,
        original_timestamp: lastReport.original_timestamp || lastReport.timestamp || "",
        phase: "PRE_CLEANUP_SNAPSHOT",
        pre_cleanup_snapshot: true,
      };
      $("preflightBadge").className = "badge warn";
      $("preflightBadge").textContent = "清理前快照";
      $("scanTimestamp").textContent = baseStamp ? `${baseStamp}（清理前快照）` : "清理前快照";
      $("preflightNote").textContent = "本机已执行清理，当前显示为清理前快照，不能当作最新报告导出。如需最新结论请重新全面扫描。";
      activeScanError = "本机已执行清理，当前报告已标记为清理前快照；请重新全面扫描后再导出最新结果。";
      renderAlerts();
    }
  }

  function renderCleanupResult(data) {
    if (cleanupDidMutate(data)) markReportPreCleanupSnapshot(data);
    const c = data.counts;
    const lines = [data.summary || data.error || "无法核实本次结果"];
    if (data.exited_apps?.length) lines.push("已退出的应用有 " + data.exited_apps.join("、"));
    if (c && !["RECONFIRM", "CANCELLED"].includes(data.status)) {
      lines.push(`已选 ${c.selected} 项，复核完成 ${c.verified_done} 项，失败 ${c.failed} 项，跳过 ${c.skipped} 项，未核实 ${c.unverified} 项。`);
      lines.push(`另有保留项 ${c.retained} 项，无法读取的范围 ${c.unreadable_scopes} 个。`);
    }
    if (data.units && c?.verified_done > 0) {
      const units = Object.entries(cleanupUnitLabels).filter(([k]) => data.units[k] > 0)
        .map(([k, unit]) => data.units[k] + unit);
      if (units.length) lines.push("已复核完成 " + units.join("、"));
    }
    for (const item of data.failed_items || []) lines.push(item.label + " · " + item.reason);
    lines.push(...(data.manual_notes || []));
    const success = ["DONE", "DONE_RETAINED"].includes(data.status) &&
      c?.selected > 0 && c.verified_done === c.selected && !c.unreadable_scopes && !c.unverified && !c.skipped && !c.failed;
    const style = c?.failed || data.error ? "fail" : success ? "pass" : "warn";
    cleanupMessage(lines.join("\n"), style);
    cleanupBadge("新操作需重新预览");
  }

  async function trackCleanup(action) {
    const operation = cleanupOperation;
    if (!operation) return;
    const body = action === "execute" ? operation : { confirm: operation.confirm };
    const btn = action === "status" ? $("cleanupStatusBtn") : $("cleanupStopBtn");
    if (action !== "execute") btn.disabled = true;
    const data = await cleanupRequest(action, body);
    // If an earlier query already received a terminal result, ignore late replies.
    if (operation !== cleanupOperation) return;
    btn.disabled = false;
    if (!data || (!data.status && !data.error)) {
      cleanupBadge("结果待核实", "warn");
      cleanupMessage("无法确认本次操作结果，请查询本次结果。请勿重复提交。");
      return;
    }
    if (data.status === "RUNNING" || data.status === "READY") {
      cleanupBadge("等待确认本次结果");
      cleanupMessage(action === "cancel" ? "已请求停止后续操作，请稍后查询本次结果。" :
        data.summary || "操作尚未结束，请稍后查询本次结果。");
      return;
    }
    setCleanupOperation(null);
    renderCleanupResult(data);
  }

  function executeClaudeCleanup() {
    if (!cleanupConfirming || !canConfirmCleanup()) return;
    const operation = { ...cleanupPreview.options, confirm: cleanupPreview.data.confirm_token };
    invalidateCleanupPreview(true); // The operation now owns this confirmation.
    clearCleanupChoices();
    setCleanupOperation(operation);
    cleanupBadge("正在执行…");
    cleanupMessage("本次操作已提交。停止后续操作不会撤销已执行的变更。");
    return trackCleanup("execute");
  }

  function isCleanupLink() {
    return typeof location !== "undefined" && location?.hash === "#cleanupCard";
  }

  function clearCleanupLink() {
    if (isCleanupLink() && typeof history !== "undefined") {
      history.replaceState(history.state, "", location.pathname + location.search);
    }
  }

  function desktopSection(section) {
    if (!desktop) return;
    document.body.classList.toggle("desktop-cleanup", section === "cleanup");
    window.webkit.messageHandlers.section.postMessage(section);
  }

  function closeCleanupPanel() {
    desktopSection("scan");
    if (!cleanupOperation) discardCleanupPreview("closed");
    clearCleanupLink();
    $("cleanupCard").classList.add("hidden");
    $("topCleanupBtn").setAttribute("aria-expanded", "false");
    $("topCleanupBtn").focus?.();
  }

  function openCleanupPanel() {
    desktopSection("cleanup");
    const card = $("cleanupCard");
    card.classList.remove("hidden");
    $("topCleanupBtn").setAttribute("aria-expanded", "true");
    card.focus?.({ preventScroll: true });
    card.scrollIntoView?.({ block: "start" });
  }

  function openCleanupOnly() {
    if (cancelModeDialog && !cancelModeDialog()) return desktopSection("scan");
    if (!scanConfig) {
      cleanupOnly = true;
      clearReport("尚未开始全面体检");
      $("preflightNote").textContent = "打开清理面板不会启动全面体检。如需体检，请点击「立即全面扫描」。";
      $("scanBtn").textContent = "立即全面扫描";
    }
    openCleanupPanel();
  }

  if ($("nmCleanupBtn")) $("nmCleanupBtn").addEventListener("click", openCleanupOnly);
  if (typeof window !== "undefined" && window.addEventListener) {
    window.addEventListener("hashchange", () => { if (isCleanupLink()) openCleanupOnly(); });
  }

  if ($("topCleanupBtn")) $("topCleanupBtn").addEventListener("click", () => {
    if (cancelModeDialog) return openCleanupOnly();
    if (!$("cleanupCard").classList.contains("hidden")) return openCleanupPanel();
    openCleanupPanel();
    if (!cleanupOperation && !$("cleanupResultBox").textContent) refreshCleanupPreview(true);
  });
  if ($("cleanupCloseBtn")) $("cleanupCloseBtn").addEventListener("click", closeCleanupPanel);
  if ($("cleanupRefreshBtn")) $("cleanupRefreshBtn").addEventListener("click", () => refreshCleanupPreview(true));
  if ($("cleanupTriggerBtn")) $("cleanupTriggerBtn").addEventListener("click", showCleanupConfirm);
  if ($("cleanupSelectAllBtn")) $("cleanupSelectAllBtn").addEventListener("click", async () => {
    if (cleanupOperation) return;
    const btn = $("cleanupSelectAllBtn");
    btn.disabled = true;
    let needScopeRefresh = false;
    for (const id of cleanupScopes) {
      if ($(id) && !$(id).checked) {
        $(id).checked = true;
        needScopeRefresh = true;
      }
    }
    if (needScopeRefresh || !cleanupPreview) {
      if (!(await refreshCleanupPreview()) || cleanupOperation) return;
    }
    let needCatRefresh = false;
    for (const box of cleanupChecks()) {
      if (!box.checked) {
        box.checked = true;
        needCatRefresh = true;
      }
    }
    if (needCatRefresh) {
      if (!(await refreshCleanupPreview()) || cleanupOperation) return;
    }
    if (cleanupPreview?.data?.process_state === "running"
        && cleanupPreview.data.running_process_names.length > 0
        && $("cleanupAllowQuit") && !$("cleanupAllowQuit").checked) {
      $("cleanupAllowQuit").checked = true;
      await refreshCleanupPreview();
    }
  });
  if ($("cleanupCancelBtn")) $("cleanupCancelBtn").addEventListener("click", () => discardCleanupPreview("cancelled"));
  if ($("cleanupConfirmBtn")) $("cleanupConfirmBtn").addEventListener("click", executeClaudeCleanup);
  if ($("cleanupStatusBtn")) $("cleanupStatusBtn").addEventListener("click", () => trackCleanup("status"));
  if ($("cleanupStopBtn")) $("cleanupStopBtn").addEventListener("click", () => trackCleanup("cancel"));
  for (const id of cleanupScopes) {
    if ($(id)) $(id).addEventListener("change", () => refreshCleanupPreview(true));
  }
  for (const id of ["cleanupCategories", "cleanupAllowQuit"]) {
    if ($(id)) $(id).addEventListener("change", () => refreshCleanupPreview());
  }

  $("clearHistoryBtn").addEventListener("click", clearHistory);
  $("pulseInterval").addEventListener("change", () => {
    savePreferences({ interval_sec: Number($("pulseInterval").value) });
  });
  if ($("retryScanSubmit")) $("retryScanSubmit").addEventListener("click", submitSamples);
  if ($("probeAnthropicToggle")) $("probeAnthropicToggle").addEventListener("change", () => {
    renderProbeNotice();
    if (scanConfig) invalidateReport("采样选项已改变，请重新扫描");
  });
  $("targetSelect").addEventListener("change", async () => {
    if (scanConfig) invalidateReport("目标已改变，请重新扫描");
    if (await savePreferences({ target: $("targetSelect").value })) runFullScan();
  });
  if ($("protectionEnabled")) $("protectionEnabled").addEventListener("change", () => {
    savePreferences({ protection_enabled: $("protectionEnabled").checked });
  });
  if ($("localGuardInterval")) $("localGuardInterval").addEventListener("change", () => {
    savePreferences({ local_interval_ms: Number($("localGuardInterval").value) });
  });
  if ($("protectionMode")) $("protectionMode").addEventListener("change", () => {
    savePreferences({ protection_mode: $("protectionMode").value });
  });
  if ($("networkMode")) $("networkMode").addEventListener("change", async () => {
    if (scanConfig) invalidateReport("网络模式已改变，请重新扫描");
    const chosen = $("networkMode").value;
    if (await savePreferences({ network_mode: chosen })) {
      try { if (localStorage.getItem(NM_REMEMBER_KEY)) localStorage.setItem(NM_REMEMBER_KEY, chosen); } catch (_) {}
      runFullScan();
    }
  });

  function isNetworkModeRemembered() {
    if (confirmedPreferences && typeof confirmedPreferences.network_mode_remembered === "boolean") {
      return confirmedPreferences.network_mode_remembered;
    }
    let remembered = "";
    try { remembered = localStorage.getItem(NM_REMEMBER_KEY) || ""; } catch (_) {}
    return ["local_tun", "gateway"].includes(remembered);
  }

  function initNetworkModeGate() {
    const modal = $("networkModeModal");
    // Only a real DOM dialog may block scanning; headless/test harness elements resolve immediately.
    if (!modal || typeof modal.querySelectorAll !== "function") return Promise.resolve();
    if (isNetworkModeRemembered()) return Promise.resolve();
    return new Promise((resolve) => {
      const radios = Array.from(modal.querySelectorAll('input[name="nmMode"]'));
      const confirmBtn = $("nmConfirm");
      let manual = false;
      let saving = false;
      let detectStarted = false;
      const controller = new AbortController();
      const {signal} = controller;
      const finish = (confirmed) => {
        controller.abort();
        cancelModeDialog = null;
        modal.classList.add("hidden");
        resolve(confirmed);
      };
      cancelModeDialog = () => {
        if (saving) return false;
        finish(false);
        return true;
      };
      if ($("nmCleanupBtn")) $("nmCleanupBtn").disabled = false;
      if ($("nmRemember")) $("nmRemember").checked = Boolean(confirmedPreferences?.network_mode_remembered);
      if (confirmBtn) confirmBtn.textContent = "确认并开始扫描";
      const select = (value) => {
        radios.forEach((r) => {
          r.checked = r.value === value;
          const opt = typeof r.closest === "function" ? r.closest(".nm-option") : null;
          if (opt) opt.classList.toggle("selected", r.checked);
        });
        if (confirmBtn) confirmBtn.disabled = !value;
      };
      const startDetect = () => {
        if (detectStarted || signal.aborted) return;
        detectStarted = true;
        modal.classList.remove("hidden");
        modal.querySelector?.(".nm-dialog")?.scrollTo?.(0, 0);
        requestLocalJson("/api/network/detect", {}, 8000).then((d) => {
          if (signal.aborted) return;
          if (!["local_tun", "gateway"].includes(d.recommended) || d.verified === false) {
            if ($("nmDetect")) $("nmDetect").textContent = "未能确认网络模式。" + (d.reason || "请手动核实。");
            return;
          }
          const recName = d.recommended === "gateway" ? "路由器 / 旁路由翻墙" : "本机代理";
          if ($("nmDetect")) $("nmDetect").textContent = `自动识别：${d.reason || "未知"} → 推荐「${recName}」（可手动修改）`;
          if ($("nmRecLocal")) $("nmRecLocal").classList.toggle("hidden", d.recommended !== "local_tun");
          if ($("nmRecGateway")) $("nmRecGateway").classList.toggle("hidden", d.recommended !== "gateway");
          if (!manual && !saving) select(d.recommended);
        }).catch(() => {
          if (!signal.aborted && $("nmDetect")) $("nmDetect").textContent = "自动识别失败，请根据实际情况手动选择。";
        });
      };
      radios.forEach((r) => r.addEventListener("change", () => {
        if (saving) return;
        manual = true;
        select(r.value);
      }, {signal}));
      if (confirmedPreferences) {
        startDetect();
      }
      Promise.resolve(prefsReady).finally(() => {
        if (signal.aborted) return;
        if (isNetworkModeRemembered() && !manual && !saving) {
          finish(true);
          return;
        }
        if ($("nmRemember") && !saving) {
          $("nmRemember").checked = Boolean(confirmedPreferences?.network_mode_remembered);
        }
        startDetect();
        const cur = confirmedPreferences && confirmedPreferences.network_mode;
        if (!manual && !saving && cur && !radios.some((r) => r.checked)) select(cur);
      });
      if (confirmBtn) confirmBtn.addEventListener("click", async () => {
        const picked = radios.find((r) => r.checked);
        if (!picked || saving) return;
        const choice = picked.value;
        const remember = Boolean($("nmRemember") && $("nmRemember").checked);
        saving = true;
        if ($("nmCleanupBtn")) $("nmCleanupBtn").disabled = true;
        manual = true;
        radios.forEach((r) => { r.disabled = true; });
        confirmBtn.disabled = true;
        confirmBtn.textContent = "正在保存...";
        const payload = { network_mode: choice };
        if ($("nmRemember")) payload.network_mode_remembered = remember;
        const saved = await savePreferences(payload);
        let latest = null;
        if (saved) {
          try { latest = await requestLocalJson("/api/prefs"); } catch (_) {}
        }
        if (!latest || latest.network_mode !== choice ||
            (typeof latest.network_mode_remembered === "boolean" && $("nmRemember") && latest.network_mode_remembered !== remember)) {
          saving = false;
          if ($("nmCleanupBtn")) $("nmCleanupBtn").disabled = false;
          radios.forEach((r) => { r.disabled = false; });
          confirmBtn.disabled = false;
          confirmBtn.textContent = "保存失败，点击重试";
          return;
        }
        applyPreferences(latest);
        try {
          if (remember) localStorage.setItem(NM_REMEMBER_KEY, choice);
          else localStorage.removeItem(NM_REMEMBER_KEY);
        } catch (_) {}
        finish(true);
      }, {signal});
    });
  }

  if ($("nmReopenBtn")) $("nmReopenBtn").addEventListener("click", async () => {
    clearCleanupLink();
    try { localStorage.removeItem(NM_REMEMBER_KEY); } catch (_) {}
    await savePreferences({ network_mode_remembered: false });
    if (typeof location !== "undefined" && location && typeof location.reload === "function") location.reload();
  });
  if ($("autoStartMonitor")) $("autoStartMonitor").addEventListener("change", () => {
    savePreferences({ auto_start_monitor: $("autoStartMonitor").checked });
  });
  if ($("notifyEnabled")) $("notifyEnabled").addEventListener("change", () => {
    savePreferences({ notify_enabled: $("notifyEnabled").checked });
  });

  document.querySelectorAll(".tab-btn").forEach((tab) => {
    tab.addEventListener("click", () => {
      document.querySelectorAll(".tab-btn").forEach((t) => t.classList.remove("active"));
      tab.classList.add("active");
      currentFilter = tab.getAttribute("data-filter") || "all";
      renderCategories();
    });
  });

  function initManualChecklist() {
    const STORAGE_KEY = "region_guard_manual_checklist_v1";
    let saved = {};
    try {
      saved = JSON.parse(localStorage.getItem(STORAGE_KEY) || "{}") || {};
    } catch (_) {}

    const boxes = Array.from(document.querySelectorAll('#manualChecklist input[type="checkbox"]'));
    const updateCount = () => {
      const done = boxes.filter((b) => b.checked).length;
      const prog = $("checklistProgress");
      if (prog) {
        prog.textContent = `${done} / ${boxes.length} 已确认`;
        prog.className = done === boxes.length ? "badge pass" : "badge info";
      }
      boxes.forEach((b) => {
        const parent = b.closest(".checklist-item");
        if (parent) parent.classList.toggle("checked", b.checked);
      });
    };

    boxes.forEach((box) => {
      const k = box.getAttribute("data-check");
      if (k && saved[k]) box.checked = true;
      box.addEventListener("change", () => {
        if (k) saved[k] = box.checked;
        try {
          localStorage.setItem(STORAGE_KEY, JSON.stringify(saved));
        } catch (_) {}
        updateCount();
      });
    });
    updateCount();
  }

  if ($("protectionEnabled")) {
    $("protectionEnabled").disabled = true;
    $("protectionEnabled").checked = false;
    $("protectionEnabled").indeterminate = true;
  }
  if ($("localGuardInterval")) $("localGuardInterval").disabled = true;
  if ($("protectionMode")) $("protectionMode").disabled = true;
  function renderProbeResults(report, browserLog = []) {
    const panel = $("probeResults");
    if (!panel) return;
    const items = [...(report.probe_scope?.results || []), ...browserLog];
    panel.hidden = items.length === 0;
    if (panel.hidden) return;
    const names = {completed:"已完成", failed:"失败", timeout:"超时", partial:"部分完成", skipped:"未执行"};
    const labels = Object.entries(names).map(([state,name]) => {
      const count = items.filter(item => item.state === state).length;
      return count ? `${name} ${count}` : "";
    }).filter(Boolean);
    $("probeResultsTitle").textContent = "本次联网记录 · " + labels.join(" · ");
    $("probeRows").innerHTML = items.map(item => {
      const steps = item.attempts?.map(code => names[code] || "未知").join("、");
      return `<div><span>${escapeHtml(item.name)}</span><b>${names[item.state] || "未知"}${steps ? "（" + steps + "）" : ""}</b></div>`;
    }).join("");
  }

  function renderProbeNotice(report = null) {
    const notice = $("probeSourceNotice");
    if (!notice) return;
    const active = Boolean($("probeAnthropicToggle") && $("probeAnthropicToggle").checked);
    const plan = report?.probe_scope || probePlans?.[Number(active)];
    if (!plan) {
      notice.textContent = "全面体检会访问第三方网络服务，对端可见请求来源。正在载入探测范围。";
      return;
    }
    const scope = plan.active ? "含额外请求 " + plan.optional : "默认不主动请求 Claude / Anthropic 域名或国内回显站";
    const attempted = report ? `本轮已调度 ${plan.component_attempts} 个组件探测。${plan.conditional_started ?
      "已调度附加查询。" : "未调度附加查询。"}请求是否成功请看明细。` : "";
    const browser = report?.phase === "FINAL" ? {complete:"网页采样已结束",timeout:"网页采样超时",failed:"网页采样中断"}[report.sample_state] : "";
    notice.textContent = `后端范围含 ${plan.backend} 和 ${plan.components.join("、")}。${scope}。${plan.conditional}。网页使用 ${plan.browser}。后台心跳单独请求 ${plan.pulse}。外部服务可见请求来源。${attempted}${browser ? browser + "。" : ""}`;
  }
  if (desktop) {
    document.body.classList.add("desktop-window");
    window.rgSection = (section) => {
      if (section === "cleanup") return openCleanupOnly();
      if (!$("cleanupCard").classList.contains("hidden")) closeCleanupPanel();
      if (section === "guide") {
        if (cancelModeDialog && !cancelModeDialog()) return;
        if (!scanConfig) cleanupOnly = true;
        $("autostart-guide").scrollIntoView({block: "start"});
        return;
      }
      if (location.hash === "#autostart-guide") history.replaceState(null, "", location.pathname + location.search);
      window.scrollTo(0, 0);
      if (cleanupOnly) $("scanBtn").click();
    };
  }
  renderProbeNotice();
  prefsReady = refreshPreferences();
  if (isCleanupLink() && $("cleanupCard")) openCleanupOnly();
  else if (desktop && location.hash === "#autostart-guide") cleanupOnly = true;
  else networkModeGate = initNetworkModeGate();
  monitorPollTimer = setInterval(() => {
    refreshPreferences();
    refreshMonitorStatus();
    telemetryPollRound = (telemetryPollRound + 1) % 5;
    if (telemetryPollRound === 0) refreshTelemetry();
  }, 1000);
  refreshTelemetry();

  // Boot
  initManualChecklist();
  refreshMonitorStatus();
  runFullScan();
})();
