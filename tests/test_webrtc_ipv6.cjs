const assert = require("assert");
const fs = require("fs");
const path = require("path");
const vm = require("vm");

const appSrc = fs.readFileSync(path.join(__dirname, "..", "static", "app.js"), "utf8");

// Extract normalizeIpForCompare directly from static/app.js so we test production code verbatim
const normMatch = appSrc.match(/function normalizeIpForCompare\(raw\) \{[\s\S]*?\n  \}/);
assert(normMatch, "normalizeIpForCompare must exist in static/app.js");

// Also verify production app.js uses isTrustedEgressIp for both browser_ip_match and browser_webrtc
assert(
  appSrc.includes("seenBrowserIps.some((ip) => !isTrustedEgressIp(ip))"),
  "browser_ip_match must check isTrustedEgressIp"
);
assert(
  appSrc.includes("const publicLeaks = rtc.srflx.filter((ip) => !isTrustedEgressIp(ip));"),
  "browser_webrtc must filter srflx against isTrustedEgressIp"
);
assert(
  !appSrc.includes('blockReasons.push(') && appSrc.includes('browser_ipv6_direct: { PASS: "unavailable_local", INFO: "consistent", FAIL: "different" }'),
  "IPv6 measurement must reach Python without a second local gate (see test_scan_report)"
);
assert(
  appSrc.includes("America/Detroit") && appSrc.includes("America/Anchorage"),
  "TARGET_PROFILES.US must include Detroit & Anchorage IANA timezones"
);

const lanMatch = appSrc.match(/function isPrivateLanIp\(ip\) \{[\s\S]*?\n  \}/);
assert(lanMatch, "isPrivateLanIp must exist in static/app.js");

const sandbox = {};
vm.runInNewContext(
  normMatch[0] + "\n" + lanMatch[0] + "\nthis.normalizeIpForCompare = normalizeIpForCompare;\nthis.isPrivateLanIp = isPrivateLanIp;",
  sandbox
);
const { normalizeIpForCompare, isPrivateLanIp } = sandbox;

assert.strictEqual(isPrivateLanIp("fdab:1234::1"), true);
assert.strictEqual(isPrivateLanIp("fe80::1"), true);
assert.strictEqual(isPrivateLanIp("169.254.10.2"), true);
assert.strictEqual(isPrivateLanIp("2a01:7e03::2000:15ff:fe55:af13"), false);

// 1. Canonical IPv6 comparison matches compressed, expanded, bracketed & uppercase notations
assert.strictEqual(
  normalizeIpForCompare("2a01:7e03::2000:15ff:fe55:af13"),
  normalizeIpForCompare("[2A01:7E03:0:0:2000:15FF:FE55:AF13]")
);
assert.strictEqual(normalizeIpForCompare("172.235.54.25"), "172.235.54.25");

// Mirror exact trustedProxyIps construction from static/app.js
function buildTrustedSet({ targetCode, egressIp, egressIpv6, egressIpv6Loc, localV6Off, browserV6Only }) {
  const trustedProxyIps = new Set();
  if (egressIp) trustedProxyIps.add(normalizeIpForCompare(egressIp));
  if (egressIpv6 && String(egressIpv6Loc || "").toUpperCase() === String(targetCode || "").toUpperCase()) {
    trustedProxyIps.add(normalizeIpForCompare(egressIpv6));
  }
  if (localV6Off && browserV6Only) {
    trustedProxyIps.add(normalizeIpForCompare(browserV6Only));
  }
  return (ip) => {
    const norm = normalizeIpForCompare(ip);
    return Boolean(norm && trustedProxyIps.has(norm));
  };
}

// Case 1: Dual-stack proxy node, Mac local Wi-Fi IPv6 is OFF -> proxy IPv6 srflx is NOT a leak
{
  const isTrusted = buildTrustedSet({
    targetCode: "US",
    egressIp: "172.235.54.25",
    egressIpv6: "",
    egressIpv6Loc: "",
    localV6Off: true,
    browserV6Only: "2a01:7e03::2000:15ff:fe55:af13",
  });
  const srflx = ["172.235.54.25", "2A01:7E03:0:0:2000:15ff:fe55:af13"];
  assert.deepStrictEqual(srflx.filter((ip) => !isTrusted(ip)), []);
}

// Case 2: Dual-stack proxy verified by backend Cloudflare -6 trace matching target country -> PASS
{
  const isTrusted = buildTrustedSet({
    targetCode: "US",
    egressIp: "172.235.54.25",
    egressIpv6: "2a01:7e03::2000:15ff:fe55:af13",
    egressIpv6Loc: "US",
    localV6Off: false,
    browserV6Only: "2a01:7e03::2000:15ff:fe55:af13",
  });
  const srflx = ["172.235.54.25", "2a01:7e03::2000:15ff:fe55:af13"];
  assert.deepStrictEqual(srflx.filter((ip) => !isTrusted(ip)), []);
}

// Case 3: Real local CN ISP IPv6 leak (localV6Off=false, backend ipv6_loc="CN" != "US") -> MUST STILL FAIL!
{
  const isTrusted = buildTrustedSet({
    targetCode: "US",
    egressIp: "172.235.54.25",
    egressIpv6: "",
    egressIpv6Loc: "CN",
    localV6Off: false,
    browserV6Only: "240e:1234::1",
  });
  const srflx = ["172.235.54.25", "240e:1234::1"];
  assert.deepStrictEqual(srflx.filter((ip) => !isTrusted(ip)), ["240e:1234::1"]);
}

// Case 4: Unrelated leaked IPv6 different from proxy IPv6 -> MUST STILL FAIL!
{
  const isTrusted = buildTrustedSet({
    targetCode: "US",
    egressIp: "172.235.54.25",
    egressIpv6: "2a01:7e03::2000:15ff:fe55:af13",
    egressIpv6Loc: "US",
    localV6Off: true,
    browserV6Only: "2a01:7e03::2000:15ff:fe55:af13",
  });
  const srflx = ["172.235.54.25", "2001:db8::9"];
  assert.deepStrictEqual(srflx.filter((ip) => !isTrusted(ip)), ["2001:db8::9"]);
}

console.log("WebRTC dual-stack IPv6 tests passed (4/4 cases: proxy IPv6 accepted, real IPv6 leaks still blocked)");
