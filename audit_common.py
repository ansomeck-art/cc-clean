"""Small cross-platform audit primitives; results never contain raw log lines."""
import os

MAX_LOG_BYTES = 4 * 1024 * 1024
LOG_MARKERS = (
    ("region", ("region_blocked", "isn't available in your region", "app-unavailable-in-region")),
    ("banned", ("account_banned",)),
    ("evicted", ("Claude-Login-Ended-By", "login_limit_reached")),
    ("telemetry", ("[EventLogging] Batch flush FAILED", "desktop_telemetry_upload_lost", "[EventLogging] POST threw")),
    ("device", ("bad_device_id", "[device-registry]")),
    ("stripe", ("Failed to load Stripe.js",)),
    ("network", ("ERR_NETWORK_CHANGED",)),
)


def count_log_tail(path):
    """Bound I/O and count at most one category per line (including repeated markers)."""
    counts = {key: 0 for key, _ in LOG_MARKERS}
    with open(path, "rb") as handle:
        size = os.fstat(handle.fileno()).st_size
        offset = max(0, size - MAX_LOG_BYTES)
        handle.seek(offset)
        raw = handle.read(MAX_LOG_BYTES)
    if offset:
        raw = raw.partition(b"\n")[2]  # avoid counting a partial first line
    for line in raw.decode("utf-8", errors="replace").splitlines():
        for category, markers in LOG_MARKERS:
            if any(marker in line for marker in markers):
                counts[category] += 1
                break
    return counts

# Only public domain families and executable names can leave parsers.
import json
import re
import struct
import zlib

RISK_ROOTS = ("claude.ai", "claude.com", "anthropic.com", "s-cdn.anthropic.com",
              "a-cdn.anthropic.com", "a-api.anthropic.com", "assets-proxy.anthropic.com",
              "claudeusercontent.com", "claudemcpcontent.com", "hcaptcha.com",
              "stripe.com", "stripe.network", "stripecdn.com",
              "cloudflare.com", "statsig.com", "sentry.io", "datadoghq.com",
              "browser-intake-us5-datadoghq.com")
RISK_WORDS = ("claude", "anthropic", "stripe", "hcaptcha", "cloudflare", "statsig", "sentry", "datadog")
CLAUDE_SPLIT_WORDS = ("claude", "anthropic")
PAYMENT_SPLIT_WORDS = ("stripe", "hcaptcha")
BEACON_SPLIT_SUBDOMAINS = ("s-cdn.anthropic.com", "a-cdn.anthropic.com", "a-api.anthropic.com",
                           "assets-proxy.anthropic.com", "stripecdn.com")
PROCESS_NAMES = {"anthropic", "anthropic.exe", "cowork-svc", "cowork-svc.exe", "claude", "claude.exe", "cowork", "cowork.exe", "node", "node.exe",
                 "ssh", "ssh.exe", "git", "git.exe", "curl", "curl.exe"}
CN_DNS = {"114.114.114.114", "114.114.115.115", "223.5.5.5", "223.6.6.6", "119.29.29.29",
          "182.254.116.116", "180.76.76.76", "1.2.4.8", "2400:3200::1", "240c::6666"}
CN_DOH = ("alidns.com", "doh.pub", "dns.pub", "doh.360.cn", "dns.360.cn", "dns.alidns.com")
RESTRICTED_TZS = {"Asia/Shanghai", "Asia/Chongqing", "Asia/Harbin", "Asia/Urumqi", "Asia/Kashgar",
                  "Asia/Hong_Kong", "Asia/Macau", "PRC", "Hongkong"}


def check(cid, title, status, observed, detail="", severity=None):
    return dict(id=cid, title=title, status=status, observed=observed, detail=detail,
                severity=severity or ("high" if status == "FAIL" else "low"), fix_advice="", fix_cmd="")


def risk_root(host):
    host = str(host or "").lower().strip(".* ")
    return next((root for root in RISK_ROOTS if host == root or host.endswith("." + root)), "")


def risk_tags(text):
    return [word for word in RISK_WORDS if word in str(text).lower()]


def cn_dns(text):
    value = str(text).lower()
    return any(key in value for key in CN_DOH) or any(ip in value for ip in CN_DNS)


def read_json(path, limit=4 * 1024 * 1024):
    with open(path, "rb") as handle:
        raw = handle.read(limit + 1)
    if len(raw) > limit:
        raise ValueError("metadata limit")
    return json.loads(raw)


def safe_locale(value):
    value = str(value or "").split(".")[0].replace("_", "-")
    return value if re.fullmatch(r"[a-zA-Z]{2,3}(?:-[a-zA-Z0-9]{2,8}){0,3}", value) else "未知"


def simplified(value):
    value = safe_locale(value).lower()
    return value.startswith(("zh-hans", "zh-cn")) or value.endswith("-cn")


def _dns_class(value):
    low = value.lower().strip(' \"\'')
    if low == "system":
        return "system"
    if cn_dns(low):
        return "alidns/国内DNS"  # keep the Windows parser's domestic classification compatible
    return "自定义DNS(地址已脱敏)"


def _rule_metadata(value, result, section="", policy_tracker=None):
    parts = [p.strip().strip('"\'') for p in value.split(",")]
    if len(parts) < 3:
        return
    kind, subject = parts[0].upper(), parts[1]
    policy = parts[2].upper()
    if kind in {"PROCESS-NAME", "PROCESS-PATH"}:
        name = os.path.basename(subject.replace("\\", "/")).lower()
        if name in PROCESS_NAMES and policy == "DIRECT":
            result["process_direct_risks"].append("PROCESS-NAME," + name + ",DIRECT")
        return  # never fall through to substring matching for executables
    tags = risk_tags(subject)
    if not tags:
        return
    if policy in {"DIRECT", "REJECT", "REJECT-DROP"}:
        key = "direct_risk_rules" if policy == "DIRECT" else "reject_risk_rules"
        result[key].append("/".join(tags) + "," + policy)
        return
    if policy_tracker is not None and policy:
        low_subject = subject.lower().strip(".* ")
        is_beacon = any(low_subject == host or low_subject.endswith("." + host) or host in low_subject
                        for host in BEACON_SPLIT_SUBDOMAINS)
        if is_beacon:
            beacon_tag = "s-cdn/sift" if "s-cdn" in low_subject else (
                "stripe" if "stripe" in low_subject else "anthropic-beacon")
            policy_tracker.append((section, "payment", beacon_tag, policy))
        else:
            if any(word in tags for word in CLAUDE_SPLIT_WORDS):
                policy_tracker.append((section, "claude", "/".join(tags), policy))
            if any(word in tags for word in PAYMENT_SPLIT_WORDS):
                policy_tracker.append((section, "payment", "/".join(tags), policy))


def _finalize_split_risks(result, policy_tracker):
    """Detect split proxy policies between Claude and Stripe/Sift/hCaptcha without leaking policy names."""
    if not policy_tracker:
        return
    risks = result.setdefault("split_risk_rules", [])
    if result.get("mode") == "global":
        em_pay = [(tags, pol) for sec, fam, tags, pol in policy_tracker
                  if sec == "x-clash-every-mode-rules" and fam == "payment" and pol != "GLOBAL"]
        em_claude = [(tags, pol) for sec, fam, tags, pol in policy_tracker
                     if sec == "x-clash-every-mode-rules" and fam == "claude" and pol != "GLOBAL"]
        pay_pols = {pol for _, pol in em_pay}
        claude_pols = {pol for _, pol in em_claude}
        if pay_pols and pay_pols != claude_pols:
            safe_tags = sorted({t for tags, _ in em_pay for t in tags.split("/")
                                if t in PAYMENT_SPLIT_WORDS or t in ("s-cdn", "sift", "anthropic-beacon")})
            pay_tags = "/".join(safe_tags) or "stripe"
            risks.append(f"{pay_tags},全局模式独立分流(与Claude出口分裂)")
        elif claude_pols and not pay_pols:
            risks.append("claude/anthropic,全局模式独立分流(与Stripe/Sift出口分裂)")
    all_claude = {pol for _, fam, _, pol in policy_tracker if fam == "claude"}
    all_pay = {pol for _, fam, _, pol in policy_tracker if fam == "payment"}
    if all_claude and all_pay and (all_claude != all_pay or len(all_claude | all_pay) > 1):
        msg = "claude/anthropic 与 stripe/s-cdn/hcaptcha 分流策略不一致(出口分裂)"
        if msg not in risks:
            risks.append(msg)


def safe_parse_clash_yaml(path):
    result = dict(exists=False, read_state="missing", mode="", ipv6=None, dns_enable=None,
                  dns_enhanced_mode="", dns_nameserver=[], dns_default_nameserver=[],
                  dns_proxy_server_nameserver=[], dns_fallback=[], tun_enable=None, tun_stack="",
                  tun_strict_route=None, tun_auto_route=None, tun_auto_detect_interface=None,
                  fakeip_risk_filters=[], direct_risk_rules=[], process_direct_risks=[],
                  reject_risk_rules=[], split_risk_rules=[], proxy_groups=[],
                  direct_listeners=[], prepend_direct_count=0)
    policy_tracker = []
    section, subsection = "", ""
    dns_keys = {"nameserver": "dns_nameserver", "default-nameserver": "dns_default_nameserver",
                "proxy-server-nameserver": "dns_proxy_server_nameserver", "fallback": "dns_fallback"}
    def field(key, value):
        nonlocal subsection
        value = value.strip().strip('"\'')
        lower = value.lower()
        if section == "dns":
            subsection = key if key in {*dns_keys, "fake-ip-filter"} else ""
            if key == "enable" and lower in {"true", "false"}:
                result["dns_enable"] = lower == "true"
            elif key == "enhanced-mode" and lower in {"fake-ip", "redir-host", "normal"}:
                result["dns_enhanced_mode"] = lower
            elif subsection and value.startswith("["):
                for item in value.strip("[]").split(","):
                    dns_item(item)
        elif section == "tun":
            mapping = {"enable": "tun_enable", "strict-route": "tun_strict_route", "auto-route": "tun_auto_route",
                       "auto-detect-interface": "tun_auto_detect_interface"}
            if key in mapping and lower in {"true", "false"}:
                result[mapping[key]] = lower == "true"
            elif key == "stack" and lower in {"system", "gvisor", "mixed", "lwip"}:
                result["tun_stack"] = lower
    def dns_item(value):
        if subsection == "fake-ip-filter":
            tags = risk_tags(value)
            if tags:
                result["fakeip_risk_filters"].append("/".join(tags))
        elif subsection in dns_keys:
            result[dns_keys[subsection]].append(_dns_class(value))
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            result.update(exists=True, read_state="ok")
            consumed = 0
            for line in handle:
                consumed += len(line)
                if consumed > 4 * 1024 * 1024:
                    result["read_state"] = "limited"
                    break
                # Secret/node/provider sections are never parsed or retained.
                stripped = line.strip()
                if not stripped or stripped.startswith("#"):
                    continue
                if not line[0].isspace() and ":" in stripped and not stripped.startswith("-"):
                    key, value = stripped.split(":", 1)
                    section, subsection = key, ""
                    lower = value.strip().strip('"\'').lower()
                    if key == "mode" and lower in {"global", "rule", "direct"}:
                        result["mode"] = lower
                    elif key == "ipv6" and lower in {"true", "false"}:
                        result["ipv6"] = lower == "true"
                    elif key in {"tun", "dns"} and lower.startswith("{"):
                        for pair in lower.strip("{}").split(","):
                            if ":" in pair:
                                k, v = pair.split(":", 1)
                                field(k.strip(), v)
                    continue
                if section in {"dns", "tun"}:
                    if stripped.startswith("-") and section == "dns":
                        dns_item(stripped[1:].strip())
                    elif ":" in stripped:
                        key, value = stripped.split(":", 1)
                        field(key.strip(), value)
                elif section in {"rules", "x-clash-every-mode-rules"} and stripped.startswith("-"):
                    _rule_metadata(stripped[1:].strip().strip('"\''), result, section, policy_tracker)
                elif section == "proxy-groups" and re.match(r"(?:-\s*)?name:", stripped):
                    result["proxy_groups"].append("代理组(已脱敏)")
                elif section == "listeners" and re.match(r"proxy:\s*DIRECT\b", stripped, re.I):
                    result["direct_listeners"].append({"proxy": "DIRECT"})
                elif section == "x-clash-rule-index" and stripped.startswith("- ") and ",DIRECT" in stripped.upper():
                    result["prepend_direct_count"] += 1
                    _rule_metadata(stripped[1:].strip().strip('"\''), result, section, policy_tracker)
        _finalize_split_risks(result, policy_tracker)
    except FileNotFoundError:
        pass
    except (OSError, ValueError):
        result["read_state"] = "unreadable"
    return result


def safe_parse_surge_conf(path):
    result = dict(exists=False, read_state="missing", dns=[], ipv6=None, skip_proxy_risks=[],
                  always_real_ip_risks=[], direct_risk_rules=[], process_direct_risks=[],
                  reject_risk_rules=[], split_risk_rules=[])
    policy_tracker = []
    section = ""
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            result.update(exists=True, read_state="ok")
            size = 0
            for line in handle:
                size += len(line)
                if size > 4 * 1024 * 1024:
                    result["read_state"] = "limited"
                    break
                line = line.strip()
                if not line or line.startswith(("#", ";")):
                    continue
                if line.startswith("["):
                    section = line.lower()
                elif section == "[general]" and "=" in line:
                    key, value = [s.strip() for s in line.split("=", 1)]
                    key = key.lower()
                    if key == "dns-server":
                        result["dns"] = [_dns_class(v) for v in value.split(",")]
                    elif key == "ipv6" and value.lower() in {"true", "false"}:
                        result["ipv6"] = value.lower() == "true"
                    elif key in {"skip-proxy", "always-real-ip"}:
                        result["skip_proxy_risks" if key == "skip-proxy" else "always_real_ip_risks"] = risk_tags(value)
                elif section == "[rule]":
                    _rule_metadata(line, result, section, policy_tracker)
        _finalize_split_risks(result, policy_tracker)
    except FileNotFoundError:
        pass
    except OSError:
        result["read_state"] = "unreadable"
    return result


def inspect_telemetry(cdir):
    result = dict(sentry_notes=[], sentry_status="PASS", sentry_critical=False, fcache_notes=[], fcache_status="PASS")
    try:
        obj = read_json(os.path.join(cdir, "sentry", "scope_v3.json"))
        result["sentry_status"] = "INFO"
        contexts = (obj.get("event") or {}).get("contexts") or {}
        culture = contexts.get("culture") or {}
        loc, tz = culture.get("locale", ""), culture.get("timezone", "")
        restricted = tz in RESTRICTED_TZS
        if restricted or simplified(loc):
            result.update(sentry_status="FAIL", sentry_critical=restricted)
        # No user/device IDs or free-form JSON field values leave this function.
        result["sentry_notes"].append("scope_v3.json 存在；" + ("含受限时区/简中状态" if result["sentry_status"] == "FAIL" else "普通设备绑定/文化状态(已脱敏)"))
    except FileNotFoundError:
        pass
    except (OSError, ValueError, TypeError, AttributeError):
        result["sentry_status"] = "WARN"
        result["sentry_notes"].append("scope_v3.json 未能完整读取")
    try:
        entries = list(os.scandir(os.path.join(cdir, "sentry", "queue")))[:500]
        count = sum(e.is_file(follow_symlinks=False) for e in entries)
        if count:
            result["sentry_notes"].append(f"离线信封文件 {count} 个；不读取内容")
            if result["sentry_status"] == "PASS":
                result["sentry_status"] = "INFO"
    except FileNotFoundError:
        pass
    except OSError:
        result["sentry_status"] = "WARN"
    try:
        with open(os.path.join(cdir, "fcache"), "rb") as handle:
            raw = handle.read(2 * 1024 * 1024)
        result["fcache_status"] = "WARN"
        index = raw.find(b"\x1f\x8b\x08", 0, 32) if raw.startswith(b"CLF") else -1
        if index >= 0:
            dec = zlib.decompressobj(16 + zlib.MAX_WBITS)
            data = dec.decompress(raw[index:], 4 * 1024 * 1024)
            if not dec.eof:
                raise ValueError("compressed metadata limit")
            obj = json.loads(data)
            bound = bool(obj.get("orgUuid"))
            result["fcache_status"] = "FAIL" if bound else "INFO"
            result["fcache_notes"].append("CLF 缓存存在；组织绑定=" + ("存在(已脱敏)" if bound else "未发现"))
        else:
            result["fcache_notes"].append("fcache 存在；格式未识别")
    except FileNotFoundError:
        pass
    except (OSError, ValueError, zlib.error, TypeError, AttributeError):
        result["fcache_status"] = "WARN"
        result["fcache_notes"].append("fcache 未能完整解析")
    return result


_LEVELDB_MAGIC = b"\x57\xfb\x80\x8b\x24\x75\x47\xdb"
_LS_MAX_FILES = 128
_LS_MAX_FILE_BYTES = 16 * 1024 * 1024
_LS_MAX_TOTAL_BYTES = 64 * 1024 * 1024
_LS_MAX_DECOMP_BYTES = 8 * 1024 * 1024
_CLAUDE_LS_ORIGINS = (b"_https://claude.ai\x00", b"_https://claude.com\x00")
_CLAUDE_LS_LOCALE_KEYS = frozenset((
    "spa:locale", "spa:account-locale", "locale", "account-locale",
    "lss-locale", "lss-account-locale",
))


def _ldb_varint(buf, pos):
    result, shift, length = 0, 0, len(buf)
    while pos < length:
        byte = buf[pos]
        pos += 1
        result |= (byte & 0x7F) << shift
        if not (byte & 0x80):
            return result, pos
        shift += 7
        if shift > 63:
            raise ValueError("varint overflow")
    raise ValueError("truncated varint")


def _snappy_decompress(src, max_out=_LS_MAX_DECOMP_BYTES):
    expected, pos = _ldb_varint(src, 0)
    if expected > max_out:
        raise ValueError("snappy output limit")
    out = bytearray()
    length = len(src)
    while pos < length:
        tag = src[pos]
        pos += 1
        kind = tag & 0x03
        if kind == 0:
            run = tag >> 2
            if run < 60:
                run += 1
            else:
                extra = run - 59
                if pos + extra > length:
                    raise ValueError("snappy literal eof")
                run = int.from_bytes(src[pos:pos + extra], "little") + 1
                pos += extra
            if pos + run > length:
                raise ValueError("snappy literal data eof")
            out.extend(src[pos:pos + run])
            pos += run
        else:
            if kind == 1:
                run = ((tag >> 2) & 0x07) + 4
                if pos >= length:
                    raise ValueError("snappy copy1 eof")
                offset = ((tag & 0xE0) << 3) | src[pos]
                pos += 1
            elif kind == 2:
                run = (tag >> 2) + 1
                if pos + 2 > length:
                    raise ValueError("snappy copy2 eof")
                offset = int.from_bytes(src[pos:pos + 2], "little")
                pos += 2
            else:
                run = (tag >> 2) + 1
                if pos + 4 > length:
                    raise ValueError("snappy copy4 eof")
                offset = int.from_bytes(src[pos:pos + 4], "little")
                pos += 4
            if offset <= 0 or offset > len(out):
                raise ValueError("snappy invalid offset")
            while run > 0:
                chunk = min(run, offset)
                out.extend(out[-offset:-offset + chunk] if chunk < offset else out[-offset:])
                run -= chunk
        if len(out) > max_out:
            raise ValueError("snappy output overflow")
    if len(out) != expected:
        raise ValueError("snappy length mismatch")
    return bytes(out)


def _ldb_parse_block(raw, offset, size):
    if offset < 0 or size < 0 or offset + size + 1 > len(raw):
        raise ValueError("block out of bounds")
    block = raw[offset:offset + size]
    compression = raw[offset + size]
    if compression == 1:
        block = _snappy_decompress(block)
    elif compression != 0:
        raise ValueError("unsupported compression")
    if len(block) < 4:
        return []
    restarts = struct.unpack_from("<I", block, len(block) - 4)[0]
    limit = len(block) - 4 - restarts * 4
    if limit < 0:
        raise ValueError("invalid restart array")
    pos, prev_key, entries = 0, b"", []
    while pos < limit:
        shared, pos = _ldb_varint(block, pos)
        unshared, pos = _ldb_varint(block, pos)
        vlen, pos = _ldb_varint(block, pos)
        if shared > len(prev_key) or pos + unshared + vlen > limit:
            raise ValueError("corrupt block entry")
        key = prev_key[:shared] + block[pos:pos + unshared]
        pos += unshared
        val = block[pos:pos + vlen]
        pos += vlen
        prev_key = key
        entries.append((key, val))
    return entries


def _ldb_parse_table(raw):
    if len(raw) < 48 or raw[-8:] != _LEVELDB_MAGIC:
        raise ValueError("not a leveldb table")
    footer = raw[-48:-8]
    _, pos = _ldb_varint(footer, 0)
    _, pos = _ldb_varint(footer, pos)
    idx_off, pos = _ldb_varint(footer, pos)
    idx_sz, _ = _ldb_varint(footer, pos)
    entries = []
    for _, handle_bytes in _ldb_parse_block(raw, idx_off, idx_sz):
        off, hp = _ldb_varint(handle_bytes, 0)
        sz, _ = _ldb_varint(handle_bytes, hp)
        for ikey, val in _ldb_parse_block(raw, off, sz):
            if len(ikey) < 8:
                continue
            tag = struct.unpack_from("<Q", ikey, len(ikey) - 8)[0]
            entries.append((tag >> 8, tag & 0xFF, ikey[:-8], val))
    return entries


def _ldb_parse_wal(raw):
    entries, rec_buf, pos, length = [], bytearray(), 0, len(raw)
    while pos < length:
        block_rem = 32768 - (pos % 32768)
        if block_rem < 7:
            pos += block_rem
            continue
        if pos + 7 > length:
            break
        _, chunk_len, rtype = struct.unpack_from("<IHB", raw, pos)
        pos += 7
        if rtype == 0 or pos + chunk_len > length:
            break
        chunk = raw[pos:pos + chunk_len]
        pos += chunk_len
        batches = []
        if rtype == 1:
            batches = [chunk]
            rec_buf.clear()
        elif rtype == 2:
            rec_buf = bytearray(chunk)
        elif rtype == 3:
            rec_buf.extend(chunk)
        elif rtype == 4:
            rec_buf.extend(chunk)
            batches = [bytes(rec_buf)]
            rec_buf.clear()
        for batch in batches:
            if len(batch) < 12:
                continue
            seq, count = struct.unpack_from("<QI", batch, 0)
            bp = 12
            for idx in range(min(count, 100000)):
                if bp >= len(batch):
                    break
                vtype = batch[bp]
                bp += 1
                klen, bp = _ldb_varint(batch, bp)
                if bp + klen > len(batch):
                    break
                key = batch[bp:bp + klen]
                bp += klen
                if vtype == 1:
                    vlen, bp = _ldb_varint(batch, bp)
                    if bp + vlen > len(batch):
                        break
                    val = batch[bp:bp + vlen]
                    bp += vlen
                else:
                    val = b""
                entries.append((seq + idx, vtype, key, val))
    return entries


def _extract_claude_ls_locale(key, val):
    """Return (allowed_key, safe_locale_tag) only for whitelisted Claude locale keys."""
    suffix = None
    for prefix in _CLAUDE_LS_ORIGINS:
        if key.startswith(prefix):
            suffix = key[len(prefix):]
            break
    if not suffix:
        return None, ""
    if suffix[0] == 1:
        name = suffix[1:].decode("utf-8", errors="replace").strip().lower()
    elif suffix[0] == 0:
        name = suffix[1:].decode("utf-16-le", errors="replace").strip().lower()
    else:
        return None, ""
    if name not in _CLAUDE_LS_LOCALE_KEYS:
        return None, ""
    if not val:
        return name, ""
    if val[0] == 1:
        text = val[1:].decode("utf-8", errors="replace")
    elif val[0] == 0:
        text = val[1:].decode("utf-16-le", errors="replace")
    else:
        text = val.decode("utf-8", errors="replace")
    text = text.strip().strip('"\'')
    if text.startswith("{") and len(text) <= 1024:
        try:
            parsed = json.loads(text)
            if isinstance(parsed, dict) and isinstance(parsed.get("value"), str):
                text = parsed["value"].strip().strip('"\'')
        except (ValueError, TypeError):
            pass
    tag = safe_locale(text)
    return name, ("" if tag == "未知" else tag)


def inspect_local_storage_locale(cdir):
    """Read-only LevelDB inspection of Claude Local Storage locale keys only.

    Never reads or returns tokens, session keys, cookies, or non-locale values.
    """
    leveldb = os.path.join(cdir, "Local Storage", "leveldb")
    result = dict(
        exists=False, status="PASS", critical=False,
        active_locales=[], active_restricted=[], historical_restricted=[],
        limited=False, observed="未发现", detail="未发现 Claude Local Storage。", fix_advice="",
    )
    if not os.path.isdir(leveldb) or os.path.islink(leveldb):
        return result
    result["exists"] = True
    latest = {}
    historical_restricted = set()
    total_bytes = 0
    files_read = 0
    try:
        entries = sorted(os.scandir(leveldb), key=lambda e: e.name)
    except OSError:
        result.update(status="WARN", limited=True, observed="不可读；未知",
                      detail="无法读取 Claude Local Storage/leveldb，受限语言状态未获验证。")
        return result
    targets = [e for e in entries if e.name.endswith((".ldb", ".log")) and e.is_file(follow_symlinks=False)]
    if len(targets) > _LS_MAX_FILES:
        result["limited"] = True
        targets = targets[-_LS_MAX_FILES:]
    for entry in targets:
        try:
            size = entry.stat(follow_symlinks=False).st_size
            if size > _LS_MAX_FILE_BYTES or total_bytes + size > _LS_MAX_TOTAL_BYTES:
                result["limited"] = True
                continue
            with open(entry.path, "rb") as handle:
                raw = handle.read(size + 1)
            if len(raw) > _LS_MAX_FILE_BYTES:
                result["limited"] = True
                continue
            total_bytes += len(raw)
            files_read += 1
            rows = _ldb_parse_table(raw) if entry.name.endswith(".ldb") else _ldb_parse_wal(raw)
        except (OSError, ValueError, struct.error):
            result["limited"] = True
            continue
        for seq, vtype, key, val in rows:
            name, tag = _extract_claude_ls_locale(key, val)
            if name is None:
                continue
            prev = latest.get(name)
            if prev is None or seq > prev[0]:
                latest[name] = (seq, vtype, tag)
            if vtype == 1 and tag and simplified(tag):
                historical_restricted.add(tag)

    active_locales = sorted({tag for _, vtype, tag in latest.values() if vtype == 1 and tag})
    active_restricted = sorted({tag for tag in active_locales if simplified(tag)})
    hist_only = sorted(historical_restricted - set(active_restricted))
    result["active_locales"] = active_locales
    result["active_restricted"] = active_restricted
    result["historical_restricted"] = hist_only

    if active_restricted:
        tags = ", ".join(active_restricted)
        result.update(
            status="FAIL", critical=True,
            observed=f"命中当前生效简体中文：{tags}",
            detail=f"Claude Desktop Local Storage 当前生效的界面/账号语言为受限简体中文（{tags}），即使 macOS 系统与 config.json 为 en-US，前端仍以中文运行并上报异常语言信号。",
            fix_advice="立即在 Claude Settings → Language 切回 English (US)，或退出 Claude 后清理 ~/Library/Application Support/Claude/Local Storage 再重登。",
        )
    elif hist_only:
        tags = ", ".join(hist_only)
        active_note = f"当前生效={', '.join(active_locales)}" if active_locales else "当前键已登出清除"
        result.update(
            status="WARN", critical=False,
            observed=f"{active_note}；SSTable 残留历史简中：{tags}",
            detail=f"Local Storage 中当前生效语言未命中受限简中，但底层 LevelDB SSTable 仍残留历史简体中文写入记录（{tags}）；换新号或重登前建议清空 Local Storage。",
            fix_advice="退出 Claude 后清理 ~/Library/Application Support/Claude/Local Storage 再登录新账号，避免残留简中状态。",
        )
    elif result["limited"]:
        result.update(
            status="WARN", critical=False,
            observed=f"已扫描 {files_read} 个文件，部分受限/不可读",
            detail="Local Storage 部分 LevelDB 文件超出上限或未能解析，受限语言检查不完整。",
        )
    elif active_locales:
        result.update(
            status="PASS", critical=False,
            observed=f"当前生效语言：{', '.join(active_locales)}（无简中）",
            detail="Claude Local Storage 当前界面/账号语言为非受限语言，未发现 zh-Hans / zh-CN 记录。",
        )
    else:
        result.update(
            status="INFO", critical=False,
            observed=f"已检查（{files_read} 个 LevelDB 文件；未发现语言键）",
            detail="Local Storage 存在但未记录 claude.ai 语言键，未发现简体中文记录。",
        )
    return result


_APP_CONFIG_LOCALE_KEYS = ("locale", "userLocale", "language")


def inspect_app_config_locale(cdir):
    """Read-only check of top-level locale keys in Claude config.json (x-app-locale source).

    Never reads, retains, or returns tokens, sessions, UUIDs, or non-locale fields.
    """
    cfg_path = os.path.join(cdir, "config.json")
    result = dict(
        exists=False, status="PASS", critical=False,
        locales=[], restricted=[], observed="未发现",
        detail="未发现 Claude config.json。", fix_advice="",
    )
    if os.path.islink(cfg_path) or not os.path.isfile(cfg_path):
        return result
    result["exists"] = True
    try:
        obj = read_json(cfg_path)
    except (OSError, ValueError, TypeError):
        result.update(status="WARN", observed="不可读或格式异常",
                      detail="未能完整读取 config.json，x-app-locale 顶层语言配置未获验证。")
        return result
    if not isinstance(obj, dict):
        result.update(status="WARN", observed="结构非 JSON 对象",
                      detail="config.json 顶层不是 JSON 对象，语言配置未获验证。")
        return result
    locales = []
    for key in _APP_CONFIG_LOCALE_KEYS:
        val = obj.get(key)
        if isinstance(val, str) and val.strip():
            tag = safe_locale(val.strip())
            if tag != "未知" and tag not in locales:
                locales.append(tag)
    restricted = sorted({tag for tag in locales if simplified(tag)})
    result["locales"] = sorted(set(locales))
    result["restricted"] = restricted
    if restricted:
        tags = ", ".join(restricted)
        result.update(
            status="FAIL", critical=True,
            observed=f"命中受限简体中文：{tags}",
            detail=f"Claude config.json 顶层语言为受限简体中文（{tags}），可用于生成 x-app-locale 业务请求头。本次只读取本地配置，未观察实际请求或服务端接收。",
            fix_advice="退出 Claude 后将 config.json 中的 locale 改为 en-US，或连同 Local Storage / Cookies 整套清理重登。",
        )
    elif result["locales"]:
        result.update(
            status="PASS", critical=False,
            observed=f"顶层语言：{', '.join(result['locales'])}（无简中）",
            detail="Claude config.json 顶层语言为非受限语言，未发现 zh-Hans / zh-CN。",
        )
    else:
        result.update(
            status="INFO", critical=False,
            observed="存在（未设置顶层 locale 字段）",
            detail="config.json 存在但未配置顶层 locale 字段。",
        )
    return result


_RE_OAUTH_403_123 = re.compile(
    r"authorize returned 403\b[^\n]{0,120}\berror=permission_error\b[^\n]{0,40}\blen=123\b", re.I
)
_RE_OAUTH_403_164 = re.compile(
    r"authorize returned 403\b[^\n]{0,120}\berror=permission_error\b[^\n]{0,40}\blen=164\b", re.I
)
_RE_ORG_403 = re.compile(r"\[account\]\s+organization read returned 403\b", re.I)
_RE_INVOLUNTARY_LOGOUT = re.compile(r"at the logout page\s*\(involuntary=1:\s*yes\b", re.I)
_RE_EXPLICIT_BAN = re.compile(r"\baccount_banned\b", re.I)
_RE_EXPLICIT_REGION = re.compile(
    r"\b(?:region_blocked|region_unavailable|app-unavailable-in-region|edge_region_unavailable)\b", re.I
)


def inspect_oauth_authorize_ban_log(main_log_path):
    """Read-only tail scan of main.log for hidden OAuth /authorize 403 ban signatures.

    Because POST /v1/oauth/{org}/authorize returns a 123-byte account_banned body without
    error.details.error_code, Claude Desktop never prints 'account_banned' in main.log and
    falls back to a re-login prompt. This scanner detects the exact signature safely.
    """
    counts = dict(
        auth_403_123=0, auth_403_164=0, org_403=0,
        involuntary_logout=0, explicit_ban=0, region_denied=0,
    )
    def _make_hist(status, observed, detail, severity="low", advice=""):
        item = check("claude_oauth_ban_signature", "Claude 历史日志窗口：OAuth 授权层 403 封禁特征",
                     status, observed, detail, severity=severity)
        item["evidence_scope"] = "historical"
        item["fix_advice"] = advice
        return item

    path = os.fspath(main_log_path)
    if os.path.islink(path) or not os.path.isfile(path):
        chk = _make_hist("INFO", "未发现 main.log；未获验证",
                         "历史日志不存在，无法据此确认或排除 OAuth 授权层 403 封禁特征。")
        return dict(exists=False, readable=False, limited=False, tainted=False, counts=counts, check=chk)
    try:
        size = os.path.getsize(path)
        limited = size > MAX_LOG_BYTES
        with open(path, "rb") as handle:
            if limited:
                handle.seek(-MAX_LOG_BYTES - 1, os.SEEK_END)
                prev = handle.read(1)
            else:
                prev = b"\n"
            raw = handle.read(MAX_LOG_BYTES)
            if prev != b"\n":
                raw = raw.partition(b"\n")[2]
    except OSError:
        chk = _make_hist("INFO", "main.log 不可读；未获验证",
                         "受权限或 IO 限制，OAuth 授权层 403 特征未获验证。")
        return dict(exists=True, readable=False, limited=True, tainted=False, counts=counts, check=chk)

    text = raw.decode("utf-8", errors="replace")
    counts["auth_403_123"] = len(_RE_OAUTH_403_123.findall(text))
    counts["auth_403_164"] = len(_RE_OAUTH_403_164.findall(text))
    counts["org_403"] = len(_RE_ORG_403.findall(text))
    counts["involuntary_logout"] = len(_RE_INVOLUNTARY_LOGOUT.findall(text))
    counts["explicit_ban"] = len(_RE_EXPLICIT_BAN.findall(text))
    counts["region_denied"] = len(_RE_EXPLICIT_REGION.findall(text))

    tainted = bool(
        counts["explicit_ban"] > 0
        or counts["auth_403_123"] > 0
        or counts["region_denied"] > 0
        or (counts["org_403"] > 0 and counts["involuntary_logout"] > 0)
    )
    parts = []
    if counts["auth_403_123"]:
        parts.append(f"authorize 403(len=123)={counts['auth_403_123']}")
    if counts["auth_403_164"]:
        parts.append(f"authorize 403(len=164)={counts['auth_403_164']}")
    if counts["explicit_ban"]:
        parts.append(f"account_banned={counts['explicit_ban']}")
    if counts["region_denied"]:
        parts.append(f"地区拒绝={counts['region_denied']}")
    if counts["org_403"]:
        parts.append(f"organizations 403={counts['org_403']}")
    if counts["involuntary_logout"]:
        parts.append(f"强制登出={counts['involuntary_logout']}")

    prefix = "历史日志（尾部截断）：" if limited else "历史日志："
    if counts["explicit_ban"] or counts["auth_403_123"]:
        chk = _make_hist(
            "FAIL", prefix + "；".join(parts),
            ("历史日志包含明确的封禁错误码。无法据此推断当前账号状态。" if counts["explicit_ban"]
             else "历史日志命中 OAuth 403 响应长度特征。仅凭长度无法判断具体拒绝原因或当前账号状态。"),
            severity="high",
            advice="核对历史事件的时间与来源，当前状态需另行确认。",
        )
    elif (counts["org_403"] and counts["involuntary_logout"]) or counts["region_denied"]:
        chk = _make_hist(
            "WARN", prefix + "；".join(parts),
            "受检历史窗口中存在授权或地区拒绝相关特征。计数和响应长度不说明本次请求结果。",
            severity="high",
            advice="请结合事件时间查看历史记录。",
        )
    elif counts["auth_403_164"]:
        chk = _make_hist(
            "INFO", prefix + "；".join(parts) + "（多见于未开通 Claude Code/Cowork 权限）",
            "authorize 403(len=164) 常见于免费账号或未开通桌面端附加功能权限时的后台授权检查，不单独判定为封禁或设备绑定污染。",
        )
    else:
        chk = _make_hist(
            "INFO", (prefix + "；".join(parts)) if parts else "历史日志未发现 OAuth 403 封禁特征",
            "受检尾部窗口未命中 authorize 403(len=123) 或明确封禁特征；历史零计数不单独证明当前账号状态。",
        )
    return dict(exists=True, readable=True, limited=limited, tainted=tainted, counts=counts, check=chk)


_BINDING_MAX_FILES = 64
_BINDING_MAX_FILE_BYTES = 8 * 1024 * 1024
_BINDING_MAX_TOTAL_BYTES = 16 * 1024 * 1024
_ECDSA_MARKERS = (
    b"claude-device-binding",
    b"device_binding_keys",
    "claude-device-binding".encode("utf-16-le"),
    "device_binding_keys".encode("utf-16-le"),
)
_CRASH_DEVICE_MARKERS = (
    b"crash-report-device",
    "crash-report-device".encode("utf-16-le"),
)


def _scan_leveldb_markers(directory, markers):
    """Bounded read-only boolean scan for fixed marker literals inside LevelDB .ldb/.log files."""
    if not os.path.isdir(directory) or os.path.islink(directory):
        return False, False, False
    found, limited, has_files = False, False, False
    total_bytes = 0
    try:
        entries = sorted(os.scandir(directory), key=lambda e: e.name)
    except OSError:
        return False, True, False
    targets = [e for e in entries if e.name.endswith((".ldb", ".log")) and e.is_file(follow_symlinks=False)]
    has_files = bool(targets)
    if len(targets) > _BINDING_MAX_FILES:
        limited = True
        targets = targets[-_BINDING_MAX_FILES:]
    for entry in targets:
        try:
            size = entry.stat(follow_symlinks=False).st_size
            if size > _BINDING_MAX_FILE_BYTES or total_bytes + size > _BINDING_MAX_TOTAL_BYTES:
                limited = True
                continue
            with open(entry.path, "rb") as handle:
                raw = handle.read(size + 1)
            if len(raw) > _BINDING_MAX_FILE_BYTES:
                limited = True
                continue
            total_bytes += len(raw)
        except OSError:
            limited = True
            continue
        if any(marker in raw for marker in markers):
            return True, limited, has_files
        try:
            rows = _ldb_parse_table(raw) if entry.name.endswith(".ldb") else _ldb_parse_wal(raw)
        except (ValueError, struct.error):
            limited = True
            continue
        for _, vtype, key, val in rows:
            if vtype != 1:
                continue
            if any(marker in key or marker in val for marker in markers):
                return True, limited, has_files
    return found, limited, has_files


def inspect_device_binding_artifacts(cdir):
    """Read-only boolean check of cross-account hard device binding anchors.

    Returns existence booleans only; never extracts keys, UUIDs, cookies, or raw payloads.
    """
    def _regular(rel):
        path = os.path.join(cdir, rel)
        return os.path.isfile(path) and not os.path.islink(path)

    idb_root = os.path.join(cdir, "IndexedDB")
    ecdsa_found, idb_limited, idb_has_files = False, False, False
    for origin in ("https_claude.ai_0.indexeddb.leveldb", "https_claude.com_0.indexeddb.leveldb"):
        f_hit, f_lim, f_any = _scan_leveldb_markers(os.path.join(idb_root, origin), _ECDSA_MARKERS)
        ecdsa_found = ecdsa_found or f_hit
        idb_limited = idb_limited or f_lim
        idb_has_files = idb_has_files or f_any
        if ecdsa_found:
            break

    ls_dir = os.path.join(cdir, "Local Storage", "leveldb")
    crash_found, ls_limited, _ = _scan_leveldb_markers(ls_dir, _CRASH_DEVICE_MARKERS)

    return dict(
        ant_did=_regular("ant-did"),
        ecdsa_binding=ecdsa_found,
        indexeddb_present=idb_has_files or (os.path.isdir(idb_root) and not os.path.islink(idb_root)),
        crash_report_device=crash_found,
        device_registry=_regular("ant-device-registry.json"),
        key_generation=_regular("ant-device-key-generation.json"),
        fcache=_regular("fcache"),
        limited=bool(idb_limited or ls_limited),
    )
