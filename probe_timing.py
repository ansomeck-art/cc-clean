"""Parse only curl's final numeric timing trailer; never perform I/O.

The first five duration values are cumulative seconds, not individual RTTs.
Malformed trailers leave the complete original stdout unchanged. The body is
deliberately not redacted here; the caller owns its existing trace parsing.
"""
import math
import re


TIMING_MARKER = "\nREGIONGUARD_TIMINGS:"
MAX_TIMING_SECONDS = 86400
MAX_REDIRECTS = 50
_MAX_TRAILER_CHARS = 512
_ORDER_TOLERANCE_MS = 1.0
_DECIMAL = re.compile(r"[0-9]+(?:\.[0-9]+)?\Z")


def parse_curl_timing(stdout, wall_ms):
    """Return ``(original_body, fixed_numeric_timing)`` or ``(stdout, None)``.

    Trailer fields are HTTP code, name lookup, connection ready, TLS ready,
    first byte, total (seconds), and redirect count. Unreached phases may be
    zero, including TLS for plain HTTP. Nonzero phases must be ordered within
    1ms timer precision, and no phase may exceed total by more than that.

    The surrounding Python wall clock and curl's timer have no dependable hard
    difference bound across platforms. Each must be valid, but total > wall
    does not invalidate a sample; its local overhead is conservatively zero.
    """
    if type(stdout) is not str or type(wall_ms) not in (int, float):
        return stdout, None
    try:
        wall = float(wall_ms)
    except (OverflowError, ValueError):
        return stdout, None
    if not math.isfinite(wall) or not 0 <= wall <= MAX_TIMING_SECONDS * 1000:
        return stdout, None
    body, marker, trailer = stdout.rpartition(TIMING_MARKER)
    if not marker or not trailer or len(trailer) > _MAX_TRAILER_CHARS:
        return stdout, None
    # curl's format may add a final newline; do not strip whitespace inside a
    # field or accept additional lines as if they were numeric metadata.
    if trailer.endswith("\r\n"):
        trailer = trailer[:-2]
    elif trailer.endswith("\n"):
        trailer = trailer[:-1]
    fields = trailer.split("|")
    if len(fields) != 7 or re.fullmatch(r"[0-9]{3}", fields[0]) is None:
        return stdout, None
    code = int(fields[0])
    if code != 0 and not 100 <= code <= 599:
        return stdout, None
    if re.fullmatch(r"[0-9]{1,3}", fields[6]) is None:
        return stdout, None
    redirects = int(fields[6])
    if redirects > MAX_REDIRECTS:
        return stdout, None
    milliseconds = []
    for value in fields[1:6]:
        if _DECIMAL.fullmatch(value) is None:
            return stdout, None
        seconds = float(value)
        if not math.isfinite(seconds) or not 0 <= seconds <= MAX_TIMING_SECONDS:
            return stdout, None
        milliseconds.append(seconds * 1000)
    total = milliseconds[-1]
    previous = 0.0
    for phase in milliseconds[:-1]:
        if phase > total + _ORDER_TOLERANCE_MS:
            return stdout, None
        if phase:
            if phase + _ORDER_TOLERANCE_MS < previous:
                return stdout, None
            previous = max(previous, phase)
    return body, {
        "http_code": code,
        "dns_ms": milliseconds[0],
        "connect_ready_ms": milliseconds[1],
        "tls_ready_ms": milliseconds[2],
        "ttfb_ms": milliseconds[3],
        "total_ms": total,
        "redirects": redirects,
        "local_overhead_ms": max(0.0, wall - total),
    }
