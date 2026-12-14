"""Per-scan task outcomes. Only fixed task names and bounded status codes go to the UI."""
from contextvars import ContextVar
import re

_transports = ContextVar("regionguard_transports", default=None)


def note_transport(returncode):
    active = _transports.get()
    if active is not None:
        active.append("timeout" if returncode in (28, 124) else "failed" if returncode else "completed")


def outcome(result, attempts=()):
    if isinstance(result, tuple) and len(result) >= 4 and type(result[0]) is bool:
        result = {"ok": result[0], "error": result[3]}
    success = bool(result)
    if isinstance(result, dict):
        error = str(result.get("error", ""))[:256].lower()
        if (result.get("probe_error_kind") == "network_timeout"
                or re.search(r"timeout|timed out|超时|curl: *\(28\)", error)):
            return "timeout"
        if "resolved" in result:
            values = list(result["resolved"].values())
            good = sum(bool(v) and v != "ERR" for v in values)
            return ("completed" if good == len(values) else "partial") if good else "failed"
        if (result.get("trace_state") == "missing" and result.get("reachable") is True
                and result.get("trace_available") is False and result.get("ok") is False):
            return "partial"
        if "ok" in result:
            success = result["ok"] is True
        elif error or result.get("status") in ("ERR", "ERROR"):
            success = False
        elif "checked" in result:
            success = bool(result["checked"])
    if attempts and all(x != "completed" for x in attempts):
        return "timeout" if "timeout" in attempts else "failed"
    if not success:
        return "timeout" if "timeout" in attempts else "failed"
    if attempts and any(x != "completed" for x in attempts):
        return "partial"
    return "completed"


class Ledger:
    """One ledger per scan. Worker threads only mutate their own entry."""
    def __init__(self, pool):
        self.pool = pool
        self.rows = []

    def submit(self, name, fn, *args):
        row = {"name": name, "state": "skipped"}
        self.rows.append(row)
        if fn is None:
            return None

        def run():
            attempts = []
            token = _transports.set(attempts)
            try:
                value = fn(*args)
                row["state"] = outcome(value, attempts)
                return value
            except TimeoutError:
                row["state"] = "timeout"
                raise
            except Exception:
                row["state"] = "failed"
                raise
            finally:
                _transports.reset(token)
                if len(attempts) > 1:
                    row["attempts"] = attempts
        return self.pool.submit(run)
