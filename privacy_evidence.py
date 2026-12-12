"""Read only stored, origin-scoped location decisions. Never request coordinates."""
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import stat
import sys

_MAX_PREFERENCES = 4 * 1024 * 1024
_ORIGINS = {"https://claude.ai", "https://claude.ai:443"}


def _unique(items):
    data = {}
    for k, v in items:
        if k in data:
            raise ValueError("duplicate preference")
        data[k] = v
    return data


def desktop_root():
    if sys.platform == "darwin":
        return Path.home() / "Library/Application Support/Claude"
    if sys.platform == "win32":
        roaming = os.environ.get("APPDATA")
        if roaming and os.path.isabs(roaming):
            return Path(roaming) / "Claude"
    return None


def _decisions(doc):
    for key in ("profile", "content_settings", "exceptions", "geolocation"):
        if not isinstance(doc, dict):
            raise ValueError("invalid settings")
        doc = doc.get(key, {})
    if not isinstance(doc, dict):
        raise ValueError("invalid decisions")
    decisions = set()
    partial = False
    for pattern, rule in doc.items():
        primary, comma, secondary = pattern.partition(",")
        if primary not in _ORIGINS or not comma or secondary not in _ORIGINS | {"*"}:
            continue
        value = rule.get("setting") if isinstance(rule, dict) else None
        if type(value) is not int or value not in (1, 2):
            partial = True
            continue
        decisions.add("record_allowed" if value == 1 else "record_denied")
    return decisions, partial


def desktop_permissions(root=None):
    """Return a bounded result without passing file contents or paths to callers."""
    root = desktop_root() if root is None else Path(root)
    result = {"source": "desktop_preferences", "observed_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
              "status": "unsupported", "records": []}
    if root is None:
        return result
    filename = root / "Preferences"
    try:
        if root.is_symlink() or filename.is_symlink():
            return dict(result, status="unavailable")
        info = filename.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_size > _MAX_PREFERENCES:
            return dict(result, status="unavailable")
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
        with os.fdopen(os.open(filename, flags), "rb") as stream:
            opened = os.fstat(stream.fileno())
            if not stat.S_ISREG(opened.st_mode) or not os.path.samestat(info, opened):
                return dict(result, status="unavailable")
            raw = stream.read(_MAX_PREFERENCES + 1)
            after = os.fstat(stream.fileno())
        if len(raw) != info.st_size or after.st_mtime_ns != info.st_mtime_ns or not os.path.samestat(after, filename.lstat()):
            return dict(result, status="changed")
        records, partial = _decisions(json.loads(raw, object_pairs_hook=_unique))
        result["records"] = sorted(records)
        result["status"] = "partial" if partial else ("observed" if records else "no_record")
    except FileNotFoundError:
        result["status"] = "missing"
    except (OSError, ValueError, TypeError, RecursionError):
        result["status"] = "unavailable"
    return result
