"""Read-only macOS window diagnostics. Never enumerate browser records or request location."""
import os
from pathlib import Path
import time


def directory_state(path):
    """Only attempt to open the directory. A successful handle says nothing about its files."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        os.close(fd)
        return "readable"
    except FileNotFoundError:
        return "missing"
    except PermissionError:
        return "denied"
    except OSError:
        return "unknown"


def combine(states):
    present = set(states) - {"missing"}
    if not present:
        return "missing"
    if len(present) == 1:
        return present.pop()
    return "partial" if "readable" in present else "unknown"


def access_summary(home, switches, *, check_directories=False):
    values = {"auto_timezone": "unknown", "location_services": "unknown"}
    try:
        for row in switches():
            if row["id"] in values and row.get("switch_state") in ("on", "off"):
                values[row["id"]] = row["switch_state"]
    except (OSError, RuntimeError, ValueError, KeyError, TypeError):
        pass
    if check_directories:
        lib = Path(home) / "Library"
        values.update(
            safari=directory_state(lib / "Safari"),
            safari_web=combine(directory_state(lib / name) for name in (
                "Containers/com.apple.Safari/Data/Library/WebKit/WebsiteData",
                "WebKit/com.apple.Safari/WebsiteData")),
            orion=directory_state(lib / "Application Support/Orion/Defaults/WebsiteData"),
            checked=time.strftime("%H:%M:%S"))
    return values
