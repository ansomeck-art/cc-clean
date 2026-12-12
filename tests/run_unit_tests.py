"""Run all fixtures with RegionGuard state isolated before application imports."""
import os
import ipaddress
from pathlib import Path
import sys
import tempfile
import unittest


def offline_only(event, arguments):
    """Keep real HTTP fixtures on loopback. Reject unmocked network clients."""
    if event == "subprocess.Popen":
        command = os.path.basename(os.fsdecode(arguments[0] or "")).lower()
        if command in ("curl", "curl.exe", "dig", "nslookup", "whois", "wget"):
            raise PermissionError("network command disabled in unit tests")
    elif event in ("socket.connect", "socket.sendto", "socket.getaddrinfo",
                   "socket.gethostbyname", "socket.gethostbyaddr"):
        if event in ("socket.connect", "socket.sendto"):
            address = arguments[1]
            if not isinstance(address, tuple):
                return  # Unix-domain sockets
            host = address[0]
        else:
            host = arguments[0]
        if host in (None, "", "localhost", b"localhost"):
            return
        try:
            if ipaddress.ip_address(host).is_loopback:
                return
        except ValueError:
            pass
        raise PermissionError("non-loopback networking disabled in unit tests")


def main():
    root = Path(__file__).resolve().parents[1]
    sys.path.insert(0, str(root))
    with tempfile.TemporaryDirectory(prefix='regionguard-test-units-') as temporary:
        os.environ.update(REGIONGUARD_DATA_DIR=temporary, HOME=temporary, APPDATA=temporary,
                          LOCALAPPDATA=temporary, USERPROFILE=temporary)
        sys.addaudithook(offline_only)
        suite = unittest.defaultTestLoader.discover(str(root / 'tests'), pattern='test_*.py')
        result = unittest.TextTestRunner(verbosity=2).run(suite)
        return 0 if result.wasSuccessful() else 1


if __name__ == '__main__':
    raise SystemExit(main())
