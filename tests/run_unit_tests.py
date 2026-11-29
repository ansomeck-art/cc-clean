"""Run all fixtures with RegionGuard state isolated before application imports."""
import os
from pathlib import Path
import sys
import tempfile
import unittest


def main():
    root = Path(__file__).resolve().parents[1]
    sys.path.insert(0, str(root))
    with tempfile.TemporaryDirectory(prefix='regionguard-test-units-') as temporary:
        os.environ['REGIONGUARD_DATA_DIR'] = temporary
        suite = unittest.defaultTestLoader.discover(str(root / 'tests'), pattern='test_*.py')
        result = unittest.TextTestRunner(verbosity=2).run(suite)
        return 0 if result.wasSuccessful() else 1


if __name__ == '__main__':
    raise SystemExit(main())
