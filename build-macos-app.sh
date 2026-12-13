#!/usr/bin/env bash
set -euo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$DIR"
DIST_DIR="${REGIONGUARD_DIST_DIR:-$DIR/dist}"
if [ "$(uname -s)" != "Darwin" ]; then
  echo "macOS .app/.dmg 构建必须在 macOS 上运行。" >&2
  exit 1
fi
command -v node >/dev/null || { echo "测试门禁需要 Node.js。" >&2; exit 1; }
PY_BUILD="${REGIONGUARD_PYTHON:-python3.12}"
"$PY_BUILD" -c 'import sys; assert sys.version_info >= (3, 12), "完整构建门禁使用 Python 3.12+"'
VENV_DIR="${REGIONGUARD_BUILD_VENV:-$DIR/.venv-filter}"
if [ ! -x "$VENV_DIR/bin/python" ]; then
  "$PY_BUILD" -m venv "$VENV_DIR"
fi
PY_BUILD="$VENV_DIR/bin/python"
PIP_CACHE_DIR="$VENV_DIR/pip-cache" "$PY_BUILD" -m pip install \
  --disable-pip-version-check --only-binary=:all: -r requirements-macos-build.txt
WORK_DIR="${REGIONGUARD_WORK_DIR:-$DIR/build}"
mkdir -p "$WORK_DIR"

# Compile against the local SDK instead of copying Darwin socket_info layouts
# into Python. The helper only reads selected, revalidated user-owned PIDs.
mkdir -p "$DIR/build/native_connections"
NATIVE_FLAGS=()
case "${REGIONGUARD_BUILD_ARCH:-$(uname -m)}" in
  universal2) NATIVE_FLAGS=(-arch x86_64 -arch arm64) ;;
  x86_64|arm64) NATIVE_FLAGS=(-arch "${REGIONGUARD_BUILD_ARCH:-$(uname -m)}") ;;
  *) echo "不支持的原生构建架构" >&2; exit 1 ;;
esac
/usr/bin/xcrun clang -dynamiclib -O2 -Wall -Wextra -Werror -mmacosx-version-min=11.0 \
  "${NATIVE_FLAGS[@]}" native_connections.c -lproc -o "$DIR/build/native_connections/_native_connections.dylib"
bash "$DIR/build-desktop-window.sh" "${NATIVE_FLAGS[@]}"

# No packaging begins until all unit and syntax gates succeed.
"$PY_BUILD" build-telemetry-filter.py
PYTHONPATH="${REGIONGUARD_TEST_LIBS:-}" "$PY_BUILD" tests/run_unit_tests.py
for test_file in tests/test_*.cjs; do
  REGIONGUARD_TEST_PYTHON="$PY_BUILD" node "$test_file"
done
"$PY_BUILD" -m py_compile desktop_access.py desktop_mac.py server.py mac_platform.py win_platform.py tray_app.py audit_common.py protection.py mac_guard.py proxy_runtime.py readonly_telemetry.py telemetry_watch.py artifact_watch.py artifact_policy.py service_diagnostics.py client_version.py traffic_evidence.py traffic_watch.py native_connections.py connection_routes.py scan_diagnostics.py reputation_diagnostics.py probe_timing.py claude_cleaner.py cleanup_policy.py scan_report.py build_info.py privacy_evidence.py probe_results.py
node --check static/app.js
node --check telemetry_filter/policy-bundle.js
if [ "${REGIONGUARD_SKIP_UI_SMOKE:-0}" != "1" ]; then
  "$PY_BUILD" tests/smoke_macos_ui.py
  "$PY_BUILD" tests/smoke_desktop_window.py
  "$PY_BUILD" tests/smoke_fast_protection.py
  "$PY_BUILD" tests/smoke_telemetry_watch.py
  "$PY_BUILD" tests/smoke_artifact_watch.py
  "$PY_BUILD" tests/smoke_native_connections.py | tee "$DIR/build/native-connections-smoke.json"
  "$PY_BUILD" tests/smoke_connection_protection.py
  # HTTPS decryption is retired and excluded from the application. Historical
  # policy/controller code remains covered by isolated unit fixtures only.
fi

PYINSTALLER_CONFIG_DIR="$VENV_DIR/pyinstaller-cache" "$PY_BUILD" -m PyInstaller --clean --noconfirm --distpath "$DIST_DIR" --workpath "$WORK_DIR" RegionGuard-macOS.spec
/usr/bin/codesign --force --deep --sign - "$DIST_DIR/RegionGuard.app"
/usr/bin/codesign --verify --deep --strict "$DIST_DIR/RegionGuard.app"

STAGE_DIR="$(mktemp -d "$WORK_DIR/regionguard-dmg.XXXXXX")"
# Remove only the staging directory this script just created, never user files/caches.
trap 'if [ -d "$STAGE_DIR" ]; then /bin/rm -rf "$STAGE_DIR"; fi' EXIT
/usr/bin/ditto "$DIST_DIR/RegionGuard.app" "$STAGE_DIR/RegionGuard.app"
/bin/ln -s /Applications "$STAGE_DIR/Applications"
/usr/bin/hdiutil create -volname RegionGuard -srcfolder "$STAGE_DIR" -ov -format UDZO "$DIST_DIR/RegionGuard-macOS.dmg"
"$PY_BUILD" build_info.py record macos "$DIST_DIR"
echo "构建完成: $DIST_DIR/RegionGuard.app 与 $DIST_DIR/RegionGuard-macOS.dmg"
