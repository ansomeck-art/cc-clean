"""Exercise the native window and its WebKit navigation against an isolated loopback app."""
import os
from pathlib import Path
import sys
import tempfile
import time
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import AppKit
from PyObjCTools import AppHelper
import desktop_access
import desktop_mac
import server
import tray_app


def main():
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        initial = dict(server.PREFS_DEFAULTS, auto_start_monitor=False, notify_enabled=False)
        readings = [dict(id='auto_timezone', switch_state='on'), dict(id='location_services', switch_state='off')]
        sample = dict(supported=True, platform='macos', summary='未核实', unverified_count=1,
                      retained_count=0, selected_count=0, confirm_token=None, categories=[], groups=[],
                      process_state='stopped', running_process_names=[], browser_denied_apps=['Safari'])
        errors = []
        original = AppHelper.runEventLoop
        with patch.object(server, 'LOCK_FILE_PATH', str(root / 'instance.lock')), \
             patch.object(server, 'RUNTIME_INFO_PATH', str(root / 'runtime.json')), \
             patch.object(server, 'PREFS_PATH', str(root / 'prefs.json')), \
             patch.object(server, '_PREFS', initial), \
             patch.object(server, 'MONITOR', server.MonitorController()), \
             patch.object(server.mac_platform, '_mac_privacy_checks', return_value=readings), \
             patch.object(server.claude_cleaner, 'preview_cleanup', return_value=sample) as preview, \
             patch.object(server.claude_cleaner, 'execute_cleanup') as execute, \
             patch.object(desktop_access, 'directory_state', return_value='denied') as access:
            runtime = tray_app.TrayRuntime(preferred_port=0)
            assert runtime.start()

            def loop(**kwargs):
                app = AppKit.NSApplication.sharedApplication()
                delegate = app.delegate()

                def steps():
                    yield lambda: delegate.desktop is not None
                    ui = delegate.desktop
                    win = ui.window()
                    yield lambda: ui.values()['auto_timezone'].stringValue() == '已开启'
                    assert win.isVisible() and ui.web() is None
                    assert ui.values()['location_services'].stringValue() == '已关闭'
                    assert ui.values()['safari'].stringValue() == '尚未检查'
                    assert not access.called
                    ui.check().performClick_(None)
                    yield lambda: ui.values()['safari'].stringValue() == '读取被拒'
                    assert access.call_count == 4 and ui.check().isEnabled()
                    if os.getenv('RG_TEST_IMAGE'):
                        view = win.contentView()
                        bounds = view.bounds()
                        rep = view.bitmapImageRepForCachingDisplayInRect_(bounds)
                        view.cacheDisplayInRect_toBitmapImageRep_(bounds, rep)
                        png = rep.representationUsingType_properties_(AppKit.NSBitmapImageFileTypePNG, {})
                        png.writeToFile_atomically_(os.environ['RG_TEST_IMAGE'], True)
                    delegate.openCleanup_(None)
                    yield lambda: ui.loaded()
                    web = ui.web()

                    def check_js(expr, label):
                        web.evaluateJavaScript_completionHandler_(
                            f"document.title=({expr}) ? '{label}' : 'unexpected'", None)
                        return lambda: web.title() == label

                    assert ui.tabs().selectedSegment() == 2
                    yield check_js("""typeof window.rgSection === 'function' &&
                       document.body.classList.contains('desktop-cleanup') &&
                       document.getElementById('networkModeModal').classList.contains('hidden') &&
                       !document.getElementById('cleanupCard').classList.contains('hidden') &&
                       document.getElementById('cleanupTriggerBtn').disabled &&
                       document.documentElement.scrollWidth <= window.innerWidth""", 'cleanup-ok')
                    assert not preview.called
                    web.evaluateJavaScript_completionHandler_("document.getElementById('cleanupRefreshBtn').click()", None)
                    yield lambda: preview.called
                    yield check_js("""document.getElementById('cleanupWarnings').textContent.includes('权限中心') &&
                       document.getElementById('cleanupTriggerBtn').disabled &&
                       document.documentElement.scrollWidth <= window.innerWidth""", 'warning-ok')
                    assert not execute.called
                    delegate.openDashboard_(None)
                    yield check_js("""!document.body.classList.contains('desktop-cleanup') &&
                        !document.getElementById('networkModeModal').classList.contains('hidden')""", 'scan-ok')
                    assert ui.tabs().selectedSegment() == 1
                    delegate.openCleanup_(None)
                    yield check_js("document.body.classList.contains('desktop-cleanup')", 'back-ok')
                    delegate.openPermissions_(None)
                    assert ui.page() == 'home' and web.isHidden()
                    win.performClose_(None)
                    assert not win.isVisible() and runtime.http_thread.is_alive()
                    desktop_mac.request_reopen(runtime.url)
                    yield win.isVisible
                    assert delegate.desktop == ui and ui.page() == 'home'

                test = steps()
                deadline = time.monotonic() + 20
                def advance(condition=lambda: True):
                    try:
                        if time.monotonic() > deadline:
                            raise AssertionError(f"Timeout at smoke step {test.gi_frame.f_lineno}")
                        AppHelper.callLater(.15, advance, next(test) if condition() else condition)
                        return
                    except StopIteration:
                        pass
                    except BaseException as exc:
                        errors.append(exc)
                    delegate.quit_(None)
                AppHelper.callLater(.35, advance)
                return original(**kwargs)

            try:
                with patch.object(AppHelper, 'runEventLoop', side_effect=loop):
                    tray_app._run_macos_menubar(runtime)
            finally:
                runtime.close()
            if errors:
                raise errors[0]
            assert not runtime.http_thread.is_alive()
            print('Desktop: AppKit switches and directory checks, WebKit navigation, close, single-instance reopen passed')


if __name__ == '__main__':
    main()
