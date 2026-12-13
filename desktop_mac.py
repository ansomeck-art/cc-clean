"""Native desktop window binding. Imported only in the macOS menu bar process."""
import ctypes
from pathlib import Path
import sys

import AppKit
import Foundation
import objc

import build_info

REOPEN = 'com.regionguard.menubar.ShowWindow'


def request_reopen(url):
    Foundation.NSDistributedNotificationCenter.defaultCenter().postNotificationName_object_userInfo_deliverImmediately_(
        REOPEN, url, None, True)


def main_menu():
    # An accessory app normally has no menu. Supply the standard shortcuts for its key window.
    bar = AppKit.NSMenu.alloc().init()
    for name, actions in (
        ('Region Guard', [('隐藏 Region Guard', 'hide:', 'h'), ('退出 Region Guard', 'terminate:', 'q')]),
        ('编辑', [('撤销', 'undo:', 'z'), ('剪切', 'cut:', 'x'), ('拷贝', 'copy:', 'c'),
                ('粘贴', 'paste:', 'v'), ('全选', 'selectAll:', 'a')]),
        ('窗口', [('最小化', 'performMiniaturize:', 'm'), ('关闭窗口', 'performClose:', 'w')]),
    ):
        entry = bar.addItemWithTitle_action_keyEquivalent_(name, None, '')
        menu = AppKit.NSMenu.alloc().initWithTitle_(name)
        for title, action, key in actions:
            menu.addItemWithTitle_action_keyEquivalent_(title, action, key)
        entry.setSubmenu_(menu)
    return bar


def native_window(url, owner):
    assert Foundation.NSThread.isMainThread()
    if getattr(sys, 'frozen', False):
        root = Path(sys._MEIPASS)
    else:
        root = Path(__file__).resolve().parent / 'build' / 'native_connections'
    ctypes.CDLL(str(root / '_desktop_window.dylib'))
    controller = objc.lookUpClass('RGDesktopWindow').alloc().init()
    controller.configureWithURL_owner_version_(url, owner, f'v{build_info.VERSION}  ·  Build {build_info.BUILD}')
    return controller
