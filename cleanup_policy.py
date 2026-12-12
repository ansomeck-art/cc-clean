"""Local cleanup consent and result accounting. No filesystem or process operations."""
from __future__ import annotations

from dataclasses import dataclass, field
import secrets
import threading
import time
from typing import Optional

# Category selection never grants permission to quit applications, or vice versa.
CATEGORIES = {
    "preferences": ("应用偏好", "重置所列偏好及对应设置，可能无法恢复。"),
    "startup": ("Claude 登录启动项", "卸载并移除所列 Claude 登录启动项，启动行为会改变。"),
    "browser": ("浏览器站点资料", "可能丢失相关网站的数据、登录状态及历史记录。"),
    "keychain": ("钥匙串项目", "可能无法再解密原有本地资料，操作不可撤销。"),
    "config": ("个人配置", "移除所列配置，需重新设置。"),
    "backups": ("配置备份", "移除所列备份，将无法再用这些副本恢复。"),
    "history": ("历史会话", "移除所列会话记录，可能无法恢复。项目记忆始终保留。"),
    "logs": ("诊断日志", "移除所列应用诊断记录，可能影响问题复查。"),
    "desktop": ("桌面应用数据", "仅处理已识别的应用数据，可能导致退出登录或本地资料丢失。"),
}
OPTION_KEYS = {"include_cli", "include_keychain", "include_browsers", "authorized", "allow_quit"}


class PreviewConflict(ValueError):
    """A new preview or a status enquiry is required."""


def options(include_cli, include_keychain, include_browsers, authorized, allow_quit):
    if not all(type(v) is bool for v in (include_cli, include_keychain, include_browsers, allow_quit)):
        raise ValueError("explicit boolean options required")
    if (not isinstance(authorized, list) or
            any(not isinstance(v, str) or v not in CATEGORIES for v in authorized)
            or len(set(authorized)) != len(authorized)):
        raise ValueError("invalid authorization categories")
    if ("browser" in authorized and not include_browsers) or ("keychain" in authorized and not include_keychain):
        raise ValueError("authorization outside preview")
    return include_cli, include_keychain, include_browsers, tuple(sorted(authorized)), allow_quit


def outcome(counts):
    done = counts["verified_done"]
    if counts["failed"]:
        return ("PARTIAL_FAILED", "部分失败") if done else ("FAILED", "执行失败")
    if counts["unverified"] or counts["unreadable_scopes"]:
        return ("PARTIAL_UNVERIFIED", "部分完成，仍有未核实项") if done else ("UNVERIFIED", "未核实")
    if counts["skipped"]:
        return ("PARTIAL_SKIPPED", "部分完成，含跳过项") if done else ("SKIPPED", "未执行，全部跳过")
    if done:
        return ("DONE_RETAINED", "已按所选范围完成，含保留项") if counts["retained"] else ("DONE", "已按所选范围完成")
    return ("RETAINED_ONLY", "仅有保留项，未执行") if counts["retained"] else ("EMPTY", "本次所选范围未发现可处理项")


@dataclass
class Ticket:
    scope: tuple
    digest: bytes
    expires: float
    phase: str = "READY"
    cancel: threading.Event = field(default_factory=threading.Event)
    result: Optional[dict] = None

    def response(self):
        if self.result is not None:
            return self.result
        return {"status": self.phase, "ok": False, "clean": False,
                "summary": {"READY": "尚未执行", "RUNNING": "正在执行", "CANCELLED": "已取消"}[self.phase]}


class Confirmations:
    """Bounded, process-local. An expired or lost ticket can never restart a write."""
    TTL = 300
    LIMIT = 64

    def __init__(self):
        self.lock = threading.Lock()
        self.entries = {}
        self.active = None

    def _expire(self):
        now = time.monotonic()
        for key, ticket in list(self.entries.items()):
            if ticket is not self.active and ticket.expires <= now:
                del self.entries[key]

    def issue(self, scope, digest):
        with self.lock:
            self._expire()
            if len(self.entries) >= self.LIMIT:
                # Retain previous results for users who missed the response.
                oldest = next((k for phase in ("CANCELLED", "READY")
                               for k, v in self.entries.items() if v.phase == phase), None)
                if oldest is None:
                    raise PreviewConflict("请稍后重新预览")
                del self.entries[oldest]
            key = secrets.token_urlsafe(32)
            self.entries[key] = Ticket(scope, digest, time.monotonic() + self.TTL)
            return key

    def _get(self, key):
        self._expire()
        if not isinstance(key, str) or not key:
            raise ValueError("invalid confirmation")
        if key not in self.entries:
            raise PreviewConflict("确认已失效或结果不可用，请先重新预览核对")
        return self.entries[key]

    def status(self, key, cancel=False):
        with self.lock:
            ticket = self._get(key)
            if cancel and ticket.phase in ("READY", "RUNNING"):
                ticket.cancel.set()
                if ticket.phase == "READY":
                    ticket.phase = "CANCELLED"
            return ticket.response()

    def run(self, key, scope, operation):
        with self.lock:
            ticket = self._get(key)
            if ticket.scope != scope or ticket.phase == "CANCELLED":
                if ticket.phase == "READY":
                    ticket.phase = "CANCELLED"
                raise PreviewConflict("选项已变化或确认已取消，请重新预览")
            if ticket.phase != "READY":
                return ticket.response()
            if self.active is not None:
                raise PreviewConflict("另一项清理正在执行，请稍后重新核对清单")
            ticket.phase = "RUNNING"
            self.active = ticket
        result = {"status": "UNVERIFIED", "ok": False, "clean": False,
                  "summary": "执行结果未核实，请重新预览核对，勿重复提交"}
        try:
            result = operation(ticket)
        finally:
            with self.lock:
                ticket.phase = "FINISHED"
                ticket.result = result
                ticket.expires = time.monotonic() + self.TTL
                self.active = None
        return result


confirmations = Confirmations()
