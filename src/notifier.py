"""审计员通知器（ClawHunt #2685 / S2-AUDIT-008 样品）。

样品用内存通知器：notify() 只记录已发送通知，供测试断言“1 小时内
不重复通知”。生产时替换为真实通知通道（站内信 / 企业微信 / 短信），
替换点见 stubs.py，引擎与 api.py 不用改。
"""

from __future__ import annotations

from .events import AlertRecord


class AuditorNotifier:
    """内存审计员通知器：记录每一次通知，供测试断言通知次数。"""

    def __init__(self) -> None:
        self.sent: list[AlertRecord] = []

    def notify(self, alert: AlertRecord) -> bool:
        """通知审计员一条告警；返回 True 表示已发送。"""
        self.sent.append(alert)
        alert.notified = True
        return True

    def notify_all(self, alerts: list[AlertRecord]) -> int:
        """批量通知；返回实际发送条数。"""
        sent = 0
        for alert in alerts:
            if self.notify(alert):
                sent += 1
        return sent
