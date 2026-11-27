"""依赖接口桩（ClawHunt #2685 样品）。

本单依赖 S2-AUDIT 审计流（事件来源）与审计员通知通道，样品先用内存
桩跑通，真实对接点如下，生产实现时替换本文件同名类即可，引擎与
api.py 不用改：

- S2-AUDIT 审计流：AuditStreamStub.events() 逐条产出 AuditEvent；
  生产时替换为从审计日志表 / 消息队列消费（按 occurred_at 排序后
  逐条 engine.ingest()；消费位点须持久化，重启后不丢不重）。
- 审计员通知：AuditorNotifier.notify() 的生产实现走站内信（首选，
  审计员在工作台内收告警）或企业微信机器人；通知失败须重试并记
  入死信，禁止静默丢告警。样品 notifier.py 的内存实现只记 sent 列表。
- 告警记录持久化：AlertRecord 的生产形态是审计告警表的一行
  （id UUID、org_id、site_id、rule_id、user_id、first_hit_at、
  last_hit_at、hit_count、severity、evidence JSON、notified、
  created_at 等业务表统一字段）；样品只放内存 list，API 层返回
  的字段与生产表字段一一对应。
- 规则配置来源：生产时 YAML 文件放配置中心或仓库 rules/ 目录，
  由审计员（角色 auditor）提交变更；engine.reload() 热加载，
  变更须记一条配置审计日志。
"""

from __future__ import annotations

from collections.abc import Iterator

from .events import AuditEvent
from .notifier import AuditorNotifier


class AuditStreamStub:
    """S2-AUDIT 审计流内存桩：按给定顺序逐条产出事件。"""

    def __init__(self, events: list[AuditEvent] | None = None):
        self._events = list(events or [])

    def add(self, event: AuditEvent) -> None:
        self._events.append(event)

    def events(self) -> Iterator[AuditEvent]:
        yield from self._events


class AuditorNotifierStub(AuditorNotifier):
    """审计员通知内存桩（与 notifier.AuditorNotifier 同行为，供接线示例用）。"""
