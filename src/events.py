"""审计事件模型（ClawHunt #2685 / S2-AUDIT-008 样品）。

事件来自 S2-AUDIT 审计流；样品只用虚构测试数据，不含任何真实个人
信息、企业信息与客户名称。时间一律用 UTC（生产接线时按客户时区换算，
见 README 生产接线一节）。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime


@dataclass(frozen=True)
class AuditEvent:
    """一条审计流事件。

    event_id: 事件唯一标识（虚构测试数据用 test- 前缀）。
    user_id: 操作用户标识（虚构，如 user-a）。
    action: 动作，如 view_phone_plaintext / export / login /
        permission_change。
    occurred_at: 发生时间（UTC，带时区）。
    ip_digest: 登录 IP 摘要（可为空；只存摘要，不存真实 IP）。
    metadata: 其他上下文，如导出行数、查看对象等（虚构）。
    """

    event_id: str
    user_id: str
    action: str
    occurred_at: datetime
    ip_digest: str | None = None
    metadata: dict = field(default_factory=dict)


@dataclass
class AlertRecord:
    """一条告警记录（命中规则时生成，通知审计员）。

    同一规则同一用户在抑制窗口内重复命中时，不新建记录，只更新
    hit_count 与 last_hit_at（见 rule_engine.RuleEngine）。
    """

    rule_id: str
    user_id: str
    first_hit_at: datetime
    last_hit_at: datetime
    hit_count: int
    severity: str
    evidence: dict
    notified: bool = False
