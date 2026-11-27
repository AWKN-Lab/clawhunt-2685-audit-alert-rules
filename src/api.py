"""告警 ingest 接口适配层（ClawHunt #2685 / S2-AUDIT-008 样品）。

约定接口的纯函数等价实现：POST /api/admin/audit/alerts/ingest，
请求体为一条审计事件 JSON。handle_event() 返回 (http_status, body)，
生产时挂到 FastAPI 路由即可（见 README 生产接线一节）。

返回约定：
- 200：事件已接纳；body.alerts 为本次新产生的告警（被抑制时为空列表）。
- 422：请求体缺必填字段；body.missing 列出缺失项。
- 400：occurred_at 不是合法 ISO 8601 时间。
未知动作不报错：返回 200 且 alerts 为空（审计流里还会有与告警无关
的动作，引擎只对规则关心的动作求值）。
"""

from __future__ import annotations

from datetime import datetime

from .events import AuditEvent
from .notifier import AuditorNotifier
from .rule_engine import RuleEngine

REQUIRED_FIELDS = ("event_id", "user_id", "action", "occurred_at")


def handle_event(engine: RuleEngine, notifier: AuditorNotifier, payload: dict) -> tuple[int, dict]:
    """处理一条 ingest 请求，返回 (http_status, body)。"""
    missing = [f for f in REQUIRED_FIELDS if not payload.get(f)]
    if missing:
        return 422, {"error": "missing_fields", "missing": missing}
    try:
        occurred_at = datetime.fromisoformat(str(payload["occurred_at"]))
    except ValueError:
        return 400, {"error": "invalid_occurred_at", "value": payload.get("occurred_at")}
    event = AuditEvent(
        event_id=str(payload["event_id"]),
        user_id=str(payload["user_id"]),
        action=str(payload["action"]),
        occurred_at=occurred_at,
        ip_digest=payload.get("ip_digest"),
        metadata=dict(payload.get("metadata") or {}),
    )
    new_alerts = engine.ingest(event)
    notifier.notify_all(new_alerts)
    return 200, {
        "event_id": event.event_id,
        "alerts": [
            {
                "rule_id": a.rule_id,
                "user_id": a.user_id,
                "severity": a.severity,
                "first_hit_at": a.first_hit_at.isoformat(),
                "evidence": a.evidence,
            }
            for a in new_alerts
        ],
        "notified": len(new_alerts),
    }
