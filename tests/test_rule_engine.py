"""异常告警规则引擎测试（ClawHunt #2685 / S2-AUDIT-008）。

AC 对照（2685-ac.txt）：
1. 构造 21 次查看手机号明文事件后产生 1 条告警（测试通过）
   -> test_21_phone_views_produce_exactly_one_alert 等 6 个测试。
2. 同一规则 1 小时内重复命中不重复通知（测试通过）
   -> test_repeat_hits_within_one_hour_do_not_renotify 等 4 个测试。
3. 规则可通过 YAML 增减，无需改代码
   -> test_rule_added_via_yaml_fires_without_code_change 等 6 个测试。
其余测试覆盖 4 条示例规则（非工作时间导出、多 IP 登录、权限变更后
导出）与告警记录、ingest 接口。
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from src.api import handle_event
from src.events import AuditEvent
from src.notifier import AuditorNotifier
from src.rule_engine import RuleEngine

ROOT = Path(__file__).resolve().parent.parent
RULES = ROOT / "rules" / "example_rules.yaml"
T0 = datetime(2026, 11, 27, 10, 0, 0, tzinfo=timezone.utc)


def ev(n: int, user: str = "user-a", action: str = "view_phone_plaintext",
       at: datetime = T0, ip: str | None = None) -> AuditEvent:
    return AuditEvent(event_id=f"test-{n}-{at.strftime('%H%M%S')}", user_id=user,
                      action=action, occurred_at=at, ip_digest=ip)


class Harness:
    """引擎 + 通知器，接线方式与 api.handle_event 一致。"""

    def __init__(self, yaml_path: Path = RULES):
        self.engine = RuleEngine(yaml_path=yaml_path)
        self.notifier = AuditorNotifier()

    def feed(self, event: AuditEvent):
        new = self.engine.ingest(event)
        self.notifier.notify_all(new)
        return new

    def burst(self, n: int, user: str = "user-a", start: datetime = T0,
              step_s: int = 20, action: str = "view_phone_plaintext"):
        out = []
        for i in range(n):
            out += self.feed(ev(i, user=user, action=action,
                                at=start + timedelta(seconds=i * step_s)))
        return out


# ---- AC1：21 次查看手机号明文 -> 恰好 1 条告警 ----

def test_21_phone_views_produce_exactly_one_alert():
    h = Harness()
    new = h.burst(21)
    assert len(new) == 1
    assert len(h.engine.alerts) == 1
    assert len(h.notifier.sent) == 1
    assert new[0].rule_id == "AUDIT-PHONE-VIEW-BURST"
    assert new[0].user_id == "user-a"


def test_20_phone_views_produce_no_alert():
    h = Harness()
    assert h.burst(20) == []
    assert h.engine.alerts == []
    assert h.notifier.sent == []


def test_21st_view_is_the_trigger():
    h = Harness()
    assert h.burst(20) == []
    assert len(h.burst(1, start=T0 + timedelta(seconds=400))) == 1


def test_views_outside_10min_window_do_not_count():
    h = Harness()
    h.burst(10, start=T0)
    h.burst(11, start=T0 + timedelta(seconds=660))
    assert h.engine.alerts == []
    h.burst(10, start=T0 + timedelta(seconds=880))
    assert len(h.engine.alerts) == 1


def test_views_from_other_users_do_not_mix():
    h = Harness()
    h.burst(11, user="user-a")
    h.burst(10, user="user-b")
    assert h.engine.alerts == []


def test_other_actions_do_not_trigger_phone_rule():
    h = Harness()
    assert h.burst(21, action="export") == []
    assert h.engine.alerts == []


# ---- AC2：同一规则 1 小时内重复命中不重复通知 ----

def test_repeat_hits_within_one_hour_do_not_renotify():
    h = Harness()
    assert len(h.burst(21)) == 1
    assert len(h.burst(21, start=T0 + timedelta(seconds=600))) == 0
    assert len(h.engine.alerts) == 1
    assert len(h.notifier.sent) == 1
    assert h.engine.alerts[0].hit_count == 22


def test_alert_again_after_suppression_expires():
    h = Harness()
    h.burst(21)
    first_hit = h.engine.alerts[0].first_hit_at
    new = h.burst(21, start=first_hit + timedelta(seconds=3601))
    assert len(new) == 1
    assert len(h.engine.alerts) == 2
    assert len(h.notifier.sent) == 2


def test_suppression_is_per_rule_and_user():
    h = Harness()
    h.burst(21, user="user-a")
    h.burst(21, user="user-b")
    h.feed(ev(99, user="user-a", action="export",
              at=datetime(2026, 11, 28, 2, 0, 0, tzinfo=timezone.utc)))
    assert len(h.engine.alerts) == 3
    assert len(h.notifier.sent) == 3
    assert {a.rule_id for a in h.engine.alerts} == {
        "AUDIT-PHONE-VIEW-BURST", "AUDIT-OFFHOURS-EXPORT"}


def test_suppression_boundary_exactly_one_hour():
    h = Harness()
    night = datetime(2026, 11, 27, 2, 0, 0, tzinfo=timezone.utc)
    assert len(h.feed(ev(1, action="export", at=night))) == 1
    assert h.feed(ev(2, action="export", at=night + timedelta(seconds=3599))) == []
    assert len(h.feed(ev(3, action="export", at=night + timedelta(seconds=3600)))) == 1
    assert len(h.engine.alerts) == 2


# ---- AC3：规则可通过 YAML 增减，无需改代码 ----

def test_rule_added_via_yaml_fires_without_code_change(tmp_path):
    extra = """
  - id: AUDIT-DOWNLOAD-BURST
    name: test rule added via yaml
    kind: count_in_window
    action: download
    window_seconds: 600
    threshold: 3
    severity: low
"""
    path = tmp_path / "rules.yaml"
    path.write_text(RULES.read_text(encoding="utf-8") + extra, encoding="utf-8")
    h = Harness(path)
    new = h.burst(3, action="download")
    assert len(new) == 1
    assert new[0].rule_id == "AUDIT-DOWNLOAD-BURST"


def test_rule_removed_via_yaml_stops_firing(tmp_path):
    path = tmp_path / "rules.yaml"
    path.write_text(
        "rules:\n"
        "  - id: AUDIT-OFFHOURS-EXPORT\n"
        "    name: off-hours export\n"
        "    kind: off_hours_count\n"
        "    action: export\n"
        "    window_seconds: 3600\n"
        "    threshold: 1\n",
        encoding="utf-8")
    h = Harness(path)
    assert h.burst(21) == []
    assert h.engine.alerts == []


def test_threshold_changed_via_yaml_takes_effect(tmp_path):
    path = tmp_path / "rules.yaml"
    path.write_text(RULES.read_text(encoding="utf-8").replace(
        "threshold: 21", "threshold: 5", 1), encoding="utf-8")
    h = Harness(path)
    assert len(h.burst(5)) == 1


def test_invalid_yaml_rejected(tmp_path):
    path = tmp_path / "rules.yaml"
    path.write_text("::: bad yaml :::", encoding="utf-8")
    with pytest.raises(ValueError):
        RuleEngine(yaml_path=path)


def test_unknown_rule_kind_rejected(tmp_path):
    path = tmp_path / "rules.yaml"
    path.write_text(
        "rules:\n"
        "  - id: AUDIT-BOGUS\n"
        "    kind: bogus_kind\n"
        "    window_seconds: 60\n",
        encoding="utf-8")
    with pytest.raises(ValueError, match="unknown rule kind"):
        RuleEngine(yaml_path=path)


def test_engine_reload_picks_up_new_yaml(tmp_path):
    path = tmp_path / "rules.yaml"
    path.write_text(RULES.read_text(encoding="utf-8"), encoding="utf-8")
    h = Harness(path)
    assert h.burst(5) == []
    path.write_text(RULES.read_text(encoding="utf-8").replace(
        "threshold: 21", "threshold: 5", 1), encoding="utf-8")
    h.engine.reload()
    assert len(h.burst(5)) == 1


# ---- 示例规则：非工作时间批量导出 ----

def test_off_hours_export_alerts():
    h = Harness()
    night = datetime(2026, 11, 27, 2, 0, 0, tzinfo=timezone.utc)
    new = h.feed(ev(1, action="export", at=night))
    assert len(new) == 1
    assert new[0].rule_id == "AUDIT-OFFHOURS-EXPORT"


def test_work_hours_export_does_not_alert():
    h = Harness()
    assert h.feed(ev(1, action="export", at=T0)) == []
    assert h.engine.alerts == []


def test_work_hours_boundaries():
    cases = [
        (datetime(2026, 11, 27, 9, 0, 0, tzinfo=timezone.utc), 0),
        (datetime(2026, 11, 27, 17, 59, 0, tzinfo=timezone.utc), 0),
        (datetime(2026, 11, 27, 18, 0, 0, tzinfo=timezone.utc), 1),
        (datetime(2026, 11, 27, 8, 59, 0, tzinfo=timezone.utc), 1),
    ]
    for at, expected in cases:
        h = Harness()
        assert len(h.feed(ev(1, action="export", at=at))) == expected


# ---- 示例规则：同一账号短时间内从多个 IP 摘要登录 ----

def test_three_ips_in_5min_alerts():
    h = Harness()
    assert h.feed(ev(1, action="login", at=T0, ip="ip-a")) == []
    assert h.feed(ev(2, action="login", at=T0 + timedelta(seconds=60), ip="ip-b")) == []
    new = h.feed(ev(3, action="login", at=T0 + timedelta(seconds=120), ip="ip-c"))
    assert len(new) == 1
    assert new[0].rule_id == "AUDIT-MULTI-IP-LOGIN"
    assert new[0].evidence["distinct_ip_count"] == 3


def test_same_ip_repeated_does_not_alert():
    h = Harness()
    for i in range(5):
        assert h.feed(ev(i, action="login",
                         at=T0 + timedelta(seconds=60 * i), ip="ip-a")) == []
    assert h.engine.alerts == []


def test_two_ips_do_not_alert():
    h = Harness()
    h.feed(ev(1, action="login", at=T0, ip="ip-a"))
    assert h.feed(ev(2, action="login", at=T0 + timedelta(seconds=60), ip="ip-b")) == []
    assert h.engine.alerts == []


# ---- 示例规则：权限变更后立即导出 ----

def test_permission_change_then_export_alerts():
    h = Harness()
    h.feed(ev(1, action="permission_change", at=T0))
    new = h.feed(ev(2, action="export", at=T0 + timedelta(seconds=60)))
    assert len(new) == 1
    assert new[0].rule_id == "AUDIT-PERM-CHANGE-EXPORT"
    assert new[0].evidence["gap_seconds"] == 60.0


def test_export_after_window_does_not_alert():
    h = Harness()
    h.feed(ev(1, action="permission_change", at=T0))
    assert h.feed(ev(2, action="export", at=T0 + timedelta(seconds=301))) == []
    assert h.engine.alerts == []


def test_export_before_permission_change_does_not_alert():
    h = Harness()
    h.feed(ev(1, action="export", at=T0))
    h.feed(ev(2, action="permission_change", at=T0 + timedelta(seconds=60)))
    assert h.engine.alerts == []


def test_sequence_other_user_export_does_not_alert():
    h = Harness()
    h.feed(ev(1, user="user-a", action="permission_change", at=T0))
    assert h.feed(ev(2, user="user-b", action="export",
                     at=T0 + timedelta(seconds=60))) == []
    assert h.engine.alerts == []


# ---- 告警记录与 ingest 接口 ----

def test_alert_record_carries_evidence():
    h = Harness()
    new = h.burst(21)
    record = new[0]
    assert record.evidence["count"] == 21
    assert record.evidence["threshold"] == 21
    assert record.evidence["window_seconds"] == 600
    assert record.severity == "high"
    assert record.first_hit_at == record.last_hit_at
    assert record.notified is True


def test_handle_event_returns_alerts_and_rejects_bad_input():
    engine = RuleEngine(yaml_path=RULES)
    notifier = AuditorNotifier()
    status, body = None, None
    for i in range(21):
        status, body = handle_event(engine, notifier, {
            "event_id": f"api-{i}",
            "user_id": "user-a",
            "action": "view_phone_plaintext",
            "occurred_at": (T0 + timedelta(seconds=20 * i)).isoformat(),
        })
    assert status == 200
    assert body["notified"] == 1
    assert body["alerts"][0]["rule_id"] == "AUDIT-PHONE-VIEW-BURST"

    status, body = handle_event(engine, notifier, {
        "event_id": "api-bad-1", "action": "export",
        "occurred_at": T0.isoformat(),
    })
    assert status == 422
    assert body["missing"] == ["user_id"]

    status, body = handle_event(engine, notifier, {
        "event_id": "api-bad-2", "user_id": "user-a", "action": "export",
        "occurred_at": "not-a-time",
    })
    assert status == 400

    status, body = handle_event(engine, notifier, {
        "event_id": "api-unknown", "user_id": "user-a", "action": "heartbeat",
        "occurred_at": T0.isoformat(),
    })
    assert status == 200
    assert body["alerts"] == []
