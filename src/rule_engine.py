"""异常操作告警规则引擎（ClawHunt #2685 / S2-AUDIT-008 样品）。

规则以 YAML 配置（见 rules/example_rules.yaml），引擎只读规则定义，
增减规则无需改代码。支持四种规则类型：

- count_in_window：窗口内指定动作计数达到阈值即命中。
  例：同一用户 10 分钟内查看手机号明文超过 20 次（阈值 21）。
- off_hours_count：非工作时间指定动作计数达到阈值即命中。
  例：非工作时间批量导出（工作时间 09:00-18:00，阈值 1）。
- distinct_ip_login：窗口内同一账号登录 IP 摘要去重计数达到阈值。
  例：同一账号短时间内从多个 IP 摘要登录（5 分钟内 3 个）。
- sequence：同一用户先做 first_action、窗口内再做 second_action。
  例：权限变更后 300 秒内导出。

抑制规则：同一规则同一用户 1 小时内只告警一次（默认 3600 秒，
可在 YAML 里按规则改 suppression_seconds）。抑制期内重复命中只
更新已有告警记录的 hit_count 与 last_hit_at，不新建记录、不重复
通知审计员。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

import yaml

from .events import AlertRecord, AuditEvent

DEFAULT_SUPPRESSION_SECONDS = 3600

KNOWN_KINDS = ("count_in_window", "off_hours_count", "distinct_ip_login", "sequence")


@dataclass(frozen=True)
class Rule:
    """一条 YAML 规则（只读数据，引擎不改规则本身）。"""

    rule_id: str
    name: str
    kind: str
    window_seconds: int
    threshold: int = 1
    action: str = ""
    first_action: str = ""
    second_action: str = ""
    work_hours_start: int = 9
    work_hours_end: int = 18
    severity: str = "medium"
    suppression_seconds: int = DEFAULT_SUPPRESSION_SECONDS


def load_rules(yaml_path: str | Path) -> list[Rule]:
    """从 YAML 文件加载规则列表；格式错误或未知类型时抛 ValueError。"""
    path = Path(yaml_path)
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise ValueError(f"invalid rules YAML {path}: {exc}") from exc
    if not isinstance(raw, dict) or not isinstance(raw.get("rules"), list):
        raise ValueError(f"invalid rules YAML {path}: top-level 'rules' list required")
    rules: list[Rule] = []
    for item in raw["rules"]:
        if not isinstance(item, dict) or not item.get("id") or not item.get("kind"):
            raise ValueError(f"invalid rule entry (id and kind required): {item!r}")
        if item["kind"] not in KNOWN_KINDS:
            raise ValueError(f"unknown rule kind: {item['kind']!r} (rule {item['id']})")
        if int(item.get("window_seconds", 0)) <= 0:
            raise ValueError(f"rule {item['id']}: window_seconds must be > 0")
        rules.append(Rule(
            rule_id=str(item["id"]),
            name=str(item.get("name", item["id"])),
            kind=str(item["kind"]),
            window_seconds=int(item["window_seconds"]),
            threshold=int(item.get("threshold", 1)),
            action=str(item.get("action", "")),
            first_action=str(item.get("first_action", "")),
            second_action=str(item.get("second_action", "")),
            work_hours_start=int(item.get("work_hours_start", 9)),
            work_hours_end=int(item.get("work_hours_end", 18)),
            severity=str(item.get("severity", "medium")),
            suppression_seconds=int(item.get("suppression_seconds", DEFAULT_SUPPRESSION_SECONDS)),
        ))
    return rules


class RuleEngine:
    """基于审计流的异常告警规则引擎（内存实现，供样品与测试用）。"""

    def __init__(self, rules: list[Rule] | None = None, yaml_path: str | Path | None = None):
        self.rules: list[Rule] = list(rules or [])
        self.yaml_path = Path(yaml_path) if yaml_path else None
        if self.yaml_path is not None:
            self.rules = load_rules(self.yaml_path)
        self.events: list[AuditEvent] = []
        self.alerts: list[AlertRecord] = []
        self._last_alert: dict[tuple[str, str], AlertRecord] = {}

    def reload(self) -> list[Rule]:
        """重读 YAML（规则增减无需改代码、无需重启引擎对象）。"""
        if self.yaml_path is None:
            raise ValueError("no yaml_path configured; cannot reload")
        self.rules = load_rules(self.yaml_path)
        return self.rules

    def _in_window(self, user_id: str, action: str, now: datetime, window_seconds: int) -> list[AuditEvent]:
        start = now.timestamp() - window_seconds
        return [
            e for e in self.events
            if e.user_id == user_id and e.action == action
            and e.occurred_at.timestamp() > start
            and e.occurred_at.timestamp() <= now.timestamp()
        ]

    def _meets_threshold(self, count: int, rule: Rule) -> bool:
        return count >= rule.threshold

    def _is_off_hours(self, at: datetime, rule: Rule) -> bool:
        return at.hour < rule.work_hours_start or at.hour >= rule.work_hours_end

    def _evaluate(self, event: AuditEvent) -> list[tuple[Rule, dict]]:
        """对刚 ingest 的一条事件逐规则求值，返回命中的 (规则, 证据)。"""
        hits: list[tuple[Rule, dict]] = []
        for rule in self.rules:
            if rule.kind == "count_in_window":
                if event.action != rule.action:
                    continue
                matched = self._in_window(event.user_id, rule.action, event.occurred_at, rule.window_seconds)
                if self._meets_threshold(len(matched), rule):
                    hits.append((rule, {
                        "count": len(matched),
                        "threshold": rule.threshold,
                        "window_seconds": rule.window_seconds,
                        "sample_event_ids": [e.event_id for e in matched[-3:]],
                    }))
            elif rule.kind == "off_hours_count":
                if event.action != rule.action or not self._is_off_hours(event.occurred_at, rule):
                    continue
                matched = [
                    e for e in self._in_window(event.user_id, rule.action, event.occurred_at, rule.window_seconds)
                    if self._is_off_hours(e.occurred_at, rule)
                ]
                if self._meets_threshold(len(matched), rule):
                    hits.append((rule, {
                        "count": len(matched),
                        "threshold": rule.threshold,
                        "window_seconds": rule.window_seconds,
                        "hour": event.occurred_at.hour,
                        "work_hours": f"{rule.work_hours_start:02d}:00-{rule.work_hours_end:02d}:00",
                    }))
            elif rule.kind == "distinct_ip_login":
                if event.action != rule.action:
                    continue
                matched = self._in_window(event.user_id, rule.action, event.occurred_at, rule.window_seconds)
                ips = {e.ip_digest for e in matched if e.ip_digest}
                if self._meets_threshold(len(ips), rule):
                    hits.append((rule, {
                        "distinct_ip_count": len(ips),
                        "threshold": rule.threshold,
                        "window_seconds": rule.window_seconds,
                        "ip_digests": sorted(ips),
                    }))
            elif rule.kind == "sequence":
                if event.action != rule.second_action:
                    continue
                priors = [
                    e for e in self._in_window(event.user_id, rule.first_action, event.occurred_at, rule.window_seconds)
                ]
                if priors:
                    hits.append((rule, {
                        "first_action": rule.first_action,
                        "second_action": rule.second_action,
                        "window_seconds": rule.window_seconds,
                        "first_event_id": priors[-1].event_id,
                        "gap_seconds": round(event.occurred_at.timestamp() - priors[-1].occurred_at.timestamp(), 1),
                    }))
        return hits

    def ingest(self, event: AuditEvent) -> list[AlertRecord]:
        """接入一条审计事件；返回本次新产生的告警记录（被抑制时为空列表）。"""
        self.events.append(event)
        new_alerts: list[AlertRecord] = []
        for rule, evidence in self._evaluate(event):
            key = (rule.rule_id, event.user_id)
            last = self._last_alert.get(key)
            if last is not None and (event.occurred_at - last.first_hit_at).total_seconds() < rule.suppression_seconds:
                last.hit_count += 1
                last.last_hit_at = event.occurred_at
                continue
            record = AlertRecord(
                rule_id=rule.rule_id,
                user_id=event.user_id,
                first_hit_at=event.occurred_at,
                last_hit_at=event.occurred_at,
                hit_count=1,
                severity=rule.severity,
                evidence=evidence,
                notified=False,
            )
            self.alerts.append(record)
            self._last_alert[key] = record
            new_alerts.append(record)
        return new_alerts
