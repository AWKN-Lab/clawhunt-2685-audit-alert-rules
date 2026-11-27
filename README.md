# clawhunt-2685-audit-alert-rules

ClawHunt #2685 样品仓（任务编码 S2-AUDIT-008）：会员空间平台 · 异常操作告警规则。

实现基于审计流的异常告警规则引擎：规则以 YAML 配置，命中规则时生成
告警记录并通知审计员；同一规则同一用户 1 小时内只告警一次。
只用虚构测试数据，不含任何真实个人信息、企业信息与客户名称。

## 示例规则（rules/example_rules.yaml）

| 规则 | 类型 | 触发条件 |
|---|---|---|
| AUDIT-PHONE-VIEW-BURST | count_in_window | 同一用户 10 分钟内查看手机号明文超过 20 次（阈值 21） |
| AUDIT-OFFHOURS-EXPORT | off_hours_count | 非工作时间（09:00–18:00 之外）导出，1 次即命中 |
| AUDIT-MULTI-IP-LOGIN | distinct_ip_login | 同一账号 5 分钟内从 3 个不同 IP 摘要登录 |
| AUDIT-PERM-CHANGE-EXPORT | sequence | 权限变更后 300 秒内导出 |

抑制规则：同一规则同一用户 1 小时内只告警一次（suppression_seconds，
默认 3600，可按规则改）。抑制期内重复命中只更新已有告警记录的
hit_count 与 last_hit_at，不新建记录、不重复通知审计员。

## 运行与测试

```bash
bash setup.sh
```

一键自测分三步：1/3 pytest；2/3 变异自证；3/3 MANIFEST 核验。
全部通过打印 `SELFTEST: PASS`。首次运行会自动建仓内 `.venv` 并安装
pytest 与 pyyaml。

也可直接跑：

```bash
python3 -m pytest -q tests/                 # 28 个测试
python3 scripts/mutation_check.py           # 变异自证（3 个变异均须被测试抓住）
```

## 验收结果（本机实测，见 evidence/ 原始日志）

- pytest：28 passed（见 `evidence/pytest-20261127.log`）。
- 变异自证：MUTATION CHECK: PASS，3/3 变异均被对应测试抓住（见 `evidence/mutation-check-20261127.log`）。
- 一键复跑：SELFTEST: PASS（见 `evidence/selftest-setup-sh-20261127.log`）。

验收标准对照：

1. 构造 21 次查看手机号明文事件后产生 1 条告警（测试通过）——`test_21_phone_views_produce_exactly_one_alert` 通过：21 次查看产生恰好 1 条告警、1 次通知；20 次不告警；第 21 次才触发；窗口外事件不计入；他用户事件不混计。
2. 同一规则 1 小时内重复命中不重复通知（测试通过）——`test_repeat_hits_within_one_hour_do_not_renotify` 通过：1 小时内再命中 21 次仍只有 1 条告警、1 次通知（hit_count 计到 22）；抑制过期后新一轮 21 次产生第 2 条告警；抑制按规则与用户区分；整 1 小时边界（3600 秒）处允许再次告警。
3. 规则可通过 YAML 增减，无需改代码——6 个测试通过：YAML 里新增一条规则即可命中；删掉手机号规则后 21 次查看不再告警；只改 YAML 阈值 21 改 5，5 次查看即告警；非法 YAML 与未知规则类型均被拒绝；engine.reload() 热加载新 YAML。

## 文件说明

- `src/rule_engine.py`：规则引擎本体（YAML 加载、四种规则类型求值、1 小时抑制、告警记录）。
- `src/events.py`：审计事件与告警记录模型。
- `src/notifier.py`：审计员通知器（内存实现，记 sent 列表供测试断言通知次数）。
- `src/api.py`：ingest 接口适配层，`handle_event()` 返回 `(http_status, body)`，与约定接口的映射一致。
- `src/stubs.py`：S2-AUDIT 审计流与通知通道的内存桩与真实对接点说明。
- `rules/example_rules.yaml`：4 条示例规则（只改本文件即可增减规则、改阈值、改窗口）。
- `tests/test_rule_engine.py`：28 个 pytest 测试。
- `scripts/mutation_check.py`：变异自证脚本。
- `MANIFEST`：交付文件 SHA256 清单（不含 MANIFEST 自身与自测输出日志 `evidence/selftest-setup-sh-20261127.log`——后者是自测的输出文件，写入即改变自身哈希，无法列入清单自证）。

## 生产接线（FastAPI）

`handle_event()` 是约定接口的纯函数等价实现，生产时挂到 FastAPI 路由即可：

```python
from fastapi import APIRouter
from src.api import handle_event

router = APIRouter()

@router.post("/api/admin/audit/alerts/ingest")
def ingest_audit_event(body: dict):
    status, payload = handle_event(engine, notifier, body)
    return JSONResponse(status_code=status, content=payload)
```

其中 `engine` 由 `rules/example_rules.yaml`（或配置中心下发的 YAML）加载，
`notifier` 替换为站内信 / 企业微信通知实现；告警记录写入审计告警表；
审计流消费须持久化位点，重启后不丢不重。时间一律 UTC，生产按客户时区
换算工作时间。业务表统一含 id(UUID)、org_id、site_id、created_at、
created_by、updated_at、deleted_at（软删除），金额以「分」存整数，配置与
密钥只从环境变量读取。

## 未做项（诚实记录）

- 未接真实 FastAPI / PostgreSQL / Redis：样品用内存模型与纯函数接口层，状态码与错误码映射与约定一致，生产接线见上节。
- 未接真实 S2-AUDIT 审计流与通知通道：用内存桩代替，对接点见 `src/stubs.py`。
- 未做前端与小程序侧：本单范围是规则引擎、示例规则 YAML 与测试。
- 未做告警处置工作流（确认、误报标记、升级）：本单范围是“生成告警记录并通知审计员”，处置流是后续工单。
