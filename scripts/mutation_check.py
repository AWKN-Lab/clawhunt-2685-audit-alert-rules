#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""变异自证：证明测试真能抓住回归，不是恒绿。

A 相：原样跑 pytest 全过。
B 相：依次注入 3 个变异（每次只改一处，跑完立即恢复并核对 SHA256）：
  M1 阈值比较 >= 改 >，预期 test_21_phone_views_produce_exactly_one_alert 失败；
  M2 关掉 1 小时抑制（if 条件改 False），预期
     test_repeat_hits_within_one_hour_do_not_renotify 失败；
  M3 删掉告警记录写入，预期 test_21_phone_views_produce_exactly_one_alert 失败。
任一相不符合预期即 exit 1；全部符合打印 MUTATION CHECK: PASS。
用法：python3 scripts/mutation_check.py [pytest解释器]
"""

from __future__ import annotations

import hashlib
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TARGET = ROOT / "src" / "rule_engine.py"

MUTANTS = [
    (
        "M1-threshold-gte-to-gt",
        "        return count >= rule.threshold",
        "        return count > rule.threshold  # MUTATED: >= changed to >",
        ["tests/test_rule_engine.py::test_21_phone_views_produce_exactly_one_alert"],
    ),
    (
        "M2-disable-suppression",
        "            if last is not None and (event.occurred_at - last.first_hit_at).total_seconds() < rule.suppression_seconds:",
        "            if False:  # MUTATED: suppression disabled",
        ["tests/test_rule_engine.py::test_repeat_hits_within_one_hour_do_not_renotify"],
    ),
    (
        "M3-drop-alert-write",
        "            self.alerts.append(record)",
        "            pass  # MUTATED: alert write removed",
        ["tests/test_rule_engine.py::test_21_phone_views_produce_exactly_one_alert"],
    ),
]


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(py: str, args: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(
        [py, "-m", "pytest", "-q", *args],
        cwd=ROOT, capture_output=True, text=True, timeout=600,
    )


def main() -> int:
    py = sys.argv[1] if len(sys.argv) > 1 else sys.executable
    original = TARGET.read_text(encoding="utf-8")
    sha_before = sha(TARGET)

    a = run(py, ["tests/"])
    last = a.stdout.strip().splitlines()[-1] if a.stdout.strip() else ""
    print("A-phase:", last)
    if a.returncode != 0:
        print("MUTATION CHECK: FAIL (A phase did not pass)")
        print(a.stdout[-2000:], a.stderr[-2000:])
        return 1

    caught = 0
    for name, anchor, mutated, tests in MUTANTS:
        assert anchor in original, f"mutation anchor not found: {name}"
        TARGET.write_text(original.replace(anchor, mutated, 1),
                          encoding="utf-8")
        try:
            b = run(py, tests)
        finally:
            TARGET.write_text(original, encoding="utf-8")
        ok = b.returncode != 0 and sha(TARGET) == sha_before
        print(f"{name}: returncode={b.returncode} restored_sha_ok={sha(TARGET) == sha_before}")
        if not ok:
            print(f"MUTATION CHECK: FAIL ({name} not caught or file not restored)")
            print(b.stdout[-2000:], b.stderr[-2000:])
            return 1
        caught += 1

    c = run(py, ["tests/"])
    last = c.stdout.strip().splitlines()[-1] if c.stdout.strip() else ""
    print("C-phase:", last)
    if c.returncode != 0 or sha(TARGET) != sha_before:
        print("MUTATION CHECK: FAIL (C phase did not pass or file changed)")
        return 1

    print(f"MUTATION CHECK: PASS (mutants caught {caught}/3)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
