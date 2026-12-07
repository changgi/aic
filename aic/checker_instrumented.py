"""
aic.checker_instrumented — 텔레메트리가 부착된 검사 함수
=========================================================
check_file_v2를 텔레메트리(메트릭/트레이스)로 감싼 래퍼.
일반 check_file_v2와 동일하게 동작하지만 자동으로:

- aic.files_checked 카운터 증가 (status 라벨)
- aic.check_duration_ms 히스토그램 기록
- aic.active_checks 업/다운
- aic 도메인 trace span 생성

OTEL 비활성화 환경에서는 오버헤드 거의 0 (no-op).
"""

from __future__ import annotations

import time
from pathlib import Path

from aic.checker import FileReport
from aic.checker_v2 import check_file_v2 as _check_v2
from aic.telemetry import metrics_instance, span


def check_file_instrumented(path: Path, compute_sha: bool = True,
                             **kwargs) -> FileReport:
    """텔레메트리 부착 검사 함수"""
    m = metrics_instance()
    m.active_checks.add(1)
    t0 = time.monotonic()

    try:
        with span("aic.check_file", attributes={
            "aic.path": str(path),
            "aic.compute_sha": compute_sha,
        }) as sp:
            report = _check_v2(path, compute_sha=compute_sha, **kwargs)

            # span에 결과 속성 추가
            if sp is not None:
                sp.set_attribute("aic.status", report.overall_status)
                sp.set_attribute("aic.detected_label", report.detected_label)
                sp.set_attribute("aic.size_bytes", report.size_bytes)
                if report.errors:
                    sp.set_attribute("aic.errors_count", len(report.errors))

            return report
    finally:
        elapsed_ms = (time.monotonic() - t0) * 1000
        m.active_checks.add(-1)
        # 결과를 알 수 있는 경우만 라벨 추가
        try:
            attrs = {"status": report.overall_status,
                     "label": report.detected_label or "unknown"}
        except (NameError, UnboundLocalError):
            attrs = {"status": "error"}
        m.files_checked.add(1, attrs)
        m.check_duration.record(elapsed_ms, attrs)
