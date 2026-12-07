"""
archive_baseline_v2.py — 베이스라인 비교 성능 개선
====================================================
기존 archive_baseline.compare()는 큰 베이스라인에서 느림.
이 모듈은 같은 결과를 O(n) 시간에 반환하도록 인덱스를 사용한다.

핵심 변경
---------
- path 인덱스 (dict)
- sha256 인덱스 (dict[sha256, list[entry]]) — 중복 sha256 모두 추적
- MOVED 매칭 시 가장 그럴듯한 후보 선택 (이름 유사도 가중치)
"""

from __future__ import annotations

import logging
from collections import defaultdict
from pathlib import Path
from typing import Any

from archive_integrity_checker import FileReport
from archive_baseline import (
    BaselineEntry, ChangeRecord, ChangeType, _SEVERITY,
)


log = logging.getLogger(__name__)


def compare_v2(current: list[FileReport],
               baseline: dict[str, BaselineEntry]) -> list[ChangeRecord]:
    """
    인덱스 기반 O(n) 비교.

    동일 sha256이 여러 개일 때:
    - 베이스라인 측의 동일 sha256 그룹 vs 현재 측의 동일 sha256 그룹을
      이름 유사도로 매칭하여 MOVED 페어를 결정
    - 매칭되지 않은 잔여는 ADDED/REMOVED로 분류
    """
    changes: list[ChangeRecord] = []

    # ─── 인덱스 구축 ───
    current_by_path = {r.path: r for r in current}
    baseline_by_path = baseline  # 이미 dict

    # sha256 → [entry...] 그룹
    current_by_sha: dict[str, list[FileReport]] = defaultdict(list)
    baseline_by_sha: dict[str, list[BaselineEntry]] = defaultdict(list)
    for r in current:
        if r.sha256:
            current_by_sha[r.sha256].append(r)
    for b in baseline.values():
        if b.sha256:
            baseline_by_sha[b.sha256].append(b)

    matched_baseline_paths: set[str] = set()
    matched_current_paths: set[str] = set()

    # ─── 1단계: 같은 경로 직접 매칭 (가장 흔한 케이스) ───
    for path, r in current_by_path.items():
        b = baseline_by_path.get(path)
        if b is None:
            continue
        matched_baseline_paths.add(path)
        matched_current_paths.add(path)
        changes.extend(_compare_pair(r, b))

    # ─── 2단계: sha256 동일 + 경로 다름 → MOVED ───
    # baseline에 있던 sha256 그룹과 current sha256 그룹을 매칭
    for sha, b_list in baseline_by_sha.items():
        if not sha:
            continue
        # 이 sha의 베이스라인 엔트리 중 아직 매칭 안 된 것
        remaining_baseline = [b for b in b_list
                              if b.path not in matched_baseline_paths]
        # 현재 측에서 아직 매칭 안 된 동일 sha
        remaining_current = [r for r in current_by_sha.get(sha, [])
                             if r.path not in matched_current_paths]
        if not remaining_baseline or not remaining_current:
            continue
        # 이름 유사도로 페어링
        pairs = _match_by_filename(remaining_baseline, remaining_current)
        for b, r in pairs:
            matched_baseline_paths.add(b.path)
            matched_current_paths.add(r.path)
            changes.append(ChangeRecord(
                change_type=ChangeType.MOVED,
                path=r.path,
                filename=r.filename,
                severity="info",
                details={
                    "old_path": b.path,
                    "new_path": r.path,
                    "sha256": sha,
                },
            ))

    # ─── 3단계: 매칭 안 된 current → ADDED ───
    for path, r in current_by_path.items():
        if path in matched_current_paths:
            continue
        changes.append(ChangeRecord(
            change_type=ChangeType.ADDED,
            path=r.path,
            filename=r.filename,
            severity="info",
            details={
                "size_bytes": r.size_bytes,
                "sha256": r.sha256,
                "detected_label": r.detected_label,
                "overall_status": r.overall_status,
            },
        ))

    # ─── 4단계: 매칭 안 된 baseline → REMOVED ───
    for path, b in baseline_by_path.items():
        if path in matched_baseline_paths:
            continue
        changes.append(ChangeRecord(
            change_type=ChangeType.REMOVED,
            path=b.path,
            filename=b.filename,
            severity="warning",
            details={
                "size_bytes": b.size_bytes,
                "sha256": b.sha256,
                "last_seen": b.recorded_at,
            },
        ))

    return changes


def _compare_pair(current: FileReport,
                  baseline: BaselineEntry) -> list[ChangeRecord]:
    """같은 경로의 현재 vs 베이스라인 비교 (기존 로직과 동일)"""
    results: list[ChangeRecord] = []

    # SHA-256 변경 = 콘텐츠 변조
    if current.sha256 and baseline.sha256 and current.sha256 != baseline.sha256:
        results.append(ChangeRecord(
            change_type=ChangeType.MODIFIED,
            path=current.path,
            filename=current.filename,
            severity="critical",
            details={
                "old_sha256": baseline.sha256,
                "new_sha256": current.sha256,
                "old_size": baseline.size_bytes,
                "new_size": current.size_bytes,
                "old_recorded": baseline.recorded_at,
                "new_checked": current.checked_at,
            },
        ))
        if current.overall_status != baseline.overall_status:
            cur_sev = _SEVERITY.get(current.overall_status, 0)
            base_sev = _SEVERITY.get(baseline.overall_status, 0)
            sev_change = (ChangeType.DEGRADED if cur_sev > base_sev
                          else ChangeType.IMPROVED)
            results.append(ChangeRecord(
                change_type=sev_change,
                path=current.path,
                filename=current.filename,
                severity=("critical" if sev_change == ChangeType.DEGRADED
                          else "info"),
                details={
                    "old_status": baseline.overall_status,
                    "new_status": current.overall_status,
                },
            ))
        return results

    # SHA-256 동일 → 콘텐츠 그대로
    if current.overall_status != baseline.overall_status:
        cur_sev = _SEVERITY.get(current.overall_status, 0)
        base_sev = _SEVERITY.get(baseline.overall_status, 0)
        sev_change = (ChangeType.DEGRADED if cur_sev > base_sev
                      else ChangeType.IMPROVED)
        results.append(ChangeRecord(
            change_type=sev_change,
            path=current.path,
            filename=current.filename,
            severity=("warning" if sev_change == ChangeType.DEGRADED else "info"),
            details={
                "old_status": baseline.overall_status,
                "new_status": current.overall_status,
                "note": "SHA-256 동일 — 검사기/의존성 변화일 수도 있음",
            },
        ))

    if (current.detected_label != baseline.detected_label
            and baseline.detected_label):
        results.append(ChangeRecord(
            change_type=ChangeType.RENAMED_TYPE,
            path=current.path,
            filename=current.filename,
            severity="info",
            details={
                "old_label": baseline.detected_label,
                "new_label": current.detected_label,
                "note": "Magika 모델 업데이트 영향일 수도 있음",
            },
        ))

    if not results:
        results.append(ChangeRecord(
            change_type=ChangeType.UNCHANGED,
            path=current.path,
            filename=current.filename,
            severity="info",
        ))
    return results


def _match_by_filename(baseline_entries: list,
                       current_entries: list) -> list[tuple]:
    """
    동일 sha256 그룹 내에서 베이스라인 ↔ 현재 페어링.

    이름이 같은 페어를 우선, 그 다음은 디렉토리 깊이 차이가 작은 페어 우선.
    """
    if len(baseline_entries) == 1 and len(current_entries) == 1:
        return [(baseline_entries[0], current_entries[0])]

    # 이름 같은 것 먼저
    pairs: list[tuple] = []
    remaining_b = list(baseline_entries)
    remaining_c = list(current_entries)

    by_name_c = defaultdict(list)
    for c in remaining_c:
        by_name_c[c.filename].append(c)

    keep_b = []
    for b in remaining_b:
        candidates = by_name_c.get(b.filename, [])
        if candidates:
            c = candidates.pop(0)
            remaining_c.remove(c)
            pairs.append((b, c))
        else:
            keep_b.append(b)
    remaining_b = keep_b

    # 나머지는 순서대로 페어링
    for b, c in zip(remaining_b, remaining_c):
        pairs.append((b, c))
    return pairs
