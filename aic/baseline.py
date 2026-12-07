#!/usr/bin/env python3
"""
베이스라인 비교 모듈 (Baseline Comparison)
==========================================
기록물 무결성을 시계열로 추적해 변조·손상·이동을 자동 탐지.

워크플로
--------
    # 1) 최초 검사 + 베이스라인 저장
    python archive_baseline.py /archive -r --save baseline.json

    # 2) 나중에 다시 검사 + 베이스라인과 비교
    python archive_baseline.py /archive -r --compare baseline.json \\
        --report diff.json

    # 3) 베이스라인 갱신 (기존 + 새 파일 추가)
    python archive_baseline.py /archive -r --update baseline.json

탐지 항목
---------
- ADDED      : 베이스라인에 없는 새 파일
- REMOVED    : 베이스라인에 있던 파일이 사라짐
- MODIFIED   : SHA-256 변경 (콘텐츠 변조)
- MOVED      : 동일 SHA-256이 다른 경로에 있음 (이름·위치 변경)
- DEGRADED   : 상태가 악화됨 (intact → corrupted/suspicious)
- IMPROVED   : 상태가 개선됨 (corrupted → intact)
- UNCHANGED  : 변화 없음
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass, field, asdict
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import Any

# 같은 디렉토리의 메인 모듈 import
sys.path.insert(0, str(Path(__file__).parent))
from archive_integrity_checker import (  # noqa: E402
    FileReport, IntegrityStatus, check_file, iter_files, HAS_MAGIKA,
)


# ─────────────────────────────────────────────────────────
# 베이스라인 데이터 모델
# ─────────────────────────────────────────────────────────

class ChangeType(str, Enum):
    UNCHANGED = "unchanged"
    ADDED = "added"
    REMOVED = "removed"
    MODIFIED = "modified"       # sha256 변경
    MOVED = "moved"             # 같은 sha256이 다른 경로
    DEGRADED = "degraded"       # 무결성 상태 악화
    IMPROVED = "improved"       # 무결성 상태 개선
    RENAMED_TYPE = "renamed_type"  # 같은 파일인데 감지 유형이 바뀜


# 상태 심각도 — 높을수록 나쁨
_SEVERITY = {
    IntegrityStatus.INTACT.value: 0,
    IntegrityStatus.UNCHECKED.value: 1,
    IntegrityStatus.EMPTY.value: 2,
    IntegrityStatus.SUSPICIOUS.value: 3,
    IntegrityStatus.CORRUPTED.value: 4,
    IntegrityStatus.UNREADABLE.value: 5,
}


@dataclass
class BaselineEntry:
    """베이스라인에 저장되는 파일 단위 레코드"""
    path: str
    filename: str
    size_bytes: int
    sha256: str
    md5: str
    detected_label: str
    detected_mime: str
    overall_status: str
    recorded_at: str

    @classmethod
    def from_report(cls, r: FileReport) -> "BaselineEntry":
        return cls(
            path=r.path,
            filename=r.filename,
            size_bytes=r.size_bytes,
            sha256=r.sha256,
            md5=r.md5,
            detected_label=r.detected_label,
            detected_mime=r.detected_mime,
            overall_status=r.overall_status,
            recorded_at=r.checked_at,
        )


@dataclass
class ChangeRecord:
    """비교 결과 — 한 파일에 대한 변화"""
    change_type: ChangeType
    path: str
    filename: str
    details: dict[str, Any] = field(default_factory=dict)
    severity: str = "info"   # info / warning / critical

    def to_dict(self) -> dict:
        d = asdict(self)
        d["change_type"] = self.change_type.value
        return d


# ─────────────────────────────────────────────────────────
# 베이스라인 입출력
# ─────────────────────────────────────────────────────────

def save_baseline(reports: list[FileReport], out: Path,
                  root: Path | None = None) -> None:
    """검사 결과를 베이스라인 JSON으로 저장"""
    entries = [BaselineEntry.from_report(r) for r in reports if r.sha256]

    data = {
        "schema_version": 1,
        "tool": "Archive Integrity Checker — Baseline",
        "created_at": datetime.now().isoformat(),
        "root_path": str(root) if root else "",
        "magika_available": HAS_MAGIKA,
        "entry_count": len(entries),
        "entries": [asdict(e) for e in entries],
    }
    out.write_text(json.dumps(data, ensure_ascii=False, indent=2),
                   encoding="utf-8")


def load_baseline(path: Path) -> dict[str, BaselineEntry]:
    """베이스라인 JSON에서 path → BaselineEntry 매핑 로드"""
    data = json.loads(path.read_text(encoding="utf-8"))
    result: dict[str, BaselineEntry] = {}
    for e in data.get("entries", []):
        entry = BaselineEntry(**e)
        result[entry.path] = entry
    return result


# ─────────────────────────────────────────────────────────
# 비교 로직
# ─────────────────────────────────────────────────────────

def compare(current: list[FileReport],
            baseline: dict[str, BaselineEntry]) -> list[ChangeRecord]:
    """현재 검사 결과를 베이스라인과 비교"""
    changes: list[ChangeRecord] = []
    current_by_path = {r.path: r for r in current}
    current_by_sha = {r.sha256: r for r in current if r.sha256}
    seen_baseline_paths: set[str] = set()

    # 1) 현재 파일들을 베이스라인과 매칭
    for r in current:
        if r.path in baseline:
            # 같은 경로에 있음 → 변경 여부 확인
            seen_baseline_paths.add(r.path)
            b = baseline[r.path]
            changes.extend(_compare_pair(r, b))
        else:
            # 새 경로 → 같은 sha256이 베이스라인 다른 경로에 있는지 확인
            same_sha = [b for b in baseline.values()
                        if b.sha256 and b.sha256 == r.sha256]
            if same_sha:
                # MOVED
                old = same_sha[0]
                seen_baseline_paths.add(old.path)
                changes.append(ChangeRecord(
                    change_type=ChangeType.MOVED,
                    path=r.path,
                    filename=r.filename,
                    severity="info",
                    details={
                        "old_path": old.path,
                        "new_path": r.path,
                        "sha256": r.sha256,
                    },
                ))
            else:
                # ADDED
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

    # 2) 베이스라인에는 있었는데 현재 없는 파일 → REMOVED
    for b_path, b in baseline.items():
        if b_path in seen_baseline_paths:
            continue
        if b_path in current_by_path:
            continue
        # 같은 sha256이 현재 어딘가에 있으면 이미 MOVED로 처리됨
        if b.sha256 and b.sha256 in current_by_sha:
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
    """동일 경로의 현재 vs 베이스라인 비교"""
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
        # MODIFIED가 있으면 상태 변화도 함께 보고
        if current.overall_status != baseline.overall_status:
            cur_sev = _SEVERITY.get(current.overall_status, 0)
            base_sev = _SEVERITY.get(baseline.overall_status, 0)
            sev_change = (ChangeType.DEGRADED if cur_sev > base_sev
                          else ChangeType.IMPROVED)
            results.append(ChangeRecord(
                change_type=sev_change,
                path=current.path,
                filename=current.filename,
                severity="critical" if sev_change == ChangeType.DEGRADED else "info",
                details={
                    "old_status": baseline.overall_status,
                    "new_status": current.overall_status,
                },
            ))
        return results

    # SHA-256 동일하면 콘텐츠 그대로 — 상태나 감지 유형만 바뀌었는지 확인
    if current.overall_status != baseline.overall_status:
        cur_sev = _SEVERITY.get(current.overall_status, 0)
        base_sev = _SEVERITY.get(baseline.overall_status, 0)
        sev_change = (ChangeType.DEGRADED if cur_sev > base_sev
                      else ChangeType.IMPROVED)
        results.append(ChangeRecord(
            change_type=sev_change,
            path=current.path,
            filename=current.filename,
            severity="warning" if sev_change == ChangeType.DEGRADED else "info",
            details={
                "old_status": baseline.overall_status,
                "new_status": current.overall_status,
                "note": "SHA-256은 동일 — 검사기/의존성 변화일 수도 있음",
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
        # 변화 없음 — UNCHANGED는 리포트에서 생략할 수 있도록 따로 표시
        results.append(ChangeRecord(
            change_type=ChangeType.UNCHANGED,
            path=current.path,
            filename=current.filename,
            severity="info",
        ))

    return results


# ─────────────────────────────────────────────────────────
# 리포트 출력
# ─────────────────────────────────────────────────────────

def summarize_changes(changes: list[ChangeRecord]) -> dict:
    by_type: dict[str, int] = {}
    by_severity: dict[str, int] = {"info": 0, "warning": 0, "critical": 0}
    for c in changes:
        by_type[c.change_type.value] = by_type.get(c.change_type.value, 0) + 1
        by_severity[c.severity] = by_severity.get(c.severity, 0) + 1
    return {
        "total_changes": len(changes),
        "by_type": by_type,
        "by_severity": by_severity,
    }


def print_changes(changes: list[ChangeRecord], baseline_path: Path,
                  baseline_info: dict | None = None) -> None:
    s = summarize_changes(changes)
    print(f"\n{'=' * 66}")
    print(f"  베이스라인 비교 결과")
    print(f"  베이스라인: {baseline_path}")
    if baseline_info:
        print(f"  기준 시점:  {baseline_info.get('created_at', 'N/A')}")
    print(f"  현재 시점:  {datetime.now().isoformat()}")
    print(f"{'=' * 66}")

    marks = {
        "unchanged":    "  ",
        "added":        "➕",
        "removed":      "➖",
        "modified":     "🚨",
        "moved":        "🔀",
        "degraded":     "📉",
        "improved":     "📈",
        "renamed_type": "🏷️ ",
    }

    print("\n[변화 유형별]")
    order = ["modified", "degraded", "removed", "added", "moved",
             "improved", "renamed_type", "unchanged"]
    for k in order:
        n = s["by_type"].get(k, 0)
        if n:
            print(f"  {marks.get(k, '•')} {k:14s} {n:6d}건")

    print("\n[심각도별]")
    for sev in ["critical", "warning", "info"]:
        n = s["by_severity"].get(sev, 0)
        icon = {"critical": "🚨", "warning": "⚠️ ", "info": "ℹ️ "}[sev]
        print(f"  {icon} {sev:10s} {n:6d}건")

    # 변조(MODIFIED) — 최우선 표시
    modified = [c for c in changes if c.change_type == ChangeType.MODIFIED]
    if modified:
        print(f"\n🚨 [콘텐츠 변조 {len(modified)}건] — SHA-256 변경됨")
        for c in modified[:20]:
            print(f"  {c.filename}")
            print(f"    경로: {c.path}")
            print(f"    이전: {c.details['old_sha256'][:16]}... "
                  f"({c.details['old_size']} bytes)")
            print(f"    현재: {c.details['new_sha256'][:16]}... "
                  f"({c.details['new_size']} bytes)")

    # 상태 악화
    degraded = [c for c in changes if c.change_type == ChangeType.DEGRADED]
    if degraded:
        print(f"\n📉 [상태 악화 {len(degraded)}건]")
        for c in degraded[:15]:
            print(f"  {c.filename}: "
                  f"{c.details['old_status']} → {c.details['new_status']}")

    removed = [c for c in changes if c.change_type == ChangeType.REMOVED]
    if removed:
        print(f"\n➖ [삭제됨 {len(removed)}건]")
        for c in removed[:15]:
            print(f"  {c.filename}  ({c.path})")

    added = [c for c in changes if c.change_type == ChangeType.ADDED]
    if added:
        print(f"\n➕ [신규 {len(added)}건]")
        for c in added[:10]:
            print(f"  {c.filename}  [{c.details.get('detected_label', '?')}]")

    moved = [c for c in changes if c.change_type == ChangeType.MOVED]
    if moved:
        print(f"\n🔀 [이동/이름변경 {len(moved)}건]")
        for c in moved[:10]:
            print(f"  {c.details['old_path']}\n  → {c.details['new_path']}")


def write_diff_report(changes: list[ChangeRecord],
                      baseline_path: Path,
                      out: Path) -> None:
    data = {
        "generated_at": datetime.now().isoformat(),
        "baseline_path": str(baseline_path),
        "summary": summarize_changes(changes),
        "changes": [c.to_dict() for c in changes
                    if c.change_type != ChangeType.UNCHANGED],
    }
    out.write_text(json.dumps(data, ensure_ascii=False, indent=2),
                   encoding="utf-8")


# ─────────────────────────────────────────────────────────
# CLI
# ─────────────────────────────────────────────────────────

def main() -> int:
    p = argparse.ArgumentParser(
        description="기록물 베이스라인 비교 — 변조·손상 시계열 추적",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    p.add_argument("path", help="검사할 파일 또는 디렉토리")
    p.add_argument("-r", "--recursive", action="store_true",
                   help="디렉토리 재귀 검사")

    mode = p.add_mutually_exclusive_group(required=True)
    mode.add_argument("--save", type=Path, metavar="BASELINE",
                      help="검사 결과를 베이스라인으로 저장")
    mode.add_argument("--compare", type=Path, metavar="BASELINE",
                      help="베이스라인과 비교")
    mode.add_argument("--update", type=Path, metavar="BASELINE",
                      help="비교 후 베이스라인 갱신 (기존 + 변경분 반영)")

    p.add_argument("--report", type=Path, metavar="FILE",
                   help="비교 결과 JSON 리포트 출력 경로")
    p.add_argument("-q", "--quiet", action="store_true",
                   help="진행 표시 생략")
    args = p.parse_args()

    root = Path(args.path)
    files = iter_files(root, args.recursive)
    if not files:
        print(f"검사할 파일 없음: {root}", file=sys.stderr)
        return 1

    print(f"검사 중: {len(files)}개 파일...")
    reports: list[FileReport] = []
    for i, f in enumerate(files, 1):
        if not args.quiet and (i % 20 == 0 or i == len(files)):
            print(f"  [{i}/{len(files)}] {f.name}")
        try:
            reports.append(check_file(f, compute_sha=True))
        except Exception as e:
            print(f"  검사 실패: {f}: {e}", file=sys.stderr)

    # 저장 모드
    if args.save:
        save_baseline(reports, args.save, root=root)
        print(f"\n✅ 베이스라인 저장: {args.save}")
        print(f"   {len(reports)}개 파일 기록됨")
        return 0

    # 비교 모드
    baseline_path = args.compare or args.update
    baseline = load_baseline(baseline_path)
    baseline_info = json.loads(baseline_path.read_text(encoding="utf-8"))

    print(f"\n베이스라인 로드: {baseline_path} ({len(baseline)}개 엔트리)")
    changes = compare(reports, baseline)

    print_changes(changes, baseline_path, baseline_info)

    if args.report:
        write_diff_report(changes, baseline_path, args.report)
        print(f"\n📄 비교 리포트: {args.report}")

    # 갱신 모드
    if args.update:
        save_baseline(reports, args.update, root=root)
        print(f"\n✅ 베이스라인 갱신: {args.update}")

    # 변조·악화 있으면 종료코드 1
    has_critical = any(c.severity == "critical" for c in changes)
    return 1 if has_critical else 0


if __name__ == "__main__":
    sys.exit(main())
