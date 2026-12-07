#!/usr/bin/env python3
"""
Cloud Spanner Adapter
=====================
검사 결과를 Cloud Spanner에 적재해 시계열 추적 및 IARNA 통합.

설치:
    pip install google-cloud-spanner

설정:
    export GOOGLE_APPLICATION_CREDENTIALS=/path/to/service_account.json
    export SPANNER_INSTANCE=iarna-prod
    export SPANNER_DATABASE=archive-integrity

스키마 적용:
    gcloud spanner databases ddl update archive-integrity \\
        --instance=iarna-prod --ddl-file=spanner_schema.sql

사용:
    python archive_spanner_adapter.py /archive -r \\
        --instance iarna-prod --database archive-integrity

    # 베이스라인 비교 결과 + 변조 이벤트도 함께 적재
    python archive_spanner_adapter.py /archive -r \\
        --instance iarna-prod --database archive-integrity \\
        --compare baseline.json
"""

from __future__ import annotations

import argparse
import json
import os
import socket
import sys
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any

try:
    from google.cloud import spanner
    HAS_SPANNER = True
except ImportError:
    HAS_SPANNER = False

sys.path.insert(0, str(Path(__file__).parent))
from archive_integrity_checker import (  # noqa: E402
    FileReport, check_file, iter_files,
)
from archive_baseline import (  # noqa: E402
    load_baseline, compare, ChangeType, ChangeRecord,
)


CHECKER_VERSION = "aic-1.0"


# ─────────────────────────────────────────────────────────
# Spanner 클라이언트
# ─────────────────────────────────────────────────────────

class SpannerSink:
    """Spanner 데이터베이스에 검사 결과 적재"""

    def __init__(self, instance_id: str, database_id: str,
                 project_id: str | None = None):
        if not HAS_SPANNER:
            raise RuntimeError(
                "google-cloud-spanner 미설치 — pip install google-cloud-spanner")
        self.client = spanner.Client(project=project_id)
        self.instance = self.client.instance(instance_id)
        self.database = self.instance.database(database_id)

    # ──────────────────────────────────────────────────
    # 파일 ID 조회/생성 (path 기반 멱등성 보장)
    # ──────────────────────────────────────────────────
    def get_or_create_file(self, report: FileReport,
                           archive_id: str | None = None,
                           retention_class: str | None = None) -> str:
        """경로로 file_id 찾고 없으면 생성"""
        with self.database.snapshot() as snap:
            result = snap.execute_sql(
                "SELECT file_id FROM files WHERE path = @path LIMIT 1",
                params={"path": report.path},
                param_types={"path": spanner.param_types.STRING},
            )
            for row in result:
                return row[0]

        # 신규 생성
        file_id = str(uuid.uuid4())
        with self.database.batch() as batch:
            batch.insert(
                table="files",
                columns=("file_id", "path", "filename", "first_seen_at",
                         "last_checked_at", "last_sha256", "current_status",
                         "is_active", "archive_id", "retention_class"),
                values=[(
                    file_id, report.path, report.filename,
                    spanner.COMMIT_TIMESTAMP, spanner.COMMIT_TIMESTAMP,
                    report.sha256 or None, report.overall_status,
                    True, archive_id, retention_class,
                )],
            )
        return file_id

    # ──────────────────────────────────────────────────
    # 검사 이력 추가
    # ──────────────────────────────────────────────────
    def insert_check(self, file_id: str, report: FileReport,
                     batch_id: str | None = None) -> None:
        with self.database.batch() as batch:
            batch.insert(
                table="check_history",
                columns=(
                    "file_id", "checked_at",
                    "sha256", "md5",
                    "size_bytes", "declared_extension",
                    "detected_label", "detected_mime", "detected_group",
                    "detection_score", "extension_match",
                    "file_status", "content_status", "overall_status",
                    "errors", "warnings", "metadata_json",
                    "checker_version", "checker_host",
                ),
                values=[(
                    file_id, spanner.COMMIT_TIMESTAMP,
                    report.sha256 or None, report.md5 or None,
                    report.size_bytes, report.declared_extension,
                    report.detected_label, report.detected_mime,
                    report.detection_group, report.detection_score,
                    report.extension_match,
                    report.file_status.value, report.content_status.value,
                    report.overall_status,
                    report.errors, report.warnings,
                    json.dumps(report.metadata, ensure_ascii=False),
                    CHECKER_VERSION, socket.gethostname(),
                )],
            )
            # files 테이블 최신 상태 갱신
            batch.update(
                table="files",
                columns=("file_id", "last_checked_at",
                         "last_sha256", "current_status"),
                values=[(
                    file_id, spanner.COMMIT_TIMESTAMP,
                    report.sha256 or None, report.overall_status,
                )],
            )

    # ──────────────────────────────────────────────────
    # 변조 이벤트 추가
    # ──────────────────────────────────────────────────
    def insert_tamper_event(self, change: ChangeRecord, file_id: str,
                            baseline_ref: str = "") -> None:
        details = change.details
        with self.database.batch() as batch:
            batch.insert(
                table="tamper_events",
                columns=(
                    "event_id", "file_id", "detected_at",
                    "event_type", "severity",
                    "old_sha256", "new_sha256",
                    "old_size_bytes", "new_size_bytes",
                    "old_status", "new_status",
                    "old_path", "new_path",
                    "baseline_ref", "resolved",
                    "details_json",
                ),
                values=[(
                    str(uuid.uuid4()), file_id, spanner.COMMIT_TIMESTAMP,
                    change.change_type.value.upper(), change.severity,
                    details.get("old_sha256"), details.get("new_sha256"),
                    details.get("old_size"), details.get("new_size"),
                    details.get("old_status"), details.get("new_status"),
                    details.get("old_path"), details.get("new_path"),
                    baseline_ref, False,
                    json.dumps(details, ensure_ascii=False),
                )],
            )

    # ──────────────────────────────────────────────────
    # 배치 메타데이터
    # ──────────────────────────────────────────────────
    def insert_batch(self, batch_id: str, root_path: str,
                     reports: list[FileReport],
                     baseline_ref: str | None = None,
                     initiated_by: str | None = None,
                     notes: str | None = None) -> None:
        from collections import Counter
        c = Counter(r.overall_status for r in reports)
        with self.database.batch() as batch:
            batch.insert(
                table="check_batches",
                columns=(
                    "batch_id", "started_at", "finished_at",
                    "root_path", "file_count", "total_bytes",
                    "intact_count", "corrupted_count",
                    "suspicious_count", "unreadable_count",
                    "baseline_ref", "initiated_by",
                    "checker_version", "notes",
                ),
                values=[(
                    batch_id, spanner.COMMIT_TIMESTAMP,
                    spanner.COMMIT_TIMESTAMP,
                    root_path, len(reports),
                    sum(r.size_bytes for r in reports),
                    c.get("intact", 0), c.get("corrupted", 0),
                    c.get("suspicious", 0), c.get("unreadable", 0),
                    baseline_ref, initiated_by or os.getenv("USER", "unknown"),
                    CHECKER_VERSION, notes,
                )],
            )


# ─────────────────────────────────────────────────────────
# 메인 워크플로
# ─────────────────────────────────────────────────────────

def run(args: argparse.Namespace) -> int:
    root = Path(args.path)
    files = iter_files(root, args.recursive)
    if not files:
        print(f"파일 없음: {root}", file=sys.stderr)
        return 1

    print(f"검사 중: {len(files)}개 파일...")
    reports: list[FileReport] = []
    for i, f in enumerate(files, 1):
        if i % 50 == 0 or i == len(files):
            print(f"  [{i}/{len(files)}]")
        try:
            reports.append(check_file(f, compute_sha=True))
        except Exception as e:
            print(f"  실패: {f}: {e}", file=sys.stderr)

    # 베이스라인 비교 (선택)
    changes: list[ChangeRecord] = []
    baseline_ref = ""
    if args.compare:
        baseline = load_baseline(args.compare)
        changes = [c for c in compare(reports, baseline)
                   if c.change_type != ChangeType.UNCHANGED
                   and c.severity in ("critical", "warning")]
        baseline_ref = str(args.compare.resolve())
        print(f"베이스라인 비교: {len(changes)}건의 의미있는 변화")

    # Spanner 적재
    if args.dry_run:
        print("\n[DRY RUN] Spanner 적재 생략")
        print(f"  배치 생성 예정: 1개")
        print(f"  파일 등록/갱신: {len(reports)}개")
        print(f"  검사 이력 추가: {len(reports)}개")
        if changes:
            print(f"  변조 이벤트: {len(changes)}건")
        return 0

    print(f"\nSpanner 연결: {args.instance}/{args.database}")
    sink = SpannerSink(args.instance, args.database, args.project)

    batch_id = str(uuid.uuid4())
    print(f"배치 ID: {batch_id}")

    # 파일별 적재
    file_id_map: dict[str, str] = {}  # path → file_id
    for r in reports:
        file_id = sink.get_or_create_file(
            r, archive_id=args.archive_id,
            retention_class=args.retention_class)
        file_id_map[r.path] = file_id
        sink.insert_check(file_id, r, batch_id=batch_id)

    # 변조 이벤트
    for c in changes:
        fid = file_id_map.get(c.path)
        if not fid:
            # MOVED/REMOVED 케이스 — 신규 파일 ID 생성하거나 스킵
            continue
        sink.insert_tamper_event(c, fid, baseline_ref=baseline_ref)

    # 배치 메타
    sink.insert_batch(
        batch_id=batch_id,
        root_path=str(root.resolve()),
        reports=reports,
        baseline_ref=baseline_ref or None,
        notes=args.notes,
    )

    print(f"\n✅ Spanner 적재 완료")
    print(f"   파일: {len(reports)}개")
    print(f"   변조 이벤트: {len(changes)}건")
    print(f"   배치 ID: {batch_id}")
    return 0


def main() -> int:
    p = argparse.ArgumentParser(
        description="검사 결과를 Cloud Spanner에 적재 (IARNA 통합)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    p.add_argument("path", help="검사할 파일 또는 디렉토리")
    p.add_argument("-r", "--recursive", action="store_true")
    p.add_argument("--instance",
                   default=os.getenv("SPANNER_INSTANCE"),
                   help="Spanner 인스턴스 ID (env: SPANNER_INSTANCE)")
    p.add_argument("--database",
                   default=os.getenv("SPANNER_DATABASE"),
                   help="Spanner 데이터베이스 ID (env: SPANNER_DATABASE)")
    p.add_argument("--project",
                   default=os.getenv("GOOGLE_CLOUD_PROJECT"),
                   help="GCP 프로젝트 ID (선택, ADC에서 자동 추정)")
    p.add_argument("--compare", type=Path, metavar="BASELINE",
                   help="베이스라인 비교 + 변조 이벤트 적재")
    p.add_argument("--archive-id", help="기록물 분류번호 (선택)")
    p.add_argument("--retention-class",
                   help="보존기간 분류 (영구/30년/10년 등)")
    p.add_argument("--notes", help="배치 메모")
    p.add_argument("--dry-run", action="store_true",
                   help="Spanner 적재 없이 검사만 수행")
    args = p.parse_args()

    if not args.dry_run:
        if not args.instance or not args.database:
            print("--instance, --database 필요 (또는 환경변수)",
                  file=sys.stderr)
            return 1
        if not HAS_SPANNER:
            print("google-cloud-spanner 미설치", file=sys.stderr)
            return 1

    return run(args)


if __name__ == "__main__":
    sys.exit(main())
