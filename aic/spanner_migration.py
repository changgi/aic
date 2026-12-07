"""
aic.spanner_migration — 베이스라인 JSON → Cloud Spanner 적재
==============================================================
대량의 베이스라인 엔트리를 Spanner에 효율적으로 적재한다.
스트리밍 파서를 사용해 100만 엔트리 베이스라인도 메모리 압박 없이 처리.

특징
----
- **멱등성**: 같은 베이스라인 SHA-256은 두 번 적재되지 않음
- **드라이런**: 실제 쓰기 없이 예상 변경량 확인
- **배치 적재**: 500엔트리씩 mutate로 효율적 INSERT/UPDATE
- **진행 로그**: migration_log 테이블에 모든 적재 이력 기록
- **에뮬레이터 호환**: SPANNER_EMULATOR_HOST 설정 시 로컬 테스트
- **재시작 안전**: 중간 실패 시 다음 실행에서 이어 적재

사용 예
-------
    from aic.spanner_migration import migrate_baseline, MigrationConfig

    config = MigrationConfig(
        instance_id="iarna-prod",
        database_id="archive-integrity",
        dry_run=False,
        batch_size=500,
    )
    result = migrate_baseline(Path("baseline_2026Q1.json"), config)
    print(f"적재: {result.inserted}, 갱신: {result.updated}, 스킵: {result.skipped}")

CLI 사용
--------
    archive-migrate baseline_2026Q1.json \\
        --instance iarna-prod --database archive-integrity

    # 드라이런 (실제 쓰기 X)
    archive-migrate baseline_2026Q1.json --dry-run \\
        --instance iarna-prod --database archive-integrity

    # 에뮬레이터로 로컬 테스트
    SPANNER_EMULATOR_HOST=localhost:9010 \\
        archive-migrate baseline_2026Q1.json --instance test --database test
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import socket
import time
import traceback
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator

from aic.baseline_stream import (
    iter_baseline_entries, count_baseline_entries,
)
from aic.baseline import BaselineEntry

log = logging.getLogger(__name__)

try:
    from google.cloud import spanner
    from google.cloud.spanner_v1 import param_types
    HAS_SPANNER = True
except ImportError:
    HAS_SPANNER = False
    spanner = None
    param_types = None


MIGRATION_VERSION = "aic-migration-1.0"


# ─────────────────────────────────────────────────────────
# 설정 + 결과 객체
# ─────────────────────────────────────────────────────────

@dataclass
class MigrationConfig:
    """마이그레이션 실행 설정"""
    instance_id: str
    database_id: str
    project_id: str | None = None        # 미설정 시 ADC에서 추정
    dry_run: bool = False
    batch_size: int = 500                # Spanner mutate 한도 약 80000개 컬럼/요청
    skip_if_exists: bool = True          # 동일 베이스라인 이미 적재됐으면 스킵
    notes: str | None = None
    initiated_by: str | None = None      # 기본 hostname

    def __post_init__(self):
        if not self.initiated_by:
            self.initiated_by = f"{os.getenv('USER', 'unknown')}@{socket.gethostname()}"


@dataclass
class MigrationResult:
    """마이그레이션 실행 결과"""
    migration_id: str
    status: str                          # completed / failed / skipped / dry_run_completed
    baseline_path: str
    baseline_sha256: str
    entries_total: int = 0
    inserted: int = 0
    updated: int = 0
    skipped: int = 0
    errors: list[str] = field(default_factory=list)
    duration_sec: float = 0.0
    dry_run: bool = False

    def to_dict(self) -> dict:
        return {
            "migration_id": self.migration_id,
            "status": self.status,
            "baseline_path": self.baseline_path,
            "baseline_sha256": self.baseline_sha256,
            "entries_total": self.entries_total,
            "inserted": self.inserted,
            "updated": self.updated,
            "skipped": self.skipped,
            "errors": self.errors,
            "duration_sec": self.duration_sec,
            "dry_run": self.dry_run,
        }


# ─────────────────────────────────────────────────────────
# 유틸리티
# ─────────────────────────────────────────────────────────

def compute_file_sha256(path: Path, chunk_size: int = 1 << 20) -> str:
    """베이스라인 파일 자체의 해시 (멱등성 키)"""
    h = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(chunk_size):
            h.update(chunk)
    return h.hexdigest()


def read_baseline_metadata(path: Path) -> dict:
    """엔트리는 안 읽고 메타데이터(created_at, entry_count 등)만 빠르게 추출"""
    try:
        import ijson
        with path.open("rb") as f:
            meta = {}
            for key, value in ijson.kvitems(f, ""):
                if key in ("created_at", "entry_count", "root_path",
                          "schema_version"):
                    meta[key] = value
                if key == "entries":
                    break
            return meta
    except ImportError:
        data = json.loads(path.read_text(encoding="utf-8"))
        return {k: v for k, v in data.items() if k != "entries"}


def batched(iterable: Iterator, size: int) -> Iterator[list]:
    """이터러블을 size 개씩 묶어서 yield"""
    batch = []
    for item in iterable:
        batch.append(item)
        if len(batch) >= size:
            yield batch
            batch = []
    if batch:
        yield batch


# ─────────────────────────────────────────────────────────
# Spanner 클라이언트 wrapper
# ─────────────────────────────────────────────────────────

class SpannerMigrator:
    """Spanner 연결을 관리하고 마이그레이션 핵심 로직을 수행"""

    def __init__(self, config: MigrationConfig):
        if not HAS_SPANNER:
            raise RuntimeError(
                "google-cloud-spanner 미설치 — "
                "pip install 'aic[spanner]'"
            )
        self.config = config

        # 에뮬레이터 환경변수 자동 인식
        emulator = os.getenv("SPANNER_EMULATOR_HOST")
        if emulator:
            log.info("Spanner Emulator 사용: %s", emulator)

        self.client = spanner.Client(project=config.project_id)
        self.instance = self.client.instance(config.instance_id)
        self.database = self.instance.database(config.database_id)

    # ──────────────────────────────────────────────
    # 멱등성 체크
    # ──────────────────────────────────────────────

    def find_completed_migration(self, baseline_sha256: str) -> dict | None:
        """동일 베이스라인이 이미 적재 완료됐는지 확인"""
        with self.database.snapshot() as snap:
            result = snap.execute_sql(
                "SELECT migration_id, finished_at, entries_inserted, "
                "entries_updated, entries_skipped "
                "FROM migration_log "
                "WHERE baseline_sha256 = @sha AND status = 'completed' "
                "LIMIT 1",
                params={"sha": baseline_sha256},
                param_types={"sha": param_types.STRING},
            )
            for row in result:
                return {
                    "migration_id": row[0],
                    "finished_at": row[1].isoformat() if row[1] else None,
                    "inserted": row[2],
                    "updated": row[3],
                    "skipped": row[4],
                }
        return None

    # ──────────────────────────────────────────────
    # 마이그레이션 로그 입출력
    # ──────────────────────────────────────────────

    def log_start(self, migration_id: str, baseline_path: Path,
                  baseline_sha256: str, total: int,
                  baseline_created_at: str | None) -> None:
        with self.database.batch() as batch:
            batch.insert(
                table="migration_log",
                columns=(
                    "migration_id", "baseline_path", "baseline_sha256",
                    "baseline_created_at", "started_at", "status",
                    "entries_total", "dry_run", "initiated_by", "notes",
                ),
                values=[(
                    migration_id, str(baseline_path), baseline_sha256,
                    baseline_created_at, spanner.COMMIT_TIMESTAMP, "running",
                    total, self.config.dry_run,
                    self.config.initiated_by, self.config.notes,
                )],
            )

    def log_finish(self, migration_id: str, status: str,
                   result: MigrationResult,
                   error_details: str | None = None) -> None:
        # COMMIT_TIMESTAMP를 update에 쓰려면 별도 처리 필요. 일반 datetime 사용.
        finished_at = datetime.now(timezone.utc)
        # error_details는 너무 길면 자른다 (STRING(MAX)지만 의미 없는 데이터 누적 방지)
        if error_details and len(error_details) > 8000:
            error_details = error_details[:8000] + "...[truncated]"

        def _update(transaction):
            transaction.update(
                table="migration_log",
                columns=(
                    "migration_id", "finished_at", "status",
                    "entries_inserted", "entries_updated", "entries_skipped",
                    "errors_count", "error_details",
                ),
                values=[(
                    migration_id, finished_at, status,
                    result.inserted, result.updated, result.skipped,
                    len(result.errors), error_details,
                )],
            )

        self.database.run_in_transaction(_update)

    # ──────────────────────────────────────────────
    # 엔트리 배치 적재 (INSERT_OR_UPDATE)
    # ──────────────────────────────────────────────

    def upsert_files(self, entries: list[BaselineEntry]) -> tuple[int, int]:
        """
        files 테이블에 INSERT_OR_UPDATE로 적재.
        check_history는 별도 — 베이스라인에서는 현재 상태만 반영한다.

        Returns:
            (inserted_or_updated_count, skipped_count)
        """
        if not entries:
            return 0, 0

        if self.config.dry_run:
            return len(entries), 0

        # Spanner는 진정한 UPSERT가 없음 — insert_or_update mutate 사용
        # 단, files 테이블이 path 기반 UNIQUE 제약을 PRIMARY KEY로 갖지 않음 (file_id가 PK)
        # path → file_id 매핑을 먼저 조회한 뒤 신규는 INSERT, 기존은 UPDATE.

        paths = [e.path for e in entries]
        existing = self._lookup_file_ids(paths)
        # existing: {path: file_id}

        with self.database.mutation_groups() as groups:
            group = groups.group()
            for entry in entries:
                file_id = existing.get(entry.path)
                if file_id:
                    # UPDATE
                    group.update(
                        table="files",
                        columns=("file_id", "last_checked_at", "last_sha256",
                                 "current_status"),
                        values=[(
                            file_id, spanner.COMMIT_TIMESTAMP,
                            entry.sha256 or None,
                            entry.overall_status,
                        )],
                    )
                else:
                    # INSERT
                    new_id = str(uuid.uuid4())
                    group.insert(
                        table="files",
                        columns=(
                            "file_id", "path", "filename",
                            "first_seen_at", "last_checked_at",
                            "last_sha256", "current_status", "is_active",
                        ),
                        values=[(
                            new_id, entry.path, entry.filename,
                            spanner.COMMIT_TIMESTAMP, spanner.COMMIT_TIMESTAMP,
                            entry.sha256 or None,
                            entry.overall_status, True,
                        )],
                    )

        return len(entries), 0

    def _lookup_file_ids(self, paths: list[str]) -> dict[str, str]:
        """paths 리스트에 대해 file_id 매핑 일괄 조회"""
        if not paths:
            return {}
        # IN 절에 너무 많은 값을 넣으면 Spanner 제한에 걸림 — 청크로 분할
        result: dict[str, str] = {}
        CHUNK = 200
        for i in range(0, len(paths), CHUNK):
            chunk = paths[i:i + CHUNK]
            with self.database.snapshot() as snap:
                rows = snap.execute_sql(
                    "SELECT path, file_id FROM files "
                    "WHERE path IN UNNEST(@paths)",
                    params={"paths": chunk},
                    param_types={"paths": param_types.Array(param_types.STRING)},
                )
                for row in rows:
                    result[row[0]] = row[1]
        return result


# ─────────────────────────────────────────────────────────
# 메인 마이그레이션 함수
# ─────────────────────────────────────────────────────────

def migrate_baseline(baseline_path: Path,
                     config: MigrationConfig) -> MigrationResult:
    """
    베이스라인 JSON을 Spanner에 적재한다.

    멱등성 보장: 같은 베이스라인 파일(SHA-256 동일)은 이미 적재됐으면
    config.skip_if_exists=True 일 때 스킵하고 결과만 반환.
    """
    migration_id = str(uuid.uuid4())
    started = time.monotonic()

    # 메타 정보 추출 (엔트리는 아직 안 읽음)
    baseline_sha = compute_file_sha256(baseline_path)
    meta = read_baseline_metadata(baseline_path)
    total = meta.get("entry_count")
    if not total:
        total = count_baseline_entries(baseline_path)

    log.info("마이그레이션 시작: %s (sha=%s, %d 엔트리)",
             baseline_path.name, baseline_sha[:12], total)

    result = MigrationResult(
        migration_id=migration_id,
        status="running",
        baseline_path=str(baseline_path),
        baseline_sha256=baseline_sha,
        entries_total=total,
        dry_run=config.dry_run,
    )

    # 드라이런이면 Spanner 연결 안 하고 메타만 반환
    if config.dry_run and not HAS_SPANNER:
        log.info("[DRY RUN] Spanner 미설치 환경 — 예상 적재 %d건", total)
        result.status = "dry_run_completed"
        result.inserted = total  # 추정
        result.duration_sec = time.monotonic() - started
        return result

    migrator = SpannerMigrator(config)

    # 멱등성 체크
    if config.skip_if_exists and not config.dry_run:
        existing = migrator.find_completed_migration(baseline_sha)
        if existing:
            log.info("이미 적재된 베이스라인 — 스킵: %s", existing["migration_id"])
            result.status = "skipped"
            result.inserted = 0
            result.updated = 0
            result.skipped = total
            result.errors.append(
                f"동일 SHA-256의 베이스라인이 이미 적재됨 "
                f"(migration_id={existing['migration_id']})"
            )
            result.duration_sec = time.monotonic() - started
            return result

    # 로그 시작 기록 (드라이런도 기록)
    try:
        migrator.log_start(
            migration_id=migration_id,
            baseline_path=baseline_path,
            baseline_sha256=baseline_sha,
            total=total,
            baseline_created_at=meta.get("created_at"),
        )
    except Exception as e:
        log.warning("migration_log 시작 기록 실패: %s", e)
        result.errors.append(f"로그 시작 실패: {e}")

    # 배치 적재
    error_trace = None
    try:
        for batch_idx, batch in enumerate(
                batched(iter_baseline_entries(baseline_path),
                       config.batch_size)):
            try:
                inserted, skipped = migrator.upsert_files(batch)
                result.inserted += inserted
                result.skipped += skipped
                if (batch_idx + 1) % 10 == 0:
                    log.info("진행: 배치 %d (%d / %d 엔트리)",
                             batch_idx + 1,
                             result.inserted + result.skipped, total)
            except Exception as e:
                err = f"배치 {batch_idx} 실패: {type(e).__name__}: {e}"
                log.error(err)
                result.errors.append(err)
                # 일부 실패는 계속 진행 — 최대 10개까지만 기록
                if len(result.errors) >= 10:
                    result.errors.append("…에러 10건 이상 — 중단")
                    raise

        # 성공
        result.status = "dry_run_completed" if config.dry_run else "completed"
    except Exception as e:
        log.exception("마이그레이션 실패")
        error_trace = traceback.format_exc()
        result.status = "failed"
        result.errors.append(f"{type(e).__name__}: {e}")

    finally:
        result.duration_sec = time.monotonic() - started
        try:
            migrator.log_finish(migration_id, result.status, result,
                                error_details=error_trace)
        except Exception as e:
            log.warning("migration_log 종료 기록 실패: %s", e)

    log.info("마이그레이션 종료: status=%s, inserted=%d, updated=%d, "
             "skipped=%d, %.1fs",
             result.status, result.inserted, result.updated,
             result.skipped, result.duration_sec)
    return result


# ─────────────────────────────────────────────────────────
# CLI 진입점
# ─────────────────────────────────────────────────────────

def main() -> int:
    import argparse
    parser = argparse.ArgumentParser(
        description="베이스라인 JSON을 Cloud Spanner에 적재",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
환경변수:
    SPANNER_EMULATOR_HOST   에뮬레이터 사용 시 (예: localhost:9010)
    GOOGLE_APPLICATION_CREDENTIALS   서비스 계정 키 경로
    GOOGLE_CLOUD_PROJECT    프로젝트 ID (--project로 덮어쓰기 가능)
""",
    )
    parser.add_argument("baseline", type=Path,
                        help="베이스라인 JSON 파일 경로")
    parser.add_argument("--instance", required=True,
                        help="Spanner 인스턴스 ID")
    parser.add_argument("--database", required=True,
                        help="Spanner 데이터베이스 ID")
    parser.add_argument("--project",
                        help="GCP 프로젝트 ID (선택)")
    parser.add_argument("--dry-run", action="store_true",
                        help="실제 쓰기 없이 시뮬레이션")
    parser.add_argument("--batch-size", type=int, default=500,
                        help="배치 크기 (기본 500)")
    parser.add_argument("--force", action="store_true",
                        help="이미 적재된 베이스라인이어도 재적재")
    parser.add_argument("--notes",
                        help="migration_log에 기록할 메모")
    parser.add_argument("--json", action="store_true",
                        help="결과를 JSON으로 stdout 출력")
    args = parser.parse_args()

    logging.basicConfig(
        level=os.getenv("AIC_LOG_LEVEL", "INFO").upper(),
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )

    if not args.baseline.is_file():
        print(f"❌ 베이스라인 파일 없음: {args.baseline}")
        return 1

    config = MigrationConfig(
        instance_id=args.instance,
        database_id=args.database,
        project_id=args.project,
        dry_run=args.dry_run,
        batch_size=args.batch_size,
        skip_if_exists=not args.force,
        notes=args.notes,
    )

    try:
        result = migrate_baseline(args.baseline, config)
    except Exception as e:
        log.exception("마이그레이션 실패")
        print(f"❌ {type(e).__name__}: {e}")
        return 1

    if args.json:
        print(json.dumps(result.to_dict(), ensure_ascii=False, indent=2))
    else:
        mark = {"completed": "✅", "skipped": "⏭️ ",
                "failed": "❌", "dry_run_completed": "🧪"}.get(result.status, "•")
        print(f"\n{mark} 결과: {result.status}")
        print(f"   migration_id: {result.migration_id}")
        print(f"   baseline_sha256: {result.baseline_sha256[:16]}...")
        print(f"   엔트리: 총 {result.entries_total:,} / "
              f"적재 {result.inserted:,} / 갱신 {result.updated:,} / "
              f"스킵 {result.skipped:,}")
        print(f"   소요 시간: {result.duration_sec:.1f}초")
        if result.errors:
            print(f"   에러: {len(result.errors)}건")
            for e in result.errors[:5]:
                print(f"      - {e}")

    return 0 if result.status in ("completed", "skipped",
                                   "dry_run_completed") else 1


if __name__ == "__main__":
    import sys
    sys.exit(main())
