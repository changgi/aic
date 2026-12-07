-- ═══════════════════════════════════════════════════════════════
-- Migration tracking — 베이스라인 JSON → Spanner 적재 이력
-- ═══════════════════════════════════════════════════════════════
-- 기존 spanner_schema.sql 적용 후, 이 파일을 추가로 적용한다.
--
--   gcloud spanner databases ddl update <DB> --instance=<INSTANCE> \
--       --ddl-file=spanner_migration_schema.sql
-- ═══════════════════════════════════════════════════════════════


-- ────────────────────────────────────────────────────────────────
-- 1. 마이그레이션 로그 — 베이스라인 JSON을 Spanner에 적재한 이력
-- ────────────────────────────────────────────────────────────────
CREATE TABLE migration_log (
  migration_id      STRING(36)   NOT NULL,
  baseline_path     STRING(1024) NOT NULL,    -- 원본 JSON 경로 또는 식별자
  baseline_sha256   STRING(64),               -- 베이스라인 파일 자체의 해시 (멱등성 키)
  baseline_created_at TIMESTAMP,              -- JSON 메타데이터의 created_at

  started_at        TIMESTAMP    NOT NULL OPTIONS (allow_commit_timestamp=true),
  finished_at       TIMESTAMP,
  status            STRING(20)   NOT NULL,    -- pending / running / completed / failed / skipped

  entries_total     INT64,
  entries_inserted  INT64        DEFAULT (0),
  entries_updated   INT64        DEFAULT (0),
  entries_skipped   INT64        DEFAULT (0),
  errors_count      INT64        DEFAULT (0),

  dry_run           BOOL         NOT NULL DEFAULT (false),
  initiated_by      STRING(128),
  notes             STRING(2048),
  error_details     STRING(MAX),              -- 실패 시 스택트레이스 등
) PRIMARY KEY (migration_id);

-- 같은 베이스라인 SHA-256에 대해 이미 완료된 마이그레이션이 있는지
-- 빠르게 조회하기 위한 인덱스
CREATE INDEX idx_migration_baseline_sha
  ON migration_log (baseline_sha256, status)
  WHERE baseline_sha256 IS NOT NULL;

CREATE INDEX idx_migration_started
  ON migration_log (started_at DESC);


-- ────────────────────────────────────────────────────────────────
-- 활용 쿼리
-- ────────────────────────────────────────────────────────────────
--
-- 이 베이스라인이 이미 마이그레이션됐는지 확인:
--   SELECT migration_id, status, finished_at
--   FROM migration_log
--   WHERE baseline_sha256 = '...' AND status = 'completed';
--
-- 최근 마이그레이션 활동:
--   SELECT migration_id, baseline_path, status,
--          entries_inserted, entries_updated,
--          TIMESTAMP_DIFF(finished_at, started_at, SECOND) AS duration_sec
--   FROM migration_log
--   ORDER BY started_at DESC LIMIT 20;
--
-- 실패한 마이그레이션 (재시도 대상):
--   SELECT migration_id, baseline_path, error_details
--   FROM migration_log
--   WHERE status = 'failed' AND started_at > TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL 7 DAY);
