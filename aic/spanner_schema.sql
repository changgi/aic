-- ═══════════════════════════════════════════════════════════════
-- Archive Integrity Checker — Cloud Spanner Schema for IARNA
-- ═══════════════════════════════════════════════════════════════
-- 기록물 무결성 검사 결과의 시계열 저장 및 변조 추적용 스키마.
--
-- 적용 대상: Cloud Spanner (Google Cloud)
-- 권장 리전: asia-northeast3 (Seoul)
--
-- 사용법:
--   gcloud spanner databases ddl update <DB> --instance=<INSTANCE> \
--       --ddl-file=archive_integrity_schema.sql
-- ═══════════════════════════════════════════════════════════════


-- ────────────────────────────────────────────────────────────────
-- 1. 파일 마스터 — 검사 대상 파일의 고유 식별자
-- ────────────────────────────────────────────────────────────────
CREATE TABLE files (
  file_id           STRING(36)   NOT NULL,  -- UUID v4
  path              STRING(1024) NOT NULL,  -- 절대 경로
  filename          STRING(255)  NOT NULL,
  first_seen_at     TIMESTAMP    NOT NULL OPTIONS (allow_commit_timestamp=true),
  last_checked_at   TIMESTAMP,
  last_sha256       STRING(64),             -- 최근 검사 시 해시 (빠른 조회용)
  current_status    STRING(20),             -- 최신 overall_status
  is_active         BOOL             NOT NULL DEFAULT (true),  -- 삭제 여부
  archive_id        STRING(64),             -- 기록물 분류번호 (선택)
  retention_class   STRING(20),             -- 보존기간 분류 (선택)
) PRIMARY KEY (file_id);

-- 경로 기반 검색용 인덱스
CREATE INDEX idx_files_path ON files (path);
CREATE INDEX idx_files_status ON files (current_status, is_active);
CREATE INDEX idx_files_archive ON files (archive_id) WHERE archive_id IS NOT NULL;


-- ────────────────────────────────────────────────────────────────
-- 2. 검사 이력 — 시계열로 누적 (INTERLEAVE로 부모와 동일 노드 저장)
-- ────────────────────────────────────────────────────────────────
CREATE TABLE check_history (
  file_id           STRING(36)   NOT NULL,
  checked_at        TIMESTAMP    NOT NULL OPTIONS (allow_commit_timestamp=true),

  -- 해시 (변조 추적 핵심)
  sha256            STRING(64),
  md5               STRING(32),

  -- 파일 속성
  size_bytes        INT64,
  declared_extension STRING(16),

  -- Magika 분류
  detected_label    STRING(64),
  detected_mime     STRING(128),
  detected_group    STRING(32),
  detection_score   FLOAT64,
  extension_match   BOOL,

  -- 무결성 판정
  file_status       STRING(20),  -- intact / corrupted / suspicious / ...
  content_status    STRING(20),
  overall_status    STRING(20),

  -- 상세
  errors            ARRAY<STRING(512)>,
  warnings          ARRAY<STRING(512)>,
  metadata_json     JSON,        -- 형식별 메타데이터 (PDF 페이지수 등)

  -- 감사
  checker_version   STRING(32),  -- 'aic-1.0'
  checker_host      STRING(128),
) PRIMARY KEY (file_id, checked_at DESC),
  INTERLEAVE IN PARENT files ON DELETE CASCADE;

-- 상태별 최근 검사 빠른 조회
CREATE INDEX idx_check_status_time ON check_history (overall_status, checked_at DESC);

-- sha256 기반 역방향 조회 (MOVED 탐지에 사용)
CREATE INDEX idx_check_sha256 ON check_history (sha256, checked_at DESC)
  WHERE sha256 IS NOT NULL;


-- ────────────────────────────────────────────────────────────────
-- 3. 변조 이벤트 — 베이스라인 비교에서 발견된 critical 변화
-- ────────────────────────────────────────────────────────────────
CREATE TABLE tamper_events (
  event_id          STRING(36)   NOT NULL,
  file_id           STRING(36)   NOT NULL,
  detected_at       TIMESTAMP    NOT NULL OPTIONS (allow_commit_timestamp=true),

  event_type        STRING(20)   NOT NULL,  -- MODIFIED / DEGRADED / REMOVED / MOVED / ADDED
  severity          STRING(20)   NOT NULL,  -- critical / warning / info

  -- 변화 내용
  old_sha256        STRING(64),
  new_sha256        STRING(64),
  old_size_bytes    INT64,
  new_size_bytes    INT64,
  old_status        STRING(20),
  new_status        STRING(20),
  old_path          STRING(1024),           -- MOVED 시
  new_path          STRING(1024),

  -- 베이스라인 정보
  baseline_ref      STRING(255),            -- 베이스라인 파일/스냅샷 ID
  baseline_recorded_at TIMESTAMP,

  -- 처리 상태
  resolved          BOOL         NOT NULL DEFAULT (false),
  resolved_at       TIMESTAMP,
  resolved_by       STRING(128),
  resolution_note   STRING(1024),

  details_json      JSON,
) PRIMARY KEY (event_id);

-- 미해결 critical 이벤트 모니터링용
CREATE INDEX idx_tamper_unresolved ON tamper_events (severity, detected_at DESC)
  WHERE resolved = false;
CREATE INDEX idx_tamper_by_file ON tamper_events (file_id, detected_at DESC);


-- ────────────────────────────────────────────────────────────────
-- 4. 검사 배치 — 한 번의 일괄 검사를 묶는 단위 (감사 추적용)
-- ────────────────────────────────────────────────────────────────
CREATE TABLE check_batches (
  batch_id          STRING(36)   NOT NULL,
  started_at        TIMESTAMP    NOT NULL OPTIONS (allow_commit_timestamp=true),
  finished_at       TIMESTAMP,

  root_path         STRING(1024) NOT NULL,
  file_count        INT64,
  total_bytes       INT64,

  intact_count      INT64        DEFAULT (0),
  corrupted_count   INT64        DEFAULT (0),
  suspicious_count  INT64        DEFAULT (0),
  unreadable_count  INT64        DEFAULT (0),

  baseline_ref      STRING(255),           -- 비교 대상 베이스라인
  initiated_by      STRING(128),           -- 사용자/시스템
  checker_version   STRING(32),
  notes             STRING(2048),
) PRIMARY KEY (batch_id);

CREATE INDEX idx_batches_time ON check_batches (started_at DESC);


-- ═══════════════════════════════════════════════════════════════
-- 활용 쿼리 예시
-- ═══════════════════════════════════════════════════════════════
--
-- 1) 최근 30일 변조 이벤트
--    SELECT event_type, COUNT(*) AS n
--    FROM tamper_events
--    WHERE detected_at > TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL 30 DAY)
--    GROUP BY event_type;
--
-- 2) 특정 파일의 변경 이력
--    SELECT checked_at, sha256, overall_status, errors
--    FROM check_history
--    WHERE file_id = '...' ORDER BY checked_at DESC LIMIT 20;
--
-- 3) 미해결 critical 알림 대상
--    SELECT e.*, f.path
--    FROM tamper_events e JOIN files f USING (file_id)
--    WHERE e.severity = 'critical' AND e.resolved = false
--    ORDER BY e.detected_at DESC;
--
-- 4) 같은 sha256을 가진 파일 (중복 탐지)
--    SELECT sha256, ARRAY_AGG(DISTINCT path) AS paths, COUNT(*) AS dup_count
--    FROM check_history h JOIN files f USING (file_id)
--    WHERE h.checked_at = (
--      SELECT MAX(checked_at) FROM check_history WHERE file_id = h.file_id
--    )
--    GROUP BY sha256
--    HAVING COUNT(*) > 1;
--
-- 5) 보존기간별 손상률
--    SELECT f.retention_class,
--           COUNTIF(f.current_status = 'corrupted') / COUNT(*) AS corruption_rate
--    FROM files f WHERE is_active GROUP BY f.retention_class;
