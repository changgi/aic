"""
test_spanner_migration.py — 마이그레이션 모듈 테스트
=====================================================
실제 Spanner 없이도 테스트 가능하도록 Mock 위주.
실제 에뮬레이터 연동은 별도 integration 디렉토리 또는 CI 환경에서.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))
import aic  # noqa: F401

from aic.spanner_migration import (
    MigrationConfig, MigrationResult,
    compute_file_sha256, read_baseline_metadata, batched,
    migrate_baseline, HAS_SPANNER,
)


# ─────────────────────────────────────────────────────────
# 픽스처
# ─────────────────────────────────────────────────────────

def _make_baseline(path: Path, n: int = 10,
                   created_at: str = "2026-01-15T10:00:00") -> None:
    entries = []
    for i in range(n):
        entries.append({
            "path": f"/archive/file_{i:04d}.txt",
            "filename": f"file_{i:04d}.txt",
            "size_bytes": 100 + i,
            "sha256": hex(i)[2:].zfill(64),
            "md5": hex(i)[2:].zfill(32),
            "detected_label": "txt",
            "detected_mime": "text/plain",
            "overall_status": "intact",
            "recorded_at": created_at,
        })
    path.write_text(json.dumps({
        "schema_version": 1,
        "created_at": created_at,
        "entry_count": n,
        "root_path": "/archive",
        "entries": entries,
    }, ensure_ascii=False), encoding="utf-8")


@pytest.fixture
def baseline_file(tmp_path):
    bl = tmp_path / "baseline_2026Q1.json"
    _make_baseline(bl, n=20)
    return bl


# ─────────────────────────────────────────────────────────
# 헬퍼 함수 테스트
# ─────────────────────────────────────────────────────────

class TestHelpers:
    def test_compute_file_sha256_deterministic(self, baseline_file):
        h1 = compute_file_sha256(baseline_file)
        h2 = compute_file_sha256(baseline_file)
        assert h1 == h2
        assert len(h1) == 64

    def test_compute_file_sha256_changes_on_edit(self, baseline_file, tmp_path):
        h1 = compute_file_sha256(baseline_file)
        # 같은 내용을 다시 만들면 같아야 함
        same = tmp_path / "same.json"
        same.write_bytes(baseline_file.read_bytes())
        assert compute_file_sha256(same) == h1
        # 내용을 바꾸면 달라져야 함
        modified = tmp_path / "modified.json"
        modified.write_bytes(baseline_file.read_bytes() + b"\n")
        assert compute_file_sha256(modified) != h1

    def test_read_metadata_extracts_fields(self, baseline_file):
        meta = read_baseline_metadata(baseline_file)
        assert meta["entry_count"] == 20
        assert meta["created_at"] == "2026-01-15T10:00:00"
        assert meta["root_path"] == "/archive"
        # entries는 메타에 포함되면 안 됨 (대용량이라 의도적으로 제외)
        assert "entries" not in meta

    def test_batched(self):
        result = list(batched(iter(range(10)), 3))
        assert result == [[0, 1, 2], [3, 4, 5], [6, 7, 8], [9]]

    def test_batched_empty(self):
        assert list(batched(iter([]), 5)) == []

    def test_batched_exact_size(self):
        result = list(batched(iter(range(6)), 3))
        assert result == [[0, 1, 2], [3, 4, 5]]


# ─────────────────────────────────────────────────────────
# 설정 객체
# ─────────────────────────────────────────────────────────

class TestMigrationConfig:
    def test_initiated_by_default(self):
        config = MigrationConfig(instance_id="i", database_id="d")
        assert config.initiated_by  # 비어있지 않음
        assert "@" in config.initiated_by  # user@hostname 형식

    def test_initiated_by_override(self):
        config = MigrationConfig(
            instance_id="i", database_id="d",
            initiated_by="custom-user",
        )
        assert config.initiated_by == "custom-user"

    def test_default_batch_size(self):
        config = MigrationConfig(instance_id="i", database_id="d")
        assert config.batch_size == 500
        assert config.skip_if_exists is True
        assert config.dry_run is False


# ─────────────────────────────────────────────────────────
# 드라이런 — Spanner 미설치 환경
# ─────────────────────────────────────────────────────────

class TestDryRun:
    def test_dry_run_without_spanner(self, baseline_file, monkeypatch):
        """Spanner 미설치라도 드라이런은 동작"""
        monkeypatch.setattr("aic.spanner_migration.HAS_SPANNER", False)
        config = MigrationConfig(
            instance_id="test", database_id="test", dry_run=True,
        )
        result = migrate_baseline(baseline_file, config)
        assert result.status == "dry_run_completed"
        assert result.entries_total == 20
        assert result.dry_run is True
        assert len(result.baseline_sha256) == 64

    def test_dry_run_result_has_all_fields(self, baseline_file, monkeypatch):
        monkeypatch.setattr("aic.spanner_migration.HAS_SPANNER", False)
        config = MigrationConfig(
            instance_id="test", database_id="test", dry_run=True,
        )
        result = migrate_baseline(baseline_file, config)
        d = result.to_dict()
        for key in ("migration_id", "status", "baseline_path",
                    "baseline_sha256", "entries_total", "inserted",
                    "updated", "skipped", "errors", "duration_sec", "dry_run"):
            assert key in d, f"누락된 필드: {key}"


# ─────────────────────────────────────────────────────────
# Spanner Mock 테스트 — 멱등성·배치 로직 검증
# ─────────────────────────────────────────────────────────

class TestSpannerMigrationWithMock:
    """Spanner 클라이언트를 Mock으로 치환해서 로직만 검증"""

    @pytest.fixture
    def mock_spanner(self, monkeypatch):
        """SpannerMigrator의 모든 Spanner 호출을 Mock으로"""
        monkeypatch.setattr("aic.spanner_migration.HAS_SPANNER", True)

        mock_client = MagicMock()
        mock_db = MagicMock()
        mock_client.instance.return_value.database.return_value = mock_db

        # snapshot context manager
        mock_snap = MagicMock()
        mock_db.snapshot.return_value.__enter__.return_value = mock_snap
        mock_db.snapshot.return_value.__exit__.return_value = False

        # batch context manager
        mock_batch = MagicMock()
        mock_db.batch.return_value.__enter__.return_value = mock_batch
        mock_db.batch.return_value.__exit__.return_value = False

        # mutation_groups context manager
        mock_groups = MagicMock()
        mock_db.mutation_groups.return_value.__enter__.return_value = mock_groups
        mock_db.mutation_groups.return_value.__exit__.return_value = False

        # run_in_transaction은 콜백을 그대로 실행
        def run_in_transaction(callback):
            return callback(mock_batch)
        mock_db.run_in_transaction.side_effect = run_in_transaction

        monkeypatch.setattr("aic.spanner_migration.spanner",
                           MagicMock(Client=MagicMock(return_value=mock_client),
                                     COMMIT_TIMESTAMP="MOCK_TS"))
        # param_types도 mock
        mock_param_types = MagicMock()
        mock_param_types.STRING = "STRING"
        mock_param_types.Array = lambda t: f"Array<{t}>"
        monkeypatch.setattr("aic.spanner_migration.param_types",
                           mock_param_types)

        return {
            "client": mock_client,
            "db": mock_db,
            "snap": mock_snap,
            "batch": mock_batch,
            "groups": mock_groups,
        }

    def test_skip_if_exists(self, baseline_file, mock_spanner):
        """이미 적재된 베이스라인이면 스킵"""
        # find_completed_migration이 결과를 반환하도록 설정
        mock_spanner["snap"].execute_sql.return_value = iter([
            ("existing-migration-id", None, 100, 0, 0),
        ])

        config = MigrationConfig(
            instance_id="test", database_id="test",
            skip_if_exists=True,
        )
        result = migrate_baseline(baseline_file, config)
        assert result.status == "skipped"
        assert result.skipped == 20
        assert any("이미 적재" in e for e in result.errors)

    def test_force_reapply(self, baseline_file, mock_spanner):
        """skip_if_exists=False이면 이미 있어도 재적재 진행"""
        mock_spanner["snap"].execute_sql.return_value = iter([])  # 매번 빈 결과

        config = MigrationConfig(
            instance_id="test", database_id="test",
            skip_if_exists=False,
        )
        result = migrate_baseline(baseline_file, config)
        # mock 환경에서 status는 completed
        assert result.status == "completed"
        assert result.inserted == 20

    def test_inserts_new_entries(self, baseline_file, mock_spanner):
        """기존에 없는 경로는 INSERT"""
        # 기존 path 없음
        mock_spanner["snap"].execute_sql.return_value = iter([])

        config = MigrationConfig(instance_id="test", database_id="test")
        result = migrate_baseline(baseline_file, config)

        # mutation_groups가 호출됐어야 함
        assert mock_spanner["db"].mutation_groups.called
        assert result.status == "completed"
        assert result.inserted == 20

    def test_migration_log_written(self, baseline_file, mock_spanner):
        """migration_log에 시작/종료 기록이 들어가야 함"""
        mock_spanner["snap"].execute_sql.return_value = iter([])

        config = MigrationConfig(instance_id="test", database_id="test")
        migrate_baseline(baseline_file, config)

        # log_start에서 batch.insert 호출 (migration_log INSERT)
        insert_calls = [c for c in mock_spanner["batch"].insert.call_args_list
                        if c.kwargs.get("table") == "migration_log"
                        or (c.args and c.args[0] == "migration_log")]
        # 한 번은 호출됐어야 함
        assert mock_spanner["batch"].insert.called

        # log_finish는 run_in_transaction을 거쳐 update 호출
        assert mock_spanner["db"].run_in_transaction.called


# ─────────────────────────────────────────────────────────
# 통합 — CLI 진입점
# ─────────────────────────────────────────────────────────

class TestCli:
    def test_cli_help(self):
        """archive-migrate --help가 에러 없이 실행"""
        from aic.spanner_migration import main
        import sys
        old_argv = sys.argv
        try:
            sys.argv = ["aic-migrate", "--help"]
            with pytest.raises(SystemExit) as exc_info:
                main()
            assert exc_info.value.code == 0
        finally:
            sys.argv = old_argv

    def test_cli_missing_file(self, monkeypatch, capsys):
        """존재하지 않는 베이스라인 경로 → 1 반환"""
        from aic.spanner_migration import main
        import sys
        old_argv = sys.argv
        try:
            sys.argv = ["aic-migrate", "/nonexistent/file.json",
                       "--instance", "i", "--database", "d", "--dry-run"]
            rc = main()
            assert rc == 1
            captured = capsys.readouterr()
            assert "없음" in captured.out
        finally:
            sys.argv = old_argv

    def test_cli_dry_run_json_output(self, baseline_file, monkeypatch,
                                      capsys):
        """--dry-run --json 으로 결과 출력"""
        monkeypatch.setattr("aic.spanner_migration.HAS_SPANNER", False)
        from aic.spanner_migration import main
        import sys
        old_argv = sys.argv
        try:
            sys.argv = ["aic-migrate", str(baseline_file),
                       "--instance", "i", "--database", "d",
                       "--dry-run", "--json"]
            rc = main()
            assert rc == 0
            captured = capsys.readouterr()
            # stdout이 유효한 JSON이어야 함
            data = json.loads(captured.out)
            assert data["status"] == "dry_run_completed"
            assert data["entries_total"] == 20
        finally:
            sys.argv = old_argv


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-v", "--tb=short"]))
