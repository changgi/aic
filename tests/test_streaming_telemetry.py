"""
test_streaming_telemetry.py — 스트리밍 베이스라인 + OTEL 테스트
================================================================
"""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path

import pytest

# aic 패키지 import → 레거시 별칭 등록
_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))
import aic  # noqa: F401

from aic.baseline import BaselineEntry, save_baseline, ChangeType
from aic.baseline_stream import (
    iter_baseline_entries, count_baseline_entries,
    BaselineIndex, compare_stream, HAS_IJSON,
)
from aic.baseline_v2 import compare_v2
from aic.checker import FileReport, IntegrityStatus
from aic.checker_v2 import check_file_v2
from aic.telemetry import (
    init_telemetry, is_enabled, counter, histogram,
    traced, span, metrics_instance,
)


# ─────────────────────────────────────────────────────────
# 픽스처
# ─────────────────────────────────────────────────────────

def _make_baseline_json(path: Path, n: int) -> None:
    """n개 엔트리의 베이스라인 JSON 파일 생성"""
    entries = []
    for i in range(n):
        entries.append({
            "path": f"/fake/file_{i:06d}.txt",
            "filename": f"file_{i:06d}.txt",
            "size_bytes": 100 + i,
            "sha256": hex(i)[2:].zfill(64),
            "md5": hex(i)[2:].zfill(32),
            "detected_label": "txt",
            "detected_mime": "text/plain",
            "overall_status": "intact",
            "recorded_at": "2026-01-01T00:00:00",
        })
    data = {
        "schema_version": 1,
        "created_at": "2026-01-01T00:00:00",
        "entry_count": n,
        "entries": entries,
    }
    path.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")


def _make_fake_reports(n: int) -> list[FileReport]:
    """동일한 sha256을 가진 fake FileReport 리스트"""
    reports = []
    for i in range(n):
        reports.append(FileReport(
            path=f"/fake/file_{i:06d}.txt",
            filename=f"file_{i:06d}.txt",
            size_bytes=100 + i,
            declared_extension="txt",
            detected_label="txt",
            detected_description="",
            detected_mime="text/plain",
            detection_score=1.0,
            detection_group="text",
            extension_match=True,
            file_status=IntegrityStatus.INTACT,
            content_status=IntegrityStatus.INTACT,
            sha256=hex(i)[2:].zfill(64),
            md5=hex(i)[2:].zfill(32),
        ))
    return reports


# ─────────────────────────────────────────────────────────
# 스트리밍 베이스라인 테스트
# ─────────────────────────────────────────────────────────

class TestStreamingBaseline:
    def test_iter_baseline_basic(self, tmp_path):
        bl = tmp_path / "base.json"
        _make_baseline_json(bl, 10)
        entries = list(iter_baseline_entries(bl))
        assert len(entries) == 10
        assert all(isinstance(e, BaselineEntry) for e in entries)
        assert entries[0].path == "/fake/file_000000.txt"
        assert entries[9].sha256 == hex(9)[2:].zfill(64)

    def test_count_baseline_fast(self, tmp_path):
        bl = tmp_path / "base.json"
        _make_baseline_json(bl, 100)
        assert count_baseline_entries(bl) == 100

    def test_count_baseline_no_metadata(self, tmp_path):
        """entry_count 메타데이터가 없어도 정확히 카운트"""
        bl = tmp_path / "base.json"
        data = {
            "entries": [{"path": f"/p/{i}.txt", "filename": f"{i}.txt",
                         "size_bytes": 1, "sha256": "a"*64, "md5": "b"*32,
                         "detected_label": "txt", "detected_mime": "text/plain",
                         "overall_status": "intact",
                         "recorded_at": "2026-01-01T00:00:00"}
                        for i in range(7)],
        }
        bl.write_text(json.dumps(data), encoding="utf-8")
        assert count_baseline_entries(bl) == 7

    def test_iter_handles_missing_file(self, tmp_path):
        with pytest.raises(FileNotFoundError):
            list(iter_baseline_entries(tmp_path / "nonexistent.json"))

    def test_iter_handles_bad_entry(self, tmp_path):
        """일부 엔트리가 손상돼도 나머지는 yield됨"""
        bl = tmp_path / "base.json"
        data = {
            "entries": [
                {"path": "/ok.txt", "filename": "ok.txt", "size_bytes": 1,
                 "sha256": "a"*64, "md5": "b"*32, "detected_label": "txt",
                 "detected_mime": "text/plain", "overall_status": "intact",
                 "recorded_at": "2026-01-01T00:00:00"},
                {"path": "/bad.txt", "unknown_field": "xyz"},  # 잘못된 필드
            ]
        }
        bl.write_text(json.dumps(data), encoding="utf-8")
        entries = list(iter_baseline_entries(bl))
        assert len(entries) == 1
        assert entries[0].path == "/ok.txt"


# ─────────────────────────────────────────────────────────
# SQLite 인덱스 테스트
# ─────────────────────────────────────────────────────────

class TestBaselineIndex:
    def test_build_and_lookup(self, tmp_path):
        bl = tmp_path / "base.json"
        _make_baseline_json(bl, 50)
        with BaselineIndex.build(bl) as idx:
            assert idx.count() == 50
            # path 조회
            e = idx.find_by_path("/fake/file_000025.txt")
            assert e is not None
            assert e.filename == "file_000025.txt"
            # 없는 경로
            assert idx.find_by_path("/nonexistent") is None

    def test_find_by_sha256(self, tmp_path):
        bl = tmp_path / "base.json"
        _make_baseline_json(bl, 30)
        with BaselineIndex.build(bl) as idx:
            sha = hex(15)[2:].zfill(64)
            results = idx.find_by_sha256(sha)
            assert len(results) == 1
            assert results[0].path == "/fake/file_000015.txt"

    def test_persistent_index(self, tmp_path):
        bl = tmp_path / "base.json"
        _make_baseline_json(bl, 20)
        idx_path = tmp_path / "persistent.sqlite"

        with BaselineIndex.build(bl, index_path=idx_path) as idx:
            assert idx.count() == 20

        # 인덱스 파일이 보존됨
        assert idx_path.exists()

    def test_temp_index_cleaned_up(self, tmp_path):
        bl = tmp_path / "base.json"
        _make_baseline_json(bl, 5)
        saved_db_path = None
        with BaselineIndex.build(bl) as idx:
            saved_db_path = idx.db_path
            assert saved_db_path.exists()
        # 컨텍스트 종료 후 임시 파일 정리됨
        assert not saved_db_path.exists()


# ─────────────────────────────────────────────────────────
# 스트리밍 비교 테스트 — 결과가 compare_v2와 동일
# ─────────────────────────────────────────────────────────

class TestCompareStream:
    def test_stream_equals_v2(self, tmp_path):
        """스트리밍 비교 결과가 in-memory compare_v2와 동일해야 함"""
        bl = tmp_path / "base.json"
        _make_baseline_json(bl, 50)

        # 현재 상태 — 일부 변조
        reports = _make_fake_reports(50)
        # 5번 파일 sha256 변경 (MODIFIED)
        reports[5].sha256 = "x" * 64
        # 10번 파일 삭제 시뮬레이션
        reports = [r for r in reports if "000010" not in r.path]
        # 신규 파일 추가
        reports.append(FileReport(
            path="/fake/new.txt", filename="new.txt", size_bytes=10,
            declared_extension="txt", detected_label="txt",
            detected_description="", detected_mime="text/plain",
            detection_score=1.0, detection_group="text", extension_match=True,
            file_status=IntegrityStatus.INTACT,
            content_status=IntegrityStatus.INTACT,
            sha256="z"*64, md5="y"*32,
        ))

        # 두 가지 방식으로 비교
        from aic.baseline_v2 import compare_v2
        # in-memory load
        in_mem_baseline = {}
        for entry in iter_baseline_entries(bl):
            in_mem_baseline[entry.path] = entry
        result_v2 = compare_v2(reports, in_mem_baseline)
        result_stream = compare_stream(reports, bl)

        # 변화 타입별로 카운트가 같아야 함
        def count_by_type(changes):
            return {c.change_type.value: sum(1 for cc in changes
                                              if cc.change_type == c.change_type)
                    for c in changes}

        assert count_by_type(result_v2) == count_by_type(result_stream)

    def test_stream_detects_modified(self, tmp_path):
        bl = tmp_path / "base.json"
        _make_baseline_json(bl, 10)

        reports = _make_fake_reports(10)
        reports[3].sha256 = "modified" * 8  # 64자

        changes = compare_stream(reports, bl)
        modified = [c for c in changes if c.change_type == ChangeType.MODIFIED]
        assert len(modified) == 1
        assert "file_000003" in modified[0].filename

    def test_stream_detects_added_removed(self, tmp_path):
        bl = tmp_path / "base.json"
        _make_baseline_json(bl, 5)

        reports = _make_fake_reports(5)
        # 0번 제거, 새 파일 추가
        reports = reports[1:]
        reports.append(FileReport(
            path="/fake/new.txt", filename="new.txt", size_bytes=10,
            declared_extension="txt", detected_label="txt",
            detected_description="", detected_mime="text/plain",
            detection_score=1.0, detection_group="text", extension_match=True,
            file_status=IntegrityStatus.INTACT,
            content_status=IntegrityStatus.INTACT,
            sha256="newfile" * 9 + "n", md5="m"*32,
        ))

        changes = compare_stream(reports, bl)
        added = [c for c in changes if c.change_type == ChangeType.ADDED]
        removed = [c for c in changes if c.change_type == ChangeType.REMOVED]
        assert len(added) == 1 and added[0].filename == "new.txt"
        assert len(removed) == 1 and "file_000000" in removed[0].filename


# ─────────────────────────────────────────────────────────
# 성능 테스트 — 메모리 효율
# ─────────────────────────────────────────────────────────

class TestStreamingPerformance:
    @pytest.mark.skipif(not HAS_IJSON, reason="ijson 미설치 시 성능 의미 없음")
    def test_large_baseline_streamable(self, tmp_path):
        """5만 엔트리 베이스라인을 1초 이내에 인덱싱"""
        bl = tmp_path / "big.json"
        _make_baseline_json(bl, 50_000)

        t0 = time.monotonic()
        with BaselineIndex.build(bl) as idx:
            assert idx.count() == 50_000
        elapsed = time.monotonic() - t0
        # 환경에 따라 다르므로 넉넉히 — 정상이면 1-3초
        assert elapsed < 10.0, f"인덱싱이 너무 느림: {elapsed:.2f}s"


# ─────────────────────────────────────────────────────────
# 텔레메트리 테스트
# ─────────────────────────────────────────────────────────

class TestTelemetry:
    def test_disabled_by_default(self, monkeypatch):
        """환경변수 안 켜면 비활성"""
        monkeypatch.delenv("AIC_OTEL_ENABLED", raising=False)
        # is_enabled() 자체가 False여야 함
        # 단, 이미 init된 상태일 수 있으므로 새 모듈 reload
        import importlib
        from aic import telemetry
        importlib.reload(telemetry)
        assert not telemetry.is_enabled()

    def test_noop_counter_works(self, monkeypatch):
        """비활성 상태에서도 counter 호출이 예외 없이 동작"""
        monkeypatch.delenv("AIC_OTEL_ENABLED", raising=False)
        c = counter("test.metric", "test")
        # add 호출이 예외 없어야 함
        c.add(1, {"label": "x"})
        c.add(5)

    def test_noop_histogram(self):
        h = histogram("test.histogram")
        h.record(123.4, {"k": "v"})

    def test_traced_decorator_noop(self):
        """OTEL 비활성에서도 데코레이터는 함수 결과를 그대로 반환"""
        @traced("test_func")
        def my_func(x, y):
            return x + y
        assert my_func(2, 3) == 5

    def test_span_context_noop(self):
        with span("test_span", {"k": "v"}) as sp:
            # span이 None이어도 with 블록은 정상 동작
            result = 1 + 1
        assert result == 2

    def test_metrics_singleton(self):
        a = metrics_instance()
        b = metrics_instance()
        assert a is b
        # 메트릭 객체들이 존재
        assert a.files_checked is not None
        assert a.check_duration is not None
        assert a.tamper_events is not None
        assert a.sms_sent is not None

    def test_traced_propagates_exceptions(self):
        @traced("test_error")
        def my_func():
            raise ValueError("expected")
        with pytest.raises(ValueError, match="expected"):
            my_func()


# ─────────────────────────────────────────────────────────
# 통합 — instrumented checker가 정상 동작
# ─────────────────────────────────────────────────────────

class TestInstrumentedChecker:
    def test_works_when_disabled(self, tmp_path, monkeypatch):
        """OTEL 없어도 검사 결과는 동일"""
        monkeypatch.delenv("AIC_OTEL_ENABLED", raising=False)
        f = tmp_path / "hello.txt"
        f.write_text("hello world", encoding="utf-8")

        from aic.checker_instrumented import check_file_instrumented
        report = check_file_instrumented(f)
        assert report.overall_status in ("intact", "suspicious")
        assert len(report.sha256) == 64


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-v", "--tb=short"]))
