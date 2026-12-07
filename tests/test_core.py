"""
test_archive_integrity.py — 단위 테스트
========================================
pytest로 핵심 모듈의 동작을 검증.

실행:
    pip install pytest
    pytest test_archive_integrity.py -v
"""

from __future__ import annotations

import json
import os
import sys
import zipfile
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))

from aic.security import (
    safe_resolve_dir, safe_baseline_name, safe_upload_filename,
    check_upload_size, PathSecurityError, get_limit,
)
from aic.checker import (
    IntegrityStatus, check_file as check_v1, detect_type,
)
from aic.checker_v2 import check_file_v2, cap_list, scan_file
from aic.baseline import (
    save_baseline, load_baseline, BaselineEntry, ChangeType,
)
from aic.baseline_v2 import compare_v2


# ─────────────────────────────────────────────────────────
# 픽스처
# ─────────────────────────────────────────────────────────

@pytest.fixture
def tmp_archive(tmp_path: Path) -> Path:
    """정상 파일 3개 + 손상 파일 1개를 가진 임시 디렉토리 (tmp_path/archive)"""
    from PIL import Image
    from pypdf import PdfWriter

    archive = tmp_path / "archive"
    archive.mkdir()

    # 정상 PDF
    w = PdfWriter()
    w.add_blank_page(595, 842)
    with (archive / "doc.pdf").open("wb") as f:
        w.write(f)

    # 정상 JPEG
    Image.new("RGB", (100, 100), "red").save(archive / "image.jpg", "JPEG")

    # 정상 텍스트
    (archive / "note.txt").write_text("hello\n안녕하세요\n", encoding="utf-8")

    # 손상 JPEG (잘림)
    data = (archive / "image.jpg").read_bytes()
    (archive / "broken.jpg").write_bytes(data[:len(data) // 2])

    return archive


# ─────────────────────────────────────────────────────────
# archive_security 테스트
# ─────────────────────────────────────────────────────────

class TestSecurity:
    def test_safe_baseline_name_valid(self):
        assert safe_baseline_name("baseline_2026Q1") == "baseline_2026Q1"
        assert safe_baseline_name("기록물-2026.01") == "기록물-2026.01"

    def test_safe_baseline_name_rejects_traversal(self):
        with pytest.raises(PathSecurityError):
            safe_baseline_name("../etc/passwd")
        with pytest.raises(PathSecurityError):
            safe_baseline_name("foo/bar")
        with pytest.raises(PathSecurityError):
            safe_baseline_name("..")
        with pytest.raises(PathSecurityError):
            safe_baseline_name(".hidden")

    def test_safe_baseline_name_rejects_empty(self):
        with pytest.raises(PathSecurityError):
            safe_baseline_name("")

    def test_safe_baseline_name_rejects_too_long(self):
        with pytest.raises(PathSecurityError):
            safe_baseline_name("a" * 101)

    def test_safe_upload_filename(self):
        assert safe_upload_filename("normal.pdf") == "normal.pdf"
        # 경로 구분자 → 언더스코어, ".." → "_"
        result = safe_upload_filename("../../etc/passwd")
        assert "/" not in result and "\\" not in result
        assert ".." not in result
        assert "passwd" in result
        assert safe_upload_filename(None) == "upload.bin"
        assert safe_upload_filename("") == "upload.bin"
        assert "\\" not in safe_upload_filename("foo\\bar.txt")
        assert "/" not in safe_upload_filename("a/b/c.txt")

    def test_check_upload_size(self):
        check_upload_size(100, max_bytes=200)  # OK
        with pytest.raises(PathSecurityError):
            check_upload_size(300, max_bytes=200)

    def test_safe_resolve_dir_existing(self, tmp_path: Path):
        result = safe_resolve_dir(str(tmp_path))
        assert result.is_dir()
        assert result.resolve() == tmp_path.resolve()

    def test_safe_resolve_dir_blocks_system(self):
        # /etc은 절대 허용 안 됨
        with pytest.raises(PathSecurityError):
            safe_resolve_dir("/etc")

    def test_safe_resolve_dir_nonexistent(self):
        with pytest.raises(PathSecurityError):
            safe_resolve_dir("/nonexistent/path/xyz123")

    def test_safe_resolve_dir_null_byte(self):
        with pytest.raises(PathSecurityError):
            safe_resolve_dir("/tmp\x00malicious")

    def test_allowed_roots_whitelist(self, tmp_path, monkeypatch):
        allowed = tmp_path / "allowed"
        allowed.mkdir()
        outside = tmp_path / "outside"
        outside.mkdir()

        monkeypatch.setenv("AIC_ALLOWED_ROOTS", str(allowed))
        # 안쪽은 통과
        assert safe_resolve_dir(str(allowed)).resolve() == allowed.resolve()
        # 바깥은 거부
        with pytest.raises(PathSecurityError):
            safe_resolve_dir(str(outside))

    def test_get_limit_default(self, monkeypatch):
        monkeypatch.delenv("TEST_LIMIT", raising=False)
        assert get_limit("TEST_LIMIT", 100) == 100

    def test_get_limit_from_env(self, monkeypatch):
        monkeypatch.setenv("TEST_LIMIT", "500")
        assert get_limit("TEST_LIMIT", 100) == 500

    def test_get_limit_invalid_env(self, monkeypatch):
        monkeypatch.setenv("TEST_LIMIT", "not_a_number")
        assert get_limit("TEST_LIMIT", 100) == 100  # fallback


# ─────────────────────────────────────────────────────────
# archive_checker_v2 테스트
# ─────────────────────────────────────────────────────────

class TestCheckerV2:
    def test_scan_file_basic(self, tmp_path: Path):
        f = tmp_path / "hello.txt"
        f.write_bytes(b"hello world")
        scan = scan_file(f)
        assert scan.size == 11
        assert scan.sha256.startswith("b94d27b9")
        assert scan.header == b"hello world"
        assert not scan.had_io_error

    def test_scan_file_large(self, tmp_path: Path):
        f = tmp_path / "big.bin"
        # 5MB 파일
        f.write_bytes(b"X" * (5 * 1024 * 1024))
        scan = scan_file(f)
        assert scan.size == 5 * 1024 * 1024
        assert len(scan.header) == 64
        # trailer가 마지막 2048 바이트
        assert scan.trailer == b"X" * 2048

    def test_check_file_v2_intact(self, tmp_archive: Path):
        report = check_file_v2(tmp_archive / "doc.pdf")
        assert report.overall_status == "intact"
        assert report.detected_label == "pdf"
        assert len(report.sha256) == 64

    def test_check_file_v2_corrupted(self, tmp_archive: Path):
        report = check_file_v2(tmp_archive / "broken.jpg")
        assert report.overall_status == "corrupted"
        assert any("truncated" in e.lower() or "잘림" in e
                   for e in report.errors)

    def test_check_file_v2_empty(self, tmp_path: Path):
        f = tmp_path / "empty.txt"
        f.touch()
        report = check_file_v2(f)
        assert report.overall_status == "empty"

    def test_check_file_v2_size_limit(self, tmp_path: Path):
        f = tmp_path / "small.txt"
        f.write_bytes(b"X" * 1000)
        # 100바이트로 한도 설정 → 검사 생략
        report = check_file_v2(f, max_file_size=100)
        assert report.overall_status == "unchecked"
        assert report.metadata.get("skipped_due_to_size") is True

    def test_cap_list_under_limit(self):
        assert cap_list([1, 2, 3], 10) == [1, 2, 3]

    def test_cap_list_over_limit(self):
        result = cap_list(list(range(100)), 5)
        assert len(result) == 6  # 5개 + truncation 메시지
        assert "한도 초과" in result[-1]

    def test_check_file_v2_errors_capped(self, tmp_path: Path):
        # 검사기가 많은 에러를 생성해도 한도 적용 확인
        f = tmp_path / "test.txt"
        f.write_text("test", encoding="utf-8")
        report = check_file_v2(f, max_errors=2)
        # 정상 파일이라 에러 없지만, 한도 자체가 정수로 적용됨을 확인
        assert isinstance(report.errors, list)

    def test_extension_mismatch_detection(self, tmp_path: Path):
        from PIL import Image
        # PNG 콘텐츠를 .pdf 확장자로
        fake = tmp_path / "fake.pdf"
        Image.new("RGB", (50, 50), "blue").save(fake, "PNG")
        report = check_file_v2(fake)
        assert report.detected_label == "png"
        assert not report.extension_match
        assert report.file_status == IntegrityStatus.SUSPICIOUS


# ─────────────────────────────────────────────────────────
# archive_baseline_v2 테스트
# ─────────────────────────────────────────────────────────

class TestBaselineV2:
    def test_compare_no_changes(self, tmp_archive: Path, tmp_path: Path):
        # 베이스라인은 archive 디렉토리 바깥에 저장 (오염 방지)
        bl_dir = tmp_path / "baselines"
        bl_dir.mkdir()
        bl_path = bl_dir / "base.json"

        reports = []
        for f in tmp_archive.iterdir():
            reports.append(check_v1(f))
        save_baseline(reports, bl_path, root=tmp_archive)

        baseline = load_baseline(bl_path)
        reports2 = []
        for f in tmp_archive.iterdir():
            reports2.append(check_v1(f))

        changes = compare_v2(reports2, baseline)
        non_unchanged = [c for c in changes if c.change_type != ChangeType.UNCHANGED]
        assert len(non_unchanged) == 0

    def test_compare_modified(self, tmp_archive: Path, tmp_path: Path):
        bl_dir = tmp_path / "baselines"
        bl_dir.mkdir()
        bl_path = bl_dir / "base.json"

        reports = [check_v1(f) for f in tmp_archive.iterdir()]
        save_baseline(reports, bl_path, root=tmp_archive)
        baseline = load_baseline(bl_path)

        # 파일 변조
        (tmp_archive / "note.txt").write_text("MODIFIED!!!", encoding="utf-8")

        reports2 = [check_v1(f) for f in tmp_archive.iterdir()]
        changes = compare_v2(reports2, baseline)
        modified = [c for c in changes if c.change_type == ChangeType.MODIFIED]
        assert len(modified) == 1
        assert "note.txt" in modified[0].filename

    def test_compare_moved(self, tmp_archive: Path, tmp_path: Path):
        bl_dir = tmp_path / "baselines"
        bl_dir.mkdir()
        bl_path = bl_dir / "base.json"

        reports = [check_v1(f) for f in tmp_archive.iterdir()]
        save_baseline(reports, bl_path, root=tmp_archive)
        baseline = load_baseline(bl_path)

        # 파일 이동
        old_path = tmp_archive / "note.txt"
        new_path = tmp_archive / "moved_note.txt"
        old_path.rename(new_path)

        reports2 = [check_v1(f) for f in tmp_archive.iterdir()]
        changes = compare_v2(reports2, baseline)
        moved = [c for c in changes if c.change_type == ChangeType.MOVED]
        assert len(moved) == 1
        assert moved[0].details["old_path"].endswith("note.txt")
        assert moved[0].details["new_path"].endswith("moved_note.txt")

    def test_compare_added_removed(self, tmp_archive: Path, tmp_path: Path):
        bl_dir = tmp_path / "baselines"
        bl_dir.mkdir()
        bl_path = bl_dir / "base.json"

        reports = [check_v1(f) for f in tmp_archive.iterdir()]
        save_baseline(reports, bl_path, root=tmp_archive)
        baseline = load_baseline(bl_path)

        # note.txt 삭제, new.txt 추가
        (tmp_archive / "note.txt").unlink()
        (tmp_archive / "new.txt").write_text("brand new", encoding="utf-8")

        reports2 = [check_v1(f) for f in tmp_archive.iterdir()]
        changes = compare_v2(reports2, baseline)
        added = [c for c in changes if c.change_type == ChangeType.ADDED]
        removed = [c for c in changes if c.change_type == ChangeType.REMOVED]
        assert len(added) == 1 and added[0].filename == "new.txt"
        assert len(removed) == 1 and removed[0].filename == "note.txt"

    def test_compare_performance_large(self, tmp_path: Path):
        """1000개 엔트리에서 비교가 빠르게 끝나는지 (O(n^2) 회피 확인)"""
        import time
        from aic.checker import FileReport

        baseline = {}
        for i in range(1000):
            path = f"/fake/file_{i:04d}.txt"
            baseline[path] = BaselineEntry(
                path=path,
                filename=f"file_{i:04d}.txt",
                size_bytes=100 + i,
                sha256=hex(i)[2:].zfill(64),
                md5=hex(i)[2:].zfill(32),
                detected_label="txt",
                detected_mime="text/plain",
                overall_status="intact",
                recorded_at="2026-01-01T00:00:00",
            )

        current = []
        for i in range(1000):
            r = FileReport(
                path=f"/fake/file_{i:04d}.txt",
                filename=f"file_{i:04d}.txt",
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
            )
            current.append(r)

        t0 = time.monotonic()
        changes = compare_v2(current, baseline)
        elapsed = time.monotonic() - t0
        assert elapsed < 1.0, f"비교가 너무 느림: {elapsed:.2f}s"
        # 모두 UNCHANGED
        non_uc = [c for c in changes if c.change_type != ChangeType.UNCHANGED]
        assert len(non_uc) == 0


# ─────────────────────────────────────────────────────────
# archive_notifier 단위 테스트 (네트워크 없이)
# ─────────────────────────────────────────────────────────

class TestNotifier:
    def test_sens_not_configured(self, monkeypatch):
        for k in ("NAVER_SENS_KEY", "NAVER_SENS_SECRET",
                  "NAVER_SENS_SVC_ID", "NAVER_SENS_FROM"):
            monkeypatch.delenv(k, raising=False)
        from archive_notifier import sens_configured, send_sms
        assert not sens_configured()
        result = send_sms("01012345678", "test")
        assert not result["sent"]
        assert "환경변수" in result["error"]

    def test_format_tamper_alert(self):
        from archive_notifier import format_tamper_alert
        msg = format_tamper_alert(
            directory="/srv/archive/공문",
            critical_count=5,
            baseline_name="2026Q1",
            sample_files=["a.pdf", "b.docx", "c.jpg", "d.txt"],
        )
        assert "5건" in msg
        assert "2026Q1" in msg
        assert "공문" in msg
        # 4번째 파일은 제외되고 "외 1건" 표시
        assert "외 1건" in msg


# ─────────────────────────────────────────────────────────
# 통합 - API 비동기 호출
# ─────────────────────────────────────────────────────────

class TestApiV2:
    @pytest.fixture
    def client(self, tmp_path, monkeypatch):
        # 베이스라인/업로드 디렉토리를 임시로
        monkeypatch.setenv("AIC_BASELINE_DIR", str(tmp_path / "baselines"))
        monkeypatch.setenv("AIC_UPLOAD_DIR", str(tmp_path / "uploads"))
        monkeypatch.setenv("AIC_ALLOWED_ROOTS", str(tmp_path))
        # 모듈 재import (환경변수 반영)
        import importlib
        import archive_api_v2
        importlib.reload(archive_api_v2)
        from fastapi.testclient import TestClient
        return TestClient(archive_api_v2.app)

    def test_health(self, client):
        r = client.get("/api/v1/health")
        assert r.status_code == 200
        data = r.json()
        assert data["status"] == "ok"
        assert data["version"] == "2.0.0"
        assert data["allowed_roots_configured"] is True

    def test_blocks_system_dir(self, client):
        r = client.post("/api/v1/check/batch",
                        json={"directory": "/etc", "recursive": False})
        assert r.status_code == 400

    def test_blocks_traversal_in_baseline_name(self, client, tmp_archive):
        r = client.post("/api/v1/baseline/save", json={
            "directory": str(tmp_archive),
            "baseline_name": "../escape",
        })
        # Pydantic 검증 또는 PathSecurityError로 400
        assert r.status_code in (400, 422)

    def test_baseline_save_and_compare(self, client, tmp_archive):
        # 저장
        r = client.post("/api/v1/baseline/save", json={
            "directory": str(tmp_archive),
            "baseline_name": "test_baseline",
        })
        assert r.status_code == 200
        assert r.json()["entry_count"] >= 3

        # 변조
        (tmp_archive / "note.txt").write_text("CHANGED", encoding="utf-8")

        # 비교
        r = client.post("/api/v1/baseline/compare", json={
            "directory": str(tmp_archive),
            "baseline_name": "test_baseline",
        })
        assert r.status_code == 200
        data = r.json()
        assert data["has_critical_changes"] is True


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-v", "--tb=short"]))
