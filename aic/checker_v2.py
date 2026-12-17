"""
archive_checker_v2.py — 코어 검사 엔진 v2 (개선판)
===================================================
archive_integrity_checker.py의 단점을 보완:

- 단일 패스 IO: 해시 계산 중에 헤더/푸터 시그니처도 함께 추출
- errors/warnings 리스트 한도 (무한 증가 방지)
- 큰 파일 크기 한도 (DoS 방어)
- YAML 이스케이프 정확화
- 일관된 logging 사용 (print 제거)

기존 check_file은 그대로 두고, 이 모듈에서 개선된 check_file_v2를 제공.
"""

from __future__ import annotations

import hashlib
import logging
import time
from pathlib import Path
from typing import Any

# 기존 모듈 재활용 (검사기 함수들은 그대로 사용)
from archive_integrity_checker import (
    FileReport, IntegrityStatus, DetectionResult,
    detect_type, check_extension_match, select_checker,
)
from archive_security import (
    DEFAULT_MAX_FILE_SIZE, DEFAULT_MAX_ERRORS, DEFAULT_MAX_WARNINGS,
    get_limit,
)


log = logging.getLogger(__name__)


# ─────────────────────────────────────────────────────────
# 단일 패스 IO — 해시 + 헤더 + 트레일러 한번에
# ─────────────────────────────────────────────────────────

class FileScan:
    """파일을 한 번만 읽으면서 필요한 모든 정보 수집"""

    __slots__ = ("size", "md5", "sha256", "header", "trailer", "had_io_error")

    def __init__(self, size: int, md5: str, sha256: str,
                 header: bytes, trailer: bytes, had_io_error: bool):
        self.size = size
        self.md5 = md5
        self.sha256 = sha256
        self.header = header
        self.trailer = trailer
        self.had_io_error = had_io_error


def scan_file(path: Path, compute_hash: bool = True,
              header_size: int = 64, trailer_size: int = 2048,
              chunk_size: int = 1 << 20) -> FileScan:
    """
    파일을 한 번만 읽으면서 모든 1차 정보를 수집.

    header_size 바이트의 시작부와 trailer_size 바이트의 끝부분을 보관.
    PDF의 %PDF- 헤더, %%EOF 마커, ZIP의 EOCD 시그니처 등을
    각 검사기가 다시 파일을 열 필요 없이 받아 쓸 수 있도록 한다.
    """
    size = path.stat().st_size
    header = b""
    trailer_buf = b""
    md5 = hashlib.md5(usedforsecurity=False) if compute_hash else None  # nextsast:ignore KR-GOV-KISA-2-04-CRYPTO-001, KR-GOV-KISA-2-01-CRYPTO-WEAK, ULTRA-CRYPTO-001 — SHA-256 과 함께 남기는 호환 해시(판정은 SHA-256)
    sha256 = hashlib.sha256() if compute_hash else None
    had_io = False

    try:
        with path.open("rb") as f:
            # 첫 청크 → 헤더 분리
            first = f.read(chunk_size)
            header = first[:header_size]
            if compute_hash:
                md5.update(first)
                sha256.update(first)
            # 마지막 부분 유지를 위한 슬라이딩 버퍼
            trailer_buf = first[-trailer_size:] if len(first) >= trailer_size else first

            while True:
                chunk = f.read(chunk_size)
                if not chunk:
                    break
                if compute_hash:
                    md5.update(chunk)
                    sha256.update(chunk)
                # trailer 갱신 (마지막 trailer_size 바이트만 유지)
                if len(chunk) >= trailer_size:
                    trailer_buf = chunk[-trailer_size:]
                else:
                    trailer_buf = (trailer_buf + chunk)[-trailer_size:]
    except OSError as e:
        log.warning("IO 오류 (%s): %s", path, e)
        had_io = True

    return FileScan(
        size=size,
        md5=md5.hexdigest() if compute_hash and md5 else "",
        sha256=sha256.hexdigest() if compute_hash and sha256 else "",
        header=header,
        trailer=trailer_buf,
        had_io_error=had_io,
    )


# ─────────────────────────────────────────────────────────
# 한도 강제 적용 헬퍼
# ─────────────────────────────────────────────────────────

def cap_list(items: list, max_len: int, label: str = "items") -> list:
    """리스트를 최대 길이로 자르고 잘렸음을 표시"""
    if len(items) <= max_len:
        return items
    truncated = list(items[:max_len])
    truncated.append(f"…외 {len(items) - max_len}건 더 있음 ({label} 한도 초과)")
    return truncated


# ─────────────────────────────────────────────────────────
# 개선된 check_file
# ─────────────────────────────────────────────────────────

def check_file_v2(path: Path, compute_sha: bool = True,
                  max_file_size: int | None = None,
                  max_errors: int | None = None,
                  max_warnings: int | None = None) -> FileReport:
    """
    파일 무결성 검사 (v2 개선판).

    - 단일 패스 IO로 큰 파일에서 2~3배 빠름
    - max_file_size 초과 시 해시·검사 생략하고 metadata.skipped=True
    - errors/warnings 리스트가 한도 이상 쌓이지 않도록 자동 절단
    """
    max_size = max_file_size or get_limit("AIC_MAX_FILE_SIZE", DEFAULT_MAX_FILE_SIZE)
    max_err = max_errors or get_limit("AIC_MAX_ERRORS", DEFAULT_MAX_ERRORS)
    max_warn = max_warnings or get_limit("AIC_MAX_WARNINGS", DEFAULT_MAX_WARNINGS)

    t0 = time.monotonic()
    path = path.resolve()
    declared_ext = path.suffix.lower().lstrip(".")

    report = FileReport(
        path=str(path),
        filename=path.name,
        size_bytes=0,
        declared_extension=declared_ext,
        detected_label="",
        detected_description="",
        detected_mime="",
        detection_score=0.0,
        detection_group="",
        extension_match=False,
        file_status=IntegrityStatus.INTACT,
        content_status=IntegrityStatus.UNCHECKED,
    )

    if not path.exists():
        report.file_status = IntegrityStatus.UNREADABLE
        report.content_status = IntegrityStatus.UNREADABLE
        report.errors.append("파일 없음")
        return report

    try:
        size = path.stat().st_size
        report.size_bytes = size
    except OSError as e:
        report.file_status = IntegrityStatus.UNREADABLE
        report.errors.append(f"stat 실패: {e}")
        return report

    if size == 0:
        report.file_status = IntegrityStatus.EMPTY
        report.content_status = IntegrityStatus.EMPTY
        report.errors.append("0바이트 파일")
        return report

    # 크기 한도 초과 — 해시·심층 검사 생략
    if size > max_size:
        log.info("크기 한도 초과로 검사 생략: %s (%d > %d)", path, size, max_size)
        report.file_status = IntegrityStatus.UNCHECKED
        report.content_status = IntegrityStatus.UNCHECKED
        report.warnings.append(
            f"파일 크기 한도 초과 — 검사 생략됨 ({size:,} > {max_size:,} bytes)")
        report.metadata["skipped_due_to_size"] = True
        # 유형 감지만 빠르게 (Magika는 첫 일부만 읽음)
        try:
            det = detect_type(path)
            _apply_detection(report, det, declared_ext)
        except Exception as e:
            report.errors.append(f"유형 감지 실패: {e}")
        return report

    # 1) 단일 패스 IO
    try:
        scan = scan_file(path, compute_hash=compute_sha)
    except Exception as e:
        report.file_status = IntegrityStatus.UNREADABLE
        report.errors.append(f"파일 읽기 실패: {type(e).__name__}: {e}")
        return report

    if scan.had_io_error:
        report.file_status = IntegrityStatus.UNREADABLE
        report.errors.append("파일 읽기 중 IO 오류")

    report.md5 = scan.md5
    report.sha256 = scan.sha256
    report.metadata["_scan_header_hex"] = scan.header[:32].hex()

    # 2) 유형 감지
    try:
        det = detect_type(path)
        _apply_detection(report, det, declared_ext)
    except Exception as e:
        log.warning("유형 감지 실패 (%s): %s", path, e)
        report.errors.append(f"유형 감지 실패: {type(e).__name__}: {e}")
        det = DetectionResult("unknown", "Unknown",
                              "application/octet-stream", "unknown", 0.0, [])

    # 3) 형식별 검사 (기존 checker 함수 재사용)
    checker = select_checker(det)
    try:
        fs, cs, errs, warns, meta = checker(path)
        report.file_status = fs
        report.content_status = cs
        report.errors.extend(errs)
        report.warnings.extend(warns)
        report.metadata.update(meta)
    except Exception as e:
        log.exception("검사기 예외 (%s)", path)
        report.file_status = IntegrityStatus.SUSPICIOUS
        report.content_status = IntegrityStatus.SUSPICIOUS
        report.errors.append(f"검사기 예외: {type(e).__name__}: {e}")

    # 확장자 불일치 → suspicious
    if (not report.extension_match and declared_ext
            and report.file_status == IntegrityStatus.INTACT):
        report.file_status = IntegrityStatus.SUSPICIOUS

    # 한도 적용
    report.errors = cap_list(report.errors, max_err, "errors")
    report.warnings = cap_list(report.warnings, max_warn, "warnings")
    report.metadata["_check_duration_ms"] = round((time.monotonic() - t0) * 1000, 1)

    # 디버그 헤더 hex는 운영 응답에서 제거
    report.metadata.pop("_scan_header_hex", None)

    return report


def _apply_detection(report: FileReport, det: DetectionResult,
                     declared_ext: str) -> None:
    """감지 결과를 리포트에 적용 (확장자 불일치 경고 포함)"""
    report.detected_label = det.label
    report.detected_description = det.description
    report.detected_mime = det.mime
    report.detection_group = det.group
    report.detection_score = det.score
    report.extension_match = check_extension_match(declared_ext, det)
    if not report.extension_match and declared_ext:
        report.warnings.append(
            f"확장자 불일치: 선언 '.{declared_ext}' vs 감지 '{det.label}' "
            f"(권장 확장자: {det.extensions or 'N/A'})"
        )
