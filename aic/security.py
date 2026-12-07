"""
archive_security.py — 공통 보안·검증 유틸리티
==============================================
path traversal 방어, 입력 검증, 안전한 파일명 처리 등.
모든 모듈이 사용자 입력을 처리할 때 이 모듈을 거쳐야 함.
"""

from __future__ import annotations

import logging
import os
import re
from pathlib import Path


log = logging.getLogger(__name__)

# ─────────────────────────────────────────────────────────
# 제한값
# ─────────────────────────────────────────────────────────

DEFAULT_MAX_FILE_SIZE = 500 * 1024 * 1024     # 단일 파일 검사 한도 500MB
DEFAULT_MAX_DIR_FILES = 10_000                # 디렉토리 일괄 검사 파일 수
DEFAULT_MAX_UPLOAD_BYTES = 100 * 1024 * 1024  # API 업로드 한도 100MB

DEFAULT_MAX_ERRORS = 50          # 한 파일에서 수집할 최대 오류 수
DEFAULT_MAX_WARNINGS = 50


# ─────────────────────────────────────────────────────────
# 경로 검증 — path traversal 방어
# ─────────────────────────────────────────────────────────

# 허용된 베이스 디렉토리들 (환경변수로 화이트리스트 설정)
# 비어 있으면 (= 환경변수 없음) 검증을 우회 — 로컬 CLI 사용을 막지 않기 위함
def _allowed_roots() -> list[Path]:
    raw = os.getenv("AIC_ALLOWED_ROOTS", "")
    if not raw:
        return []
    return [Path(p).resolve() for p in raw.split(os.pathsep) if p.strip()]


class PathSecurityError(ValueError):
    """경로 검증 실패 — API는 400/403 반환"""


def safe_resolve_dir(user_path: str) -> Path:
    """
    사용자가 준 디렉토리 경로를 안전하게 해석.

    - 절대 경로로 정규화 (심볼릭 링크 따라감)
    - AIC_ALLOWED_ROOTS가 설정돼 있으면 그 안에 있는지 확인
    - 시스템 민감 디렉토리 차단

    Raises:
        PathSecurityError: 경로가 허용되지 않을 때
    """
    if not user_path or not isinstance(user_path, str):
        raise PathSecurityError("경로가 비어있거나 유효하지 않습니다")
    if "\x00" in user_path:
        raise PathSecurityError("경로에 널바이트 포함")

    try:
        resolved = Path(user_path).expanduser().resolve()
    except (OSError, RuntimeError) as e:
        raise PathSecurityError(f"경로 해석 실패: {e}") from e

    if not resolved.exists():
        raise PathSecurityError(f"경로가 존재하지 않습니다: {user_path}")
    if not resolved.is_dir():
        raise PathSecurityError(f"디렉토리가 아닙니다: {user_path}")

    # 시스템 민감 디렉토리 차단 (Linux/macOS)
    BLOCKED_PREFIXES = ("/etc", "/proc", "/sys", "/dev", "/boot", "/root")
    s = str(resolved)
    for prefix in BLOCKED_PREFIXES:
        if s == prefix or s.startswith(prefix + os.sep):
            raise PathSecurityError(f"시스템 디렉토리는 검사할 수 없습니다: {prefix}")

    # 화이트리스트 검증 (설정된 경우만)
    roots = _allowed_roots()
    if roots:
        if not any(_is_within(resolved, root) for root in roots):
            raise PathSecurityError(
                f"허용된 디렉토리 외부입니다 (AIC_ALLOWED_ROOTS 확인 필요)")

    return resolved


def _is_within(path: Path, parent: Path) -> bool:
    """path가 parent 하위인지 확인 (심볼릭 링크 해석 후)"""
    try:
        path.relative_to(parent)
        return True
    except ValueError:
        return False


# ─────────────────────────────────────────────────────────
# 베이스라인 이름 검증
# ─────────────────────────────────────────────────────────

_BASELINE_NAME_RE = re.compile(r"^[A-Za-z0-9가-힣_.\-]+$")


def safe_baseline_name(name: str) -> str:
    """
    베이스라인 이름이 파일시스템에 안전한지 검증.
    영문/숫자/한글/언더스코어/하이픈/점만 허용.
    슬래시, 백슬래시, 상위 디렉토리 참조(..) 차단.
    """
    if not name or not isinstance(name, str):
        raise PathSecurityError("베이스라인 이름이 비어있습니다")
    if len(name) > 100:
        raise PathSecurityError("베이스라인 이름이 너무 깁니다 (최대 100자)")
    if name in (".", "..") or name.startswith("."):
        raise PathSecurityError("점으로 시작하거나 . / .. 단독 이름은 허용되지 않습니다")
    if not _BASELINE_NAME_RE.match(name):
        raise PathSecurityError(
            "베이스라인 이름은 영문/숫자/한글/_/-/.만 허용됩니다")
    return name


# ─────────────────────────────────────────────────────────
# 업로드 파일 검증
# ─────────────────────────────────────────────────────────

def check_upload_size(size: int, max_bytes: int = DEFAULT_MAX_UPLOAD_BYTES) -> None:
    """업로드 파일 크기 한도 검사. 초과 시 PathSecurityError 발생."""
    if size > max_bytes:
        raise PathSecurityError(
            f"파일이 너무 큽니다 ({size:,} > {max_bytes:,} bytes). "
            f"AIC_MAX_UPLOAD_BYTES 환경변수로 조정 가능")


def safe_upload_filename(name: str | None) -> str:
    """업로드된 파일명에서 위험한 문자 제거."""
    if not name:
        return "upload.bin"
    # 경로 구분자 제거
    name = name.replace("/", "_").replace("\\", "_").replace("\x00", "_")
    # 상위 참조 제거
    name = name.replace("..", "_")
    # 길이 제한
    if len(name) > 255:
        stem, _, ext = name.rpartition(".")
        name = (stem[:200] + "." + ext) if ext else stem[:200]
    return name or "upload.bin"


# ─────────────────────────────────────────────────────────
# 환경변수 기반 한도 로딩
# ─────────────────────────────────────────────────────────

def get_limit(key: str, default: int) -> int:
    """환경변수에서 정수 한도 읽기 (파싱 실패 시 기본값)."""
    raw = os.getenv(key)
    if not raw:
        return default
    try:
        v = int(raw)
        return v if v > 0 else default
    except ValueError:
        log.warning("환경변수 %s 파싱 실패 (%r), 기본값 %d 사용", key, raw, default)
        return default
