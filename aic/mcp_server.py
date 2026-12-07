#!/usr/bin/env python3
"""
기록물 무결성 검사 MCP 서버
============================
Claude Desktop / 호환 클라이언트에서 자연어로 무결성 검사를 호출.

설치
----
    pip install mcp magika pypdf Pillow olefile chardet

Claude Desktop 설정 (claude_desktop_config.json)
------------------------------------------------
    {
      "mcpServers": {
        "archive-integrity": {
          "command": "python",
          "args": ["C:/path/to/archive_integrity_mcp.py"]
        }
      }
    }

사용 예 (Claude에서)
--------------------
    "D:/기록물보관소 폴더 무결성 검사해줘"
    "이 폴더 베이스라인 저장하고 다음 주에 비교할게"
    "지난 분기 베이스라인과 비교해서 변조된 파일 찾아줘"

제공 도구
---------
- check_file       : 단일 파일 검사
- check_directory  : 디렉토리 일괄 검사 (요약)
- detect_file_type : 유형만 빠르게 감지
- save_baseline    : 베이스라인 저장
- compare_baseline : 베이스라인 비교 (변조 탐지)
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

try:
    from mcp.server.fastmcp import FastMCP
    HAS_MCP = True
except ImportError:  # 선택 의존성 — MCP 없이도 패키지의 나머지는 동작해야 한다
    FastMCP = None  # type: ignore[assignment]
    HAS_MCP = False

# 같은 디렉토리의 모듈 import
sys.path.insert(0, str(Path(__file__).parent))
from archive_integrity_checker import (  # noqa: E402
    check_file as _check_file,
    detect_type as _detect_type,
    iter_files,
    HAS_MAGIKA,
)
from archive_baseline import (  # noqa: E402
    save_baseline as _save_baseline,
    load_baseline as _load_baseline,
    compare as _compare,
    summarize_changes,
    ChangeType,
)


def _require_mcp() -> None:
    """MCP 미설치 시 서버 진입점에서만 명확히 알린다."""
    if not HAS_MCP:
        raise RuntimeError(
            "MCP 라이브러리가 필요합니다: pip install 'aic[mcp]'"
        )


class _DisabledMCP:
    """MCP 미설치 환경에서 @mcp.tool() 장식을 무해하게 통과시킨다."""

    def tool(self, *args, **kwargs):
        def deco(fn):
            return fn
        return deco

    def run(self, *args, **kwargs):  # pragma: no cover - 방어용
        _require_mcp()


mcp = FastMCP("archive-integrity") if HAS_MCP else _DisabledMCP()


# ─────────────────────────────────────────────────────────
# 도구 1: 단일 파일 검사
# ─────────────────────────────────────────────────────────

@mcp.tool()
def check_file(file_path: str, include_hash: bool = True) -> dict[str, Any]:
    """
    단일 파일의 무결성을 검사합니다.

    파일 유형 자동 분류, 확장자 위장 탐지, 헤더·구조 검증,
    형식별 콘텐츠 손상 심층 검사를 수행합니다.

    Args:
        file_path: 검사할 파일의 절대 경로
        include_hash: SHA-256/MD5 해시 계산 여부 (기본 True)

    Returns:
        무결성 검사 결과 딕셔너리 — overall_status, errors, warnings,
        metadata (파일 형식별 상세 정보), 해시 등 포함
    """
    p = Path(file_path)
    if not p.exists():
        return {"error": f"파일이 없습니다: {file_path}"}
    if not p.is_file():
        return {"error": f"파일이 아닙니다: {file_path}"}

    report = _check_file(p, compute_sha=include_hash)
    return report.to_dict()


# ─────────────────────────────────────────────────────────
# 도구 2: 디렉토리 일괄 검사
# ─────────────────────────────────────────────────────────

@mcp.tool()
def check_directory(directory: str, recursive: bool = True,
                    include_hash: bool = True,
                    problem_only: bool = False,
                    max_files: int = 5000) -> dict[str, Any]:
    """
    디렉토리 내 모든 파일을 일괄 검사하고 요약을 반환합니다.

    Args:
        directory: 검사할 디렉토리 경로
        recursive: 하위 폴더까지 재귀 검사 (기본 True)
        include_hash: 해시 계산 여부 (기본 True, 끄면 빠름)
        problem_only: True면 문제 있는 파일만 상세 결과에 포함 (기본 False)
        max_files: 검사할 최대 파일 수 (기본 5000)

    Returns:
        summary (상태별·유형별 통계) + files (개별 결과 리스트)
    """
    root = Path(directory)
    if not root.is_dir():
        return {"error": f"디렉토리가 아닙니다: {directory}"}

    files = iter_files(root, recursive)
    if len(files) > max_files:
        return {
            "error": f"파일이 너무 많습니다 ({len(files)}개 > 한도 {max_files}). "
                     "max_files 인자를 늘리거나 폴더를 좁히세요.",
            "file_count": len(files),
        }

    reports = []
    for f in files:
        try:
            reports.append(_check_file(f, compute_sha=include_hash))
        except Exception as e:
            pass  # 개별 실패는 스킵

    # 요약
    by_status: dict[str, int] = {}
    by_type: dict[str, int] = {}
    for r in reports:
        by_status[r.overall_status] = by_status.get(r.overall_status, 0) + 1
        t = r.detected_label or "unknown"
        by_type[t] = by_type.get(t, 0) + 1

    file_results = []
    for r in reports:
        if problem_only and r.overall_status in ("intact", "unchecked"):
            continue
        d = r.to_dict()
        # 토큰 절약: metadata 큰 항목은 일부만
        if "pdf_metadata" in d.get("metadata", {}):
            pass  # 그대로 유지
        file_results.append(d)

    return {
        "directory": str(root),
        "total_files": len(reports),
        "total_bytes": sum(r.size_bytes for r in reports),
        "summary": {
            "by_status": by_status,
            "by_detected_type": dict(sorted(by_type.items(),
                                            key=lambda x: -x[1])),
        },
        "files": file_results,
        "magika_available": HAS_MAGIKA,
        "filtered": problem_only,
    }


# ─────────────────────────────────────────────────────────
# 도구 3: 빠른 유형 감지 (무결성 검사 없이)
# ─────────────────────────────────────────────────────────

@mcp.tool()
def detect_file_type(file_path: str) -> dict[str, Any]:
    """
    파일 콘텐츠 기반 유형만 빠르게 감지합니다 (Magika).

    확장자가 위장됐을 가능성, 실제 형식 식별, 신뢰도 점수를 반환.
    무결성 검사는 하지 않습니다.

    Args:
        file_path: 분석할 파일 경로

    Returns:
        label, description, mime, group, score, 권장 확장자 등
    """
    p = Path(file_path)
    if not p.is_file():
        return {"error": f"파일이 아닙니다: {file_path}"}

    det = _detect_type(p)
    declared = p.suffix.lower().lstrip(".")
    extension_match = declared in [e.lower() for e in det.extensions] \
        if declared else False

    return {
        "path": str(p),
        "filename": p.name,
        "size_bytes": p.stat().st_size,
        "declared_extension": declared,
        "detected_label": det.label,
        "detected_description": det.description,
        "detected_mime": det.mime,
        "detected_group": det.group,
        "detection_score": det.score,
        "possible_extensions": det.extensions,
        "extension_match": extension_match,
        "warning": (None if extension_match or not declared
                    else f"확장자 위장 가능성: '.{declared}'로 선언됐으나 "
                         f"실제는 '{det.label}'로 감지됨"),
    }


# ─────────────────────────────────────────────────────────
# 도구 4: 베이스라인 저장
# ─────────────────────────────────────────────────────────

@mcp.tool()
def save_baseline(directory: str, baseline_path: str,
                  recursive: bool = True) -> dict[str, Any]:
    """
    디렉토리를 검사하고 베이스라인 JSON으로 저장합니다.

    나중에 compare_baseline으로 변조·손상·이동을 추적할 수 있습니다.
    이관 검수, 분기별 점검, 진본성 추적에 사용.

    Args:
        directory: 검사할 디렉토리
        baseline_path: 베이스라인 JSON 저장 경로
        recursive: 재귀 여부 (기본 True)

    Returns:
        저장된 엔트리 수와 통계
    """
    root = Path(directory)
    if not root.is_dir():
        return {"error": f"디렉토리가 아닙니다: {directory}"}

    files = iter_files(root, recursive)
    reports = []
    for f in files:
        try:
            reports.append(_check_file(f, compute_sha=True))
        except Exception:
            pass

    out = Path(baseline_path)
    _save_baseline(reports, out, root=root)

    return {
        "baseline_path": str(out),
        "directory": str(root),
        "entry_count": len(reports),
        "total_bytes": sum(r.size_bytes for r in reports),
        "saved": True,
    }


# ─────────────────────────────────────────────────────────
# 도구 5: 베이스라인과 비교 (변조 탐지)
# ─────────────────────────────────────────────────────────

@mcp.tool()
def compare_baseline(directory: str, baseline_path: str,
                     recursive: bool = True,
                     include_unchanged: bool = False) -> dict[str, Any]:
    """
    현재 디렉토리를 베이스라인과 비교해 변조·손상·이동·삭제·신규를 탐지합니다.

    탐지 항목:
    - MODIFIED: SHA-256 변경 (콘텐츠 변조 — 가장 심각)
    - DEGRADED: 상태 악화 (intact → corrupted)
    - REMOVED:  파일 삭제됨
    - ADDED:    신규 파일
    - MOVED:    동일 콘텐츠가 다른 경로로 이동
    - RENAMED_TYPE: 감지 유형 변경

    Args:
        directory: 현재 디렉토리
        baseline_path: 기준 베이스라인 JSON
        recursive: 재귀 여부
        include_unchanged: 변화 없는 파일도 포함 (기본 False, 토큰 절약)

    Returns:
        summary (유형별·심각도별 통계) + changes (개별 변화)
    """
    root = Path(directory)
    base_path = Path(baseline_path)
    if not root.is_dir():
        return {"error": f"디렉토리가 아닙니다: {directory}"}
    if not base_path.is_file():
        return {"error": f"베이스라인 파일이 없습니다: {baseline_path}"}

    baseline = _load_baseline(base_path)
    baseline_meta = json.loads(base_path.read_text(encoding="utf-8"))

    files = iter_files(root, recursive)
    reports = []
    for f in files:
        try:
            reports.append(_check_file(f, compute_sha=True))
        except Exception:
            pass

    changes = _compare(reports, baseline)
    if not include_unchanged:
        changes = [c for c in changes
                   if c.change_type != ChangeType.UNCHANGED]

    summary = summarize_changes(changes)

    return {
        "directory": str(root),
        "baseline_path": str(base_path),
        "baseline_created_at": baseline_meta.get("created_at"),
        "baseline_entry_count": len(baseline),
        "current_file_count": len(reports),
        "summary": summary,
        "has_critical_changes": any(c.severity == "critical" for c in changes),
        "changes": [c.to_dict() for c in changes],
    }


# ─────────────────────────────────────────────────────────
# 실행
# ─────────────────────────────────────────────────────────

def main() -> int:
    """MCP 서버 실행 (Claude Desktop 등에서 stdio로 호출)."""
    if not HAS_MCP:
        print("MCP 라이브러리가 필요합니다: pip install 'aic[mcp]'", file=sys.stderr)
        return 1
    mcp.run()
    return 0


if __name__ == "__main__":
    sys.exit(main())
