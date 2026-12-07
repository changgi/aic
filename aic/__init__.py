"""
aic — Archive Integrity Checker
================================
기록물 무결성 검사 시스템.

사용 예
-------
    from aic.checker_v2 import check_file_v2
    from aic.baseline_v2 import compare_v2
    from aic.api_v2 import app

레거시 호환
----------
v1 시절 코드 (`from archive_integrity_checker import check_file` 등)도
이 패키지를 import 하면 자동으로 동작하도록 sys.modules에 별칭을 등록한다.
이렇게 하면 기존 스크립트를 한 줄도 안 바꾸고 패키지 구조로 이전할 수 있다.
"""

from __future__ import annotations

import sys
from importlib import import_module

__version__ = "2.0.0"


# 레거시 모듈명 ↔ 새 모듈 경로 매핑.
# 순서 중요 — 의존 모듈을 먼저 등록해야 후속 모듈 import 시 별칭이 해석된다.
_LEGACY_ALIASES: list[tuple[str, str]] = [
    # 기반 모듈 (의존성 없음 또는 표준라이브러리만)
    ("archive_security",           "aic.security"),
    ("archive_integrity_checker",  "aic.checker"),
    ("archive_baseline",           "aic.baseline"),
    ("archive_notifier",           "aic.notifier"),

    # 이들을 import 하는 모듈
    ("archive_checker_v2",         "aic.checker_v2"),
    ("archive_baseline_v2",        "aic.baseline_v2"),
    ("archive_api",                "aic.api"),
    ("archive_api_v2",             "aic.api_v2"),
    ("archive_integrity_mcp",      "aic.mcp_server"),
    ("archive_obsidian_exporter",  "aic.obsidian"),
    ("archive_spanner_adapter",    "aic.spanner"),
]


def _register_legacy_aliases() -> None:
    """sys.modules에 레거시 이름을 의존 순서대로 등록"""
    for legacy, current in _LEGACY_ALIASES:
        if legacy in sys.modules:
            continue
        try:
            mod = import_module(current)
        except ImportError:
            # 선택 의존성 미설치로 실패하는 경우는 건너뛴다
            continue
        sys.modules[legacy] = mod


_register_legacy_aliases()


# 가장 자주 쓰는 공개 API 재노출
from aic.checker import IntegrityStatus, FileReport  # noqa: E402
from aic.checker_v2 import check_file_v2  # noqa: E402
from aic.baseline_v2 import compare_v2  # noqa: E402
from aic.security import (  # noqa: E402
    PathSecurityError, safe_resolve_dir, safe_baseline_name,
)

__all__ = [
    "__version__",
    "IntegrityStatus",
    "FileReport",
    "check_file_v2",
    "compare_v2",
    "PathSecurityError",
    "safe_resolve_dir",
    "safe_baseline_name",
]
