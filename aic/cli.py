"""
aic.cli — 콘솔 스크립트 진입점
==============================
`pip install aic` 후 다음 명령을 사용 가능:

    aic-check     /archive -r --json report.json
    aic-baseline  /archive -r --save baseline.json
    aic-api       # FastAPI 서버 시작
"""

from __future__ import annotations

import sys
from importlib import import_module


def check_main() -> None:
    """파일/디렉토리 무결성 검사"""
    # 기존 archive_integrity_checker.main을 그대로 호출
    mod = import_module("aic.checker")
    sys.exit(mod.main())


def baseline_main() -> None:
    """베이스라인 저장/비교"""
    mod = import_module("aic.baseline")
    sys.exit(mod.main())


def api_main() -> None:
    """FastAPI 서버 시작 (v2)"""
    try:
        import uvicorn
    except ImportError:
        print("uvicorn이 필요합니다: pip install 'aic[api]'", file=sys.stderr)
        sys.exit(1)

    import os
    # api_v2 모듈 import → 별칭 등록도 함께 일어남
    api_v2 = import_module("aic.api_v2")
    host = os.getenv("HOST", "0.0.0.0")
    port = int(os.getenv("PORT", "8000"))
    uvicorn.run(api_v2.app, host=host, port=port, log_level="info")


def migrate_main() -> None:
    """베이스라인 JSON을 Cloud Spanner에 적재"""
    mod = import_module("aic.spanner_migration")
    sys.exit(mod.main())


if __name__ == "__main__":
    # 단독 실행 시 첫 인자로 서브커맨드 선택
    if len(sys.argv) < 2:
        print("사용: python -m aic.cli {check|baseline|api|migrate} [args...]")
        sys.exit(1)
    sub = sys.argv.pop(1)
    {
        "check": check_main,
        "baseline": baseline_main,
        "api": api_main,
        "migrate": migrate_main,
    }[sub]()
