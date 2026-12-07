"""
conftest.py — pytest 공통 설정
================================
aic 패키지를 import 해서 sys.modules에 레거시 별칭이 등록되도록 한다.
이렇게 하면 테스트 코드가 `from archive_xxx import ...` 형태로 작성돼도
패키지 구조 안에서 그대로 동작한다.
"""

import sys
from pathlib import Path

# 프로젝트 루트를 sys.path에 추가 (-e 설치 없이도 동작)
ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

# 레거시 별칭 등록 트리거
import aic  # noqa: F401, E402
