#!/usr/bin/env python3
"""build_demo_data.py — GitHub Pages 체험 데이터 생성기
=========================================================
표본 기록물을 임시 폴더에 만들고 aic로 실제 검사·베이스라인 비교를 돌린 뒤,
그 결과를 `docs/data/demo.json` 으로 떨어뜨린다. 정적 페이지는 이 JSON 만 읽으므로
백엔드 없이도 "실제 aic 출력"을 그대로 보여줄 수 있다.

    python scripts/build_demo_data.py            # docs/data/demo.json
    python scripts/build_demo_data.py --out x.json

검사 결과는 실행 환경(설치된 선택 의존성)에 따라 일부 항목이 달라질 수 있어
`environment` 필드에 magika/pypdf/Pillow 사용 여부를 함께 남긴다.
"""

from __future__ import annotations

import argparse
import json
import shutil
import sys
import tempfile
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from aic.baseline import load_baseline, save_baseline  # noqa: E402
from aic.baseline_v2 import compare_v2  # noqa: E402
from aic.checker import (  # noqa: E402
    HAS_MAGIKA,
    HAS_PIL,
    HAS_PYPDF,
    check_file,
    iter_files,
)
from aic.checker_v2 import check_file_v2  # noqa: E402
from scripts.make_sample_archive import build as build_sample  # noqa: E402


def _report_dict(report) -> dict:
    d = report.to_dict()
    # 페이지에 필요한 필드만 남기고 경로는 상대화
    keep = {
        "filename", "size_bytes", "declared_extension", "detected_label",
        "detected_description", "detection_score", "extension_match",
        "file_status", "content_status", "overall_status", "errors",
        "warnings", "metadata", "md5", "sha256",
    }
    out = {k: v for k, v in d.items() if k in keep}
    out["sha256_short"] = (out.get("sha256") or "")[:16]
    out.pop("sha256", None)
    out.pop("md5", None)
    return out


def run(out_path: Path) -> dict:
    tmp = Path(tempfile.mkdtemp(prefix="aic-demo-"))
    try:
        archive = tmp / "sample-archive"
        build_sample(archive)

        # 1) 현재 상태 검사 (v2 단일 패스 엔진)
        files = sorted(iter_files(archive, recursive=True))
        reports = [check_file_v2(p) for p in files]
        summary: dict[str, int] = {}
        for r in reports:
            summary[r.file_status.value] = summary.get(r.file_status.value, 0) + 1

        # 2) 베이스라인 저장 → 3건 변조 → 비교
        baseline_path = tmp / "baseline.json"
        save_baseline(reports, baseline_path, root=archive)
        baseline = load_baseline(baseline_path)

        (archive / "ok.txt").write_text(
            "검사 이후 내용이 바뀐 문서입니다.\n", encoding="utf-8"
        )
        (archive / "ok.png").unlink()
        (archive / "새로들어온기록.txt").write_text("추가된 기록\n", encoding="utf-8")

        current = [check_file_v2(p) for p in sorted(iter_files(archive, recursive=True))]
        diff = compare_v2(current, baseline)
        diff_rows = [
            {
                "filename": Path(c.path).name,
                "change_type": c.change_type.value,
                "severity": c.severity,
                "detail": getattr(c, "detail", "") or "",
            }
            for c in diff
            if c.change_type.value != "unchanged"
        ]

        payload = {
            "generated_at": datetime.now().isoformat(timespec="seconds"),
            "tool": "aic — Archive Integrity Checker",
            "version": __import__("aic").__version__,
            "environment": {
                "magika": HAS_MAGIKA,
                "pypdf": HAS_PYPDF,
                "pillow": HAS_PIL,
                "python": sys.version.split()[0],
            },
            "summary": {
                "total_files": len(reports),
                "by_status": summary,
                "by_type": _count(r.detected_label for r in reports),
            },
            "files": [_report_dict(r) for r in reports],
            "baseline_diff": {
                "baseline_created_at": datetime.now().isoformat(timespec="seconds"),
                "changes": diff_rows,
                "by_type": _count(r["change_type"] for r in diff_rows),
            },
        }
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(
            json.dumps(payload, ensure_ascii=False, indent=1), encoding="utf-8"
        )
        return payload
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _count(values) -> dict[str, int]:
    acc: dict[str, int] = {}
    for v in values:
        acc[v] = acc.get(v, 0) + 1
    return dict(sorted(acc.items(), key=lambda kv: (-kv[1], kv[0])))


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description="aic 체험 데이터 생성")
    ap.add_argument("--out", default=str(ROOT / "docs" / "data" / "demo.json"))
    args = ap.parse_args(argv[1:])
    payload = run(Path(args.out))
    print(f"demo.json 생성: {args.out}")
    print(f"  파일 {payload['summary']['total_files']}건 · 상태 {payload['summary']['by_status']}")
    print(f"  베이스라인 변경 {len(payload['baseline_diff']['changes'])}건")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
