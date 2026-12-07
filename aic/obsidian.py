#!/usr/bin/env python3
"""
Obsidian Vault Exporter
=======================
기록물 무결성 검사 결과를 Obsidian vault용 마크다운 지식그래프로 출력.

Vault 구조:
    vault/
    ├── 00_Index/           전체 요약, 검사 통계, Dataview 쿼리
    │   └── 검사_요약.md
    ├── 10_Files/           파일별 상세 노트 (한 파일당 한 노트)
    ├── 20_Status/          상태별 분류 인덱스 (intact, corrupted, ...)
    ├── 30_Types/           감지 유형별 분류 인덱스 (pdf, jpeg, hwp, ...)
    └── 40_Events/          변조·손상 이벤트 로그 (베이스라인 비교 결과)

각 노트는 YAML frontmatter + [[wikilinks]] backlinks로 지식그래프 형성.
Dataview 플러그인 쿼리 호환.

사용
----
    # 기본: vault에 검사 결과 작성
    python archive_obsidian_exporter.py /archive -r --vault /vault

    # 베이스라인과 비교해 변조 이벤트 로그도 함께
    python archive_obsidian_exporter.py /archive -r --vault /vault \\
        --compare baseline.json
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import defaultdict
from datetime import datetime
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).parent))
from archive_integrity_checker import (  # noqa: E402
    FileReport, check_file, iter_files,
)
from archive_baseline import (  # noqa: E402
    load_baseline, compare, ChangeType, ChangeRecord, summarize_changes,
)


# ─────────────────────────────────────────────────────────
# 유틸리티
# ─────────────────────────────────────────────────────────

_INVALID = re.compile(r'[<>:"/\\|?*\x00-\x1f]')


def safe_filename(name: str, max_len: int = 100) -> str:
    """Obsidian-safe 파일명 변환"""
    name = _INVALID.sub("_", name)
    name = name.replace("[", "(").replace("]", ")")
    name = name.strip(". ")
    if len(name) > max_len:
        name = name[:max_len]
    return name or "untitled"


def status_emoji(status: str) -> str:
    return {
        "intact": "✅", "corrupted": "❌", "suspicious": "⚠️",
        "unreadable": "🚫", "empty": "⭕", "unchecked": "❔",
    }.get(status, "•")


def yaml_value(v: Any) -> str:
    if v is None:
        return "null"
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (int, float)):
        return str(v)
    s = str(v)
    if any(c in s for c in ":#\n\"'") or s.startswith(("-", "[", "{", "*", "&", "!", "|", ">", "%", "@", "`")):
        s = s.replace('"', '\\"').replace("\n", "\\n")
        return f'"{s}"'
    return s


def yaml_frontmatter(data: dict) -> str:
    lines = ["---"]
    for k, v in data.items():
        if isinstance(v, (list, tuple)):
            if not v:
                lines.append(f"{k}: []")
            else:
                lines.append(f"{k}:")
                for item in v:
                    lines.append(f"  - {yaml_value(item)}")
        else:
            lines.append(f"{k}: {yaml_value(v)}")
    lines.append("---")
    return "\n".join(lines)


# ─────────────────────────────────────────────────────────
# 파일별 노트
# ─────────────────────────────────────────────────────────

def render_file_note(report: FileReport) -> tuple[str, str]:
    short = report.sha256[:8] if report.sha256 else "nohash"
    note_name = safe_filename(f"{report.filename}_{short}")

    tags = [
        "기록물",
        f"type/{report.detected_label or 'unknown'}",
        f"status/{report.overall_status}",
    ]
    if report.detection_group:
        tags.append(f"group/{report.detection_group}")
    if not report.extension_match and report.declared_extension:
        tags.append("ext_mismatch")

    fm = {
        "filename": report.filename,
        "path": report.path,
        "size_bytes": report.size_bytes,
        "sha256": report.sha256,
        "md5": report.md5,
        "detected_label": report.detected_label,
        "detected_mime": report.detected_mime,
        "detection_score": round(report.detection_score, 4),
        "extension_match": report.extension_match,
        "file_status": report.file_status.value,
        "content_status": report.content_status.value,
        "overall_status": report.overall_status,
        "checked_at": report.checked_at,
        "tags": tags,
    }

    body = [yaml_frontmatter(fm), "",
            f"# {status_emoji(report.overall_status)} {report.filename}",
            "",
            "## 종합 판정",
            f"- **종합 상태**: {status_emoji(report.overall_status)} `{report.overall_status}`",
            f"- **파일 자체**: {status_emoji(report.file_status.value)} `{report.file_status.value}`",
            f"- **콘텐츠**: {status_emoji(report.content_status.value)} `{report.content_status.value}`",
            "",
            "## 분류",
            f"- 감지 유형: [[{report.detected_label or 'unknown'}]]",
            f"- 상태 분류: [[{report.overall_status}]]",
            ]
    if report.detection_group:
        body.append(f"- 그룹: {report.detection_group}")
    body.append(f"- 신뢰도: {report.detection_score:.3f}")
    body.append("")

    if not report.extension_match and report.declared_extension:
        body.extend([
            "> [!warning] 확장자 위장 의심",
            f"> 선언 `.{report.declared_extension}` vs 감지 `{report.detected_label}`",
            "",
        ])

    if report.overall_status == "corrupted":
        body.extend([
            "> [!danger] 파일 손상 확인",
            "> 보존 사본 확인 또는 복원 절차 필요",
            "",
        ])

    body.extend([
        "## 해시",
        f"- SHA-256: `{report.sha256}`",
        f"- MD5: `{report.md5}`",
        "",
    ])

    if report.errors:
        body.append("## ❌ 오류")
        for e in report.errors:
            body.append(f"- {e}")
        body.append("")
    if report.warnings:
        body.append("## ⚠️ 경고")
        for w in report.warnings:
            body.append(f"- {w}")
        body.append("")

    if report.metadata:
        body.extend([
            "## 메타데이터",
            "```json",
            json.dumps(report.metadata, ensure_ascii=False, indent=2),
            "```",
            "",
        ])

    body.extend([
        "## 파일 정보",
        f"- 경로: `{report.path}`",
        f"- 크기: {report.size_bytes:,} bytes",
        f"- 선언 확장자: `.{report.declared_extension or 'N/A'}`",
        f"- 검사 시각: {report.checked_at}",
    ])

    return note_name, "\n".join(body)


# ─────────────────────────────────────────────────────────
# 인덱스 노트
# ─────────────────────────────────────────────────────────

def render_summary_index(reports: list[FileReport],
                         file_links: dict[str, str]) -> str:
    by_status: dict[str, int] = defaultdict(int)
    by_type: dict[str, int] = defaultdict(int)
    for r in reports:
        by_status[r.overall_status] += 1
        by_type[r.detected_label or "unknown"] += 1

    now = datetime.now().isoformat()
    total = len(reports)
    total_bytes = sum(r.size_bytes for r in reports)

    body = [
        yaml_frontmatter({
            "title": "기록물 무결성 검사 요약",
            "checked_at": now,
            "total_files": total,
            "total_bytes": total_bytes,
            "tags": ["기록물", "검사_요약"],
        }),
        "",
        "# 📊 기록물 무결성 검사 요약",
        "",
        f"- 검사 시각: **{now}**",
        f"- 총 파일: **{total:,}개**",
        f"- 총 용량: **{total_bytes:,} bytes**",
        "",
        "## 상태별 분포",
        "",
        "```mermaid",
        "pie title 무결성 상태",
    ]
    for st, n in sorted(by_status.items(), key=lambda x: -x[1]):
        body.append(f'    "{st}" : {n}')
    body.append("```")
    body.append("")

    body.extend([
        "| 상태 | 개수 | 비율 |",
        "|------|-----:|-----:|",
    ])
    for st, n in sorted(by_status.items(), key=lambda x: -x[1]):
        pct = n / total * 100 if total else 0
        body.append(f"| {status_emoji(st)} [[{st}]] | {n:,} | {pct:.1f}% |")
    body.append("")

    body.append("## 유형별 분포 (상위 15)")
    body.append("")
    body.extend(["| 유형 | 개수 |", "|------|-----:|"])
    for t, n in sorted(by_type.items(), key=lambda x: -x[1])[:15]:
        body.append(f"| [[{t}]] | {n:,} |")
    body.append("")

    # Dataview 쿼리 — 즉시 갱신되는 동적 뷰
    body.extend([
        "## 🔍 Dataview: 문제 파일 자동 추출",
        "",
        "```dataview",
        "TABLE filename, overall_status, detected_label, size_bytes",
        'FROM "10_Files"',
        'WHERE overall_status != "intact" AND overall_status != "unchecked"',
        "SORT overall_status ASC, size_bytes DESC",
        "LIMIT 100",
        "```",
        "",
        "## 🔍 Dataview: 확장자 위장 파일",
        "",
        "```dataview",
        "TABLE filename, detected_label, file.tags",
        'FROM "10_Files"',
        "WHERE extension_match = false",
        "```",
        "",
    ])

    # 문제 파일 정적 리스트 (Dataview 없어도 보임)
    problem = [r for r in reports
               if r.overall_status not in ("intact", "unchecked")]
    if problem:
        body.append(f"## ⚠️ 문제 파일 ({len(problem):,}개)")
        body.append("")
        for r in problem[:30]:
            link = file_links.get(r.path, r.filename)
            body.append(f"- {status_emoji(r.overall_status)} "
                        f"[[{link}|{r.filename}]] — `{r.overall_status}`")
            if r.errors:
                body.append(f"  - ❌ {r.errors[0]}")
        if len(problem) > 30:
            body.append(f"- ... 외 {len(problem) - 30}개")

    return "\n".join(body)


def render_status_index(status: str, reports: list[FileReport],
                        file_links: dict[str, str]) -> str:
    matching = [r for r in reports if r.overall_status == status]
    body = [
        yaml_frontmatter({
            "title": f"상태: {status}",
            "status": status,
            "count": len(matching),
            "tags": ["기록물", "상태_인덱스", f"status/{status}"],
        }),
        "",
        f"# {status_emoji(status)} {status} ({len(matching):,}개)",
        "",
        f"이 노트는 `{status}` 상태로 분류된 기록물 인덱스입니다.",
        "",
    ]

    if not matching:
        body.append("_해당 파일 없음_")
        return "\n".join(body)

    by_type: dict[str, list[FileReport]] = defaultdict(list)
    for r in matching:
        by_type[r.detected_label or "unknown"].append(r)

    for t, rs in sorted(by_type.items(), key=lambda x: -len(x[1])):
        body.append(f"## [[{t}]] ({len(rs)}개)")
        body.append("")
        for r in rs[:50]:
            link = file_links.get(r.path, r.filename)
            err = f" — {r.errors[0]}" if r.errors else ""
            body.append(f"- [[{link}|{r.filename}]]{err}")
        if len(rs) > 50:
            body.append(f"- _...외 {len(rs)-50}개_")
        body.append("")
    return "\n".join(body)


def render_type_index(type_label: str, reports: list[FileReport],
                      file_links: dict[str, str]) -> str:
    matching = [r for r in reports
                if (r.detected_label or "unknown") == type_label]
    body = [
        yaml_frontmatter({
            "title": f"유형: {type_label}",
            "type": type_label,
            "count": len(matching),
            "tags": ["기록물", "유형_인덱스", f"type/{type_label}"],
        }),
        "",
        f"# 📁 {type_label} ({len(matching):,}개)",
        "",
    ]

    by_status: dict[str, list[FileReport]] = defaultdict(list)
    for r in matching:
        by_status[r.overall_status].append(r)

    for st, rs in sorted(by_status.items(), key=lambda x: -len(x[1])):
        body.append(f"## {status_emoji(st)} [[{st}]] ({len(rs)}개)")
        body.append("")
        for r in rs[:50]:
            link = file_links.get(r.path, r.filename)
            body.append(f"- [[{link}|{r.filename}]] "
                        f"({r.size_bytes:,}b, score={r.detection_score:.2f})")
        if len(rs) > 50:
            body.append(f"- _...외 {len(rs)-50}개_")
        body.append("")
    return "\n".join(body)


# ─────────────────────────────────────────────────────────
# 변조 이벤트 로그
# ─────────────────────────────────────────────────────────

def render_event_log(changes: list[ChangeRecord], baseline_path: str,
                     file_links: dict[str, str]) -> tuple[str, str]:
    summary = summarize_changes(changes)
    now = datetime.now()
    title = f"변조이벤트_{now.strftime('%Y-%m-%d_%H%M')}"
    critical = sum(1 for c in changes if c.severity == "critical")

    body = [
        yaml_frontmatter({
            "title": title,
            "baseline_path": baseline_path,
            "compared_at": now.isoformat(),
            "total_changes": summary["total_changes"],
            "critical_count": critical,
            "tags": ["기록물", "변조_이벤트",
                     "critical" if critical else "normal"],
        }),
        "",
        f"# 🔍 베이스라인 비교 결과 — {now.strftime('%Y-%m-%d %H:%M')}",
        "",
        f"- 비교 시각: **{now.isoformat()}**",
        f"- 베이스라인: `{baseline_path}`",
        f"- 총 변화: **{summary['total_changes']}건**",
        f"- 🚨 critical: **{critical}건**",
        "",
    ]

    # 유형별 통계
    body.append("## 변화 유형별 통계")
    body.append("")
    body.extend(["| 유형 | 건수 |", "|------|-----:|"])
    for k, n in sorted(summary["by_type"].items(), key=lambda x: -x[1]):
        body.append(f"| {k} | {n} |")
    body.append("")

    # MODIFIED — 가장 심각
    modified = [c for c in changes if c.change_type == ChangeType.MODIFIED]
    if modified:
        body.append(f"## 🚨 콘텐츠 변조 ({len(modified)}건)")
        body.append("")
        body.append("> [!danger] SHA-256이 변경됐습니다. 변조 또는 무단 편집 의심.")
        body.append("")
        for c in modified:
            link = file_links.get(c.path, c.filename)
            body.append(f"### [[{link}|{c.filename}]]")
            body.append(f"- 경로: `{c.path}`")
            body.append(f"- 이전 SHA-256: `{c.details.get('old_sha256', '')}`")
            body.append(f"- 현재 SHA-256: `{c.details.get('new_sha256', '')}`")
            old_sz = c.details.get('old_size', 0)
            new_sz = c.details.get('new_size', 0)
            body.append(f"- 크기 변화: {old_sz:,} → {new_sz:,} bytes "
                        f"({new_sz - old_sz:+,})")
            body.append(f"- 기록 시점: {c.details.get('old_recorded', '')}")
            body.append("")

    # DEGRADED
    degraded = [c for c in changes if c.change_type == ChangeType.DEGRADED]
    if degraded:
        body.append(f"## 📉 상태 악화 ({len(degraded)}건)")
        body.append("")
        for c in degraded:
            link = file_links.get(c.path, c.filename)
            body.append(f"- [[{link}|{c.filename}]]: "
                        f"`{c.details.get('old_status')}` → "
                        f"`{c.details.get('new_status')}`")
        body.append("")

    # REMOVED
    removed = [c for c in changes if c.change_type == ChangeType.REMOVED]
    if removed:
        body.append(f"## ➖ 삭제 ({len(removed)}건)")
        body.append("")
        for c in removed:
            body.append(f"- `{c.filename}`")
            body.append(f"  - 경로: `{c.path}`")
            body.append(f"  - 마지막 확인: {c.details.get('last_seen', '')}")
        body.append("")

    # ADDED
    added = [c for c in changes if c.change_type == ChangeType.ADDED]
    if added:
        body.append(f"## ➕ 신규 ({len(added)}건)")
        body.append("")
        for c in added[:30]:
            link = file_links.get(c.path, c.filename)
            body.append(f"- [[{link}|{c.filename}]] "
                        f"({c.details.get('detected_label', '?')})")
        if len(added) > 30:
            body.append(f"- _...외 {len(added) - 30}개_")
        body.append("")

    # MOVED
    moved = [c for c in changes if c.change_type == ChangeType.MOVED]
    if moved:
        body.append(f"## 🔀 이동/이름변경 ({len(moved)}건)")
        body.append("")
        for c in moved:
            body.append(f"- 이전: `{c.details.get('old_path')}`")
            body.append(f"  - 현재: `{c.details.get('new_path')}`")
        body.append("")

    return title, "\n".join(body)


# ─────────────────────────────────────────────────────────
# Vault 빌드
# ─────────────────────────────────────────────────────────

def build_vault(reports: list[FileReport], vault_root: Path,
                changes: list[ChangeRecord] | None = None,
                baseline_path: str | None = None) -> dict:
    vault_root = vault_root.resolve()
    dirs = {
        "files":  vault_root / "10_Files",
        "index":  vault_root / "00_Index",
        "status": vault_root / "20_Status",
        "types":  vault_root / "30_Types",
        "events": vault_root / "40_Events",
    }
    for d in dirs.values():
        d.mkdir(parents=True, exist_ok=True)

    # 1) 파일별 노트
    file_links: dict[str, str] = {}
    for r in reports:
        name, content = render_file_note(r)
        # 중복 처리
        target = dirs["files"] / f"{name}.md"
        if target.exists():
            suffix = 2
            while (dirs["files"] / f"{name}_{suffix}.md").exists():
                suffix += 1
            name = f"{name}_{suffix}"
            target = dirs["files"] / f"{name}.md"
        target.write_text(content, encoding="utf-8")
        file_links[r.path] = name

    # 2) 요약 인덱스
    (dirs["index"] / "검사_요약.md").write_text(
        render_summary_index(reports, file_links), encoding="utf-8")

    # 3) 상태별 인덱스
    statuses = {r.overall_status for r in reports}
    for st in statuses:
        (dirs["status"] / f"{st}.md").write_text(
            render_status_index(st, reports, file_links), encoding="utf-8")

    # 4) 유형별 인덱스
    types = {r.detected_label or "unknown" for r in reports}
    for t in types:
        safe_t = safe_filename(t)
        (dirs["types"] / f"{safe_t}.md").write_text(
            render_type_index(t, reports, file_links), encoding="utf-8")

    # 5) 변조 이벤트
    event_file = None
    if changes:
        title, content = render_event_log(
            changes, baseline_path or "", file_links)
        event_file = dirs["events"] / f"{title}.md"
        event_file.write_text(content, encoding="utf-8")

    return {
        "vault_root": str(vault_root),
        "files_written": len(reports),
        "status_indexes": len(statuses),
        "type_indexes": len(types),
        "event_log": str(event_file) if event_file else None,
    }


# ─────────────────────────────────────────────────────────
# CLI
# ─────────────────────────────────────────────────────────

def main() -> int:
    p = argparse.ArgumentParser(
        description="검사 결과를 Obsidian vault 지식그래프로 출력",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    p.add_argument("path", help="검사할 파일 또는 디렉토리")
    p.add_argument("-r", "--recursive", action="store_true")
    p.add_argument("--vault", type=Path, required=True,
                   help="Obsidian vault 출력 경로 (없으면 생성)")
    p.add_argument("--compare", type=Path, metavar="BASELINE",
                   help="베이스라인과 비교해 변조 이벤트 노트 추가 생성")
    p.add_argument("--no-hash", action="store_true",
                   help="해시 계산 생략")
    args = p.parse_args()

    root = Path(args.path)
    files = iter_files(root, args.recursive)
    if not files:
        print(f"파일 없음: {root}", file=sys.stderr)
        return 1

    print(f"검사 중: {len(files)}개 파일...")
    reports: list[FileReport] = []
    for i, f in enumerate(files, 1):
        if i % 50 == 0 or i == len(files):
            print(f"  [{i}/{len(files)}]")
        try:
            reports.append(check_file(f, compute_sha=not args.no_hash))
        except Exception as e:
            print(f"  실패: {f}: {e}", file=sys.stderr)

    changes = None
    baseline_path = None
    if args.compare:
        if not args.compare.is_file():
            print(f"베이스라인 없음: {args.compare}", file=sys.stderr)
            return 1
        baseline = load_baseline(args.compare)
        changes = [c for c in compare(reports, baseline)
                   if c.change_type != ChangeType.UNCHANGED]
        baseline_path = str(args.compare)
        print(f"베이스라인 비교: {len(changes)}건 변화 감지")

    result = build_vault(reports, args.vault, changes, baseline_path)

    print(f"\n✅ Vault 빌드 완료: {result['vault_root']}")
    print(f"   파일 노트: {result['files_written']:,}개")
    print(f"   상태 인덱스: {result['status_indexes']}개")
    print(f"   유형 인덱스: {result['type_indexes']}개")
    if result['event_log']:
        print(f"   이벤트 로그: {result['event_log']}")
    print(f"\n💡 Obsidian에서 vault 폴더를 열어 그래프 뷰로 확인하세요")

    return 0


if __name__ == "__main__":
    sys.exit(main())
