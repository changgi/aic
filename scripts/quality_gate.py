#!/usr/bin/env python3
"""quality_gate.py — aic 저장소 품질 하네스 (단일 진입점)
============================================================
푸시 전에 이 한 명령으로 코드·테스트·비밀키·문서·실동작을 모두 검사한다.

    python scripts/quality_gate.py            # 전체 게이트
    python scripts/quality_gate.py --quick    # 테스트·실동작 생략 (문서만 손봤을 때)

게이트 6종
    G1 layout     필수 파일·스킬·라이선스 존재
    G2 compile    aic/·scripts/·tests/ 구문 검사
    G3 tests      pytest 전체 통과
    G4 secrets    평문 키·토큰·개인키 0건
    G5 docs       정적 페이지 접근성·구조 규칙 + demo.json 스키마
    G6 smoke      표본 기록물 검사·베이스라인 비교 실동작

종료 코드 0 = 전부 통과, 1 = 하나라도 실패.
"""

from __future__ import annotations

import argparse
import json
import py_compile
import re
import subprocess
import sys
import tempfile
import traceback
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

GREEN, RED, YELLOW, DIM, RESET = "\033[32m", "\033[31m", "\033[33m", "\033[2m", "\033[0m"
if not sys.stdout.isatty():
    GREEN = RED = YELLOW = DIM = RESET = ""


class Gate:
    def __init__(self, name: str, label: str) -> None:
        self.name = name
        self.label = label
        self.checks: list[tuple[bool, str]] = []

    def check(self, ok: bool, detail: str) -> bool:
        self.checks.append((bool(ok), detail))
        return bool(ok)

    @property
    def passed(self) -> bool:
        return all(ok for ok, _ in self.checks) and bool(self.checks)


# ─────────────────────────────────────────────────────────────
# G1 — 레이아웃
# ─────────────────────────────────────────────────────────────
def gate_layout() -> Gate:
    g = Gate("layout", "필수 파일·스킬")
    required = [
        "README.md", "LICENSE", "pyproject.toml",
        "aic/__init__.py", "aic/checker.py", "aic/baseline.py",
        "docs/index.html", "docs/data/demo.json",
        "scripts/make_sample_archive.py", "scripts/build_demo_data.py",
    ]
    for rel in required:
        g.check((ROOT / rel).exists(), f"{rel} 존재")

    skills = sorted((ROOT / "skills").glob("*/SKILL.md"))
    g.check(len(skills) >= 3, f"skills/*/SKILL.md {len(skills)}개 (≥3)")
    for sk in skills:
        text = sk.read_text(encoding="utf-8")
        has_fm = text.startswith("---") and "name:" in text[:400] and "description:" in text[:600]
        g.check(has_fm, f"{sk.parent.name}: YAML 프런트매터")
    g.check((ROOT / ".claude-plugin" / "plugin.json").exists(), ".claude-plugin/plugin.json 존재")
    return g


# ─────────────────────────────────────────────────────────────
# G2 — 구문
# ─────────────────────────────────────────────────────────────
def gate_compile() -> Gate:
    g = Gate("compile", "구문 검사")
    bad: list[str] = []
    for rel in ("aic", "scripts", "tests"):
        for py in sorted((ROOT / rel).rglob("*.py")):
            try:
                py_compile.compile(str(py), doraise=True, cfile=str(Path(tempfile.gettempdir()) / "aic_pyc.pyc"))
            except py_compile.PyCompileError as exc:
                bad.append(f"{py.relative_to(ROOT)}: {exc.msg.splitlines()[-1][:110]}")
    g.check(not bad, f"Python {sum(1 for _ in ROOT.rglob('*.py'))}개 구문" + (f" · 실패 {len(bad)}" if bad else ""))
    for b in bad:
        g.check(False, b)
    return g


# ─────────────────────────────────────────────────────────────
# G3 — 테스트
# ─────────────────────────────────────────────────────────────
def gate_tests() -> Gate:
    g = Gate("tests", "pytest")
    proc = subprocess.run(
        [sys.executable, "-m", "pytest", "tests", "-q", "--no-header"],
        cwd=ROOT, capture_output=True, text=True,
    )
    tail = (proc.stdout or proc.stderr).strip().splitlines()
    summary = tail[-1] if tail else "(출력 없음)"
    g.check(proc.returncode == 0, summary[:160])
    return g


# ─────────────────────────────────────────────────────────────
# G4 — 비밀키
# ─────────────────────────────────────────────────────────────
SECRET_PATTERNS = [
    (re.compile(r"sk-ant-(?!fake|test|your|example)[A-Za-z0-9_\-]{20,}"), "Anthropic 키"),
    (re.compile(r"\bsk-(?!ant-|test|fake)[A-Za-z0-9]{32,}"), "OpenAI 형식 키"),
    (re.compile(r"\bghp_[A-Za-z0-9]{30,}"), "GitHub PAT"),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{30,}"), "GitHub fine-grained PAT"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "AWS 액세스 키"),
    (re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}"), "Slack 토큰"),
    (re.compile(r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----"), "개인키"),
    (re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"), "Google API 키"),
]
SKIP_DIRS = {".git", "__pycache__", ".pytest_cache", "node_modules", ".venv"}
SKIP_SUFFIX = {".png", ".jpg", ".jpeg", ".gif", ".ico", ".whl", ".zip", ".pyc", ".woff", ".woff2"}


def gate_secrets() -> Gate:
    g = Gate("secrets", "평문 키·토큰")
    hits: list[str] = []
    scanned = 0
    for path in ROOT.rglob("*"):
        if not path.is_file() or path.suffix.lower() in SKIP_SUFFIX:
            continue
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        scanned += 1
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for pattern, label in SECRET_PATTERNS:
            if pattern.search(text):
                hits.append(f"{path.relative_to(ROOT)} — {label}")
    g.check(not hits, f"파일 {scanned}개 스캔 · 의심 {len(hits)}건")
    for h in hits:
        g.check(False, h)
    g.check(not (ROOT / ".env").exists(), ".env 파일 없음")
    return g


# ─────────────────────────────────────────────────────────────
# G5 — 문서
# ─────────────────────────────────────────────────────────────
def gate_docs() -> Gate:
    g = Gate("docs", "정적 페이지")
    index = ROOT / "docs" / "index.html"
    css = ROOT / "docs" / "assets" / "app.css"
    if not index.exists() or not css.exists():
        g.check(False, "docs/index.html · assets/app.css 존재")
        return g

    html = index.read_text(encoding="utf-8")
    sheet = css.read_text(encoding="utf-8")
    g.check(len(re.findall(r"<h1[\s>]", html, re.I)) == 1, "<h1> 정확히 1개")
    g.check("<footer" in html.lower(), "<footer> 존재")
    g.check('name="viewport"' in html, "viewport 메타")
    g.check('lang="ko"' in html[:400], 'html lang="ko"')
    g.check('name="theme-color"' in html, "theme-color 메타")
    g.check("prefers-reduced-motion" in sheet, "reduced-motion 대응")
    g.check(":focus-visible" in sheet, ":focus-visible")
    g.check("transition: all" not in sheet, "transition: all 없음")
    g.check("touch-action" in sheet, "touch-action")
    imgs = re.findall(r"<img\b[^>]*>", html, re.I)
    g.check(all("alt=" in tag for tag in imgs), f"img alt ({len(imgs)}개)")
    g.check(re.search(r"<script[^>]+(defer|async|type=\"module\")", html) is not None, "스크립트 비블로킹")

    data_path = ROOT / "docs" / "data" / "demo.json"
    try:
        data = json.loads(data_path.read_text(encoding="utf-8"))
        g.check(isinstance(data.get("files"), list) and len(data["files"]) >= 10,
                f"demo.json 파일 {len(data.get('files', []))}건")
        g.check({"summary", "baseline_diff", "environment"} <= set(data), "demo.json 스키마")
        names = {f["filename"] for f in data["files"]}
        g.check({"fake.pdf", "broken.pdf", "ok.pdf"} <= names, "표본 파일이 결과에 포함")
    except Exception as exc:  # noqa: BLE001
        g.check(False, f"demo.json 파싱 실패: {exc}")
    return g


# ─────────────────────────────────────────────────────────────
# G6 — 실동작
# ─────────────────────────────────────────────────────────────
def gate_smoke() -> Gate:
    g = Gate("smoke", "검사·베이스라인 실동작")
    sys.path.insert(0, str(ROOT))
    try:
        from aic.baseline import load_baseline, save_baseline
        from aic.baseline_v2 import compare_v2
        from aic.checker import iter_files
        from aic.checker_v2 import check_file_v2
        from scripts.make_sample_archive import build

        with tempfile.TemporaryDirectory() as tmp:
            archive = Path(tmp) / "sample"
            build(archive)
            reports = {p.name: check_file_v2(p) for p in iter_files(archive, recursive=True)}
            expect = {
                "ok.pdf": "intact", "ok.png": "intact", "ok.hwpx": "intact",
                "fake.pdf": "suspicious", "broken.pdf": "corrupted",
                "zero.pdf": "empty", "broken.zip": "corrupted",
            }
            for name, status in expect.items():
                got = reports[name].file_status.value
                g.check(got == status, f"{name}: {got} (기대 {status})")

            baseline = Path(tmp) / "baseline.json"
            save_baseline(list(reports.values()), baseline, root=archive)
            entry_count = len(load_baseline(baseline))
            g.check(entry_count >= 10, f"베이스라인 {entry_count}건 저장")

            (archive / "ok.txt").write_text("변경됨\n", encoding="utf-8")
            (archive / "ok.jpg").unlink()
            current = [check_file_v2(p) for p in iter_files(archive, recursive=True)]
            changes = {c.change_type.value for c in compare_v2(current, load_baseline(baseline))}
            g.check({"modified", "removed"} <= changes, f"변경 감지: {sorted(changes)}")
    except Exception:  # noqa: BLE001
        g.check(False, "실동작 예외: " + traceback.format_exc(limit=2).replace("\n", " ")[:200])
    return g


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description="aic quality gate")
    ap.add_argument("--quick", action="store_true", help="테스트·실동작 게이트 생략")
    args = ap.parse_args(argv[1:])

    gates = [gate_layout(), gate_compile()]
    if not args.quick:
        gates += [gate_tests(), gate_secrets(), gate_docs(), gate_smoke()]
    else:
        gates.append(gate_docs())

    total = sum(len(g.checks) for g in gates)
    passed = sum(1 for g in gates for ok, _ in g.checks if ok)
    print("\naic · quality gate")
    print("=" * 66)
    for g in gates:
        mark = f"{GREEN}PASS{RESET}" if g.passed else f"{RED}FAIL{RESET}"
        n_ok = sum(1 for ok, _ in g.checks if ok)
        print(f"[{mark}] {g.name:<8} {g.label}  {DIM}{n_ok}/{len(g.checks)}{RESET}")
        for ok, detail in g.checks:
            if not ok:
                print(f"        {RED}✗{RESET} {detail}")
            elif g.name in ("smoke",):
                print(f"        {GREEN}·{RESET} {detail}")
    score = 100.0 * passed / total if total else 0.0
    print("-" * 66)
    print(f"checks {passed}/{total} · score {score:.1f} · {'OK' if all(g.passed for g in gates) else 'BLOCKED'}")
    return 0 if all(g.passed for g in gates) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
