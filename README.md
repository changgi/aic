# aic — 기록물 무결성 검사기 (Archive Integrity Checker)

> 이관·보존 기록물 폴더를 한 번에 검사해 **형식 분류 · 확장자 위장 · 형식별 심층 손상 · 변조 시계열**을
> 한 장의 리포트로 남기는 Python 도구. 클라우드도 API 키도 필요 없습니다. 폐쇄망 PC에서 그대로 돕니다.

**[소개·체험 페이지](https://aic.archives.ai.kr)** · [CLI](#빠른-시작) · [스킬](#에이전트-스킬) · [품질-하네스](#품질-하네스) · MIT

---

## 왜 만들었나

기록관리 실무에서 “이관받은 폴더가 온전한가”를 확인하는 일은 늘 사람 눈에 의존했습니다.
압축이 풀리지 않는 HWPX, 열리지 않는 PDF, `.pdf`인데 실제로는 PNG인 파일은 결재 직전에야 발견됩니다.
aic는 그 확인을 **한 명령**으로 줄이고, 그 결과를 **결재에 붙는 형태(JSON·CSV·요약)** 로 남깁니다.

- **한 문장으로 설명되는 도구** — “공공기관 기록물이 깨졌는지 검사한다.”
- **폐쇄망 전제** — 외부 전송 없음, 선택 의존성이 없어도 핵심 검사 동작
- **시계열** — SHA-256 베이스라인으로 변조·삭제·추가·이동을 구분

## 핵심 기능

| 기능 | 내용 |
|---|---|
| 형식 자동 분류 | 콘텐츠 시그니처(내장) 또는 Google **Magika**(있으면)로 실제 형식 판별 |
| 확장자 위장 탐지 | 선언 확장자 vs 감지 형식 비교 (`fake.pdf` → png) |
| 형식별 심층 검사 | PDF·이미지·OOXML·HWPX·HWP(OLE)·ZIP·미디어·텍스트 |
| 단일 패스 IO | 해시·헤더·트레일러를 한 번의 읽기로 (대용량 대응) |
| 베이스라인 시계열 | `modified` / `removed` / `added` / `moved` 4분류 |
| 실행 표면 4종 | CLI · REST API(FastAPI) · MCP(Claude) · Docker |
| 알림(선택) | 네이버 SENS SMS — 치명 변경 시 담당자 통보 |
| 리포팅 | 콘솔 요약 / JSON / CSV / 마크다운 |

## 빠른 시작

```bash
pip install "aic"                 # CLI만
# pip install "aic[api,mcp]"      # REST + MCP까지

aic-check ./이관기록 -r --json report.json --csv report.csv
aic-baseline ./이관기록 -r --save baseline_2026Q4.json
aic-baseline ./이관기록 -r --compare baseline_2026Q4.json --report diff.json
aic-api                            # http://localhost:8000/docs
```

Docker:

```bash
docker compose -f docker/compose.yml up -d      # http://localhost:8000/
```

### 결과 코드

| 코드 | 의미 |
|---|---|
| 0 | 문제 없음 |
| 1 | 문제 파일 발견 (실패가 아니라 **검출 성공**) |
| 2 | 사용 오류 |

### Python API

```python
from pathlib import Path
from aic import check_file_v2, compare_v2
from aic.baseline import load_baseline
from aic.checker import iter_files

reports = [check_file_v2(p) for p in iter_files(Path("./이관기록"), recursive=True)]
critical = [r for r in reports if r.status.value == "corrupted"]

changes = compare_v2(reports, load_baseline(Path("baseline_2026Q4.json")))
print(f"손상 {len(critical)}건 · 변경 {len(changes)}건")
```

## 저장소 구조

```
aic/
├── aic/                     # 패키지 (검사 엔진·베이스라인·API·MCP·알림)
│   ├── checker.py           #   코어 v1 (형식별 검사기)
│   ├── checker_v2.py        #   코어 v2 (단일 패스 IO·한도·보안)
│   ├── baseline.py|_v2.py   #   베이스라인 저장·비교
│   ├── security.py          #   경로 이탈·업로드 한도 방어
│   ├── api.py|api_v2.py     #   FastAPI REST
│   ├── mcp_server.py        #   MCP 도구 5종
│   ├── notifier.py          #   네이버 SENS SMS
│   ├── obsidian.py          #   Obsidian Vault 내보내기
│   └── spanner.py           #   Cloud Spanner 어댑터(선택)
├── tests/                   # pytest (74개 수집, 73 passed · 1 skipped)
├── scripts/
│   ├── make_sample_archive.py  # 표본 기록물 12건 생성
│   ├── build_demo_data.py      # 사이트 체험 데이터(실측) 생성
│   └── quality_gate.py         # 품질 하네스 (6 게이트)
├── skills/                  # 에이전트 스킬 3종
├── .claude-plugin/plugin.json
├── docs/                    # GitHub Pages 소개·체험 (정적)
└── docker/                  # Dockerfile · compose · OTEL/Prometheus/Grafana
```

## 에이전트 스킬

`skills/`는 “AI에게 기록물 점검을 시키는 절차”를 담습니다. Claude Code·Claude Desktop에서
플러그인(`.claude-plugin/plugin.json`)으로 그대로 로드할 수 있습니다.

| 스킬 | 하는 일 |
|---|---|
| [`aic-archive-audit`](skills/aic-archive-audit/SKILL.md) | 폴더 검사 → 상태 분류 → 결재용 보고서까지 30분 절차 |
| [`aic-baseline-officer`](skills/aic-baseline-officer/SKILL.md) | 분기 스냅샷·변경 3분류 판정·알림 기준 |
| [`aic-mcp-connect`](skills/aic-mcp-connect/SKILL.md) | Claude Desktop/Code에 MCP 서버 연결, 자연어 호출 |

## 품질 하네스

푸시 전 한 명령으로 코드·테스트·비밀키·문서·실동작을 검사합니다.

```bash
python scripts/quality_gate.py            # 전체
python scripts/quality_gate.py --quick    # 문서만 손봤을 때
```

| 게이트 | 검사 |
|---|---|
| G1 layout | 필수 파일·스킬 프런트매터·플러그인 매니페스트 |
| G2 compile | `aic/`·`scripts/`·`tests/` 구문 |
| G3 tests | pytest 전체 통과 |
| G4 secrets | 평문 키·토큰·개인키 0건, `.env` 부재 |
| G5 docs | h1 1개·footer·lang·viewport·reduced-motion·alt·비블로킹 스크립트·demo.json 스키마 |
| G6 smoke | 표본 12건 검사 상태 + 베이스라인 변경 감지 실동작 |

현재 상태: **41/42 → README 추가 후 42/42**. 테스트 73 passed · 1 skipped(Spanner 에뮬레이터 필요).

## 환경변수

| 변수 | 기본 | 설명 |
|---|---|---|
| `AIC_ALLOWED_ROOTS` | (빈값) | 검사 허용 디렉토리 화이트리스트 (`:` 구분) |
| `AIC_MAX_UPLOAD_BYTES` | 100MB | 업로드 한도 |
| `AIC_MAX_DIR_FILES` | 10000 | 일괄 검사 최대 파일 수 |
| `AIC_MAX_FILE_SIZE` | 500MB | 단일 파일 검사 한도 |
| `AIC_API_KEY` | (빈값) | REST API 키 (`X-API-Key`) |
| `AIC_BASELINE_DIR` | ./baselines | 베이스라인 저장 위치 |
| `NAVER_SENS_*` | — | SMS 알림 키 4종 |

## 검증 기록

- 표본 12건: 정상 7 · 손상 3 · 의심 1 · 빈 파일 1 — 사이트의 “체험” 화면이 이 실행 결과를 그대로 보여줍니다.
- 베이스라인 비교: `ok.txt` 변경, `ok.png` 삭제, 신규 1건 추가를 정확히 3분류.
- 확장자 위장(`fake.pdf` = PNG) 탐지 — Magika 없이 내장 시그니처 판별로 동작.

## 알려진 한계

- Magika·pypdf·Pillow·ffprobe가 없으면 해당 심층 검사가 **생략**됩니다. 생략 사실은 리포트에 남습니다.
- 암호화된 PDF·ZIP은 “열 수 없음”으로 나옵니다(손상과 구분하려면 `metadata` 확인).
- Cloud Spanner 통합 테스트 1건은 에뮬레이터가 필요해 기본 실행에서 skip됩니다.

## 라이선스

MIT License · © 2026 송창기

---

@카일의_AI_기록관리 · Soli Deo Gloria

<!-- handoff:start -->
## 이어서 분석 — 제품군 연계 (`hub-nav` · `?q=` · `?inspect=`)

이 사이트는 `hub/hub-nav.js`(제품군 **G2**)를 쓰고, 아래 형제 도구로 맥락을 넘긴다.
기록물 무결성 검사 → PDF 쪽수·OCR · 처리방침 대조.

| 도구 | 주소 | 넘기는 값 |
|---|---|---|
| pdf-batch-analyzer | https://pdf-batch-analyzer.archives.ai.kr/ | `?q=<파일명>` |
| privacy-policy-redline | https://changgi.github.io/privacy-policy-redline/?inspect=demo | `?inspect=demo` |

받는 쪽 규칙은 같다 — `?q=<문구>`는 120자로 자르고 제어문자를 지운 뒤 화면에는 `textContent`로만 넣는다.
검색·필터가 있는 도구는 그 문구로 바로 좁히고, 없으면 「이어받은 질의」로만 남긴다.
`?inspect=<값>`은 그 도구의 특정 구역·샘플·실험실을 바로 연다.
<!-- handoff:end -->
