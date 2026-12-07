---
name: aic-baseline-officer
description: 기록물 폴더의 SHA-256 베이스라인을 저장·비교해 변조·삭제·추가를 판정한다. "변조 감시", "베이스라인", "정기 무결성 점검", "지난달과 비교" 요청에 사용한다.
---

# aic-baseline-officer — 베이스라인 운영 절차

무결성 검사가 "지금 깨졌나"를 본다면, 베이스라인은 **"언제 바뀌었나"**를 남긴다. 기록물은
원본성 증명이 곧 효력이므로, 스냅샷은 주기와 보관 위치를 정해 두고 같은 방식으로 찍는다.

## 1. 주기와 위치

| 주기 | 대상 | 파일명 |
|---|---|---|
| 분기 1회 | 영구보존 이관본 | `baseline_2026Q4.json` |
| 월 1회 | 부서 공용 서버 기록물 | `baseline_202612.json` |
| 이관 직후 | 이관 배치 전체 | `baseline_<배치ID>.json` |

- 베이스라인 파일은 **검사 대상 폴더 밖**에 둔다(폴더 안에 두면 자기 자신이 변경으로 잡힌다).
- 파일은 JSON이며 `entries[]`에 경로·SHA-256·크기·상태가 들어간다. Git·드라이브에 보관한다.

## 2. 생성

```bash
aic-baseline "/보존/이관_2026Q4" -r --save "/관리/baseline_2026Q4.json"
```

0바이트 파일은 해시가 없어 베이스라인에서 제외된다(리포트에 `entry_count`로 확인 가능).
빈 파일이 많다면 별도 목록으로 관리한다.

## 3. 비교와 3분류 판정

```bash
aic-baseline "/보존/이관_2026Q4" -r --compare "/관리/baseline_2026Q4.json" --report diff.json
```

| 변경 | 의미 | 조치 |
|---|---|---|
| `modified` | 같은 경로·다른 해시 | **최우선** — 변경 사유(정당한 수정·재스캔·손상) 확인 |
| `removed` | 베이스라인에만 있음 | 삭제 대장과 대조, 무단 삭제 여부 확인 |
| `added` | 현재에만 있음 | 신규 반입·복원본 여부 확인 |
| `moved` | 해시 동일·경로 다름 | 정리 작업 여부 확인(원본성은 유지) |

`modified`·`removed`가 0건일 때만 "변경 없음"으로 보고한다.

## 4. 알림 연결 (선택)

치명 변경(`modified`, `removed`)이 있을 때만 SMS를 보내도록 한다.

```bash
export AIC_SENS_SERVICE_ID=... AIC_SENS_ACCESS_KEY=... AIC_SENS_SECRET_KEY=... AIC_SENS_FROM=...
python - <<'PY'
import json
from aic.notifier import format_tamper_alert, send_sms

diff = json.load(open("diff.json", encoding="utf-8"))
critical = [c for c in diff["changes"] if c["severity"] == "critical"]
if critical:
    body = format_tamper_alert("이관_2026Q4", len(critical),
                               baseline_name="2026Q4",
                               sample_files=[c["path"] for c in critical])
    print(send_sms("010-0000-0000", body))
PY
```

키는 절대 저장소에 커밋하지 않는다. 하네스(`scripts/quality_gate.py`)가 키 패턴을 검사한다.

## 5. 자주 하는 실수

- 폴더를 옮긴 뒤 베이스라인을 다시 찍으면 `moved`가 사라지고 `added`/`removed`로 보인다 → 정리 작업을 먼저 끝내고 찍는다.
- 검사 도구 버전이 바뀌면 `content_status` 판정이 달라질 수 있다 → 베이스라인에는 해시 기준 비교를 쓴다.
- 압축·백업 파일을 대상에 넣으면 내부 변경이 잡히지 않는다 → 압축 해제본을 대상으로 검사한다.
