---
name: aic-archive-audit
description: 이관·보존 기록물 폴더를 aic로 검사해 결재용 점검 결과를 만든다. "기록물 점검", "이관 전 검사", "파일 깨졌는지 확인", "무결성 검사 보고서" 요청에 사용한다.
---

# aic-archive-audit — 기록물 무결성 점검 절차

기록관리 담당자가 이관·보존 폴더를 받았을 때, 30분 안에 "이 폴더는 결재해도 되는가"를
근거와 함께 답하는 절차다. 도구는 이 저장소의 `aic` CLI/파이썬 API를 쓴다.

## 0. 준비 확인

```bash
python -c "import aic; print(aic.__version__)"   # 2.x 확인
pip install "aic[api]"                            # 필요 시
command -v ffprobe || echo "ffprobe 없음 — 미디어 검사는 시그니처까지만"
```

Magika·pypdf·Pillow 가 없으면 해당 심층 검사가 자동 생략된다. **생략 사실을 보고서에 반드시 적는다**
(검사하지 않은 것을 "정상"으로 읽히게 두지 않는다).

## 1. 검사 실행

```bash
# 표준: 재귀 + JSON(시스템 연계) + CSV(엑셀 검토)
aic-check "<대상폴더>" -r --json aic_report.json --csv aic_report.csv
```

- 큰 폴더는 먼저 `--no-hash`로 1차 훑기 → 문제 파일만 해시 포함 재검사.
- 결과 코드: 0 정상 / 1 문제 발견 / 2 사용 오류. **1은 실패가 아니라 "문제를 찾았다"는 뜻이다.**

## 2. 판정 기준

| 상태 | 의미 | 결재 판단 |
|---|---|---|
| `intact` | 구조·헤더·콘텐츠 검사 통과 | 통과 |
| `suspicious` | 확장자 위장, 낮은 판별 신뢰도, XML 경고 | 원본 대조 후 판단 |
| `corrupted` | 파서가 열지 못함 | **보류** — 원본 재수령 또는 복원 |
| `empty` | 0바이트 | 생산기관 확인 |
| `unknown` | 형식 미판별 | 목록에서 사람이 확인 |

우선순위는 `corrupted` → `empty` → `suspicious` → `unknown` 순으로 읽는다.
`corrupted` 파일은 **파일명·오류 문구·감지 형식**을 그대로 보고서에 인용한다.

## 3. 베이스라인 (이관 후 변조 감시)

```bash
aic-baseline "<대상폴더>" -r --save baseline_$(date +%Y%m%d).json
# 다음 점검
aic-baseline "<대상폴더>" -r --compare baseline_20261208.json --report diff.json
```

`modified`는 해시가 달라진 파일이다. 기록물은 원본성 증명이 핵심이므로 **modified 0건이 아니면
사유 확인 전까지 "변경 없음"으로 보고하지 않는다.** 이동(같은 해시·다른 경로)은 이동으로 표시된다.

## 4. 보고 형식 (그대로 붙여 쓸 수 있게)

```
■ 점검 개요
- 대상: <경로> (파일 N건, 총 X MB)
- 일시: YYYY-MM-DD HH:MM
- 도구: aic v2.x (magika 사용/미사용, pypdf …, Pillow …)

■ 결과
- 정상 n / 의심 n / 손상 n / 빈 파일 n / 미판별 n
- 손상 파일: 목록 + 오류 문구
- 의심 파일: 위장 여부·근거

※ 생략된 검사: <없음 | 미디어(ffprobe 미설치) 등>
※ 결론: 결재 가능 / 보류(사유)
```

## 5. 하네스

```bash
python scripts/quality_gate.py     # 코드·테스트·문서·표본검사 게이트
python scripts/build_demo_data.py  # 사이트 체험 데이터 재생성
```

## 하지 말 것

- `corrupted`를 "일부 손상"으로 완곡하게 쓰지 않는다. 파서가 못 연 파일은 못 연 것이다.
- 검사하지 않은 형식을 통과로 합산하지 않는다.
- 원본 폴더의 파일을 고치거나 지우지 않는다. 복원은 별도 사본에서 한다.
