#!/usr/bin/env python3
"""
Archive Notifier — Naver Cloud SENS SMS 발송 모듈
==================================================
변조 이벤트 발생 시 담당자에게 SMS로 즉시 알림.

환경변수
--------
    NAVER_SENS_KEY      Access Key ID (NCP 콘솔 → 마이페이지 → 인증키 관리)
    NAVER_SENS_SECRET   Secret Key
    NAVER_SENS_SVC_ID   SMS 서비스 ID (ncp:sms:kr:xxxxx:xxxxx)
    NAVER_SENS_FROM     발신 번호 (사전 등록 필수)

API 문서
--------
    https://api.ncloud-docs.com/docs/ai-application-service-sens-smsv2

사용
----
    from archive_notifier import send_sms, sens_configured
    if sens_configured():
        result = send_sms("01012345678", "테스트 메시지")
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import os
import time
from typing import Any, Iterable

try:
    import requests
    HAS_REQUESTS = True
except ImportError:
    HAS_REQUESTS = False


log = logging.getLogger(__name__)


# ─────────────────────────────────────────────────────────
# 환경 설정
# ─────────────────────────────────────────────────────────

def sens_configured() -> bool:
    """SENS 설정이 완전한지 확인"""
    return all([
        os.getenv("NAVER_SENS_KEY"),
        os.getenv("NAVER_SENS_SECRET"),
        os.getenv("NAVER_SENS_SVC_ID"),
        os.getenv("NAVER_SENS_FROM"),
    ]) and HAS_REQUESTS


# ─────────────────────────────────────────────────────────
# 서명 생성 (HMAC-SHA256)
# ─────────────────────────────────────────────────────────

def _make_signature(timestamp: str, method: str, uri: str,
                    access_key: str, secret_key: str) -> str:
    """NCP API 인증 서명"""
    msg = f"{method} {uri}\n{timestamp}\n{access_key}"
    digest = hmac.new(
        secret_key.encode("utf-8"),
        msg.encode("utf-8"),
        hashlib.sha256,
    ).digest()
    return base64.b64encode(digest).decode("utf-8")


# ─────────────────────────────────────────────────────────
# SMS 전송
# ─────────────────────────────────────────────────────────

def send_sms(to: str | Iterable[str], content: str,
             subject: str | None = None) -> dict[str, Any]:
    """
    SMS 또는 LMS 자동 선택 (80바이트 초과 시 LMS).

    Args:
        to: 수신 번호 (단일 또는 리스트, 하이픈 없이 또는 있어도 됨)
        content: 메시지 본문
        subject: LMS의 경우 제목 (선택)

    Returns:
        {"sent": bool, "request_id": ..., "status_code": ..., "raw": {...}}
    """
    if not HAS_REQUESTS:
        return {"sent": False, "error": "requests 미설치"}
    if not sens_configured():
        return {"sent": False, "error": "SENS 환경변수 미설정"}

    access_key = os.environ["NAVER_SENS_KEY"]
    secret_key = os.environ["NAVER_SENS_SECRET"]
    svc_id = os.environ["NAVER_SENS_SVC_ID"]
    from_no = os.environ["NAVER_SENS_FROM"].replace("-", "")

    # 수신자 정규화
    if isinstance(to, str):
        recipients = [to]
    else:
        recipients = list(to)
    recipients = [r.replace("-", "").strip() for r in recipients if r.strip()]
    if not recipients:
        return {"sent": False, "error": "수신 번호 없음"}

    # SMS(80바이트) vs LMS(2000바이트) 자동 판정
    content_bytes = len(content.encode("utf-8"))
    msg_type = "SMS" if content_bytes <= 80 else "LMS"

    body = {
        "type": msg_type,
        "contentType": "COMM",
        "countryCode": "82",
        "from": from_no,
        "content": content,
        "messages": [{"to": r} for r in recipients],
    }
    if subject and msg_type == "LMS":
        body["subject"] = subject

    url_base = "https://sens.apigw.ntruss.com"
    uri = f"/sms/v2/services/{svc_id}/messages"
    payload = json.dumps(body, ensure_ascii=False).encode("utf-8")

    # 최대 3회 재시도 (네트워크 오류 또는 5xx 응답)
    max_attempts = 3
    backoff = [0, 1.0, 3.0]  # 0, 1초, 3초 대기
    last_error: dict[str, Any] = {}

    for attempt in range(max_attempts):
        if backoff[attempt]:
            time.sleep(backoff[attempt])

        # 매 시도마다 새 timestamp + 서명 (재사용 시 SENS에서 거부)
        timestamp = str(int(time.time() * 1000))
        signature = _make_signature(timestamp, "POST", uri,
                                    access_key, secret_key)
        headers = {
            "Content-Type": "application/json; charset=utf-8",
            "x-ncp-apigw-timestamp": timestamp,
            "x-ncp-iam-access-key": access_key,
            "x-ncp-apigw-signature-v2": signature,
        }

        try:
            resp = requests.post(url_base + uri, headers=headers,
                                 data=payload, timeout=30)
            try:
                data = resp.json()
            except json.JSONDecodeError:
                data = {"raw_text": resp.text[:500]}

            success = 200 <= resp.status_code < 300
            # 5xx 면 재시도, 4xx/2xx는 즉시 반환
            if not success and 500 <= resp.status_code < 600 and attempt < max_attempts - 1:
                last_error = {"status_code": resp.status_code, "raw": data}
                log.warning("SENS 5xx (시도 %d/%d): %s",
                            attempt + 1, max_attempts, resp.status_code)
                continue

            return {
                "sent": success,
                "status_code": resp.status_code,
                "message_type": msg_type,
                "recipients": len(recipients),
                "request_id": data.get("requestId"),
                "attempts": attempt + 1,
                "raw": data,
            }
        except requests.RequestException as e:
            log.warning("SENS 요청 실패 (시도 %d/%d): %s",
                        attempt + 1, max_attempts, e)
            last_error = {"error": str(e)}
            if attempt == max_attempts - 1:
                return {"sent": False, "attempts": attempt + 1, **last_error}

    return {"sent": False, "attempts": max_attempts, **last_error}


# ─────────────────────────────────────────────────────────
# 변조 이벤트 → SMS 텍스트 포맷터
# ─────────────────────────────────────────────────────────

def format_tamper_alert(directory: str, critical_count: int,
                        baseline_name: str = "",
                        sample_files: list[str] | None = None) -> str:
    """변조 이벤트 알림용 SMS 본문 생성"""
    from datetime import datetime
    lines = [
        "[기록물 무결성 경보]",
        f"📁 {directory.split('/')[-1] or directory}",
        f"🚨 변조 의심 {critical_count}건 감지",
    ]
    if baseline_name:
        lines.append(f"기준: {baseline_name}")
    if sample_files:
        lines.append("주요:")
        for f in sample_files[:3]:
            lines.append(f"  • {f}")
        if len(sample_files) > 3:
            lines.append(f"  외 {len(sample_files)-3}건")
    lines.append(f"⏰ {datetime.now().strftime('%m/%d %H:%M')}")
    return "\n".join(lines)


# ─────────────────────────────────────────────────────────
# CLI 테스트
# ─────────────────────────────────────────────────────────

if __name__ == "__main__":
    import sys
    if not sens_configured():
        print("❌ SENS 환경변수 미설정")
        print("   NAVER_SENS_KEY, NAVER_SENS_SECRET, NAVER_SENS_SVC_ID, NAVER_SENS_FROM 필요")  # nextsast:ignore KR-GOV-KISA-LOG-PII-001 — 환경변수 이름 안내(값 아님)
        sys.exit(1)

    if len(sys.argv) < 3:
        print("사용: python archive_notifier.py <전화번호> <메시지>")
        print("예시: python archive_notifier.py 01012345678 '테스트 메시지'")  # nextsast:ignore ULTRA-PII-KR-004 — 사용법 예시의 가상 번호
        sys.exit(1)

    phone = sys.argv[1]
    message = " ".join(sys.argv[2:])
    print(f"📱 {phone} 로 발송 중...")
    result = send_sms(phone, message)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    sys.exit(0 if result.get("sent") else 1)
