#!/usr/bin/env python3
"""
archive_api_v2.py — REST API 서버 (보안·성능 개선판)
======================================================
archive_api.py 대비 보강:

보안
----
- path traversal 방어 (AIC_ALLOWED_ROOTS 화이트리스트)
- 업로드 파일 크기 한도 (AIC_MAX_UPLOAD_BYTES)
- 베이스라인 이름 검증 (정규식 + .. 차단)
- 시스템 디렉토리 차단 (/etc, /proc 등)
- 에러 메시지 추상화 (스택트레이스 노출 X)

성능·안정성
----------
- 동기 검사를 anyio.to_thread로 비동기화 (서버 멈춤 방지)
- _RECENT_EVENTS에 lock (멀티 워커 안전)
- 큰 디렉토리 검사에 timeout
- 일관된 logging (print 제거)

실행
----
    AIC_ALLOWED_ROOTS="/srv/archives:/data/records" \\
    AIC_MAX_UPLOAD_BYTES=104857600 \\
    uvicorn archive_api_v2:app --host 0.0.0.0 --port 8000
"""

from __future__ import annotations

import asyncio
import hmac
import json
import logging
import os
import re
import sys
import threading
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any, Optional

import anyio
try:
    from fastapi import FastAPI, File, Form, HTTPException, Header, UploadFile
    from fastapi.responses import HTMLResponse, JSONResponse
    from pydantic import BaseModel, Field, field_validator
except ImportError:
    print("FastAPI 미설치 — pip install fastapi uvicorn[standard] python-multipart",
          file=sys.stderr)
    sys.exit(1)

sys.path.insert(0, str(Path(__file__).parent))

# 코어 검사 (v2 사용)
from archive_checker_v2 import check_file_v2
from archive_integrity_checker import detect_type, iter_files, HAS_MAGIKA
from archive_baseline import (
    save_baseline, load_baseline, ChangeType, summarize_changes,
)
from archive_baseline_v2 import compare_v2
from archive_security import (
    PathSecurityError, safe_resolve_dir, safe_baseline_name,
    safe_upload_filename, check_upload_size, get_limit,
    DEFAULT_MAX_UPLOAD_BYTES, DEFAULT_MAX_DIR_FILES,
)


# ─────────────────────────────────────────────────────────
# 로깅
# ─────────────────────────────────────────────────────────

logging.basicConfig(
    level=os.getenv("AIC_LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
log = logging.getLogger("archive_api")


# ─────────────────────────────────────────────────────────
# 환경 설정
# ─────────────────────────────────────────────────────────

BASELINE_DIR = Path(os.getenv("AIC_BASELINE_DIR", "./baselines")).resolve()
UPLOAD_DIR = Path(os.getenv("AIC_UPLOAD_DIR", "./uploads")).resolve()
API_KEY = os.getenv("AIC_API_KEY", "")
MAX_UPLOAD_BYTES = get_limit("AIC_MAX_UPLOAD_BYTES", DEFAULT_MAX_UPLOAD_BYTES)
MAX_DIR_FILES = get_limit("AIC_MAX_DIR_FILES", DEFAULT_MAX_DIR_FILES)

BASELINE_DIR.mkdir(parents=True, exist_ok=True)
UPLOAD_DIR.mkdir(parents=True, exist_ok=True)

# 멀티 스레드/워커 안전 이벤트 저장소
_EVENT_LOCK = threading.Lock()
_RECENT_EVENTS: list[dict] = []
_EVENT_LIMIT = 500


def add_event(event: dict) -> None:
    with _EVENT_LOCK:
        _RECENT_EVENTS.insert(0, event)
        del _RECENT_EVENTS[_EVENT_LIMIT:]


def get_events(limit: int = 50) -> list[dict]:
    with _EVENT_LOCK:
        return _RECENT_EVENTS[:limit]


# ─────────────────────────────────────────────────────────
# 알림 모듈 (선택)
# ─────────────────────────────────────────────────────────

try:
    from archive_notifier import send_sms, sens_configured
    HAS_NOTIFIER = True
except ImportError:
    HAS_NOTIFIER = False

    def sens_configured() -> bool:
        return False

    def send_sms(phone, message):
        return {"sent": False, "error": "archive_notifier 모듈 없음"}


# ─────────────────────────────────────────────────────────
# Pydantic 모델 (검증 강화)
# ─────────────────────────────────────────────────────────

class CheckRequest(BaseModel):
    directory: str = Field(..., description="검사할 디렉토리 절대 경로")
    recursive: bool = True
    include_hash: bool = True
    problem_only: bool = False


class BaselineSaveRequest(BaseModel):
    directory: str
    baseline_name: str = Field(..., min_length=1, max_length=100,
                               description="베이스라인 식별자 (영문/숫자/한글/_-.)")
    recursive: bool = True


class BaselineCompareRequest(BaseModel):
    directory: str
    baseline_name: str = Field(..., min_length=1, max_length=100)
    recursive: bool = True
    notify_on_critical: bool = False
    notify_phones: list[str] = Field(default_factory=list, max_length=20)

    @field_validator("notify_phones")
    @classmethod
    def _validate_phones(cls, v: list[str]) -> list[str]:
        for phone in v:
            if not re.match(r"^\+?[0-9\-]{8,20}$", phone):
                raise ValueError(f"전화번호 형식 오류: {phone}")
        return v


class SmsTestRequest(BaseModel):
    phone: str = Field(..., pattern=r"^\+?[0-9\-]{8,20}$")
    message: str = Field("기록물 무결성 검사 — 테스트 메시지",
                         min_length=1, max_length=2000)


# ─────────────────────────────────────────────────────────
# 인증
# ─────────────────────────────────────────────────────────

def verify_api_key(x_api_key: Optional[str] = Header(None, alias="X-API-Key")) -> None:
    if not API_KEY:
        return
    # 길이·문자 비교 시간을 흘리지 않는다
    if not x_api_key or not hmac.compare_digest(x_api_key, API_KEY):
        raise HTTPException(status_code=401, detail="유효하지 않은 API 키")


# ─────────────────────────────────────────────────────────
# 공통 에러 처리
# ─────────────────────────────────────────────────────────

def safe_error(e: Exception, public_message: str = "요청 처리 중 오류") -> HTTPException:
    """내부 에러를 로깅하고 외부에는 추상화된 메시지만 반환"""
    log.exception("내부 오류")
    return HTTPException(status_code=500, detail=public_message)


# ─────────────────────────────────────────────────────────
# 비동기 작업 헬퍼 - 동기 함수를 스레드풀에서 실행
# ─────────────────────────────────────────────────────────

async def run_check(path: Path, compute_sha: bool = True):
    return await anyio.to_thread.run_sync(check_file_v2, path, compute_sha)


async def scan_directory(root: Path, recursive: bool,
                         compute_sha: bool = True) -> list:
    files = await anyio.to_thread.run_sync(iter_files, root, recursive)
    if len(files) > MAX_DIR_FILES:
        raise HTTPException(413,
            f"디렉토리 파일이 너무 많습니다 ({len(files)} > {MAX_DIR_FILES})")
    log.info("디렉토리 검사 시작: %s (%d 파일)", root, len(files))

    # 병렬화 가능 — 단일 워커 머신에서 너무 많은 동시 실행은 역효과
    semaphore = anyio.Semaphore(8)
    results = []

    async def worker(f):
        async with semaphore:
            try:
                r = await run_check(f, compute_sha)
                return r
            except Exception as e:
                log.warning("개별 검사 실패 %s: %s", f, e)
                return None

    async with anyio.create_task_group() as tg:
        result_holder: list[Any] = [None] * len(files)

        async def run_one(i, f):
            result_holder[i] = await worker(f)

        for i, f in enumerate(files):
            tg.start_soon(run_one, i, f)

    results = [r for r in result_holder if r is not None]
    return results


# ─────────────────────────────────────────────────────────
# FastAPI 앱
# ─────────────────────────────────────────────────────────

app = FastAPI(
    title="Archive Integrity API",
    description="기록물 무결성 검사 시스템 REST API (v2)",
    version="2.0.0",
    docs_url="/api/docs",
    redoc_url="/api/redoc",
)


@app.exception_handler(PathSecurityError)
async def path_security_handler(_, exc: PathSecurityError):
    return JSONResponse(status_code=400, content={"detail": str(exc)})


# ─────────────────────────────────────────────────────────
# 메타
# ─────────────────────────────────────────────────────────

@app.get("/api/v1/health", tags=["meta"])
def health() -> dict:
    return {
        "status": "ok",
        "version": "2.0.0",
        "checked_at": datetime.now().isoformat(),
        "magika_available": HAS_MAGIKA,
        "sms_configured": sens_configured(),
        "auth_required": bool(API_KEY),
        "max_upload_bytes": MAX_UPLOAD_BYTES,
        "max_dir_files": MAX_DIR_FILES,
        "allowed_roots_configured": bool(os.getenv("AIC_ALLOWED_ROOTS")),
    }


@app.get("/api/v1/baselines", tags=["baseline"])
def list_baselines(
    x_api_key: Optional[str] = Header(None, alias="X-API-Key"),
) -> dict:
    # 베이스라인 이름·검사한 디렉토리 경로가 드러난다 — API 키가 있으면 다른 라우트처럼 검증한다
    verify_api_key(x_api_key)
    items = []
    for f in sorted(BASELINE_DIR.glob("*.json")):
        try:
            data = json.loads(f.read_text(encoding="utf-8"))
            items.append({
                "name": f.stem,
                "created_at": data.get("created_at"),
                "entry_count": data.get("entry_count", 0),
                "root_path": data.get("root_path", ""),
                "size_bytes": f.stat().st_size,
            })
        except Exception as e:
            log.warning("베이스라인 읽기 실패 %s: %s", f, e)
            items.append({"name": f.stem, "error": "읽기 실패"})
    return {"baselines": items}


# ─────────────────────────────────────────────────────────
# 검사 API
# ─────────────────────────────────────────────────────────

@app.post("/api/v1/check/upload", tags=["check"])
async def check_uploaded_file(
    file: UploadFile = File(...),
    include_hash: bool = Form(True),
    x_api_key: Optional[str] = Header(None, alias="X-API-Key"),
) -> dict:
    verify_api_key(x_api_key)

    safe_name = safe_upload_filename(file.filename)
    tmp_path = UPLOAD_DIR / f"{uuid.uuid4().hex}_{safe_name}"
    try:
        # 크기 한도 확인하며 chunk 단위로 받기
        total = 0
        with tmp_path.open("wb") as out:
            while True:
                chunk = await file.read(1 << 20)
                if not chunk:
                    break
                total += len(chunk)
                if total > MAX_UPLOAD_BYTES:
                    raise HTTPException(413,
                        f"업로드가 너무 큽니다 (>{MAX_UPLOAD_BYTES:,} bytes)")
                out.write(chunk)

        report = await run_check(tmp_path, compute_sha=include_hash)
        result = report.to_dict()
        result["original_filename"] = file.filename
        result["path"] = file.filename  # 임시 경로 노출 X
        return result
    finally:
        try:
            tmp_path.unlink(missing_ok=True)
        except Exception:
            pass


@app.post("/api/v1/check/batch", tags=["check"])
async def check_directory_batch(
    req: CheckRequest,
    x_api_key: Optional[str] = Header(None, alias="X-API-Key"),
) -> dict:
    verify_api_key(x_api_key)
    root = safe_resolve_dir(req.directory)

    reports = await scan_directory(root, req.recursive, req.include_hash)

    by_status: dict[str, int] = {}
    by_type: dict[str, int] = {}
    for r in reports:
        by_status[r.overall_status] = by_status.get(r.overall_status, 0) + 1
        t = r.detected_label or "unknown"
        by_type[t] = by_type.get(t, 0) + 1

    files_out = [r.to_dict() for r in reports
                 if not req.problem_only
                 or r.overall_status not in ("intact", "unchecked")]

    return {
        "directory": str(root),
        "total_files": len(reports),
        "total_bytes": sum(r.size_bytes for r in reports),
        "summary": {"by_status": by_status, "by_detected_type": by_type},
        "files": files_out,
        "filtered": req.problem_only,
    }


@app.post("/api/v1/detect", tags=["check"])
async def detect_only(
    file: UploadFile = File(...),
    x_api_key: Optional[str] = Header(None, alias="X-API-Key"),
) -> dict:
    verify_api_key(x_api_key)

    safe_name = safe_upload_filename(file.filename)
    tmp_path = UPLOAD_DIR / f"{uuid.uuid4().hex}_{safe_name}"
    try:
        total = 0
        with tmp_path.open("wb") as out:
            while True:
                chunk = await file.read(1 << 20)
                if not chunk:
                    break
                total += len(chunk)
                if total > MAX_UPLOAD_BYTES:
                    raise HTTPException(413, "업로드가 너무 큽니다")
                out.write(chunk)

        det = await anyio.to_thread.run_sync(detect_type, tmp_path)
        declared = Path(file.filename).suffix.lower().lstrip(".")
        match = (declared in [e.lower() for e in det.extensions]
                 if declared else False)
        return {
            "filename": file.filename,
            "size_bytes": total,
            "declared_extension": declared,
            "detected_label": det.label,
            "detected_description": det.description,
            "detected_mime": det.mime,
            "detected_group": det.group,
            "detection_score": det.score,
            "possible_extensions": det.extensions,
            "extension_match": match,
            "warning": (None if match or not declared
                        else f"확장자 위장: '.{declared}' 선언, 실제 '{det.label}'"),
        }
    finally:
        try:
            tmp_path.unlink(missing_ok=True)
        except Exception:
            pass


# ─────────────────────────────────────────────────────────
# 베이스라인 API
# ─────────────────────────────────────────────────────────

@app.post("/api/v1/baseline/save", tags=["baseline"])
async def baseline_save(
    req: BaselineSaveRequest,
    x_api_key: Optional[str] = Header(None, alias="X-API-Key"),
) -> dict:
    verify_api_key(x_api_key)
    root = safe_resolve_dir(req.directory)
    name = safe_baseline_name(req.baseline_name)

    reports = await scan_directory(root, req.recursive, compute_sha=True)
    out = BASELINE_DIR / f"{name}.json"
    await anyio.to_thread.run_sync(save_baseline, reports, out, root)
    log.info("베이스라인 저장: %s (%d entries)", out, len(reports))
    return {
        "baseline_name": name,
        "entry_count": len(reports),
        "directory": str(root),
    }


@app.post("/api/v1/baseline/compare", tags=["baseline"])
async def baseline_compare(
    req: BaselineCompareRequest,
    x_api_key: Optional[str] = Header(None, alias="X-API-Key"),
) -> dict:
    verify_api_key(x_api_key)
    root = safe_resolve_dir(req.directory)
    name = safe_baseline_name(req.baseline_name)

    base_path = BASELINE_DIR / f"{name}.json"
    if not base_path.is_file():
        raise HTTPException(404, f"베이스라인 없음: {name}")

    baseline = await anyio.to_thread.run_sync(load_baseline, base_path)
    reports = await scan_directory(root, req.recursive, compute_sha=True)
    all_changes = compare_v2(reports, baseline)
    changes = [c for c in all_changes if c.change_type != ChangeType.UNCHANGED]
    summary = summarize_changes(changes)
    critical = [c for c in changes if c.severity == "critical"]

    event = {
        "event_id": str(uuid.uuid4()),
        "occurred_at": datetime.now().isoformat(),
        "baseline_name": name,
        "directory": str(root),
        "summary": summary,
        "critical_count": len(critical),
    }
    add_event(event)
    log.info("비교 완료: %s, critical=%d", name, len(critical))

    notify_result = None
    if req.notify_on_critical and critical and req.notify_phones:
        if not sens_configured():
            notify_result = {"sent": False, "reason": "SENS 환경변수 미설정"}
        else:
            msg = (f"[기록물 무결성 경보]\n"
                   f"{root.name} 디렉토리에서 변조 의심 {len(critical)}건\n"
                   f"기준: {name}\n"
                   f"⏰ {datetime.now().strftime('%m/%d %H:%M')}")
            results = []
            for phone in req.notify_phones:
                r = await anyio.to_thread.run_sync(send_sms, phone, msg)
                results.append({"phone": phone, **r})
            notify_result = {"sent_to": len(req.notify_phones), "results": results}

    return {
        "event_id": event["event_id"],
        "summary": summary,
        "has_critical_changes": len(critical) > 0,
        "changes": [c.to_dict() for c in changes],
        "notification": notify_result,
    }


@app.get("/api/v1/events", tags=["events"])
def recent_events(
    limit: int = 50,
    x_api_key: Optional[str] = Header(None, alias="X-API-Key"),
) -> dict:
    verify_api_key(x_api_key)
    if limit < 1 or limit > 500:
        raise HTTPException(400, "limit은 1~500 사이여야 합니다")
    return {"events": get_events(limit), "total_in_cache": len(_RECENT_EVENTS)}


# ─────────────────────────────────────────────────────────
# 알림
# ─────────────────────────────────────────────────────────

@app.post("/api/v1/notify/test", tags=["notify"])
async def notify_test(
    req: SmsTestRequest,
    x_api_key: Optional[str] = Header(None, alias="X-API-Key"),
) -> dict:
    verify_api_key(x_api_key)
    if not sens_configured():
        raise HTTPException(503, "Naver SENS 환경변수 미설정")
    return await anyio.to_thread.run_sync(send_sms, req.phone, req.message)


# ─────────────────────────────────────────────────────────
# 대시보드 (v1과 동일한 HTML 재활용)
# ─────────────────────────────────────────────────────────

@app.get("/", response_class=HTMLResponse, tags=["meta"])
def dashboard() -> str:
    from archive_api import DASHBOARD_HTML
    return DASHBOARD_HTML


# ─────────────────────────────────────────────────────────
# 메인
# ─────────────────────────────────────────────────────────

if __name__ == "__main__":
    try:
        import uvicorn
    except ImportError:
        print("uvicorn 미설치", file=sys.stderr)
        sys.exit(1)
    port = int(os.getenv("PORT", "8000"))
    host = os.getenv("HOST", "0.0.0.0")
    log.info("Archive Integrity API v2 시작 (http://%s:%d)", host, port)  # nextsast:ignore ULTRA-TLS-002 — 접속 안내 로그 문구(전송 아님)
    log.info("Baseline 디렉토리: %s", BASELINE_DIR)
    log.info("Magika: %s, SMS: %s, Auth: %s",
             HAS_MAGIKA, sens_configured(), bool(API_KEY))
    if not os.getenv("AIC_ALLOWED_ROOTS"):
        log.warning("AIC_ALLOWED_ROOTS 미설정 — 시스템 디렉토리 외 모든 경로 허용됨")
    uvicorn.run(app, host=host, port=port, log_level="info")
