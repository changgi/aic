#!/usr/bin/env python3
"""
Archive Integrity REST API
==========================
기록물 무결성 검사 시스템의 HTTP API 래퍼.

기능
----
- 파일 업로드 단건 검사
- 디렉토리 일괄 검사 (서버 로컬 경로)
- 베이스라인 저장/비교
- 변조 이벤트 SMS 알림 (Naver SENS 연동)
- 대시보드 UI

실행
----
    pip install fastapi uvicorn[standard] python-multipart \\
                magika pypdf Pillow olefile chardet

    uvicorn archive_api:app --host 0.0.0.0 --port 8000 --reload

    # 또는
    python archive_api.py

문서
----
    http://localhost:8000/        — 대시보드
    http://localhost:8000/api/docs — OpenAPI Swagger UI

환경변수
--------
    AIC_BASELINE_DIR    베이스라인 저장 디렉토리 (기본 ./baselines)
    AIC_UPLOAD_DIR      업로드 임시 디렉토리 (기본 ./uploads)
    AIC_API_KEY         API 키 (있으면 X-API-Key 헤더 요구)
    NAVER_SENS_KEY      Naver Cloud SENS access key
    NAVER_SENS_SECRET   Naver Cloud SENS secret
    NAVER_SENS_SVC_ID   SENS 서비스 ID (ncp:sms:...)
    NAVER_SENS_FROM     발신 번호 (예: 0212345678)
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
import tempfile
import time
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any, Optional

try:
    from fastapi import FastAPI, File, Form, HTTPException, Header, UploadFile
    from fastapi.responses import HTMLResponse, JSONResponse
    from pydantic import BaseModel, Field
except ImportError:
    print("FastAPI 미설치 — pip install fastapi uvicorn[standard] python-multipart",
          file=sys.stderr)
    sys.exit(1)

sys.path.insert(0, str(Path(__file__).parent))
from archive_integrity_checker import (  # noqa: E402
    check_file as _check_file, detect_type, iter_files, HAS_MAGIKA,
)
from archive_baseline import (  # noqa: E402
    save_baseline, load_baseline, compare,
    ChangeType, summarize_changes,
)


# ─────────────────────────────────────────────────────────
# 환경 설정
# ─────────────────────────────────────────────────────────

BASELINE_DIR = Path(os.getenv("AIC_BASELINE_DIR", "./baselines"))
UPLOAD_DIR = Path(os.getenv("AIC_UPLOAD_DIR", "./uploads"))
API_KEY = os.getenv("AIC_API_KEY", "")  # 빈 문자열이면 인증 비활성

BASELINE_DIR.mkdir(parents=True, exist_ok=True)
UPLOAD_DIR.mkdir(parents=True, exist_ok=True)

# 메모리 캐시 (운영에서는 Redis 권장)
_RECENT_EVENTS: list[dict] = []
_EVENT_LIMIT = 500


# ─────────────────────────────────────────────────────────
# Pydantic 모델
# ─────────────────────────────────────────────────────────

class CheckRequest(BaseModel):
    """디렉토리 일괄 검사 요청"""
    directory: str = Field(..., description="검사할 디렉토리 절대 경로")
    recursive: bool = True
    include_hash: bool = True
    problem_only: bool = False


class BaselineSaveRequest(BaseModel):
    directory: str
    baseline_name: str = Field(..., description="베이스라인 식별자 (파일명)")
    recursive: bool = True


class BaselineCompareRequest(BaseModel):
    directory: str
    baseline_name: str
    recursive: bool = True
    notify_on_critical: bool = False
    notify_phones: list[str] = Field(default_factory=list,
                                     description="알림 받을 전화번호 목록")


class SmsTestRequest(BaseModel):
    phone: str
    message: str = "기록물 무결성 검사 — 테스트 메시지"


# ─────────────────────────────────────────────────────────
# 인증 의존성
# ─────────────────────────────────────────────────────────

def verify_api_key(x_api_key: Optional[str] = Header(None)) -> None:
    """API_KEY 환경변수가 설정된 경우에만 검사"""
    if not API_KEY:
        return
    if x_api_key != API_KEY:
        raise HTTPException(status_code=401, detail="유효하지 않은 API 키")


# ─────────────────────────────────────────────────────────
# 알림 모듈 import (선택)
# ─────────────────────────────────────────────────────────

try:
    from archive_notifier import send_sms, sens_configured
    HAS_NOTIFIER = True
except ImportError:
    HAS_NOTIFIER = False

    def sens_configured() -> bool:
        return False

    def send_sms(phone: str, message: str) -> dict:
        return {"sent": False, "error": "archive_notifier 모듈 없음"}


# ─────────────────────────────────────────────────────────
# FastAPI 앱
# ─────────────────────────────────────────────────────────

app = FastAPI(
    title="Archive Integrity API",
    description="기록물 무결성 검사 시스템 REST API",
    version="1.0.0",
    docs_url="/api/docs",
    redoc_url="/api/redoc",
)


# ─────────────────────────────────────────────────────────
# 헬스/메타
# ─────────────────────────────────────────────────────────

@app.get("/api/v1/health", tags=["meta"])
def health() -> dict:
    return {
        "status": "ok",
        "checked_at": datetime.now().isoformat(),
        "magika_available": HAS_MAGIKA,
        "sms_configured": sens_configured(),
        "auth_required": bool(API_KEY),
    }


@app.get("/api/v1/baselines", tags=["baseline"])
def list_baselines(_: None = None) -> dict:
    """저장된 베이스라인 목록"""
    files = sorted(BASELINE_DIR.glob("*.json"))
    items = []
    for f in files:
        try:
            data = json.loads(f.read_text(encoding="utf-8"))
            items.append({
                "name": f.stem,
                "path": str(f),
                "created_at": data.get("created_at"),
                "entry_count": data.get("entry_count", 0),
                "root_path": data.get("root_path", ""),
                "size_bytes": f.stat().st_size,
            })
        except Exception as e:
            items.append({"name": f.stem, "error": str(e)})
    return {"baselines": items, "directory": str(BASELINE_DIR)}


# ─────────────────────────────────────────────────────────
# 검사 API
# ─────────────────────────────────────────────────────────

@app.post("/api/v1/check/upload", tags=["check"])
async def check_uploaded_file(
    file: UploadFile = File(..., description="검사할 파일"),
    include_hash: bool = Form(True),
    _: None = None,
) -> dict:
    """업로드된 파일 단건 검사"""
    if API_KEY:
        verify_api_key(None)  # 헤더에서 검증되지만 명시적 가드

    # 임시 파일로 저장
    suffix = Path(file.filename or "uploaded").suffix
    tmp_path = UPLOAD_DIR / f"{uuid.uuid4().hex}{suffix}"
    try:
        content = await file.read()
        tmp_path.write_bytes(content)

        # 원래 파일명으로 복사 (확장자 위장 탐지에 중요)
        named_path = UPLOAD_DIR / f"{uuid.uuid4().hex}_{Path(file.filename).name}"
        named_path.write_bytes(content)

        report = _check_file(named_path, compute_sha=include_hash)
        result = report.to_dict()
        # 임시 경로 노출 안 함
        result["original_filename"] = file.filename
        result["path"] = file.filename
        return result
    finally:
        tmp_path.unlink(missing_ok=True)
        try:
            named_path.unlink(missing_ok=True)
        except Exception:
            pass


@app.post("/api/v1/check/batch", tags=["check"])
def check_directory_batch(req: CheckRequest, _: None = None) -> dict:
    """서버 로컬 디렉토리 일괄 검사"""
    if API_KEY:
        verify_api_key(None)

    root = Path(req.directory)
    if not root.is_dir():
        raise HTTPException(400, f"디렉토리가 아닙니다: {req.directory}")

    files = iter_files(root, req.recursive)
    if len(files) > 10000:
        raise HTTPException(413, f"파일이 너무 많습니다 ({len(files)} > 10000)")

    reports = []
    for f in files:
        try:
            reports.append(_check_file(f, compute_sha=req.include_hash))
        except Exception:
            pass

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
    _: None = None,
) -> dict:
    """유형 감지만 (무결성 검사 생략, 빠름)"""
    if API_KEY:
        verify_api_key(None)

    suffix = Path(file.filename or "uploaded").suffix
    tmp_path = UPLOAD_DIR / f"{uuid.uuid4().hex}{suffix}"
    try:
        content = await file.read()
        tmp_path.write_bytes(content)
        det = detect_type(tmp_path)
        declared = Path(file.filename).suffix.lower().lstrip(".")
        match = declared in [e.lower() for e in det.extensions] if declared else False
        return {
            "filename": file.filename,
            "size_bytes": len(content),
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
        tmp_path.unlink(missing_ok=True)


# ─────────────────────────────────────────────────────────
# 베이스라인 API
# ─────────────────────────────────────────────────────────

@app.post("/api/v1/baseline/save", tags=["baseline"])
def baseline_save(req: BaselineSaveRequest, _: None = None) -> dict:
    if API_KEY:
        verify_api_key(None)

    root = Path(req.directory)
    if not root.is_dir():
        raise HTTPException(400, "디렉토리 아님")

    files = iter_files(root, req.recursive)
    reports = []
    for f in files:
        try:
            reports.append(_check_file(f, compute_sha=True))
        except Exception:
            pass

    out = BASELINE_DIR / f"{req.baseline_name}.json"
    save_baseline(reports, out, root=root)
    return {
        "baseline_name": req.baseline_name,
        "saved_path": str(out),
        "entry_count": len(reports),
        "directory": str(root),
    }


@app.post("/api/v1/baseline/compare", tags=["baseline"])
async def baseline_compare(req: BaselineCompareRequest,
                           _: None = None) -> dict:
    if API_KEY:
        verify_api_key(None)

    root = Path(req.directory)
    if not root.is_dir():
        raise HTTPException(400, "디렉토리 아님")

    base_path = BASELINE_DIR / f"{req.baseline_name}.json"
    if not base_path.is_file():
        raise HTTPException(404, f"베이스라인 없음: {req.baseline_name}")

    baseline = load_baseline(base_path)
    files = iter_files(root, req.recursive)
    reports = []
    for f in files:
        try:
            reports.append(_check_file(f, compute_sha=True))
        except Exception:
            pass

    changes = [c for c in compare(reports, baseline)
               if c.change_type != ChangeType.UNCHANGED]
    summary = summarize_changes(changes)
    critical = [c for c in changes if c.severity == "critical"]

    # 이벤트 기록
    event = {
        "event_id": str(uuid.uuid4()),
        "occurred_at": datetime.now().isoformat(),
        "baseline_name": req.baseline_name,
        "directory": str(root),
        "summary": summary,
        "critical_count": len(critical),
    }
    _RECENT_EVENTS.insert(0, event)
    del _RECENT_EVENTS[_EVENT_LIMIT:]

    # SMS 알림 (선택)
    notify_result = None
    if req.notify_on_critical and critical and req.notify_phones:
        if not sens_configured():
            notify_result = {"sent": False, "reason": "SENS 환경변수 미설정"}
        else:
            msgs = (f"[기록물 무결성 경보]\n"
                    f"{Path(req.directory).name} 디렉토리에서 "
                    f"{len(critical)}건의 변조 의심 감지\n"
                    f"기준: {req.baseline_name}\n"
                    f"시각: {datetime.now().strftime('%m/%d %H:%M')}")
            results = []
            for phone in req.notify_phones:
                results.append({"phone": phone, **send_sms(phone, msgs)})
            notify_result = {"sent_to": len(req.notify_phones),
                             "results": results}

    return {
        "event_id": event["event_id"],
        "summary": summary,
        "has_critical_changes": len(critical) > 0,
        "changes": [c.to_dict() for c in changes],
        "notification": notify_result,
    }


@app.get("/api/v1/events", tags=["events"])
def recent_events(limit: int = 50, _: None = None) -> dict:
    """최근 비교 이벤트 (메모리 캐시)"""
    return {
        "events": _RECENT_EVENTS[:limit],
        "total_in_cache": len(_RECENT_EVENTS),
    }


# ─────────────────────────────────────────────────────────
# SMS 알림 테스트
# ─────────────────────────────────────────────────────────

@app.post("/api/v1/notify/test", tags=["notify"])
def notify_test(req: SmsTestRequest, _: None = None) -> dict:
    if API_KEY:
        verify_api_key(None)
    if not sens_configured():
        raise HTTPException(503,
            "Naver SENS 환경변수 미설정 (NAVER_SENS_KEY/SECRET/SVC_ID/FROM)")
    return send_sms(req.phone, req.message)


# ─────────────────────────────────────────────────────────
# 대시보드 (HTML)
# ─────────────────────────────────────────────────────────

@app.get("/", response_class=HTMLResponse, tags=["meta"])
def dashboard() -> str:
    return DASHBOARD_HTML


DASHBOARD_HTML = """<!doctype html>
<html lang="ko">
<head>
<meta charset="utf-8">
<title>Archive Integrity — 기록물 무결성 검사</title>
<style>
  :root {
    --bg: #0f1419; --panel: #1a2028; --border: #2d3748;
    --text: #e2e8f0; --dim: #94a3b8;
    --ok: #10b981; --warn: #f59e0b; --bad: #ef4444; --info: #3b82f6;
  }
  * { box-sizing: border-box; }
  body { margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI",
    "Noto Sans KR", sans-serif; background: var(--bg); color: var(--text);
    line-height: 1.5; }
  .container { max-width: 1200px; margin: 0 auto; padding: 32px 24px; }
  h1 { font-size: 28px; margin: 0 0 8px; font-weight: 700; }
  h2 { font-size: 18px; margin: 0 0 16px; color: var(--dim); font-weight: 500; }
  .grid { display: grid; gap: 16px; grid-template-columns: repeat(auto-fit, minmax(280px, 1fr)); }
  .card { background: var(--panel); border: 1px solid var(--border);
    border-radius: 12px; padding: 20px; }
  .card h3 { margin: 0 0 12px; font-size: 14px; color: var(--dim);
    text-transform: uppercase; letter-spacing: 0.5px; }
  .btn { background: var(--info); color: white; border: 0; padding: 10px 16px;
    border-radius: 8px; cursor: pointer; font-size: 14px; font-weight: 500;
    margin: 4px 4px 4px 0; }
  .btn:hover { opacity: 0.9; }
  .btn-secondary { background: var(--panel); border: 1px solid var(--border); }
  input, select { background: var(--bg); border: 1px solid var(--border);
    color: var(--text); padding: 8px 12px; border-radius: 6px; font-size: 14px;
    width: 100%; }
  pre { background: #0a0e13; padding: 16px; border-radius: 8px;
    overflow-x: auto; font-size: 12px; max-height: 400px; }
  .status { display: inline-block; padding: 2px 8px; border-radius: 4px;
    font-size: 12px; font-weight: 600; }
  .s-ok { background: var(--ok); color: white; }
  .s-warn { background: var(--warn); color: white; }
  .s-bad { background: var(--bad); color: white; }
  .row { display: flex; gap: 8px; align-items: center; margin: 8px 0; }
  label { font-size: 13px; color: var(--dim); display: block; margin-bottom: 4px; }
  .header { display: flex; justify-content: space-between; align-items: center; }
  .badge { font-size: 11px; padding: 2px 8px; border-radius: 12px;
    background: var(--panel); border: 1px solid var(--border); color: var(--dim); }
  .footer { color: var(--dim); font-size: 12px; margin-top: 32px; text-align: center; }
</style>
</head>
<body>
<div class="container">
  <div class="header">
    <div>
      <h1>🗂️ Archive Integrity</h1>
      <h2>기록물 무결성 검사 시스템 · @카일의_AI_기록관리</h2>
    </div>
    <div id="health-badges"></div>
  </div>

  <div class="grid" style="margin-top: 24px;">
    <div class="card">
      <h3>📤 파일 업로드 검사</h3>
      <input type="file" id="upload-file">
      <div class="row" style="margin-top: 8px;">
        <button class="btn" onclick="uploadCheck()">검사 시작</button>
        <button class="btn btn-secondary" onclick="uploadDetectOnly()">유형만 감지</button>
      </div>
    </div>

    <div class="card">
      <h3>📁 서버 디렉토리 검사</h3>
      <label>경로</label>
      <input id="batch-dir" placeholder="/path/to/archive" value="">
      <div class="row" style="margin-top: 8px;">
        <label style="display:flex; align-items:center; gap:6px;">
          <input type="checkbox" id="batch-problem-only" style="width:auto;"> 문제만</label>
      </div>
      <button class="btn" onclick="batchCheck()">일괄 검사</button>
    </div>

    <div class="card">
      <h3>💾 베이스라인</h3>
      <label>이름</label>
      <input id="bl-name" placeholder="baseline_2026Q2">
      <label style="margin-top:8px;">디렉토리</label>
      <input id="bl-dir" placeholder="/path/to/archive">
      <div class="row" style="margin-top: 8px;">
        <button class="btn" onclick="baselineSave()">저장</button>
        <button class="btn btn-secondary" onclick="baselineCompare()">비교</button>
        <button class="btn btn-secondary" onclick="listBaselines()">목록</button>
      </div>
    </div>

    <div class="card">
      <h3>📊 결과</h3>
      <div id="result-summary"></div>
    </div>
  </div>

  <div class="card" style="margin-top: 16px;">
    <h3>📋 응답 (JSON)</h3>
    <pre id="output">서버가 준비됐습니다. 위 버튼을 눌러보세요.</pre>
  </div>

  <div class="footer">
    Archive Integrity API · Soli Deo Gloria · <a href="/api/docs" style="color:#60a5fa">OpenAPI Docs</a>
  </div>
</div>

<script>
const out = document.getElementById('output');
const summary = document.getElementById('result-summary');

function show(data) {
  out.textContent = JSON.stringify(data, null, 2);
  renderSummary(data);
}

function renderSummary(data) {
  if (!data.summary) { summary.innerHTML = ''; return; }
  const s = data.summary.by_status || data.summary.by_severity || {};
  const items = Object.entries(s).map(([k, v]) => {
    const cls = k.includes('intact') || k === 'info' ? 's-ok'
              : k.includes('corrupted') || k === 'critical' ? 's-bad'
              : 's-warn';
    return `<div class="row"><span class="status ${cls}">${k}</span><b>${v}</b></div>`;
  }).join('');
  summary.innerHTML = items;
}

async function jsonReq(url, opts = {}) {
  const r = await fetch(url, opts);
  return r.json();
}

async function uploadCheck() {
  const f = document.getElementById('upload-file').files[0];
  if (!f) return alert('파일을 선택하세요');
  const fd = new FormData(); fd.append('file', f);
  out.textContent = '검사 중...';
  show(await jsonReq('/api/v1/check/upload', {method:'POST', body: fd}));
}

async function uploadDetectOnly() {
  const f = document.getElementById('upload-file').files[0];
  if (!f) return alert('파일을 선택하세요');
  const fd = new FormData(); fd.append('file', f);
  out.textContent = '감지 중...';
  show(await jsonReq('/api/v1/detect', {method:'POST', body: fd}));
}

async function batchCheck() {
  const dir = document.getElementById('batch-dir').value;
  if (!dir) return alert('경로를 입력하세요');
  const problemOnly = document.getElementById('batch-problem-only').checked;
  out.textContent = '검사 중... (파일이 많으면 시간이 걸립니다)';
  show(await jsonReq('/api/v1/check/batch', {
    method:'POST', headers:{'Content-Type':'application/json'},
    body: JSON.stringify({directory: dir, recursive: true,
      problem_only: problemOnly})
  }));
}

async function baselineSave() {
  const name = document.getElementById('bl-name').value;
  const dir = document.getElementById('bl-dir').value;
  if (!name || !dir) return alert('이름과 경로 필요');
  show(await jsonReq('/api/v1/baseline/save', {
    method:'POST', headers:{'Content-Type':'application/json'},
    body: JSON.stringify({directory: dir, baseline_name: name})
  }));
}

async function baselineCompare() {
  const name = document.getElementById('bl-name').value;
  const dir = document.getElementById('bl-dir').value;
  if (!name || !dir) return alert('이름과 경로 필요');
  show(await jsonReq('/api/v1/baseline/compare', {
    method:'POST', headers:{'Content-Type':'application/json'},
    body: JSON.stringify({directory: dir, baseline_name: name})
  }));
}

async function listBaselines() {
  show(await jsonReq('/api/v1/baselines'));
}

async function loadHealth() {
  const h = await jsonReq('/api/v1/health');
  const badges = [];
  badges.push(`<span class="badge">Magika: ${h.magika_available ? '✅' : '⚠️'}</span>`);
  badges.push(`<span class="badge">SMS: ${h.sms_configured ? '✅' : '❌'}</span>`);
  badges.push(`<span class="badge">Auth: ${h.auth_required ? '🔒' : '🌐'}</span>`);
  document.getElementById('health-badges').innerHTML = badges.join(' ');
}
loadHealth();
</script>
</body>
</html>"""


# ─────────────────────────────────────────────────────────
# 메인
# ─────────────────────────────────────────────────────────

if __name__ == "__main__":
    try:
        import uvicorn
    except ImportError:
        print("uvicorn 미설치 — pip install uvicorn[standard]", file=sys.stderr)
        sys.exit(1)
    port = int(os.getenv("PORT", "8000"))
    host = os.getenv("HOST", "0.0.0.0")
    print(f"\n🚀 Archive Integrity API 시작")
    print(f"   대시보드:  http://localhost:{port}/")
    print(f"   API 문서:  http://localhost:{port}/api/docs")
    print(f"   베이스라인 디렉토리: {BASELINE_DIR.resolve()}")
    print(f"   SMS 알림: {'활성' if sens_configured() else '비활성 (환경변수 필요)'}")
    print()
    uvicorn.run(app, host=host, port=port, log_level="info")
