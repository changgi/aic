"""tests/test_api_auth.py — API 접근 통제 회귀 시험 (2026-12-18 4차 보안 강화)

- AIC_API_KEY 가 설정돼 있으면 /api/v1/baselines·/api/v1/events 도 키를 요구한다.
- 키 비교는 hmac.compare_digest (잘못된 키·빈 키 거부).
- 키가 없으면(로컬 사용) 예전처럼 열려 있고 health 가 auth_required=false 로 알려 준다.
"""
from __future__ import annotations

import os
import tempfile

import pytest


def _client(monkeypatch, api_key: str):
    tmp = tempfile.mkdtemp(prefix="aic-test-")
    monkeypatch.setenv("AIC_BASELINE_DIR", os.path.join(tmp, "baselines"))
    monkeypatch.setenv("AIC_UPLOAD_DIR", os.path.join(tmp, "uploads"))
    monkeypatch.setenv("AIC_API_KEY", api_key)

    import aic.api_v2 as api_v2
    from fastapi.testclient import TestClient

    api_v2.API_KEY = api_key
    return TestClient(api_v2.app)


def test_api_key_set_requires_key_on_baselines_and_events(monkeypatch):
    client = _client(monkeypatch, "top-secret-key")
    assert client.get("/api/v1/health").status_code == 200

    assert client.get("/api/v1/baselines").status_code == 401
    assert client.get("/api/v1/baselines", headers={"X-API-Key": "wrong"}).status_code == 401
    ok = client.get("/api/v1/baselines", headers={"X-API-Key": "top-secret-key"})
    assert ok.status_code == 200
    assert "baselines" in ok.json()

    assert client.get("/api/v1/events").status_code == 401
    assert client.get("/api/v1/events", headers={"X-API-Key": "wrong"}).status_code == 401
    assert client.get("/api/v1/events", headers={"X-API-Key": "top-secret-key"}).status_code == 200


def test_api_key_unset_keeps_local_use_open(monkeypatch):
    client = _client(monkeypatch, "")
    assert client.get("/api/v1/health").json()["auth_required"] is False
    assert client.get("/api/v1/baselines").status_code == 200
    assert client.get("/api/v1/events").status_code == 200
