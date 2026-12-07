# syntax=docker/dockerfile:1.7

# ═══════════════════════════════════════════════════════════════
# Archive Integrity Checker — Multi-stage Dockerfile
# ═══════════════════════════════════════════════════════════════
# 빌드:   docker build -f docker/Dockerfile -t aic:2.0 .
# 실행:   docker run -p 8000:8000 -v /srv/archives:/archives:ro aic:2.0
# 헬스:   curl http://localhost:8000/api/v1/health
# ═══════════════════════════════════════════════════════════════

# ─────────────────────────────────────────────────────────
# Stage 1: builder — 의존성 컴파일 (gcc 등 무거운 도구 포함)
# ─────────────────────────────────────────────────────────
FROM python:3.12-slim AS builder

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /build

# 의존성 먼저 — 코드 변경 시 캐시 재사용
COPY pyproject.toml ./
COPY aic ./aic
COPY README.md* ./

# wheel 빌드 + 모든 의존성 휠을 /wheels 에 모아둠
RUN pip wheel --wheel-dir=/wheels '.[all]'


# ─────────────────────────────────────────────────────────
# Stage 2: runtime — 최소 런타임 (gcc 등 제거)
# ─────────────────────────────────────────────────────────
FROM python:3.12-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    AIC_BASELINE_DIR=/data/baselines \
    AIC_UPLOAD_DIR=/data/uploads \
    AIC_LOG_LEVEL=INFO

# 한글 폰트 + ffmpeg(미디어 검증) 선택
RUN apt-get update && apt-get install -y --no-install-recommends \
    fonts-noto-cjk \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# 비루트 사용자
RUN groupadd --system aic --gid 1000 \
    && useradd --system --uid 1000 --gid aic --create-home --home /home/aic aic

# 빌드 단계의 wheels 만 복사 → 캐시 효율 + 이미지 작아짐
COPY --from=builder /wheels /wheels
RUN pip install --no-index --find-links=/wheels aic[all] \
    && rm -rf /wheels

# 데이터 디렉토리
RUN mkdir -p /data/baselines /data/uploads \
    && chown -R aic:aic /data

USER aic
WORKDIR /home/aic
EXPOSE 8000

# 헬스체크 — 30초마다 /health, 60초 timeout, 3회 실패시 unhealthy
HEALTHCHECK --interval=30s --timeout=10s --start-period=20s --retries=3 \
    CMD python -c "import urllib.request, sys; r = urllib.request.urlopen('http://127.0.0.1:8000/api/v1/health', timeout=5); sys.exit(0 if r.status==200 else 1)" \
    || exit 1

# 기본 실행 — FastAPI 서버
CMD ["aic-api"]
