"""
aic.telemetry — OpenTelemetry 통합
====================================
운영 환경에서 검사 활동을 메트릭·트레이스로 노출.

OpenTelemetry가 설치되지 않았거나 비활성화 환경변수가 켜진 상태에서는
no-op stub으로 동작 — 호출자 코드는 어느 상황에서나 변경 없이 그대로 사용 가능.

환경변수
--------
    AIC_OTEL_ENABLED      "1"이면 OTEL 활성화 (기본 "0")
    AIC_OTEL_SERVICE_NAME 서비스명 (기본 "archive-integrity")
    OTEL_EXPORTER_OTLP_ENDPOINT  OTLP 콜렉터 주소 (예: http://otel-collector:4317)
    OTEL_EXPORTER_OTLP_INSECURE  로컬 콜렉터 사용 시 "true"

Prometheus 직접 노출
-------------------
콜렉터 없이 Prometheus 스크래핑만 쓰려면:
    AIC_OTEL_PROMETHEUS_PORT=9464

사용 예
-------
    from aic.telemetry import (
        init_telemetry, traced, counter, histogram, instrument_fastapi
    )

    init_telemetry()                          # 앱 시작 시 1회

    @traced("check_file")                     # 함수 자동 트레이싱
    def my_check(path): ...

    counter("checks_total", "검사 횟수").add(1, {"status": "intact"})
    histogram("check_duration_ms", "검사 소요 시간", unit="ms").record(123.4)

    instrument_fastapi(app)                   # FastAPI 자동 계측
"""

from __future__ import annotations

import functools
import logging
import os
from contextlib import contextmanager
from typing import Any, Callable, TypeVar

log = logging.getLogger(__name__)

# ─────────────────────────────────────────────────────────
# OpenTelemetry SDK import — 없으면 no-op
# ─────────────────────────────────────────────────────────

try:
    from opentelemetry import trace, metrics
    from opentelemetry.sdk.resources import Resource
    from opentelemetry.sdk.trace import TracerProvider
    from opentelemetry.sdk.trace.export import BatchSpanProcessor
    from opentelemetry.sdk.metrics import MeterProvider
    from opentelemetry.sdk.metrics.export import PeriodicExportingMetricReader
    HAS_OTEL = True
except ImportError:
    HAS_OTEL = False
    trace = None
    metrics = None


def is_enabled() -> bool:
    """OTEL이 사용 가능하고 환경변수로 켜져 있는지"""
    if not HAS_OTEL:
        return False
    return os.getenv("AIC_OTEL_ENABLED", "0") in ("1", "true", "True", "yes")


# ─────────────────────────────────────────────────────────
# 초기화 — 앱 시작 시 1회
# ─────────────────────────────────────────────────────────

_INITIALIZED = False
_TRACER = None
_METER = None


def init_telemetry(service_name: str | None = None,
                   service_version: str = "2.0.0") -> bool:
    """
    OTEL 초기화. 이미 초기화돼 있으면 무시.
    설정에 필요한 export endpoint가 없으면 콘솔로 출력.

    Returns:
        True if 활성화됨, False if 비활성/미설치
    """
    global _INITIALIZED, _TRACER, _METER

    if _INITIALIZED:
        return is_enabled()
    if not is_enabled():
        log.info("OpenTelemetry 비활성화 (AIC_OTEL_ENABLED 미설정 또는 SDK 미설치)")
        _INITIALIZED = True
        return False

    service = service_name or os.getenv("AIC_OTEL_SERVICE_NAME", "archive-integrity")
    resource = Resource.create({
        "service.name": service,
        "service.version": service_version,
    })

    # ─── Trace provider ───
    tracer_provider = TracerProvider(resource=resource)
    span_exporter = _build_span_exporter()
    if span_exporter:
        tracer_provider.add_span_processor(BatchSpanProcessor(span_exporter))
    trace.set_tracer_provider(tracer_provider)
    _TRACER = trace.get_tracer("aic", service_version)

    # ─── Metric provider ───
    readers = []
    metric_exporter = _build_metric_exporter()
    if metric_exporter:
        readers.append(PeriodicExportingMetricReader(
            metric_exporter, export_interval_millis=10000))

    # Prometheus 직접 노출 (선택)
    prom_port = os.getenv("AIC_OTEL_PROMETHEUS_PORT")
    if prom_port:
        try:
            from opentelemetry.exporter.prometheus import PrometheusMetricReader
            from prometheus_client import start_http_server
            start_http_server(int(prom_port))
            readers.append(PrometheusMetricReader())
            log.info("Prometheus 메트릭 노출: :%s/metrics", prom_port)
        except ImportError:
            log.warning("prometheus_client/opentelemetry-exporter-prometheus 미설치")

    meter_provider = MeterProvider(resource=resource, metric_readers=readers)
    metrics.set_meter_provider(meter_provider)
    _METER = metrics.get_meter("aic", service_version)

    _INITIALIZED = True
    log.info("OpenTelemetry 활성화: service=%s", service)
    return True


def _build_span_exporter():
    """OTLP gRPC exporter 또는 console fallback"""
    try:
        from opentelemetry.exporter.otlp.proto.grpc.trace_exporter import (
            OTLPSpanExporter)
        endpoint = os.getenv("OTEL_EXPORTER_OTLP_ENDPOINT")
        if endpoint:
            insecure = (os.getenv("OTEL_EXPORTER_OTLP_INSECURE", "false")
                        .lower() in ("true", "1"))
            return OTLPSpanExporter(endpoint=endpoint, insecure=insecure)
    except ImportError:
        log.info("OTLP exporter 미설치 — 콘솔 fallback")

    try:
        from opentelemetry.sdk.trace.export import ConsoleSpanExporter
        return ConsoleSpanExporter()
    except ImportError:
        return None


def _build_metric_exporter():
    """OTLP metric exporter"""
    try:
        from opentelemetry.exporter.otlp.proto.grpc.metric_exporter import (
            OTLPMetricExporter)
        endpoint = os.getenv("OTEL_EXPORTER_OTLP_ENDPOINT")
        if endpoint:
            insecure = (os.getenv("OTEL_EXPORTER_OTLP_INSECURE", "false")
                        .lower() in ("true", "1"))
            return OTLPMetricExporter(endpoint=endpoint, insecure=insecure)
    except ImportError:
        pass
    return None


# ─────────────────────────────────────────────────────────
# 사용자 API — 활성/비활성 어느 쪽에서도 동작
# ─────────────────────────────────────────────────────────

F = TypeVar("F", bound=Callable[..., Any])


class _NoopCounter:
    def add(self, value: float, attributes: dict | None = None) -> None:
        pass


class _NoopHistogram:
    def record(self, value: float, attributes: dict | None = None) -> None:
        pass


class _NoopUpDown:
    def add(self, value: float, attributes: dict | None = None) -> None:
        pass


_NOOP_COUNTER = _NoopCounter()
_NOOP_HISTOGRAM = _NoopHistogram()
_NOOP_UPDOWN = _NoopUpDown()


def counter(name: str, description: str = "", unit: str = "1"):
    """카운터 메트릭 (단조 증가)"""
    if not is_enabled() or _METER is None:
        return _NOOP_COUNTER
    return _METER.create_counter(name, description=description, unit=unit)


def histogram(name: str, description: str = "", unit: str = "1"):
    """히스토그램 메트릭 (분포)"""
    if not is_enabled() or _METER is None:
        return _NOOP_HISTOGRAM
    return _METER.create_histogram(name, description=description, unit=unit)


def updown_counter(name: str, description: str = "", unit: str = "1"):
    """UpDown 카운터 (증감 가능 - 활성 세션 수 등)"""
    if not is_enabled() or _METER is None:
        return _NOOP_UPDOWN
    return _METER.create_up_down_counter(name, description=description, unit=unit)


def traced(name: str | None = None,
           attributes: dict | None = None) -> Callable[[F], F]:
    """함수를 span으로 감싸는 데코레이터"""
    def decorator(func: F) -> F:
        span_name = name or f"{func.__module__}.{func.__name__}"

        @functools.wraps(func)
        def wrapper(*args, **kwargs):
            if not is_enabled() or _TRACER is None:
                return func(*args, **kwargs)
            with _TRACER.start_as_current_span(span_name) as span:
                if attributes:
                    for k, v in attributes.items():
                        span.set_attribute(k, v)
                try:
                    return func(*args, **kwargs)
                except Exception as e:
                    span.record_exception(e)
                    span.set_status(trace.Status(trace.StatusCode.ERROR,
                                                 str(e)))
                    raise

        return wrapper  # type: ignore
    return decorator


@contextmanager
def span(name: str, attributes: dict | None = None):
    """컨텍스트 매니저 — 임의 코드 블록을 trace span으로"""
    if not is_enabled() or _TRACER is None:
        yield None
        return
    with _TRACER.start_as_current_span(name) as sp:
        if attributes:
            for k, v in attributes.items():
                sp.set_attribute(k, v)
        try:
            yield sp
        except Exception as e:
            sp.record_exception(e)
            sp.set_status(trace.Status(trace.StatusCode.ERROR, str(e)))
            raise


# ─────────────────────────────────────────────────────────
# FastAPI 자동 계측
# ─────────────────────────────────────────────────────────

def instrument_fastapi(app) -> None:
    """FastAPI 앱에 자동 계측 부착 (HTTP req/res 트레이스)"""
    if not is_enabled():
        return
    try:
        from opentelemetry.instrumentation.fastapi import FastAPIInstrumentor
        FastAPIInstrumentor.instrument_app(app)
        log.info("FastAPI 자동 계측 활성화")
    except ImportError:
        log.warning("opentelemetry-instrumentation-fastapi 미설치")


# ─────────────────────────────────────────────────────────
# AIC 도메인 메트릭 — 자주 쓰는 것들을 미리 정의
# ─────────────────────────────────────────────────────────

class AicMetrics:
    """AIC 시스템 전반의 핵심 메트릭. lazy initialization."""

    _instance = None

    def __new__(cls):
        if cls._instance is None:
            cls._instance = super().__new__(cls)
            cls._instance._init_metrics()
        return cls._instance

    def _init_metrics(self):
        # 검사 카운터
        self.files_checked = counter(
            "aic.files_checked",
            "검사된 파일 수 (status 라벨로 분류)",
            unit="1",
        )
        self.check_duration = histogram(
            "aic.check_duration_ms",
            "단일 파일 검사 소요 시간",
            unit="ms",
        )
        # 베이스라인 비교
        self.baseline_comparisons = counter(
            "aic.baseline_comparisons",
            "베이스라인 비교 수행 횟수",
            unit="1",
        )
        self.tamper_events = counter(
            "aic.tamper_events",
            "변조/손상 이벤트 (event_type 라벨)",
            unit="1",
        )
        # SMS 알림
        self.sms_sent = counter(
            "aic.sms_sent",
            "SMS 발송 시도 (result 라벨: success/failure)",
            unit="1",
        )
        self.sms_duration = histogram(
            "aic.sms_duration_ms",
            "SMS API 응답 시간",
            unit="ms",
        )
        # 활성 작업
        self.active_checks = updown_counter(
            "aic.active_checks",
            "동시 진행 중인 검사 수",
            unit="1",
        )


def metrics_instance() -> AicMetrics:
    """싱글톤 AicMetrics 반환"""
    return AicMetrics()
