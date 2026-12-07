"""
aic.baseline_stream — 스트리밍 베이스라인 입출력
==================================================
대규모 베이스라인(10만 ~ 수백만 엔트리)을 메모리 압박 없이 처리.

기존 load_baseline()은 전체 JSON을 한 번에 파싱해서 dict로 메모리에 올린다.
100만 엔트리면 SHA-256 64자 × 100만 = 64MB만 해도 파이썬 객체 오버헤드까지
포함하면 수 GB가 된다.

이 모듈은:
- ijson을 사용한 청크 단위 파싱
- SQLite 기반 디스크 인덱스 (path/sha256 모두 인덱스됨)
- compare_stream(): 베이스라인 메모리에 안 올리고 디스크 인덱스로 비교

ijson이 없으면 자동으로 표준 json.load() 폴백.
"""

from __future__ import annotations

import json
import logging
import os
import sqlite3
import tempfile
from contextlib import contextmanager
from dataclasses import asdict
from pathlib import Path
from typing import Iterator

from aic.baseline import BaselineEntry, ChangeRecord, ChangeType, _SEVERITY
from aic.checker import FileReport

log = logging.getLogger(__name__)

try:
    import ijson
    HAS_IJSON = True
except ImportError:
    HAS_IJSON = False


# ─────────────────────────────────────────────────────────
# 스트리밍 파싱
# ─────────────────────────────────────────────────────────

def iter_baseline_entries(path: Path) -> Iterator[BaselineEntry]:
    """
    베이스라인 JSON에서 엔트리를 하나씩 yield.

    ijson이 설치돼 있으면 진짜 스트리밍 (메모리 사용 일정),
    없으면 json.load() 후 순회 (메모리 사용 큼).
    """
    if not path.is_file():
        raise FileNotFoundError(f"베이스라인 파일 없음: {path}")

    if HAS_IJSON:
        # ijson — 'entries' 배열의 각 객체를 스트리밍
        with path.open("rb") as f:
            try:
                for raw in ijson.items(f, "entries.item"):
                    try:
                        yield BaselineEntry(**raw)
                    except TypeError as e:
                        log.warning("엔트리 필드 불일치 — 무시: %s", e)
                        continue
            except ijson.JSONError as e:
                raise ValueError(f"베이스라인 JSON 파싱 실패: {e}") from e
    else:
        # 폴백 — 전체 로드
        log.info("ijson 미설치 — 전체 로드 폴백 (큰 파일에서 메모리 압박)")
        data = json.loads(path.read_text(encoding="utf-8"))
        for raw in data.get("entries", []):
            try:
                yield BaselineEntry(**raw)
            except TypeError as e:
                log.warning("엔트리 필드 불일치 — 무시: %s", e)


def count_baseline_entries(path: Path) -> int:
    """엔트리 개수만 빠르게 확인 (메타데이터에 entry_count가 있으면 그걸 사용)"""
    if not path.is_file():
        raise FileNotFoundError(f"베이스라인 없음: {path}")

    # 메타데이터에 명시된 경우 그대로 사용 (가장 빠름)
    if HAS_IJSON:
        try:
            with path.open("rb") as f:
                for key, value in ijson.kvitems(f, ""):
                    if key == "entry_count" and isinstance(value, int):
                        return value
        except Exception:
            pass

    # 순회 카운트
    return sum(1 for _ in iter_baseline_entries(path))


# ─────────────────────────────────────────────────────────
# SQLite 기반 디스크 인덱스
# ─────────────────────────────────────────────────────────

class BaselineIndex:
    """
    베이스라인 엔트리를 SQLite로 인덱싱.

    path 컬럼은 UNIQUE 인덱스, sha256 컬럼은 일반 인덱스로 잡혀 있어
    어느 쪽으로 조회해도 O(log n) 시간에 처리된다.

    임시 파일 모드 (path=None)에서는 컨텍스트 매니저로 자동 정리됨.
    영구 모드는 명시적 경로를 받아 재사용 가능.

    Usage:
        with BaselineIndex.build(baseline_path) as idx:
            entry = idx.find_by_path("/archive/공문.pdf")
            entries = idx.find_by_sha256("abc123...")
    """

    SCHEMA = """
    CREATE TABLE IF NOT EXISTS entries (
        path TEXT PRIMARY KEY,
        filename TEXT NOT NULL,
        size_bytes INTEGER,
        sha256 TEXT,
        md5 TEXT,
        detected_label TEXT,
        detected_mime TEXT,
        overall_status TEXT,
        recorded_at TEXT
    );
    CREATE INDEX IF NOT EXISTS idx_sha256 ON entries(sha256) WHERE sha256 IS NOT NULL;
    CREATE INDEX IF NOT EXISTS idx_filename ON entries(filename);
    """

    def __init__(self, db_path: Path, _own_temp: bool = False):
        self.db_path = db_path
        self._own_temp = _own_temp
        self.conn = sqlite3.connect(str(db_path))
        self.conn.executescript(self.SCHEMA)
        # 성능 튜닝
        self.conn.execute("PRAGMA journal_mode = WAL")
        self.conn.execute("PRAGMA synchronous = NORMAL")
        self.conn.execute("PRAGMA cache_size = -64000")  # 64MB 캐시

    @classmethod
    @contextmanager
    def build(cls, baseline_json: Path,
              index_path: Path | None = None) -> Iterator["BaselineIndex"]:
        """
        베이스라인 JSON을 읽어 SQLite 인덱스를 만든다.

        index_path가 None이면 임시 파일로 만들고 종료 시 삭제.
        명시된 경로를 주면 영구 보존 (재호출 시 재사용 가능).
        """
        own_temp = index_path is None
        if own_temp:
            tmp = tempfile.NamedTemporaryFile(
                suffix=".sqlite", delete=False, prefix="aic_baseline_")
            tmp.close()
            index_path = Path(tmp.name)

        idx = cls(index_path, _own_temp=own_temp)
        try:
            idx._load_from_json(baseline_json)
            yield idx
        finally:
            idx.close()

    def _load_from_json(self, baseline_json: Path) -> None:
        """베이스라인 JSON을 스트리밍으로 읽어 SQLite에 적재"""
        cur = self.conn.cursor()
        batch: list[tuple] = []
        BATCH_SIZE = 1000

        count = 0
        for entry in iter_baseline_entries(baseline_json):
            batch.append((
                entry.path, entry.filename, entry.size_bytes,
                entry.sha256, entry.md5, entry.detected_label,
                entry.detected_mime, entry.overall_status, entry.recorded_at,
            ))
            if len(batch) >= BATCH_SIZE:
                cur.executemany(
                    "INSERT OR REPLACE INTO entries "
                    "(path, filename, size_bytes, sha256, md5, "
                    " detected_label, detected_mime, overall_status, recorded_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    batch,
                )
                count += len(batch)
                batch.clear()

        if batch:
            cur.executemany(
                "INSERT OR REPLACE INTO entries "
                "(path, filename, size_bytes, sha256, md5, "
                " detected_label, detected_mime, overall_status, recorded_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                batch,
            )
            count += len(batch)

        self.conn.commit()
        log.info("베이스라인 인덱스 적재: %d 엔트리 → %s", count, self.db_path)

    # ──────────────────────────────────────────────
    # 조회 API
    # ──────────────────────────────────────────────

    def find_by_path(self, path: str) -> BaselineEntry | None:
        row = self.conn.execute(
            "SELECT path, filename, size_bytes, sha256, md5, "
            "detected_label, detected_mime, overall_status, recorded_at "
            "FROM entries WHERE path = ?", (path,)
        ).fetchone()
        return self._row_to_entry(row) if row else None

    def find_by_sha256(self, sha256: str) -> list[BaselineEntry]:
        rows = self.conn.execute(
            "SELECT path, filename, size_bytes, sha256, md5, "
            "detected_label, detected_mime, overall_status, recorded_at "
            "FROM entries WHERE sha256 = ?", (sha256,)
        ).fetchall()
        return [self._row_to_entry(r) for r in rows]

    def iter_all(self) -> Iterator[BaselineEntry]:
        for row in self.conn.execute(
            "SELECT path, filename, size_bytes, sha256, md5, "
            "detected_label, detected_mime, overall_status, recorded_at "
            "FROM entries"
        ):
            yield self._row_to_entry(row)

    def count(self) -> int:
        return self.conn.execute("SELECT COUNT(*) FROM entries").fetchone()[0]

    @staticmethod
    def _row_to_entry(row: tuple) -> BaselineEntry:
        return BaselineEntry(
            path=row[0], filename=row[1], size_bytes=row[2] or 0,
            sha256=row[3] or "", md5=row[4] or "",
            detected_label=row[5] or "", detected_mime=row[6] or "",
            overall_status=row[7] or "", recorded_at=row[8] or "",
        )

    def close(self) -> None:
        try:
            self.conn.close()
        except Exception:
            pass
        if self._own_temp and self.db_path.exists():
            try:
                self.db_path.unlink()
            except OSError:
                log.warning("임시 인덱스 삭제 실패: %s", self.db_path)


# ─────────────────────────────────────────────────────────
# 스트리밍 비교 — 디스크 인덱스 사용
# ─────────────────────────────────────────────────────────

def compare_stream(current: list[FileReport],
                   baseline_path: Path,
                   index_path: Path | None = None) -> list[ChangeRecord]:
    """
    베이스라인을 메모리에 모두 올리지 않고 디스크 인덱스로 비교.

    compare_v2()와 결과가 동일하지만, 베이스라인 크기와 무관하게
    메모리 사용량이 일정하다. 현재 파일 리스트의 크기에만 비례한다.

    index_path를 주면 인덱스 SQLite를 그 경로에 보존 (재사용 가능).
    """
    with BaselineIndex.build(baseline_path, index_path=index_path) as idx:
        return _compare_with_index(current, idx)


def _compare_with_index(current: list[FileReport],
                        idx: BaselineIndex) -> list[ChangeRecord]:
    changes: list[ChangeRecord] = []
    matched_baseline_paths: set[str] = set()
    matched_current_paths: set[str] = set()

    # 1) 같은 경로 매칭
    for r in current:
        b = idx.find_by_path(r.path)
        if b is None:
            continue
        matched_baseline_paths.add(r.path)
        matched_current_paths.add(r.path)
        changes.extend(_compare_pair_local(r, b))

    # 2) sha256 동일 + 경로 다름 → MOVED
    for r in current:
        if r.path in matched_current_paths or not r.sha256:
            continue
        candidates = [b for b in idx.find_by_sha256(r.sha256)
                      if b.path not in matched_baseline_paths]
        if not candidates:
            continue
        # 이름 같은 후보 우선
        same_name = [c for c in candidates if c.filename == r.filename]
        b = same_name[0] if same_name else candidates[0]
        matched_baseline_paths.add(b.path)
        matched_current_paths.add(r.path)
        changes.append(ChangeRecord(
            change_type=ChangeType.MOVED,
            path=r.path, filename=r.filename, severity="info",
            details={"old_path": b.path, "new_path": r.path, "sha256": r.sha256},
        ))

    # 3) 매칭 안 된 current → ADDED
    for r in current:
        if r.path in matched_current_paths:
            continue
        changes.append(ChangeRecord(
            change_type=ChangeType.ADDED,
            path=r.path, filename=r.filename, severity="info",
            details={
                "size_bytes": r.size_bytes,
                "sha256": r.sha256,
                "detected_label": r.detected_label,
                "overall_status": r.overall_status,
            },
        ))

    # 4) 매칭 안 된 baseline → REMOVED
    for b in idx.iter_all():
        if b.path in matched_baseline_paths:
            continue
        changes.append(ChangeRecord(
            change_type=ChangeType.REMOVED,
            path=b.path, filename=b.filename, severity="warning",
            details={
                "size_bytes": b.size_bytes,
                "sha256": b.sha256,
                "last_seen": b.recorded_at,
            },
        ))

    return changes


def _compare_pair_local(current: FileReport,
                        baseline: BaselineEntry) -> list[ChangeRecord]:
    """동일 경로 비교 — compare_v2와 동일 로직"""
    results: list[ChangeRecord] = []

    if current.sha256 and baseline.sha256 and current.sha256 != baseline.sha256:
        results.append(ChangeRecord(
            change_type=ChangeType.MODIFIED,
            path=current.path, filename=current.filename, severity="critical",
            details={
                "old_sha256": baseline.sha256, "new_sha256": current.sha256,
                "old_size": baseline.size_bytes, "new_size": current.size_bytes,
                "old_recorded": baseline.recorded_at,
                "new_checked": current.checked_at,
            },
        ))
        if current.overall_status != baseline.overall_status:
            cur_sev = _SEVERITY.get(current.overall_status, 0)
            base_sev = _SEVERITY.get(baseline.overall_status, 0)
            sev = (ChangeType.DEGRADED if cur_sev > base_sev
                   else ChangeType.IMPROVED)
            results.append(ChangeRecord(
                change_type=sev,
                path=current.path, filename=current.filename,
                severity=("critical" if sev == ChangeType.DEGRADED else "info"),
                details={"old_status": baseline.overall_status,
                         "new_status": current.overall_status},
            ))
        return results

    if current.overall_status != baseline.overall_status:
        cur_sev = _SEVERITY.get(current.overall_status, 0)
        base_sev = _SEVERITY.get(baseline.overall_status, 0)
        sev = (ChangeType.DEGRADED if cur_sev > base_sev
               else ChangeType.IMPROVED)
        results.append(ChangeRecord(
            change_type=sev,
            path=current.path, filename=current.filename,
            severity=("warning" if sev == ChangeType.DEGRADED else "info"),
            details={
                "old_status": baseline.overall_status,
                "new_status": current.overall_status,
                "note": "SHA-256 동일 — 검사기/의존성 변화일 수도 있음",
            },
        ))

    if (current.detected_label != baseline.detected_label
            and baseline.detected_label):
        results.append(ChangeRecord(
            change_type=ChangeType.RENAMED_TYPE,
            path=current.path, filename=current.filename, severity="info",
            details={"old_label": baseline.detected_label,
                     "new_label": current.detected_label},
        ))

    if not results:
        results.append(ChangeRecord(
            change_type=ChangeType.UNCHANGED,
            path=current.path, filename=current.filename, severity="info",
        ))
    return results
