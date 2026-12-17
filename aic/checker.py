#!/usr/bin/env python3
"""
기록물 무결성 검사 도구 (Archive Integrity Checker, AIC)
=========================================================

기능
----
1. 파일 유형 자동 분류        — Google Magika 기반 (200+ 콘텐츠 타입)
2. 확장자 위장 탐지           — 선언 확장자 vs 실제 콘텐츠 비교
3. 파일 손상 검사             — 헤더·트레일러·해시
4. 콘텐츠 손상 심층 검사       — PDF, 이미지, Office, HWP/HWPX, ZIP, 미디어, 텍스트
5. 일괄 처리 및 리포트 생성    — 콘솔 요약 / JSON / CSV (기록관 결재용)

사용 예
-------
    # 단일 파일
    python archive_integrity_checker.py /path/to/file.pdf

    # 디렉토리 재귀 검사 + JSON 리포트
    python archive_integrity_checker.py /archive/folder -r --json report.json

    # CSV 리포트 (Excel에서 바로 열기)
    python archive_integrity_checker.py /archive -r --csv report.csv

    # 빠른 검사 (해시 생략)
    python archive_integrity_checker.py /archive -r --no-hash

의존성
------
    pip install magika pypdf Pillow openpyxl olefile chardet
    # 선택: ffmpeg (미디어 검증용 — ffprobe 명령이 PATH에 있어야 함)

Author: 카일 (@카일의_AI_기록관리)
Soli Deo Gloria
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import logging
import mimetypes
import sys
import xml.etree.ElementTree as ET
import zipfile
from dataclasses import dataclass, field, asdict
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import Any, Callable

# ─────────────────────────────────────────────────────────
# 선택적 의존성 (있으면 사용, 없으면 해당 검사 자동 생략)
# ─────────────────────────────────────────────────────────

try:
    from magika import Magika
    _MAGIKA = Magika()
    HAS_MAGIKA = True
except ImportError:
    _MAGIKA = None
    HAS_MAGIKA = False

try:
    from pypdf import PdfReader
    from pypdf.errors import PdfReadError
    HAS_PYPDF = True
except ImportError:
    HAS_PYPDF = False

try:
    from PIL import Image, UnidentifiedImageError
    HAS_PIL = True
except ImportError:
    HAS_PIL = False

try:
    import olefile
    HAS_OLEFILE = True
except ImportError:
    HAS_OLEFILE = False

try:
    import chardet
    HAS_CHARDET = True
except ImportError:
    HAS_CHARDET = False


# ─────────────────────────────────────────────────────────
# 데이터 모델
# ─────────────────────────────────────────────────────────

class IntegrityStatus(str, Enum):
    INTACT = "intact"           # 정상
    CORRUPTED = "corrupted"     # 손상 확인
    SUSPICIOUS = "suspicious"   # 의심 (확장자 위장 등)
    UNREADABLE = "unreadable"   # 읽기 자체 불가
    UNCHECKED = "unchecked"     # 검사기 없음 (의존성 미설치 등)
    EMPTY = "empty"             # 0바이트


@dataclass
class FileReport:
    # 식별
    path: str
    filename: str
    size_bytes: int

    # 유형 분류
    declared_extension: str        # 파일명 확장자
    detected_label: str            # Magika 라벨 (pdf, jpeg, hwp, ...)
    detected_description: str      # Magika 설명
    detected_mime: str             # MIME
    detection_score: float         # 신뢰도 0~1
    detection_group: str           # 그룹 (document, image, code, ...)
    extension_match: bool          # 확장자-내용 일치

    # 무결성 종합
    file_status: IntegrityStatus       # 파일 자체 손상
    content_status: IntegrityStatus    # 내부 콘텐츠 손상

    # 해시
    md5: str = ""
    sha256: str = ""

    # 상세
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)

    checked_at: str = field(default_factory=lambda: datetime.now().isoformat())

    @property
    def overall_status(self) -> str:
        """가장 심각한 상태를 종합 상태로 반환"""
        priority = [
            IntegrityStatus.UNREADABLE,
            IntegrityStatus.CORRUPTED,
            IntegrityStatus.EMPTY,
            IntegrityStatus.SUSPICIOUS,
            IntegrityStatus.UNCHECKED,
            IntegrityStatus.INTACT,
        ]
        for s in priority:
            if self.file_status == s or self.content_status == s:
                return s.value
        return IntegrityStatus.INTACT.value

    def to_dict(self) -> dict:
        d = asdict(self)
        d["file_status"] = self.file_status.value
        d["content_status"] = self.content_status.value
        d["overall_status"] = self.overall_status
        return d


# ─────────────────────────────────────────────────────────
# 해시 계산 (단일 패스로 MD5/SHA-256 동시)
# ─────────────────────────────────────────────────────────

def compute_hashes(path: Path, chunk_size: int = 1 << 20) -> tuple[str, str]:
    md5 = hashlib.md5(usedforsecurity=False)  # nextsast:ignore KR-GOV-KISA-2-04-CRYPTO-001, KR-GOV-KISA-2-01-CRYPTO-WEAK, ULTRA-CRYPTO-001 — SHA-256 과 함께 남기는 호환 해시(무결성 판정은 SHA-256)
    sha256 = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(chunk_size):
            md5.update(chunk)
            sha256.update(chunk)
    return md5.hexdigest(), sha256.hexdigest()


# ─────────────────────────────────────────────────────────
# Magika 기반 유형 분류
# ─────────────────────────────────────────────────────────

@dataclass
class DetectionResult:
    label: str
    description: str
    mime: str
    group: str
    score: float
    extensions: list[str]



# ─────────────────────────────────────────────────────────
# 콘텐츠 시그니처 판별 (Magika 미설치 환경의 fallback)
# ─────────────────────────────────────────────────────────
# 확장자를 믿지 않고 파일 앞부분(최대 4KB)만으로 형식을 판별한다.
# Magika 보다 좁지만, 확장자 위장 탐지가 "Magika 없이도" 동작하게 하는 것이 목적.

_MAGIC_TABLE: tuple[tuple[bytes, str, str, str, tuple[str, ...]], ...] = (
    (b"%PDF-",                    "pdf",   "application/pdf",              "document", ("pdf",)),
    (b"\x89PNG\r\n\x1a\n",      "png",   "image/png",                    "image",    ("png",)),
    (b"\xff\xd8\xff",             "jpeg",  "image/jpeg",                   "image",    ("jpg", "jpeg")),
    (b"GIF87a",                   "gif",   "image/gif",                    "image",    ("gif",)),
    (b"GIF89a",                   "gif",   "image/gif",                    "image",    ("gif",)),
    (b"BM",                       "bmp",   "image/bmp",                    "image",    ("bmp",)),
    (b"II*\x00",                  "tiff",  "image/tiff",                   "image",    ("tif", "tiff")),
    (b"MM\x00*",                  "tiff",  "image/tiff",                   "image",    ("tif", "tiff")),
    (b"RIFF",                     "riff",  "application/octet-stream",     "media",    ("wav", "avi", "webp")),
    (b"\x1aE\xdf\xa3",           "matroska", "video/x-matroska",         "media",    ("mkv", "webm")),
    (b"OggS",                     "ogg",   "audio/ogg",                    "media",    ("ogg", "opus")),
    (b"ID3",                      "mp3",   "audio/mpeg",                   "media",    ("mp3",)),
    (b"fLaC",                     "flac",  "audio/flac",                   "media",    ("flac",)),
    (b"\x00\x00\x00",            "mp4",   "video/mp4",                    "media",    ("mp4", "m4a", "m4v", "mov")),
    (b"PK\x03\x04",              "zip",   "application/zip",              "archive",  ("zip", "docx", "xlsx", "pptx", "hwpx", "odt", "epub")),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "ole", "application/x-ole-storage", "document", ("doc", "xls", "ppt", "hwp")),
    (b"7z\xbc\xaf\x27\x1c",      "7z",    "application/x-7z-compressed",  "archive",  ("7z",)),
    (b"Rar!\x1a\x07",             "rar",   "application/vnd.rar",          "archive",  ("rar",)),
    (b"\x1f\x8b",                 "gzip",  "application/gzip",             "archive",  ("gz", "tgz")),
)

_OOXML_MARKERS: tuple[tuple[bytes, str, str, str], ...] = (
    (b"word/",        "docx", "application/vnd.openxmlformats-officedocument.wordprocessingml.document", "document"),
    (b"xl/",          "xlsx", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",       "document"),
    (b"ppt/",         "pptx", "application/vnd.openxmlformats-officedocument.presentationml.presentation", "document"),
    (b"version.xml",  "hwpx", "application/hwp+zip",                                                  "document"),
    (b"mimetypeapplication/epub", "epub", "application/epub+zip",                                      "document"),
)

_TEXT_LABELS: tuple[tuple[bytes, str, str, str, tuple[str, ...]], ...] = (
    (b"<!DOCTYPE html", "html", "text/html",  "text", ("html", "htm")),
    (b"<html",          "html", "text/html",  "text", ("html", "htm")),
    (b"<?xml",          "xml",  "text/xml",   "text", ("xml", "svg", "xhtml")),
    (b"{",              "json", "application/json", "text", ("json",)),
    (b"[",              "json", "application/json", "text", ("json",)),
)


def sniff_magic(path: Path, head: bytes | None = None) -> DetectionResult | None:
    """파일 앞부분 시그니처로 형식을 판별. 판별 불가면 None.

    ZIP 계열은 내부 디렉토리 문자열(word/, xl/, ppt/, version.xml)로
    OOXML·HWPX·EPUB 까지 구분한다.
    """
    if head is None:
        try:
            with path.open("rb") as fh:
                head = fh.read(4096)
        except OSError:
            return None
    if not head:
        return None

    # BOM / 텍스트 우선 판별
    stripped = head.lstrip(b"\xef\xbb\xbf \t\r\n")
    for token, label, mime, group, exts in _TEXT_LABELS:
        if stripped[:16].lower().startswith(token.lower()):
            return DetectionResult(label=label, description=mime, mime=mime,
                                   group=group, score=0.6, extensions=list(exts))

    for signature, label, mime, group, exts in _MAGIC_TABLE:
        if head.startswith(signature):
            if label == "zip":
                # ZIP 컨테이너 내부 구조로 세부 형식 판별 (전체 파일 스캔)
                try:
                    detail = head
                    if len(head) <= 4096:
                        with path.open("rb") as fh:
                            detail = fh.read(1 << 16)
                    low = detail.lower()
                    for marker, m_label, m_mime, m_group in _OOXML_MARKERS:
                        if marker in low.replace(b" ", b""):
                            return DetectionResult(label=m_label, description=m_mime,
                                                   mime=m_mime, group=m_group,
                                                   score=0.7, extensions=list(exts) + [m_label])
                except OSError:
                    pass
            return DetectionResult(label=label, description=mime, mime=mime,
                                   group=group, score=0.7, extensions=list(exts))

    # UTF-8 로 읽히면 텍스트로 본다
    try:
        head.decode("utf-8")
        if b"\x00" not in head:
            return DetectionResult(label="txt", description="text/plain", mime="text/plain",
                                   group="text", score=0.3, extensions=["txt", "csv", "md", "log"])
    except UnicodeDecodeError:
        pass
    return None

def detect_type(path: Path) -> DetectionResult:
    """Magika → 콘텐츠 시그니처 → mimetypes 순으로 형식 판별"""
    if HAS_MAGIKA:
        try:
            res = _MAGIKA.identify_path(path)
            out = res.output
            return DetectionResult(
                label=out.label,
                description=out.description,
                mime=out.mime_type,
                group=out.group,
                score=float(res.score),
                extensions=list(out.extensions or []),
            )
        except Exception as e:
            logging.warning(f"Magika 실패: {path}: {e}")

    # Fallback 1: 콘텐츠 시그니처 (확장자 무시)
    sniffed = sniff_magic(path)
    if sniffed is not None:
        return sniffed

    # Fallback 2: 확장자 기반 (표준 라이브러리)
    mime, _ = mimetypes.guess_type(str(path))
    ext = path.suffix.lower().lstrip(".")
    return DetectionResult(
        label=ext or "unknown",
        description=mime or "Unknown",
        mime=mime or "application/octet-stream",
        group="unknown",
        score=0.0,
        extensions=[ext] if ext else [],
    )


def check_extension_match(declared_ext: str, detected: DetectionResult) -> bool:
    """선언 확장자가 감지된 형식과 일치하는지"""
    declared = declared_ext.lower().lstrip(".")
    if not declared:
        return False
    detected_exts = [e.lower() for e in detected.extensions]
    if declared in detected_exts:
        return True
    # 흔한 동의어 처리
    aliases = {
        "jpg": "jpeg", "jpeg": "jpg",
        "tif": "tiff", "tiff": "tif",
        "htm": "html", "html": "htm",
        "yml": "yaml", "yaml": "yml",
        "mpeg": "mpg", "mpg": "mpeg",
    }
    if aliases.get(declared) in detected_exts:
        return True
    return declared == detected.label.lower()


# ─────────────────────────────────────────────────────────
# 형식별 무결성 검사기
# 반환: (file_status, content_status, errors, warnings, metadata)
# ─────────────────────────────────────────────────────────

CheckerResult = tuple[IntegrityStatus, IntegrityStatus, list[str], list[str], dict[str, Any]]


def check_pdf(path: Path) -> CheckerResult:
    """PDF 무결성: 헤더, %%EOF, 페이지 순회, 메타데이터"""
    errors: list[str] = []
    warnings: list[str] = []
    meta: dict[str, Any] = {}

    if not HAS_PYPDF:
        return (IntegrityStatus.INTACT, IntegrityStatus.UNCHECKED,
                errors, ["pypdf 미설치 — PDF 콘텐츠 검사 생략"], meta)

    # 1) %PDF- 헤더 확인
    try:
        with path.open("rb") as f:
            header = f.read(8)
        if not header.startswith(b"%PDF-"):
            errors.append("PDF 시그니처 없음 (%PDF- 헤더 누락)")
            return (IntegrityStatus.CORRUPTED, IntegrityStatus.CORRUPTED,
                    errors, warnings, meta)
        meta["pdf_version"] = header[5:8].decode("ascii", errors="replace").strip()
    except OSError as e:
        return (IntegrityStatus.UNREADABLE, IntegrityStatus.UNREADABLE,
                [f"파일 열기 실패: {e}"], warnings, meta)

    # 2) %%EOF 마커 확인 (잘림 탐지)
    try:
        size = path.stat().st_size
        with path.open("rb") as f:
            f.seek(max(0, size - 1024))
            tail = f.read()
        if b"%%EOF" not in tail:
            warnings.append("%%EOF 마커가 마지막 1KB에 없음 — 잘림 의심")
    except OSError as e:
        warnings.append(f"트레일러 확인 실패: {e}")

    # 3) 전체 파싱 및 페이지 순회
    content_status = IntegrityStatus.INTACT
    try:
        reader = PdfReader(str(path), strict=False)
        if reader.is_encrypted:
            meta["encrypted"] = True
            warnings.append("암호화된 PDF — 콘텐츠 검사 제한적")
            try:
                reader.decrypt("")  # 빈 암호로 시도
            except Exception:
                pass

        n_pages = len(reader.pages)
        meta["page_count"] = n_pages
        if n_pages == 0:
            errors.append("페이지 수가 0")
            content_status = IntegrityStatus.CORRUPTED

        bad_pages: list[int] = []
        for i, page in enumerate(reader.pages):
            try:
                _ = page.extract_text()
            except Exception as e:
                bad_pages.append(i + 1)
                if len(bad_pages) <= 3:
                    warnings.append(f"page {i+1} 추출 실패: {type(e).__name__}: {e}")
        if bad_pages:
            meta["unreadable_pages"] = bad_pages
            content_status = (IntegrityStatus.CORRUPTED
                              if len(bad_pages) == n_pages
                              else IntegrityStatus.SUSPICIOUS)

        if reader.metadata:
            md = reader.metadata
            meta["pdf_metadata"] = {
                "title": str(md.title) if md.title else None,
                "author": str(md.author) if md.author else None,
                "creator": str(md.creator) if md.creator else None,
                "producer": str(md.producer) if md.producer else None,
                "creation_date": str(md.creation_date) if md.creation_date else None,
            }
    except PdfReadError as e:
        return (IntegrityStatus.CORRUPTED, IntegrityStatus.CORRUPTED,
                [f"PDF 파싱 실패: {e}"], warnings, meta)
    except Exception as e:
        errors.append(f"예외 발생: {type(e).__name__}: {e}")
        content_status = IntegrityStatus.SUSPICIOUS

    return (IntegrityStatus.INTACT, content_status, errors, warnings, meta)


def check_image(path: Path) -> CheckerResult:
    """이미지: 헤더 검증 + 전체 디코딩으로 잘림 탐지"""
    errors: list[str] = []
    warnings: list[str] = []
    meta: dict[str, Any] = {}

    if not HAS_PIL:
        return (IntegrityStatus.INTACT, IntegrityStatus.UNCHECKED,
                errors, ["Pillow 미설치 — 이미지 검사 생략"], meta)

    # 1) 헤더 검증
    try:
        with Image.open(path) as img:
            img.verify()  # 헤더만 검증 (디코딩 X)
            meta["format"] = img.format
    except UnidentifiedImageError as e:
        return (IntegrityStatus.CORRUPTED, IntegrityStatus.CORRUPTED,
                [f"이미지 식별 불가: {e}"], warnings, meta)
    except Exception as e:
        return (IntegrityStatus.CORRUPTED, IntegrityStatus.CORRUPTED,
                [f"이미지 헤더 손상: {type(e).__name__}: {e}"], warnings, meta)

    # 2) 전체 디코딩 — 잘린 이미지 탐지 (verify()로 안 잡힘)
    content_status = IntegrityStatus.INTACT
    try:
        with Image.open(path) as img:
            img.load()
            meta["size"] = list(img.size)
            meta["mode"] = img.mode
            meta["format"] = img.format
            # EXIF
            try:
                if hasattr(img, "_getexif") and callable(img._getexif):
                    if img._getexif():
                        meta["has_exif"] = True
            except Exception:
                pass
    except OSError as e:
        msg = str(e).lower()
        if "truncated" in msg or "image file is truncated" in msg:
            errors.append(f"이미지 데이터 잘림: {e}")
        else:
            errors.append(f"디코딩 실패: {e}")
        content_status = IntegrityStatus.CORRUPTED
    except Exception as e:
        warnings.append(f"디코딩 경고: {type(e).__name__}: {e}")
        content_status = IntegrityStatus.SUSPICIOUS

    return (IntegrityStatus.INTACT, content_status, errors, warnings, meta)


def check_zip_like(path: Path) -> CheckerResult:
    """ZIP 컨테이너 (DOCX, XLSX, PPTX, HWPX, EPUB, ODT, ZIP, JAR 등)"""
    errors: list[str] = []
    warnings: list[str] = []
    meta: dict[str, Any] = {}

    try:
        with zipfile.ZipFile(path, "r") as zf:
            # CRC 검증 — 손상된 엔트리 이름 반환, 정상이면 None
            bad = zf.testzip()
            if bad:
                errors.append(f"CRC 손상 엔트리: {bad}")
                return (IntegrityStatus.CORRUPTED, IntegrityStatus.CORRUPTED,
                        errors, warnings, meta)

            names = zf.namelist()
            meta["entry_count"] = len(names)
            meta["compressed_size"] = sum(i.compress_size for i in zf.infolist())
            meta["uncompressed_size"] = sum(i.file_size for i in zf.infolist())

            content_status = IntegrityStatus.INTACT

            # 컨테이너 유형 식별
            if "[Content_Types].xml" in names:
                meta["container_type"] = "OOXML"  # docx/xlsx/pptx
                try:
                    ET.fromstring(zf.read("[Content_Types].xml"))
                except ET.ParseError as e:
                    errors.append(f"[Content_Types].xml 파싱 실패: {e}")
                    content_status = IntegrityStatus.CORRUPTED
            elif "mimetype" in names:
                # HWPX, EPUB, ODF 등
                try:
                    mt = zf.read("mimetype").decode("utf-8", errors="replace").strip()
                    meta["mimetype"] = mt
                    if "hwp" in mt.lower():
                        meta["container_type"] = "HWPX"
                    elif "epub" in mt.lower():
                        meta["container_type"] = "EPUB"
                    elif "opendocument" in mt.lower():
                        meta["container_type"] = "ODF"
                    else:
                        meta["container_type"] = "ZIP+mimetype"
                except Exception:
                    pass
            else:
                meta["container_type"] = "ZIP"

            # 모든 XML 파일 빠른 파싱 검증 (10MB 이하만)
            xml_errors: list[str] = []
            for name in names:
                if not name.endswith(".xml"):
                    continue
                info = zf.getinfo(name)
                if info.file_size > 10 * 1024 * 1024:
                    continue
                try:
                    ET.fromstring(zf.read(name))
                except ET.ParseError as e:
                    xml_errors.append(f"{name}: {e}")
                    if len(xml_errors) >= 5:
                        break
            if xml_errors:
                for ex in xml_errors:
                    warnings.append(f"XML 오류 — {ex}")
                if content_status == IntegrityStatus.INTACT:
                    content_status = IntegrityStatus.SUSPICIOUS

    except zipfile.BadZipFile as e:
        return (IntegrityStatus.CORRUPTED, IntegrityStatus.CORRUPTED,
                [f"ZIP 구조 손상: {e}"], warnings, meta)
    except Exception as e:
        return (IntegrityStatus.UNREADABLE, IntegrityStatus.UNREADABLE,
                [f"ZIP 검사 오류: {type(e).__name__}: {e}"], warnings, meta)

    return (IntegrityStatus.INTACT, content_status, errors, warnings, meta)


def check_hwp(path: Path) -> CheckerResult:
    """HWP (한글 바이너리 .hwp) — OLE 복합 문서"""
    errors: list[str] = []
    warnings: list[str] = []
    meta: dict[str, Any] = {}

    if not HAS_OLEFILE:
        return (IntegrityStatus.INTACT, IntegrityStatus.UNCHECKED,
                errors, ["olefile 미설치 — HWP 콘텐츠 검사 생략"], meta)

    try:
        if not olefile.isOleFile(str(path)):
            return (IntegrityStatus.CORRUPTED, IntegrityStatus.CORRUPTED,
                    ["OLE 구조 아님 — HWP 손상 또는 형식 위장"], warnings, meta)

        ole = olefile.OleFileIO(str(path))
        try:
            streams = ole.listdir()
            meta["stream_count"] = len(streams)
            flat_streams = ["/".join(s) for s in streams]

            # HWP 필수 스트림
            required = ["FileHeader", "DocInfo"]
            missing = [r for r in required
                       if not any(r in s for s in flat_streams)]
            if missing:
                return (IntegrityStatus.CORRUPTED, IntegrityStatus.CORRUPTED,
                        [f"HWP 필수 스트림 누락: {missing}"], warnings, meta)

            # FileHeader 시그니처 확인
            try:
                with ole.openstream("FileHeader") as fh:
                    header = fh.read(32)
                if header.startswith(b"HWP Document File"):
                    meta["hwp_signature"] = "HWP Document File"
                    return (IntegrityStatus.INTACT, IntegrityStatus.INTACT,
                            errors, warnings, meta)
                else:
                    warnings.append("FileHeader 시그니처 비표준 — HWP 호환 형식일 수 있음")
                    return (IntegrityStatus.INTACT, IntegrityStatus.SUSPICIOUS,
                            errors, warnings, meta)
            except Exception as e:
                warnings.append(f"FileHeader 읽기 오류: {e}")
                return (IntegrityStatus.INTACT, IntegrityStatus.SUSPICIOUS,
                        errors, warnings, meta)
        finally:
            ole.close()

    except Exception as e:
        return (IntegrityStatus.UNREADABLE, IntegrityStatus.UNREADABLE,
                [f"HWP 검사 오류: {type(e).__name__}: {e}"], warnings, meta)


def check_text(path: Path, detected_mime: str = "") -> CheckerResult:
    """텍스트 파일: 인코딩, NUL 바이트, BOM"""
    errors: list[str] = []
    warnings: list[str] = []
    meta: dict[str, Any] = {}

    sample_size = min(path.stat().st_size, 4 * 1024 * 1024)  # 최대 4MB
    try:
        with path.open("rb") as f:
            raw = f.read(sample_size)
    except OSError as e:
        return (IntegrityStatus.UNREADABLE, IntegrityStatus.UNREADABLE,
                [f"읽기 실패: {e}"], warnings, meta)

    # BOM 탐지
    if raw.startswith(b"\xef\xbb\xbf"):
        meta["bom"] = "UTF-8"
    elif raw.startswith(b"\xff\xfe"):
        meta["bom"] = "UTF-16-LE"
    elif raw.startswith(b"\xfe\xff"):
        meta["bom"] = "UTF-16-BE"

    # 인코딩 추정 (chardet)
    if HAS_CHARDET and raw:
        det = chardet.detect(raw)
        meta["detected_encoding"] = det.get("encoding")
        meta["encoding_confidence"] = round(det.get("confidence", 0.0), 3)

    # UTF-8 우선, 실패 시 추정 인코딩
    content_status = IntegrityStatus.INTACT
    try:
        raw.decode("utf-8")
        meta["encoding_used"] = "utf-8"
    except UnicodeDecodeError as e:
        fallback = meta.get("detected_encoding")
        if fallback:
            try:
                raw.decode(fallback)
                meta["encoding_used"] = fallback
                if fallback.lower() not in ("utf-8", "ascii"):
                    warnings.append(f"비 UTF-8 인코딩: {fallback}")
            except (UnicodeDecodeError, LookupError) as e2:
                errors.append(f"디코딩 실패 ({fallback}): {e2}")
                content_status = IntegrityStatus.CORRUPTED
        else:
            errors.append(f"UTF-8 디코딩 실패 + 인코딩 추정 불가: {e}")
            content_status = IntegrityStatus.CORRUPTED

    # NUL 바이트 과다 (텍스트 파일에 1% 이상이면 이상)
    null_count = raw.count(b"\x00")
    if null_count > max(10, len(raw) * 0.01):
        warnings.append(f"NUL 바이트 과다 ({null_count}개) — 이진 데이터 혼입 의심")
        if content_status == IntegrityStatus.INTACT:
            content_status = IntegrityStatus.SUSPICIOUS

    meta["sampled_bytes"] = len(raw)
    return (IntegrityStatus.INTACT, content_status, errors, warnings, meta)


def check_media(path: Path) -> CheckerResult:
    """오디오/비디오: ffprobe로 스트림·재생시간 검증"""
    import shutil
    import subprocess

    errors: list[str] = []
    warnings: list[str] = []
    meta: dict[str, Any] = {}

    if not shutil.which("ffprobe"):
        return (IntegrityStatus.INTACT, IntegrityStatus.UNCHECKED,
                errors, ["ffprobe(ffmpeg) 미설치 — 미디어 검사 생략"], meta)

    try:
        proc = subprocess.run(
            ["ffprobe", "-v", "error", "-print_format", "json",
             "-show_format", "-show_streams", str(path)],
            capture_output=True, text=True, timeout=60,
        )
        if proc.returncode != 0:
            return (IntegrityStatus.CORRUPTED, IntegrityStatus.CORRUPTED,
                    [f"ffprobe 오류: {proc.stderr.strip()[:300]}"],
                    warnings, meta)

        data = json.loads(proc.stdout)
        fmt = data.get("format", {})
        streams = data.get("streams", [])

        meta["format_name"] = fmt.get("format_name")
        meta["duration_sec"] = (float(fmt["duration"])
                                if fmt.get("duration") else None)
        meta["bit_rate"] = (int(fmt["bit_rate"])
                            if fmt.get("bit_rate") else None)
        meta["stream_count"] = len(streams)
        meta["streams"] = [
            {"type": s.get("codec_type"),
             "codec": s.get("codec_name"),
             "duration": s.get("duration")}
            for s in streams
        ]

        if not streams:
            return (IntegrityStatus.INTACT, IntegrityStatus.SUSPICIOUS,
                    errors, ["스트림 없음"], meta)
        if meta["duration_sec"] is None or meta["duration_sec"] <= 0:
            return (IntegrityStatus.INTACT, IntegrityStatus.SUSPICIOUS,
                    errors, ["재생 시간 0 또는 측정 불가"], meta)

    except subprocess.TimeoutExpired:
        return (IntegrityStatus.INTACT, IntegrityStatus.SUSPICIOUS,
                ["ffprobe 타임아웃 (60초)"], warnings, meta)
    except Exception as e:
        return (IntegrityStatus.INTACT, IntegrityStatus.UNCHECKED,
                [f"ffprobe 실행 실패: {e}"], warnings, meta)

    return (IntegrityStatus.INTACT, IntegrityStatus.INTACT,
            errors, warnings, meta)


def check_generic(path: Path) -> CheckerResult:
    """검사기 없는 형식 — 읽기 가능 여부만"""
    try:
        with path.open("rb") as f:
            f.read(4096)
        return (IntegrityStatus.INTACT, IntegrityStatus.UNCHECKED, [], [], {})
    except OSError as e:
        return (IntegrityStatus.UNREADABLE, IntegrityStatus.UNREADABLE,
                [f"읽기 실패: {e}"], [], {})


# ─────────────────────────────────────────────────────────
# 디스패처 — Magika 결과를 적절한 검사기로 라우팅
# ─────────────────────────────────────────────────────────

ZIP_BASED = {
    "docx", "xlsx", "pptx", "zip", "jar", "epub", "odt", "ods", "odp",
    "hwpx", "apk", "ipa", "war",
}
MEDIA = {
    "mp3", "mp4", "wav", "flac", "ogg", "m4a", "avi", "mkv", "mov",
    "webm", "wma", "aac", "opus", "3gp", "m4v",
}
IMAGE = {
    "jpeg", "jpg", "png", "gif", "bmp", "tiff", "tif", "webp",
    "ico", "psd", "heic", "heif",
}


def select_checker(detected: DetectionResult) -> Callable[[Path], CheckerResult]:
    label = detected.label.lower()
    group = (detected.group or "").lower()
    mime = detected.mime.lower()

    if label == "pdf" or "pdf" in mime:
        return check_pdf
    if label in IMAGE or group == "image":
        return check_image
    if label == "hwp":
        return check_hwp
    if label in ZIP_BASED or "zip" in label or "officedocument" in mime:
        return check_zip_like
    if label in MEDIA or group in ("audio", "video"):
        return check_media
    if group in ("text", "code") or mime.startswith("text/"):
        return lambda p: check_text(p, mime)

    return check_generic


# ─────────────────────────────────────────────────────────
# 메인 검사 함수
# ─────────────────────────────────────────────────────────

def check_file(path: Path, compute_sha: bool = True) -> FileReport:
    path = path.resolve()
    declared_ext = path.suffix.lower().lstrip(".")
    size = path.stat().st_size if path.exists() else 0

    report = FileReport(
        path=str(path),
        filename=path.name,
        size_bytes=size,
        declared_extension=declared_ext,
        detected_label="",
        detected_description="",
        detected_mime="",
        detection_score=0.0,
        detection_group="",
        extension_match=False,
        file_status=IntegrityStatus.INTACT,
        content_status=IntegrityStatus.UNCHECKED,
    )

    if not path.exists():
        report.file_status = IntegrityStatus.UNREADABLE
        report.content_status = IntegrityStatus.UNREADABLE
        report.errors.append("파일 없음")
        return report

    if size == 0:
        report.file_status = IntegrityStatus.EMPTY
        report.content_status = IntegrityStatus.EMPTY
        report.errors.append("0바이트 파일")
        return report

    # 1) 유형 분류
    try:
        det = detect_type(path)
        report.detected_label = det.label
        report.detected_description = det.description
        report.detected_mime = det.mime
        report.detection_group = det.group
        report.detection_score = det.score
        report.extension_match = check_extension_match(declared_ext, det)
        if not report.extension_match and declared_ext:
            report.warnings.append(
                f"확장자 불일치: 선언 '.{declared_ext}' vs 감지 '{det.label}' "
                f"(권장 확장자: {det.extensions or 'N/A'})"
            )
    except Exception as e:
        report.errors.append(f"유형 감지 실패: {e}")
        det = DetectionResult("unknown", "Unknown",
                              "application/octet-stream", "unknown", 0.0, [])

    # 2) 해시
    if compute_sha:
        try:
            report.md5, report.sha256 = compute_hashes(path)
        except OSError as e:
            report.file_status = IntegrityStatus.UNREADABLE
            report.errors.append(f"해시 계산 실패: {e}")
            return report

    # 3) 형식별 무결성 검사
    checker = select_checker(det)
    try:
        fs, cs, errs, warns, meta = checker(path)
        report.file_status = fs
        report.content_status = cs
        report.errors.extend(errs)
        report.warnings.extend(warns)
        report.metadata.update(meta)
    except Exception as e:
        report.file_status = IntegrityStatus.SUSPICIOUS
        report.content_status = IntegrityStatus.SUSPICIOUS
        report.errors.append(f"검사기 예외: {type(e).__name__}: {e}")

    # 확장자 불일치는 SUSPICIOUS로 상승
    if (not report.extension_match and declared_ext
            and report.file_status == IntegrityStatus.INTACT):
        report.file_status = IntegrityStatus.SUSPICIOUS

    return report


# ─────────────────────────────────────────────────────────
# 일괄 처리 및 리포트
# ─────────────────────────────────────────────────────────

def iter_files(root: Path, recursive: bool = False) -> list[Path]:
    if root.is_file():
        return [root]
    if not root.is_dir():
        return []
    if recursive:
        return sorted(p for p in root.rglob("*") if p.is_file())
    return sorted(p for p in root.iterdir() if p.is_file())


def summarize(reports: list[FileReport]) -> dict:
    by_status: dict[str, int] = {}
    by_type: dict[str, int] = {}
    for r in reports:
        by_status[r.overall_status] = by_status.get(r.overall_status, 0) + 1
        t = r.detected_label or "unknown"
        by_type[t] = by_type.get(t, 0) + 1
    return {
        "total_files": len(reports),
        "total_bytes": sum(r.size_bytes for r in reports),
        "by_status": by_status,
        "by_detected_type": dict(sorted(by_type.items(),
                                        key=lambda x: -x[1])),
    }


def write_json(reports: list[FileReport], out: Path) -> None:
    data = {
        "generated_at": datetime.now().isoformat(),
        "tool": "Archive Integrity Checker",
        "magika_available": HAS_MAGIKA,
        "summary": summarize(reports),
        "files": [r.to_dict() for r in reports],
    }
    out.write_text(json.dumps(data, ensure_ascii=False, indent=2),
                   encoding="utf-8")


def write_csv(reports: list[FileReport], out: Path) -> None:
    cols = ["path", "filename", "size_bytes",
            "declared_extension", "detected_label", "detected_mime",
            "detection_score", "extension_match",
            "file_status", "content_status", "overall_status",
            "md5", "sha256", "errors", "warnings", "checked_at"]
    # utf-8-sig: Excel 한글 깨짐 방지
    with out.open("w", encoding="utf-8-sig", newline="") as f:
        w = csv.writer(f)
        w.writerow(cols)
        for r in reports:
            d = r.to_dict()
            row = []
            for c in cols:
                if c in ("errors", "warnings"):
                    row.append(" | ".join(d.get(c, [])))
                else:
                    row.append(d.get(c, ""))
            w.writerow(row)


def print_summary(reports: list[FileReport]) -> None:
    s = summarize(reports)
    print(f"\n{'='*64}")
    print(f"  검사 완료: 총 {s['total_files']}개 파일, "
          f"{s['total_bytes']:,} 바이트")
    print(f"{'='*64}")
    print("\n[상태별 분포]")
    marks = {"intact": "✅", "corrupted": "❌", "suspicious": "⚠️ ",
             "unreadable": "🚫", "empty": "⭕", "unchecked": "❔"}
    for status, n in sorted(s["by_status"].items(), key=lambda x: -x[1]):
        print(f"  {marks.get(status, '•')} {status:12s} {n:6d}개")

    print("\n[감지 유형 상위 10]")
    for t, n in list(s["by_detected_type"].items())[:10]:
        print(f"  {t:24s} {n:6d}개")

    problem = [r for r in reports
               if r.overall_status not in ("intact", "unchecked")]
    if problem:
        print(f"\n[문제 파일 {len(problem)}개 — 상위 20]")
        for r in problem[:20]:
            print(f"  [{r.overall_status:10s}] {r.filename}")
            for e in r.errors[:2]:
                print(f"      ✗ {e}")
            for w in r.warnings[:1]:
                print(f"      ! {w}")


def main() -> int:
    p = argparse.ArgumentParser(
        description="기록물 무결성 검사 도구 (Magika 기반)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    p.add_argument("path", help="검사할 파일 또는 디렉토리")
    p.add_argument("-r", "--recursive", action="store_true",
                   help="디렉토리 재귀 검사")
    p.add_argument("--json", type=Path, metavar="FILE",
                   help="JSON 리포트 출력 경로")
    p.add_argument("--csv", type=Path, metavar="FILE",
                   help="CSV 리포트 출력 경로 (Excel 호환)")
    p.add_argument("--no-hash", action="store_true",
                   help="해시 계산 생략 (속도 향상)")
    p.add_argument("-q", "--quiet", action="store_true",
                   help="진행 표시 생략")
    args = p.parse_args()

    if not HAS_MAGIKA:
        print("⚠️  Magika 미설치 — `pip install magika` 강력 권장",
              file=sys.stderr)
        print("    (현재는 mimetypes fallback으로 동작)\n", file=sys.stderr)

    root = Path(args.path)
    files = iter_files(root, args.recursive)
    if not files:
        print(f"검사할 파일 없음: {root}", file=sys.stderr)
        return 1

    print(f"검사 시작: {len(files)}개 파일\n")
    reports: list[FileReport] = []
    for i, f in enumerate(files, 1):
        if not args.quiet:
            print(f"  [{i:4d}/{len(files)}] {f.name[:60]:60s}",
                  end="", flush=True)
        try:
            r = check_file(f, compute_sha=not args.no_hash)
            reports.append(r)
            if not args.quiet:
                mark = {"intact": "✅", "corrupted": "❌",
                        "suspicious": "⚠️ ", "unreadable": "🚫",
                        "empty": "⭕", "unchecked": "❔"
                        }.get(r.overall_status, "•")
                print(f" {mark} {r.overall_status}")
        except Exception as e:
            if not args.quiet:
                print(f" 💥 검사 실패: {e}")

    print_summary(reports)

    if args.json:
        write_json(reports, args.json)
        print(f"\n📄 JSON: {args.json}")
    if args.csv:
        write_csv(reports, args.csv)
        print(f"📄 CSV:  {args.csv}")

    # 손상/읽기불가 있으면 종료코드 1
    has_problem = any(r.overall_status in ("corrupted", "unreadable")
                      for r in reports)
    return 1 if has_problem else 0


if __name__ == "__main__":
    sys.exit(main())
