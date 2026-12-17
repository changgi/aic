#!/usr/bin/env python3
"""make_sample_archive.py — 시연·테스트용 표본 기록물 폴더 생성기
=====================================================================
실제 기록관에서 마주치는 상태를 12개 파일로 재현한다.

    python scripts/make_sample_archive.py out/sample-archive

생성물
------
    ok.pdf            정상 PDF (xref 정확)
    ok.png            정상 PNG
    ok.jpg            정상 JPEG
    ok.hwpx           정상 HWPX (ZIP 컨테이너 + version.xml)
    ok.docx           정상 DOCX (OOXML)
    ok.txt            정상 텍스트 (UTF-8)
    fake.pdf          확장자 위장 — 실제는 PNG
    broken.pdf        잘린 PDF (%%EOF 소실)
    zero.pdf          0바이트 파일
    noheader.pdf      %PDF 헤더 소실
    broken.zip        중앙 디렉토리 손상 ZIP
    noise.bin         식별 불가 바이너리

외부 패키지는 Pillow 만 선택적으로 사용한다(없으면 PNG를 직접 만든다).
"""

from __future__ import annotations

import struct
import sys
import zipfile
import zlib
from pathlib import Path


# ── 최소 유효 PDF (xref 오프셋을 실제 바이트 위치로 계산) ──────────────
def _valid_pdf() -> bytes:
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Contents 4 0 R >>",
        b"<< /Length 44 >>\nstream\nBT /F1 12 Tf 20 100 Td (Archive Integrity) Tj ET\nendstream",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    ]
    out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets = []
    for i, body in enumerate(objects, start=1):
        offsets.append(len(out))
        out += f"{i} 0 obj\n".encode() + body + b"\nendobj\n"
    xref_at = len(out)
    out += f"xref\n0 {len(objects) + 1}\n".encode()
    out += b"0000000000 65535 f \n"
    for off in offsets:
        out += f"{off:010d} 00000 n \n".encode()
    out += (
        f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref_at}\n%%EOF\n"
    ).encode()
    return bytes(out)


# ── PNG (Pillow 있으면 Pillow, 없으면 zlib로 직접) ────────────────────
def _png(width: int = 48, height: int = 48) -> bytes:
    try:
        import io

        from PIL import Image

        buf = io.BytesIO()
        Image.new("RGB", (width, height), (28, 84, 140)).save(buf, "PNG")
        return buf.getvalue()
    except Exception:
        pass

    raw = b"".join(b"\x00" + bytes([30, 90, 150]) * width for _ in range(height))

    def chunk(tag: bytes, data: bytes) -> bytes:
        return (
            struct.pack(">I", len(data))
            + tag
            + data
            + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)
        )

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", ihdr)
        + chunk(b"IDAT", zlib.compress(raw, 9))
        + chunk(b"IEND", b"")
    )


def _jpeg() -> bytes:
    try:
        import io

        from PIL import Image

        buf = io.BytesIO()
        Image.new("RGB", (48, 48), (140, 90, 30)).save(buf, "JPEG")
        return buf.getvalue()
    except Exception:
        # 1x1 회색 JPEG (표준 최소본)
        return bytes.fromhex(
            "ffd8ffe000104a46494600010100000100010000ffdb004300080606070605080707"  # nextsast:ignore ULTRA-PII-KR-001 — 1x1 회색 JPEG 샘플 바이트(개인정보 아님)
            "07090909080a0c140d0c0b0b0c1912130f141d1a1f1e1d1a1c1c20242e2720222c23"  # nextsast:ignore ULTRA-PII-KR-001 — 1x1 회색 JPEG 샘플 바이트(개인정보 아님)
            "1c1c2837292c30313434341f27393d38323c2e333432ffc0000b080001000101011100"  # nextsast:ignore ULTRA-PII-KR-001 — 1x1 회색 JPEG 샘플 바이트(개인정보 아님)
            "ffc4001f0000010501010101010100000000000000000102030405060708090a0bffc4"  # nextsast:ignore ULTRA-PII-KR-001 — 1x1 회색 JPEG 샘플 바이트(개인정보 아님)
            "001f0100030101010101010101010000000000000102030405060708090a0bffda000c"  # nextsast:ignore ULTRA-PII-KR-001 — 1x1 회색 JPEG 샘플 바이트(개인정보 아님)
            "03010002110311003f00f7fa28a2803fffd9"  # nextsast:ignore ULTRA-PII-KR-001 — 1x1 회색 JPEG 샘플 바이트(개인정보 아님)
        )


def _hwpx() -> bytes:
    import io

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr(
            "version.xml",
            '<?xml version="1.0" encoding="UTF-8"?><HWPML Version="1.4"/>',
        )
        z.writestr("Contents/content.hpf", "<package/>")
        z.writestr("Contents/section0.xml", "<section/>")
        z.writestr("META-INF/manifest.xml", "<manifest/>")
    return buf.getvalue()


def _docx() -> bytes:
    import io

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>')
        z.writestr(
            "word/document.xml",
            '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
            "<w:body/></w:document>",
        )
        z.writestr(
            "docProps/core.xml",
            '<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties"/>',
        )
    return buf.getvalue()


def build(target: Path) -> list[tuple[str, str]]:
    """표본 폴더를 만들고 (파일명, 의도한 상태) 목록을 돌려준다."""
    target.mkdir(parents=True, exist_ok=True)
    pdf = _valid_pdf()
    png = _png()

    files: dict[str, bytes] = {
        "ok.pdf": pdf,
        "ok.png": png,
        "ok.jpg": _jpeg(),
        "ok.hwpx": _hwpx(),
        "ok.docx": _docx(),
        "ok.txt": "국가기록원 기록물 무결성 검사 표본 문서입니다.\n".encode("utf-8"),
        "fake.pdf": png,                       # 확장자 위장
        "broken.pdf": pdf[: len(pdf) - 40],     # 잘림 (%%EOF 소실)
        "zero.pdf": b"",
        "noheader.pdf": pdf[9:],                # 헤더 소실
        "broken.zip": b"PK\x03\x04" + b"\x00" * 64,
        "noise.bin": bytes(range(256)) * 2,
    }
    intent = {
        "ok.pdf": "intact", "ok.png": "intact", "ok.jpg": "intact",
        "ok.hwpx": "intact", "ok.docx": "intact", "ok.txt": "intact",
        "fake.pdf": "suspicious", "broken.pdf": "corrupted",
        "zero.pdf": "corrupted", "noheader.pdf": "corrupted",
        "broken.zip": "corrupted", "noise.bin": "unknown",
    }
    for name, data in files.items():
        (target / name).write_bytes(data)
    return [(name, intent[name]) for name in files]


def main(argv: list[str]) -> int:
    out = Path(argv[1]) if len(argv) > 1 else Path("sample-archive")
    rows = build(out)
    print(f"표본 기록물 {len(rows)}건 생성: {out}")
    for name, expected in rows:
        print(f"  - {name:<14} (기대: {expected})")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
