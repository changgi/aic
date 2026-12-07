#!/usr/bin/env python3
"""make_brand_assets.py — 파비콘·공유 카드(OG) 생성 (aic)
    python3 scripts/make_brand_assets.py
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "docs"

BG = (12, 16, 20)
ACCENT = (53, 211, 180)
INK = (232, 238, 244)
DIM = (169, 184, 198)

FAVICON = """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" role="img" aria-label="aic">
  <rect width="64" height="64" rx="14" fill="#0c1014"/>
  <path d="M18 14h16l12 12v24a4 4 0 0 1-4 4H18a4 4 0 0 1-4-4V18a4 4 0 0 1 4-4z"
        fill="none" stroke="#35d3b4" stroke-width="3"/>
  <path d="M34 14v12h12" fill="none" stroke="#35d3b4" stroke-width="3"/>
  <path d="M23 38h10M23 46h18" stroke="#35d3b4" stroke-width="3" stroke-linecap="round"/>
  <circle cx="44" cy="44" r="6" fill="#0c1014" stroke="#f2726f" stroke-width="3"/>
</svg>
"""


def make_og() -> None:
    try:
        from PIL import Image, ImageDraw, ImageFont
    except Exception:  # noqa: BLE001
        print("Pillow 없음 — og.png 생략")
        return

    W, H = 1200, 630
    img = Image.new("RGB", (W, H), BG)
    d = ImageDraw.Draw(img)
    for y in range(H):
        t = y / H
        d.line([(0, y), (W, y)], fill=(int(12 + 14 * t), int(16 + 16 * t), int(20 + 18 * t)))

    # 검사 격자
    for x in range(0, W, 40):
        d.line([(x, 0), (x, H)], fill=(16, 22, 27))
    for y in range(0, H, 40):
        d.line([(0, y), (W, y)], fill=(16, 22, 27))

    def font(size: int, bold: bool = False):
        name = "NotoSansKR-700.ttf" if bold else "NotoSansKR-400.ttf"
        for c in (ROOT.parent.parent / ".fonts" / name, Path.home() / ".fonts" / name,
                  "/usr/share/fonts/opentype/noto/NotoSansCJK-Bold.ttc" if bold else
                  "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc"):
            if Path(c).exists():
                try:
                    return ImageFont.truetype(str(c), size)
                except OSError:
                    continue
        return ImageFont.load_default()

    d.rounded_rectangle([80, 96, 168, 184], radius=18, outline=ACCENT, width=4)
    d.text((124, 140), "aic", font=font(40, True), fill=INK, anchor="mm")
    d.text((80, 222), "기록물 무결성 검사기", font=font(58, True), fill=INK)
    d.text((80, 312), "깨진 기록물을, 결재 전에 잡아냅니다", font=font(32), fill=DIM)
    d.line([(80, 382), (420, 382)], fill=ACCENT, width=6)
    d.text((80, 414), "형식 분류 · 확장자 위장 · 심층 손상 · 베이스라인 변조 추적",
           font=font(25), fill=DIM)
    d.text((80, 560), "aic.archives.ai.kr · GitHub changgi", font=font(24), fill=DIM)

    OUT.mkdir(parents=True, exist_ok=True)
    img.save(OUT / "og.png", optimize=True)
    print(f"og.png 생성: {OUT / 'og.png'} ({W}×{H})")


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "favicon.svg").write_text(FAVICON, encoding="utf-8")
    print(f"favicon.svg 생성: {OUT / 'favicon.svg'}")
    make_og()
    return 0


if __name__ == "__main__":
    sys.exit(main())
