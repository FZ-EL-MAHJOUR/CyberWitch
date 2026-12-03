"""Build CyberWitch visual assets from the official design document (Hackathon.pdf).

Every illustration used by the application comes from the hackathon design
document: the app icon (page 1), the dashboard background (page 2) and the
per-feature artwork of the mock-up board (page 5). This script extracts those
images and crops / resizes them into ready-to-use assets, so the result is
reproducible:

    python tools/build_assets.py

Requires: pymupdf, pillow (development only, not needed to run the app).
"""
from __future__ import annotations

import io
from pathlib import Path

import pymupdf
from PIL import Image, ImageDraw, ImageFilter

ROOT = Path(__file__).resolve().parents[1]
PDF = ROOT / "Hackathon.pdf"
IMG = ROOT / "cyberwitch" / "assets" / "images"
EXT_ICONS = ROOT / "extension" / "icons"
EXT_IMG = ROOT / "extension" / "images"


def extract_pdf_images() -> dict[int, Image.Image]:
    doc = pymupdf.open(PDF)
    pages: dict[int, Image.Image] = {}
    for page_index in range(len(doc)):
        for img in doc[page_index].get_images(full=True):
            data = doc.extract_image(img[0])["image"]
            pages[page_index + 1] = Image.open(io.BytesIO(data)).convert("RGB")
    return pages


def fade_left(img: Image.Image, fade_ratio: float = 0.45, fade_bottom: float = 0.0,
              fade_top: float = 0.0) -> Image.Image:
    """Return RGBA image whose left edge (and optionally top/bottom) fades to transparent."""
    img = img.convert("RGBA")
    w, h = img.size
    mask = Image.new("L", (w, h), 255)
    px = mask.load()
    fw = max(1, int(w * fade_ratio))
    fb = int(h * fade_bottom)
    ft = int(h * fade_top)
    for x in range(w):
        ax = 1.0 if x >= fw else (x / fw) ** 1.6
        for y in range(h):
            ay = 1.0
            if fb and y > h - fb:
                ay = min(ay, ((h - y) / fb) ** 1.4)
            if ft and y < ft:
                ay = min(ay, (y / ft) ** 1.4)
            px[x, y] = int(255 * ax * ay)
    img.putalpha(mask)
    return img


def upscale(img: Image.Image, factor: float) -> Image.Image:
    w, h = img.size
    big = img.resize((int(w * factor), int(h * factor)), Image.LANCZOS)
    # light unsharp mask keeps the upscaled art crisp
    return big.filter(ImageFilter.UnsharpMask(radius=1.4, percent=60, threshold=2))


def round_mask(size: int) -> Image.Image:
    m = Image.new("L", (size * 4, size * 4), 0)
    ImageDraw.Draw(m).ellipse((0, 0, size * 4 - 1, size * 4 - 1), fill=255)
    return m.resize((size, size), Image.LANCZOS)


def make_pumpkin(src: Image.Image) -> Image.Image:
    """Pumpkin cut from the app icon, used for the tray icon & notifications."""
    crop = src.crop((92, 632, 362, 902)).convert("RGBA")
    size = crop.size[0]
    crop.putalpha(round_mask(size))
    return crop


def main() -> None:
    IMG.mkdir(parents=True, exist_ok=True)
    EXT_ICONS.mkdir(parents=True, exist_ok=True)
    EXT_IMG.mkdir(parents=True, exist_ok=True)

    pages = extract_pdf_images()
    icon, background, board = pages[1], pages[2], pages[5]

    # --- App identity -------------------------------------------------------
    icon.resize((512, 512), Image.LANCZOS).save(IMG / "app_icon.png", optimize=True)
    icon.save(IMG / "app_icon.ico",
              sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)])
    banner = icon.crop((118, 868, 1238, 1200))
    banner.save(IMG / "logo_banner.png", optimize=True)
    portrait = icon.crop((300, 300, 820, 820)).convert("RGBA")
    portrait = portrait.resize((256, 256), Image.LANCZOS)
    portrait.putalpha(round_mask(256))
    portrait.save(IMG / "witch_avatar.png", optimize=True)
    icon.crop((0, 0, 1254, 860)).save(IMG / "witch_splash.jpg", quality=92)

    pumpkin = make_pumpkin(icon)
    pumpkin.save(IMG / "pumpkin.png", optimize=True)
    for s in (16, 32, 48, 128):
        pumpkin.resize((s, s), Image.LANCZOS).save(EXT_ICONS / f"icon{s}.png")
    pumpkin.save(IMG / "pumpkin.ico", sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64)])

    # --- Backgrounds --------------------------------------------------------
    background.save(IMG / "dashboard_bg.jpg", quality=92)
    background.save(EXT_IMG / "warning_bg.jpg", quality=85)
    cemetery = background.crop((640, 420, 1388, 781))
    fade_left(upscale(cemetery, 1.0), 0.55, fade_top=0.25).save(IMG / "hero_notifications.png")
    castle = background.crop((520, 0, 1100, 470))
    fade_left(castle, 0.5, fade_bottom=0.3).save(IMG / "hero_settings.png")

    # --- Feature artwork from the mock-up board (page 5) -------------------
    heroes = {
        "hero_website": (930, 88, 1178, 405),
        "hero_files": (2, 468, 232, 666),
        "hero_phishing": (470, 462, 738, 666),
        "hero_malware": (928, 466, 1182, 666),
        "hero_leaks": (2, 728, 302, 921),
    }
    for name, box in heroes.items():
        art = board.crop(box)
        art = upscale(art, 1.35)
        fade_left(art, 0.42, fade_bottom=0.18, fade_top=0.08).save(IMG / f"{name}.png")

    board.crop((928, 88, 1178, 405)).save(EXT_IMG / "haunted_site.jpg", quality=90)
    board.crop((2, 2, 456, 406)).save(IMG / "witch_tile.jpg", quality=92)

    print("Assets written to", IMG)


if __name__ == "__main__":
    main()
