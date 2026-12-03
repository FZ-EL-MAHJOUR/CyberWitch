"""Build the optimised images of the website (docs/assets/img) from the app assets and screenshots.

    python tools/render_pages.py docs/screenshots/en en
    python tools/render_pages.py docs/screenshots/fr fr
    python tools/build_site_images.py

Requires Pillow (requirements-dev.txt).
"""
from __future__ import annotations

from pathlib import Path

from PIL import Image

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "cyberwitch" / "assets" / "images"
SHOTS = ROOT / "docs" / "screenshots"
OUT = ROOT / "docs" / "assets" / "img"

FEATURES = ("hero_website", "hero_files", "hero_phishing", "hero_malware", "hero_leaks",
            "hero_notifications", "hero_settings")
SCREENS = ("00_dashboard", "website_result", "phishing_result", "files_result",
           "06_notifications", "onboarding")


def save(img: Image.Image, name: str, width: int | None = None, quality: int = 82) -> None:
    if width and img.width > width:
        img = img.resize((width, round(img.height * width / img.width)), Image.LANCZOS)
    img.save(OUT / f"{name}.webp", quality=quality, method=6)


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    save(Image.open(SRC / "dashboard_bg.jpg").convert("RGB"), "hero_bg", 1800, 78)
    save(Image.open(SRC / "logo_banner.png").convert("RGBA"), "logo_banner", 560)
    save(Image.open(SRC / "witch_tile.jpg").convert("RGB"), "witch", 700)
    save(Image.open(SRC / "app_icon.png").convert("RGBA"), "app_icon", 256)
    save(Image.open(SRC / "pumpkin.png").convert("RGBA"), "pumpkin", 160)
    for name in FEATURES:
        save(Image.open(SRC / f"{name}.png").convert("RGBA"), name.replace("hero_", "feat_"), 520)
    for lang in ("en", "fr"):
        for name in SCREENS:
            save(Image.open(SHOTS / lang / f"{name}.png").convert("RGB"),
                 f"shot_{lang}_{name}", 1440, 84)
        # alert pop-up: keep the transparent rounded corners
        save(Image.open(SHOTS / lang / "toast.png").convert("RGBA"), f"shot_{lang}_toast", None, 88)

    icon = Image.open(SRC / "pumpkin.png").convert("RGBA")
    icon.resize((32, 32), Image.LANCZOS).save(OUT / "favicon-32.png")
    icon.resize((180, 180), Image.LANCZOS).save(OUT / "apple-touch-icon.png")

    # 1200x630 preview shown when the link is shared (WhatsApp, Discord, LinkedIn...)
    bg = Image.open(SRC / "dashboard_bg.jpg").convert("RGB").resize((1200, 675), Image.LANCZOS)
    bg = bg.crop((0, 22, 1200, 652))
    logo = Image.open(SRC / "logo_banner.png").convert("RGBA")
    logo = logo.resize((700, round(logo.height * 700 / logo.width)), Image.LANCZOS)
    bg.paste(logo, (250, 630 - logo.height - 40), logo)
    bg.save(OUT / "social.jpg", quality=85)

    total = sum(p.stat().st_size for p in OUT.iterdir())
    print(f"{len(list(OUT.iterdir()))} files, {total / 1e6:.1f} MB in {OUT}")


if __name__ == "__main__":
    main()
