"""Render some text inputs as terminal screenshots, so the screenshot input type has more than one sample.

Run from the project folder (needs Pillow, which Task 1 already installs):

    python tests/eval_set/make_screenshots.py

The PNGs are committed, so this only needs to run again if SCREENSHOTS changes. Light and dark themes
are both used because Task 1's OCR inverts dark images (docs/task1-brief.md, rule 6).
"""

from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

INPUTS = Path(__file__).resolve().parent / "inputs"

# source text file -> (screenshot file, theme)
SCREENSHOTS = {
    "e10_pip_audit_requests.txt": ("e31_pip_audit_requests_light.png", "light"),
    "e15_pip_audit_combo.txt": ("e32_pip_audit_combo_dark.png", "dark"),
    "e01_log4shell.log": ("e33_log4shell_light.png", "light"),
}

THEMES = {"light": ("#ffffff", "#1e1e1e"), "dark": ("#1e1e1e", "#d4d4d4")}

# Common monospace fonts on macOS, Windows and Linux; Pillow's built-in font is the last resort.
FONT_CANDIDATES = [
    "/System/Library/Fonts/Menlo.ttc",
    "C:/Windows/Fonts/consola.ttf",
    "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
]
FONT_SIZE = 22
PADDING = 24


def load_font() -> ImageFont.FreeTypeFont:
    for path in FONT_CANDIDATES:
        if Path(path).exists():
            return ImageFont.truetype(path, FONT_SIZE)
    return ImageFont.load_default(size=FONT_SIZE)


def render(text: str, theme: str) -> Image.Image:
    background, foreground = THEMES[theme]
    font = load_font()
    lines = text.expandtabs(4).rstrip("\n").splitlines() or [""]
    line_height = int(FONT_SIZE * 1.5)
    width = max(int(font.getlength(line)) for line in lines) + 2 * PADDING
    height = line_height * len(lines) + 2 * PADDING
    image = Image.new("RGB", (width, height), background)
    draw = ImageDraw.Draw(image)
    for row, line in enumerate(lines):
        draw.text((PADDING, PADDING + row * line_height), line, font=font, fill=foreground)
    return image


def main() -> None:
    for source, (target, theme) in SCREENSHOTS.items():
        text = (INPUTS / source).read_text(encoding="utf-8")
        render(text, theme).save(INPUTS / target)
        print(f"{target}: {theme} screenshot of {source}")


if __name__ == "__main__":
    main()
