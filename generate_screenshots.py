"""
Renders the README capture (assets/scorecard.png) from a live AEGIS run.
Requires Pillow. Author: Mr. Girish Ramesh Kukreja | Cybersecurity Researcher
"""

import re
import subprocess

from PIL import Image, ImageDraw, ImageFont

REG = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf"
BOLD = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf"


def capture(command, start_marker, title, out_path, width=760, font_size=13, line_height=18):
    raw = subprocess.check_output(["./aegis.py"] + command, text=True)
    lines = [l.rstrip() for l in re.sub(r"\033\[[0-9;]*m", "", raw).splitlines()]
    start = next(i for i, l in enumerate(lines) if start_marker in l)
    block = lines[start - 1:]

    font = ImageFont.truetype(REG, font_size)
    title_font = ImageFont.truetype(BOLD, 11)
    head, pad = 28, 16
    img = Image.new("RGB", (width, head + pad * 2 + line_height * len(block)), (13, 17, 23))
    draw = ImageDraw.Draw(img)

    draw.rectangle([(0, 0), (width, head)], fill=(22, 27, 34))
    draw.line([(0, head), (width, head)], fill=(48, 54, 61))
    for i, colour in enumerate(((255, 95, 86), (255, 189, 46), (39, 201, 63))):
        draw.ellipse([(12 + i * 16, 9), (22 + i * 16, 19)], fill=colour)
    draw.text((width // 2 - len(title) * 3, 8), title, fill=(139, 148, 158), font=title_font)

    y = head + pad
    for line in block:
        draw.text((pad, y), line, fill=(230, 237, 243), font=font)
        y += line_height

    img.quantize(colors=8, method=Image.MEDIANCUT, dither=Image.NONE).save(
        out_path, "PNG", optimize=True
    )
    print(f"wrote {out_path} ({width}x{img.height})")


if __name__ == "__main__":
    capture(
        ["full-audit"],
        "EXECUTIVE THREAT SCORECARD",
        "aegis - full-audit - executive scorecard",
        "assets/scorecard.png",
    )
