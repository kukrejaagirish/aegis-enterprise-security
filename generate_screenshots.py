"""
Renders all 5 high-res terminal captures for AEGIS README documentation.
Requires Pillow.
Lead Researcher: Mr. Girish Ramesh Kukreja | Cybersecurity Researcher
"""

import os
import re
import subprocess
from PIL import Image, ImageDraw, ImageFont

REG = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf"
BOLD = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf"

ANSI_COLORS = {
    "30": (30, 30, 30),
    "31": (248, 81, 73),      # Red
    "32": (63, 185, 80),      # Green
    "33": (210, 153, 34),     # Yellow
    "34": (88, 166, 255),     # Blue
    "35": (188, 140, 255),    # Magenta
    "36": (56, 189, 248),     # Cyan
    "37": (230, 237, 243),    # White
    "90": (110, 118, 129),    # Grey
    "91": (255, 123, 114),    # Bright Red
    "92": (86, 211, 100),     # Bright Green
    "93": (227, 179, 65),     # Bright Yellow
    "94": (121, 192, 255),    # Bright Blue
    "95": (210, 168, 255),    # Bright Magenta
    "96": (86, 212, 245),     # Bright Cyan
    "97": (240, 246, 252),    # Bright White
}

def parse_ansi_line(line):
    pattern = re.compile(r'\033\[([0-9;]*)m')
    pos = 0
    cur_color = (230, 237, 243)
    cur_bold = False
    chunks = []
    for match in pattern.finditer(line):
        text = line[pos:match.start()]
        if text:
            chunks.append((text, cur_color, cur_bold))
        codes = match.group(1).split(';') if match.group(1) else ['0']
        for c in codes:
            if c in ('0', ''):
                cur_color = (230, 237, 243)
                cur_bold = False
            elif c == '1':
                cur_bold = True
            elif c == '2':
                cur_color = (139, 148, 158)
            elif c in ANSI_COLORS:
                cur_color = ANSI_COLORS[c]
        pos = match.end()
    text = line[pos:]
    if text:
        chunks.append((text, cur_color, cur_bold))
    return chunks

def render_terminal(title, text_lines, out_path, width=960, font_size=14, line_height=20):
    reg_font = ImageFont.truetype(REG, font_size)
    bold_font = ImageFont.truetype(BOLD, font_size)
    title_font = ImageFont.truetype(BOLD, 12)
    head, pad_x, pad_y = 32, 20, 16
    total_height = head + pad_y * 2 + len(text_lines) * line_height
    img = Image.new("RGB", (width, total_height), (13, 17, 23))
    draw = ImageDraw.Draw(img)

    draw.rectangle([(0, 0), (width, head)], fill=(22, 27, 34))
    draw.line([(0, head), (width, head)], fill=(48, 54, 61))
    draw.ellipse([(14, 10), (26, 22)], fill=(255, 95, 86))
    draw.ellipse([(34, 10), (46, 22)], fill=(255, 189, 46))
    draw.ellipse([(54, 10), (66, 22)], fill=(39, 201, 63))

    t_bbox = title_font.getbbox(title)
    t_w = t_bbox[2] - t_bbox[0]
    draw.text(((width - t_w) // 2, 8), title, fill=(139, 148, 158), font=title_font)

    y = head + pad_y
    for line in text_lines:
        x = pad_x
        for chunk_text, color, is_bold in parse_ansi_line(line):
            f = bold_font if is_bold else reg_font
            draw.text((x, y), chunk_text, fill=color, font=f)
            bbox = f.getbbox(chunk_text)
            x += (bbox[2] - bbox[0])
        y += line_height

    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    img.save(out_path, "PNG", optimize=True)
    print(f"wrote {out_path} ({width}x{total_height})")

def main():
    raw = subprocess.check_output(["python3", "aegis.py", "full-audit"], text=True)
    lines = raw.splitlines()
    mod1_idx = next(i for i, l in enumerate(lines) if "MODULE 1:" in l)
    mod2_idx = next(i for i, l in enumerate(lines) if "MODULE 2:" in l)
    mod3_idx = next(i for i, l in enumerate(lines) if "MODULE 3:" in l)
    scorecard_idx = next(i for i, l in enumerate(lines) if "EXECUTIVE THREAT SCORECARD" in l)

    render_terminal("aegis - cli overview & researcher attribution",
                    ["gk@security-node:~/aegis-enterprise-security$ ./aegis.py full-audit", ""] + lines[:mod1_idx],
                    "assets/screenshot1_cli_overview.png")
    render_terminal("aegis - module 1: certificate transparency brand defense watchdog",
                    ["gk@security-node:~/aegis-enterprise-security$ ./aegis.py ct-watch --stream", ""] + lines[mod1_idx:mod2_idx],
                    "assets/screenshot2_ct_watchdog.png")
    render_terminal("aegis - module 2: cloud iam privilege escalation auditor",
                    ["gk@security-node:~/aegis-enterprise-security$ ./aegis.py iam-audit --policy sample_configs/iam_vulnerable_policy.json", ""] + lines[mod2_idx:mod3_idx],
                    "assets/screenshot3_iam_auditor.png")
    render_terminal("aegis - module 3: fintech api security & webhook tamper guard",
                    ["gk@security-node:~/aegis-enterprise-security$ ./aegis.py api-shield --strict", ""] + lines[mod3_idx:scorecard_idx],
                    "assets/screenshot4_api_shield.png")
    render_terminal("aegis - executive threat scorecard & rbi bfsi compliance",
                    ["gk@security-node:~/aegis-enterprise-security$ ./aegis.py report --format matrix --rbi-bfsi", ""] + lines[scorecard_idx:],
                    "assets/scorecard.png")

if __name__ == "__main__":
    main()
