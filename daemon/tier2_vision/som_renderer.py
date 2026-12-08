"""
SoM (Set-of-Mark) overlay renderer using pure stdlib PNG and 5x7 bitmap font.
"""

import zlib
import struct
from pathlib import Path
from typing import Dict, Any, List, Tuple
from .detector import read_png_rgba


# 5x7 bitmap font dictionary for uppercase letters and digits
FONT_5X7 = {
    'A': [0x70, 0x88, 0x88, 0xF8, 0x88, 0x88, 0x88],
    'B': [0xF0, 0x88, 0x88, 0xF0, 0x88, 0x88, 0xF0],
    'C': [0x70, 0x88, 0x80, 0x80, 0x80, 0x88, 0x70],
    'D': [0xF0, 0x88, 0x88, 0x88, 0x88, 0x88, 0xF0],
    'E': [0xF8, 0x80, 0x80, 0xF0, 0x80, 0x80, 0xF8],
    'F': [0xF8, 0x80, 0x80, 0xF0, 0x80, 0x80, 0x80],
    'G': [0x70, 0x88, 0x80, 0xB0, 0x88, 0x88, 0x78],
    'H': [0x88, 0x88, 0x88, 0xF8, 0x88, 0x88, 0x88],
    'I': [0x70, 0x20, 0x20, 0x20, 0x20, 0x20, 0x70],
    'J': [0x38, 0x10, 0x10, 0x10, 0x10, 0x90, 0x60],
    'K': [0x88, 0x90, 0xA0, 0xC0, 0xA0, 0x90, 0x88],
    'L': [0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0xF8],
    'M': [0x88, 0xD8, 0xA8, 0x88, 0x88, 0x88, 0x88],
    'N': [0x88, 0xC8, 0xA8, 0x98, 0x88, 0x88, 0x88],
    'O': [0x70, 0x88, 0x88, 0x88, 0x88, 0x88, 0x70],
    'P': [0xF0, 0x88, 0x88, 0xF0, 0x80, 0x80, 0x80],
    'Q': [0x70, 0x88, 0x88, 0x88, 0xA8, 0x90, 0x68],
    'R': [0xF0, 0x88, 0x88, 0xF0, 0xA0, 0x90, 0x88],
    'S': [0x70, 0x80, 0x80, 0x70, 0x08, 0x08, 0x70],
    'T': [0xF8, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20],
    'U': [0x88, 0x88, 0x88, 0x88, 0x88, 0x88, 0x70],
    'V': [0x88, 0x88, 0x88, 0x88, 0x50, 0x50, 0x20],
    'W': [0x88, 0x88, 0x88, 0xA8, 0xA8, 0xD8, 0x88],
    'X': [0x88, 0x50, 0x20, 0x20, 0x20, 0x50, 0x88],
    'Y': [0x88, 0x88, 0x50, 0x20, 0x20, 0x20, 0x20],
    'Z': [0xF8, 0x08, 0x10, 0x20, 0x40, 0x80, 0xF8],
    '0': [0x70, 0x88, 0x98, 0xA8, 0xC8, 0x88, 0x70],
    '1': [0x20, 0x60, 0x20, 0x20, 0x20, 0x20, 0x70],
    '2': [0x70, 0x88, 0x08, 0x30, 0x40, 0x80, 0xF8],
    '3': [0x70, 0x88, 0x08, 0x30, 0x08, 0x88, 0x70],
    '4': [0x10, 0x30, 0x50, 0x90, 0xF8, 0x10, 0x10],
    '5': [0xF8, 0x80, 0xF0, 0x08, 0x08, 0x88, 0x70],
    '6': [0x70, 0x80, 0xF0, 0x88, 0x88, 0x88, 0x70],
    '7': [0xF8, 0x08, 0x10, 0x20, 0x40, 0x40, 0x40],
    '8': [0x70, 0x88, 0x88, 0x70, 0x88, 0x88, 0x70],
    '9': [0x70, 0x88, 0x88, 0x78, 0x08, 0x08, 0x70],
    '?': [0x70, 0x88, 0x08, 0x30, 0x20, 0x00, 0x20],
    'v': [0x88, 0x88, 0x50, 0x50, 0x20, 0x20, 0x20],
    'e': [0x70, 0x88, 0xF8, 0x80, 0x80, 0x88, 0x70],
}


def _draw_rect(rgba: bytearray, img_w: int, img_h: int, x: int, y: int, w: int, h: int, color: Tuple[int, int, int, int], thickness: int = 2):
    for t in range(thickness):
        rx = x + t
        ry = y + t
        rw = w - 2 * t
        rh = h - 2 * t
        if rw <= 0 or rh <= 0:
            break
        # Top & Bottom edges
        for px in range(max(0, rx), min(img_w, rx + rw)):
            if 0 <= ry < img_h:
                _set_pixel(rgba, img_w, img_h, px, ry, color)
            if 0 <= ry + rh - 1 < img_h:
                _set_pixel(rgba, img_w, img_h, px, ry + rh - 1, color)
        # Left & Right edges
        for py in range(max(0, ry), min(img_h, ry + rh)):
            if 0 <= rx < img_w:
                _set_pixel(rgba, img_w, img_h, rx, py, color)
            if 0 <= rx + rw - 1 < img_w:
                _set_pixel(rgba, img_w, img_h, rx + rw - 1, py, color)


def _set_pixel(rgba: bytearray, img_w: int, img_h: int, x: int, y: int, color: Tuple[int, int, int, int]):
    if 0 <= x < img_w and 0 <= y < img_h:
        idx = (y * img_w + x) * 4
        # alpha blending
        a = color[3] / 255.0
        rgba[idx] = int(color[0] * a + rgba[idx] * (1 - a))
        rgba[idx+1] = int(color[1] * a + rgba[idx+1] * (1 - a))
        rgba[idx+2] = int(color[2] * a + rgba[idx+2] * (1 - a))
        rgba[idx+3] = 255


def _draw_char(rgba: bytearray, img_w: int, img_h: int, ch: str, start_x: int, start_y: int, color: Tuple[int, int, int, int]):
    glyph = FONT_5X7.get(ch, FONT_5X7.get('?'))
    for row_idx, row_byte in enumerate(glyph):
        for col_idx in range(5):
            if (row_byte & (1 << (7 - col_idx))) != 0:
                _set_pixel(rgba, img_w, img_h, start_x + col_idx, start_y + row_idx, color)


def _draw_pill(rgba: bytearray, img_w: int, img_h: int, text: str, x: int, y: int, bg_color: Tuple[int, int, int, int], fg_color: Tuple[int, int, int, int]):
    text = text.upper()
    char_w = 5
    char_h = 7
    padding_x = 3
    padding_y = 2
    pill_w = len(text) * char_w + (len(text) - 1) * 1 + padding_x * 2
    pill_h = char_h + padding_y * 2

    # Draw pill background rectangle
    for py in range(max(0, y), min(img_h, y + pill_h)):
        for px in range(max(0, x), min(img_w, x + pill_w)):
            _set_pixel(rgba, img_w, img_h, px, py, bg_color)

    # Draw text
    cur_x = x + padding_x
    cur_y = y + padding_y
    for ch in text:
        _draw_char(rgba, img_w, img_h, ch, cur_x, cur_y, fg_color)
        cur_x += char_w + 1


def render_som_overlay(source_png: Path | str, out_png: Path | str, snapshot: Dict[str, Any]) -> Path:
    """
    Render Set-of-Mark (SoM) overlay on source PNG and write to out_png.
    """
    src_path = Path(source_png)
    out_path = Path(out_png)
    img_w, img_h, rgba = read_png_rgba(src_path)
    rgba_mutable = bytearray(rgba)

    window = snapshot.get("window", {})
    win_bounds = window.get("bounds", {})
    win_x = float(win_bounds.get("x", 0))
    win_y = float(win_bounds.get("y", 0))

    elements = snapshot.get("elements", [])
    
    blue_color = (37, 99, 235, 255)      # #2563EB for UIA elements
    amber_color = (234, 88, 12, 255)    # #EA580C for Vision elements
    white = (255, 255, 255, 255)

    e_idx = 1
    v_idx = 1

    for el in elements:
        ctype = str(el.get("controlType", "")).strip().lower()
        if ctype in {"titlebar", "menubar"}:
            continue
        source = el.get("source", "uia")
        b = el.get("bounds", {})
        # Convert screen coords to image local
        lx = int(float(b.get("x", 0)) - win_x)
        ly = int(float(b.get("y", 0)) - win_y)
        lw = int(float(b.get("w", 0)))
        lh = int(float(b.get("h", 0)))

        if lw <= 0 or lh <= 0:
            continue

        if source == "vision":
            color = amber_color
            tag = str(el.get("refId") or f"v{v_idx}")
            v_idx += 1
        else:
            color = blue_color
            tag = str(el.get("refId") or f"e{e_idx}")
            e_idx += 1

        _draw_rect(rgba_mutable, img_w, img_h, lx, ly, lw, lh, color, thickness=2)
        # Draw tag pill at top-left
        pill_x = max(0, lx)
        pill_y = max(0, ly - 12)
        _draw_pill(rgba_mutable, img_w, img_h, tag, pill_x, pill_y, color, white)

    # Write PNG
    # Simple PNG encoder using zlib
    def write_png(path: Path, width: int, height: int, rgba_bytes: bytes):
        raw_rows = bytearray()
        stride = width * 4
        for y in range(height):
            raw_rows.append(0) # filter type 0
            raw_rows.extend(rgba_bytes[y * stride : (y + 1) * stride])

        def chunk(tag: bytes, data: bytes) -> bytes:
            return struct.pack('>I', len(data)) + tag + data + struct.pack('>I', zlib.crc32(tag + data) & 0xFFFFFFFF)

        ihdr = struct.pack('>IIBBBBB', width, height, 8, 6, 0, 0, 0)
        idat = zlib.compress(bytes(raw_rows), level=6)

        png_data = b'\x89PNG\r\n\x1a\n' + chunk(b'IHDR', ihdr) + chunk(b'IDAT', idat) + chunk(b'IEND', b'')
        path.write_bytes(png_data)

    out_path.parent.mkdir(parents=True, exist_ok=True)
    write_png(out_path, img_w, img_h, bytes(rgba_mutable))
    return out_path
