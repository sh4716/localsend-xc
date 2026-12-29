"""Pure-Python stdlib procedural PNG (256x256) and multi-size Windows ICO generator
for our original Teal radar/share emblem (zero Pillow/ImageMagick dependency)."""

from __future__ import annotations

import math
import struct
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _png_chunk(chunk_type: bytes, data: bytes) -> bytes:
    crc = zlib.crc32(chunk_type + data) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + chunk_type + data + struct.pack(">I", crc)


def encode_rgba_png(width: int, height: int, rgba: bytes) -> bytes:
    raw = bytearray()
    stride = width * 4
    for y in range(height):
        raw.append(0)  # Filter type 0 (None)
        raw.extend(rgba[y * stride : (y + 1) * stride])
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)
    return (
        b"\x89PNG\r\n\x1a\n"
        + _png_chunk(b"IHDR", ihdr)
        + _png_chunk(b"IDAT", zlib.compress(bytes(raw), level=9))
        + _png_chunk(b"IEND", b"")
    )


def render_emblem_rgba(size: int) -> bytes:
    buf = bytearray(size * size * 4)
    scale = 128.0 / size

    for py in range(size):
        cy = (py + 0.5) * scale
        for px in range(size):
            cx = (px + 0.5) * scale
            dx = cx - 64.0
            dy = cy - 64.0
            dist = math.hypot(dx, dy)

            # Rounded square background (#E0F2F1)
            rx = max(abs(dx) - (58.0 - 28.0), 0.0)
            ry = max(abs(dy) - (58.0 - 28.0), 0.0)
            in_bg = math.hypot(rx, ry) <= 28.0

            if not in_bg:
                continue

            r, g, b, a = 0xE0, 0xF2, 0xF1, 255

            # Outer dashed ring (#00897B)
            if 44.0 <= dist <= 48.0:
                ang = (math.atan2(dy, dx) + math.pi) / (2.0 * math.pi) * 16.0
                if (ang - math.floor(ang)) < 0.62:
                    r, g, b = 0x00, 0x89, 0x7B

            # Inner solid Teal circle (#00897B)
            if dist <= 32.0:
                r, g, b = 0x00, 0x89, 0x7B

                # White upload arrow
                in_stem = abs(dx) <= 3.2 and -10.0 <= dy <= 16.0
                # Two diagonal arms from (0,-12) to (-13,5) and (13,5)
                in_left = (
                    -13.5 <= dx <= 1.0
                    and -12.5 <= dy <= 6.5
                    and abs((dy + 12.0) - (-dx) * (17.0 / 13.0)) <= 4.2
                )
                in_right = (
                    -1.0 <= dx <= 13.5
                    and -12.5 <= dy <= 6.5
                    and abs((dy + 12.0) - dx * (17.0 / 13.0)) <= 4.2
                )
                if in_stem or in_left or in_right:
                    r, g, b = 255, 255, 255

            idx = (py * size + px) * 4
            buf[idx] = r
            buf[idx + 1] = g
            buf[idx + 2] = b
            buf[idx + 3] = a

    return bytes(buf)


def build_ico(png_entries: list[tuple[int, bytes]]) -> bytes:
    count = len(png_entries)
    header = struct.pack("<HHH", 0, 1, count)
    offset = 6 + 16 * count
    directory = bytearray()
    payload = bytearray()
    for size, png_bytes in png_entries:
        dim = 0 if size >= 256 else size
        directory.extend(
            struct.pack("<BBBBHHII", dim, dim, 0, 0, 1, 32, len(png_bytes), offset)
        )
        payload.extend(png_bytes)
        offset += len(png_bytes)
    return header + bytes(directory) + bytes(payload)


def main() -> int:
    png256 = encode_rgba_png(256, 256, render_emblem_rgba(256))
    png64 = encode_rgba_png(64, 64, render_emblem_rgba(64))
    png32 = encode_rgba_png(32, 32, render_emblem_rgba(32))

    out_png = ROOT / "packaging" / "localsend-xc.png"
    out_png.write_bytes(png256)

    out_ico = ROOT / "assets" / "app_icon.ico"
    out_ico.parent.mkdir(parents=True, exist_ok=True)
    out_ico.write_bytes(build_ico([(32, png32), (64, png64), (256, png256)]))

    print(f"[ICONS] Wrote {out_png} ({len(png256)} bytes)")
    print(f"[ICONS] Wrote {out_ico} ({out_ico.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
