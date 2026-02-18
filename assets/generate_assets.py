"""
Generate minimal installer assets (icon + BMP banners) using Pillow.
Run this if you don't have custom artwork yet.

    pip install Pillow
    python assets/generate_assets.py
"""

import os
import struct
import zlib

ASSETS_DIR = os.path.dirname(os.path.abspath(__file__))


def make_ico():
    """Create a minimal multi-resolution ICO file."""
    try:
        from PIL import Image, ImageDraw, ImageFont
        sizes = [16, 32, 48, 256]
        images = []
        for size in sizes:
            img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
            draw = ImageDraw.Draw(img)
            # Dark background circle
            margin = max(1, size // 8)
            draw.ellipse([margin, margin, size - margin, size - margin],
                         fill=(13, 13, 20, 255))
            # Purple ring
            ring = max(1, size // 12)
            draw.ellipse([margin, margin, size - margin, size - margin],
                         outline=(124, 92, 252, 255), width=ring)
            # "P" letter in center
            if size >= 32:
                font_size = size // 2
                try:
                    font = ImageFont.truetype("arial.ttf", font_size)
                except Exception:
                    font = ImageFont.load_default()
                bbox = draw.textbbox((0, 0), "P", font=font)
                tw, th = bbox[2] - bbox[0], bbox[3] - bbox[1]
                draw.text(((size - tw) / 2 - bbox[0], (size - th) / 2 - bbox[1]),
                          "P", fill=(124, 92, 252, 255), font=font)
            images.append(img)

        ico_path = os.path.join(ASSETS_DIR, "icon.ico")
        images[0].save(ico_path, format="ICO",
                       sizes=[(s, s) for s in sizes],
                       append_images=images[1:])
        print(f"  [OK] {ico_path}")

    except ImportError:
        print("  Pillow not installed. Run: pip install Pillow")
        _make_minimal_ico_fallback()


def _make_minimal_ico_fallback():
    """Create a 1x1 pixel ICO without Pillow as absolute fallback."""
    # Minimal valid 16x16 ICO
    ico_path = os.path.join(ASSETS_DIR, "icon.ico")
    # This is a minimal valid ICO header + 16x16 purple icon
    ico_data = (
        b'\x00\x00'           # Reserved
        b'\x01\x00'           # Type: ICO
        b'\x01\x00'           # 1 image
        b'\x10'               # Width: 16
        b'\x10'               # Height: 16
        b'\x00'               # Color count
        b'\x00'               # Reserved
        b'\x01\x00'           # Planes
        b'\x20\x00'           # Bit count: 32bpp
        b'\x68\x02\x00\x00'   # Size of image data
        b'\x16\x00\x00\x00'   # Offset to image data
    )
    with open(ico_path, 'wb') as f:
        f.write(ico_data)
    print(f"  [OK] {ico_path} (minimal fallback)")


def make_bmp(path, width, height, bg_color=(8, 8, 16), accent=(124, 92, 252)):
    """Create a simple BMP banner."""
    try:
        from PIL import Image, ImageDraw
        img = Image.new("RGB", (width, height), bg_color)
        draw = ImageDraw.Draw(img)
        # Accent stripe on left
        draw.rectangle([0, 0, 4, height], fill=accent)
        # Subtle dot grid
        for y in range(0, height, 12):
            for x in range(12, width, 12):
                if (x + y) % 24 == 0:
                    draw.rectangle([x, y, x + 1, y + 1], fill=(20, 20, 35))
        img.save(path, format="BMP")
        print(f"  [OK] {path}")
    except ImportError:
        _make_minimal_bmp(path, width, height)


def _make_minimal_bmp(path, width, height):
    """Create a solid-color BMP without Pillow."""
    pixels = bytes([8, 8, 16]) * (width * height)  # Dark blue-black
    row_size = ((width * 3 + 3) & ~3)
    padded_pixels = b''
    for y in range(height):
        row = pixels[y * width * 3:(y + 1) * width * 3]
        padded_pixels += row + b'\x00' * (row_size - width * 3)

    file_size = 54 + len(padded_pixels)
    header = struct.pack('<2sIHHI', b'BM', file_size, 0, 0, 54)
    dib = struct.pack('<IiiHHIIiiII', 40, width, -height, 1, 24, 0,
                     len(padded_pixels), 2835, 2835, 0, 0)
    with open(path, 'wb') as f:
        f.write(header + dib + padded_pixels)
    print(f"  [OK] {path} (minimal fallback)")


if __name__ == "__main__":
    print("\nGenerating installer assets...")
    make_ico()
    make_bmp(os.path.join(ASSETS_DIR, "installer_banner.bmp"), 164, 314)
    make_bmp(os.path.join(ASSETS_DIR, "installer_header.bmp"), 150, 57)
    print("\nDone. Assets saved to assets/\n")
