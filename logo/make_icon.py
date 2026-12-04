"""Build app icons for DoorNet from logo/image.png (dark door mark).

Outputs:
  logo/DoorNet-icon.png            1024x1024 transparent master
  logo/icons/icon-<size>.png       PNG set for UI / store listings
  src/DoorNet.App/Assets/DoorNet.ico   multi-size Windows icon

The mark is tall and narrow, so it is fitted by height. Padding shrinks as the
canvas shrinks: a 3% frame looks right at 1024px but wastes the little space a
taskbar button has, where every pixel of width counts.
"""
import os
from PIL import Image

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
SRC = os.path.join(HERE, "image.png")

GREEN = (0x00, 0xE0, 0x7A)
BLUE = (0x00, 0x6E, 0xFF)


def margin_for(size):
    """Padding around the mark as a fraction of the canvas, by target size."""
    if size >= 256:
        return 0.03
    if size >= 128:
        return 0.022
    if size >= 64:
        return 0.014
    if size >= 40:
        return 0.008
    return 0.0


def build_glyph():
    """Alpha-masked, gradient-filled mark cropped to its bounding box, 1024px tall."""
    im = Image.open(SRC).convert("RGB")
    w, h = im.size
    px = im.load()

    alpha = Image.new("L", (w, h), 0)
    ap = alpha.load()
    LO, HI = 0.88, 0.18
    minx, miny, maxx, maxy = w, h, 0, 0
    for y in range(h):
        for x in range(w):
            r, g, b = px[x, y]
            lum = (r * 0.299 + g * 0.587 + b * 0.114) / 255.0
            a = (LO - lum) / (LO - HI)
            a = 0.0 if a < 0 else (1.0 if a > 1 else a)
            v = int(round(a * 255))
            ap[x, y] = v
            if v > 8:
                minx, miny = min(minx, x), min(miny, y)
                maxx, maxy = max(maxx, x), max(maxy, y)

    bw, bh = maxx - minx, maxy - miny

    grad = Image.new("RGB", (w, h))
    gp = grad.load()
    for y in range(h):
        for x in range(w):
            t = ((x - minx) / bw) * 0.65 + ((y - miny) / bh) * 0.35
            t = 0.0 if t < 0 else (1.0 if t > 1 else t)
            gp[x, y] = (
                int(round(GREEN[0] + (BLUE[0] - GREEN[0]) * t)),
                int(round(GREEN[1] + (BLUE[1] - GREEN[1]) * t)),
                int(round(GREEN[2] + (BLUE[2] - GREEN[2]) * t)),
            )
    grad.putalpha(alpha)

    mark = grad.crop((minx, miny, maxx + 1, maxy + 1))

    # One high-resolution copy keeps every later downscale crisp.
    height = 1024
    scale = height / mark.height
    return mark.resize((max(1, round(mark.width * scale)), height), Image.LANCZOS)


def render(glyph, size):
    """Places the mark in a square canvas using the padding that suits this size."""
    margin = margin_for(size)
    inner = max(1, round(size * (1 - 2 * margin)))

    source = glyph
    while source.height // 2 >= inner * 2:
        source = source.resize((max(1, source.width // 2), max(1, source.height // 2)), Image.LANCZOS)

    height = inner
    width = max(1, round(source.width * (inner / source.height)))
    mark = source.resize((width, height), Image.LANCZOS)

    canvas = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    canvas.paste(mark, ((size - width) // 2, (size - height) // 2), mark)
    return canvas


def main():
    glyph = build_glyph()

    render(glyph, 1024).save(os.path.join(HERE, "DoorNet-icon.png"))

    icon_dir = os.path.join(HERE, "icons")
    os.makedirs(icon_dir, exist_ok=True)
    for size in (16, 32, 48, 64, 128, 256, 512):
        render(glyph, size).save(os.path.join(icon_dir, f"icon-{size}.png"))
        print("png", size)

    ico_sizes = [16, 20, 24, 32, 40, 48, 64, 128, 256]
    frames = [render(glyph, size) for size in sorted(ico_sizes, reverse=True)]

    ico_path = os.path.join(ROOT, "src", "DoorNet.App", "Assets", "DoorNet.ico")
    os.makedirs(os.path.dirname(ico_path), exist_ok=True)

    # PIL only emits a frame if the base image is at least as big as the frame,
    # so the largest (256) frame must be the one saved.
    frames[0].save(ico_path, format="ICO", append_images=frames,
                   sizes=[(s, s) for s in ico_sizes])
    print("ico", ico_path, os.path.getsize(ico_path), "bytes")


if __name__ == "__main__":
    main()
