#!/usr/bin/env python3
"""
Generate crisp RGBA PNG icons (16, 32, 48, 128) for SecretShield Web Guard.
Matches SecretShield AI's dark-navy × cyan-emerald shield design with padlock + redacted pips.
Renders at 1024x1024 and downsamples with LANCZOS for razor-sharp edges at every toolbar size.
"""

import os
from PIL import Image, ImageDraw, ImageFilter

W = H = 1024
SIZES = (16, 32, 48, 128)


def lerp(a: float, b: float, t: float) -> float:
    return a + (b - a) * t


def lerp_color(c1, c2, t: float):
    return tuple(int(round(lerp(a, b, t))) for a, b in zip(c1, c2))


def make_vertical_gradient(w: int, h: int, top_rgba, bot_rgba) -> Image.Image:
    grad = Image.new("RGBA", (w, h))
    px = grad.load()
    for y in range(h):
        t = y / max(1, h - 1)
        col = lerp_color(top_rgba, bot_rgba, t)
        for x in range(w):
            px[x, y] = col
    return grad


def shield_polygon(cx: float, cy: float, width: float, height: float, steps: int = 40):
    pts = []
    top_y = cy - height * 0.48
    shoulder_y = cy - height * 0.34
    mid_y = cy + height * 0.04
    bottom_y = cy + height * 0.50
    half_w = width * 0.50

    for i in range(steps + 1):
        t = i / steps
        x = lerp(cx, cx + half_w, t)
        y = lerp(top_y, shoulder_y, t ** 1.25)
        pts.append((x, y))

    for i in range(1, steps // 2 + 1):
        t = i / (steps // 2)
        x = lerp(cx + half_w, cx + half_w * 0.96, t)
        y = lerp(shoulder_y, mid_y, t)
        pts.append((x, y))

    p0 = (cx + half_w * 0.96, mid_y)
    p1 = (cx + half_w * 0.88, cy + height * 0.30)
    p2 = (cx + half_w * 0.42, cy + height * 0.43)
    p3 = (cx, bottom_y)
    for i in range(1, steps + 1):
        t = i / steps
        mt = 1 - t
        x = mt**3 * p0[0] + 3 * mt**2 * t * p1[0] + 3 * mt * t**2 * p2[0] + t**3 * p3[0]
        y = mt**3 * p0[1] + 3 * mt**2 * t * p1[1] + 3 * mt * t**2 * p2[1] + t**3 * p3[1]
        pts.append((x, y))

    right_count = len(pts)
    for i in range(right_count - 2, 0, -1):
        rx, ry = pts[i]
        pts.append((2 * cx - rx, ry))

    return pts


def draw_rounded_mask(w: int, h: int, radius: int) -> Image.Image:
    mask = Image.new("L", (w, h), 0)
    d = ImageDraw.Draw(mask)
    d.rounded_rectangle([0, 0, w - 1, h - 1], radius=radius, fill=255)
    return mask


def render_master() -> Image.Image:
    canvas = Image.new("RGBA", (W, H), (0, 0, 0, 0))

    # Deep dark-navy gradient background
    bg = make_vertical_gradient(W, H, (12, 22, 46, 255), (6, 11, 24, 255))

    # Ambient cyan-emerald radial glow
    glow = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    gdraw = ImageDraw.Draw(glow)
    gdraw.ellipse([W * 0.12, H * 0.08, W * 0.88, H * 0.82], fill=(14, 165, 233, 68))
    gdraw.ellipse([W * 0.22, H * 0.28, W * 0.78, H * 0.88], fill=(16, 185, 129, 58))
    glow = glow.filter(ImageFilter.GaussianBlur(radius=92))
    bg = Image.alpha_composite(bg, glow)

    # Subtle cyber grid
    grid = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    gr = ImageDraw.Draw(grid)
    step = 64
    for pos in range(step, W, step):
        gr.line([(pos, 0), (pos, H)], fill=(56, 189, 248, 14), width=2)
        gr.line([(0, pos), (W, pos)], fill=(56, 189, 248, 14), width=2)
    bg = Image.alpha_composite(bg, grid)

    # Clip to crisp squircle
    bg_mask = draw_rounded_mask(W, H, radius=210)
    canvas.paste(bg, (0, 0), bg_mask)

    # Luminous border rim
    rim_layer = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    ImageDraw.Draw(rim_layer).rounded_rectangle(
        [10, 10, W - 11, H - 11],
        radius=200,
        outline=(56, 189, 248, 80),
        width=12,
    )
    canvas = Image.alpha_composite(canvas, rim_layer)

    # Outer shield shadow
    cx, cy = W * 0.5, H * 0.505
    outer_pts = shield_polygon(cx, cy, width=660, height=760)
    shadow = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    ImageDraw.Draw(shadow).polygon(outer_pts, fill=(6, 182, 212, 105))
    shadow = shadow.filter(ImageFilter.GaussianBlur(radius=40))
    canvas = Image.alpha_composite(canvas, shadow)

    # Outer cyan -> emerald shield gradient
    shield_grad = make_vertical_gradient(W, H, (56, 189, 248, 255), (16, 185, 129, 255))
    outer_mask = Image.new("L", (W, H), 0)
    ImageDraw.Draw(outer_mask).polygon(outer_pts, fill=255)
    shield_layer = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    shield_layer.paste(shield_grad, (0, 0), outer_mask)
    canvas = Image.alpha_composite(canvas, shield_layer)

    # Specular left sheen
    sheen_mask = Image.new("L", (W, H), 0)
    ImageDraw.Draw(sheen_mask).polygon(outer_pts, fill=255)
    right_cut = Image.new("L", (W, H), 255)
    ImageDraw.Draw(right_cut).rectangle([int(cx), 0, W, H], fill=0)
    sheen_mask = Image.composite(sheen_mask, Image.new("L", (W, H), 0), right_cut)
    sheen_layer = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    sheen_layer.paste(Image.new("RGBA", (W, H), (255, 255, 255, 34)), (0, 0), sheen_mask)
    canvas = Image.alpha_composite(canvas, sheen_layer)

    # Inner dark obsidian face
    inner_pts = shield_polygon(cx, cy + 4, width=550, height=646)
    inner_grad = make_vertical_gradient(W, H, (15, 23, 42, 255), (8, 15, 30, 255))
    inner_mask = Image.new("L", (W, H), 0)
    ImageDraw.Draw(inner_mask).polygon(inner_pts, fill=255)
    inner_layer = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    inner_layer.paste(inner_grad, (0, 0), inner_mask)
    canvas = Image.alpha_composite(canvas, inner_layer)

    draw = ImageDraw.Draw(canvas)

    # Padlock shackle in bright cyan
    shackle_w = 158
    shackle_h = 162
    shackle_top = cy - 184
    shackle_box = [
        cx - shackle_w / 2,
        shackle_top,
        cx + shackle_w / 2,
        shackle_top + shackle_h,
    ]
    draw.arc(shackle_box, start=180, end=360, fill=(125, 211, 252, 255), width=36)
    leg_x_left = cx - shackle_w / 2 + 18
    leg_x_right = cx + shackle_w / 2 - 18
    draw.line(
        [(leg_x_left, shackle_top + shackle_h / 2 - 4), (leg_x_left, cy - 42)],
        fill=(125, 211, 252, 255),
        width=36,
    )
    draw.line(
        [(leg_x_right, shackle_top + shackle_h / 2 - 4), (leg_x_right, cy - 42)],
        fill=(125, 211, 252, 255),
        width=36,
    )

    # Padlock body (crisp light slate pill)
    body_w = 290
    body_h = 212
    body_box = [cx - body_w / 2, cy - 56, cx + body_w / 2, cy - 56 + body_h]
    body_mask = Image.new("L", (W, H), 0)
    ImageDraw.Draw(body_mask).rounded_rectangle(body_box, radius=44, fill=255)
    body_grad = make_vertical_gradient(W, H, (248, 250, 252, 255), (203, 213, 225, 255))
    body_layer = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    body_layer.paste(body_grad, (0, 0), body_mask)
    canvas = Image.alpha_composite(canvas, body_layer)

    # Redaction bar inside lock body with 3 glowing emerald pips
    draw = ImageDraw.Draw(canvas)
    bar_w = 216
    bar_h = 78
    bar_cy = cy + 50
    bar_box = [cx - bar_w / 2, bar_cy - bar_h / 2, cx + bar_w / 2, bar_cy + bar_h / 2]
    draw.rounded_rectangle(bar_box, radius=24, fill=(15, 23, 42, 255))

    pip_r = 19
    for dx in (-56, 0, 56):
        px = cx + dx
        draw.ellipse(
            [px - pip_r, bar_cy - pip_r, px + pip_r, bar_cy + pip_r],
            fill=(52, 211, 153, 255),
        )

    # Bottom emerald chevron inside shield tip
    chev_y = cy + 214
    draw.line(
        [(cx - 58, chev_y - 16), (cx, chev_y + 24), (cx + 58, chev_y - 16)],
        fill=(52, 211, 153, 230),
        width=20,
        joint="curve",
    )

    return canvas


def main():
    icons_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "extension", "icons"))
    os.makedirs(icons_dir, exist_ok=True)
    master = render_master()

    for size in SIZES:
        out_path = os.path.join(icons_dir, f"icon-{size}.png")
        resized = master.resize((size, size), Image.Resampling.LANCZOS)
        resized.save(out_path, format="PNG", optimize=True)
        print(f"Generated {out_path} ({resized.mode}, {resized.size[0]}x{resized.size[1]}, {os.path.getsize(out_path)} bytes)")


if __name__ == "__main__":
    main()
