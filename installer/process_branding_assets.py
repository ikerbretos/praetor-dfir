"""Procesa assets/praetor-icon.jpeg y assets/praetor-logo.jpeg con Pillow.

Genera:
- installer/praetor.ico (16, 32, 48, 64, 128, 256)
- frontend/public/favicon.ico
- frontend/public/praetor-icon.png (256x256 transparente)
- frontend/public/praetor-logo.png (recortado con fondo transparente)
- assets/praetor-logo-banner.png (recortado con fondo blanco limpio para GitHub README)
"""

from __future__ import annotations

from collections import deque
from pathlib import Path
from PIL import Image, ImageChops, ImageFilter

ROOT_DIR = Path(__file__).resolve().parent.parent
ASSETS_DIR = ROOT_DIR / "assets"
INSTALLER_DIR = ROOT_DIR / "installer"
FRONTEND_PUBLIC_DIR = ROOT_DIR / "frontend" / "public"


def _find_source(stem: str) -> Path:
    for ext in (".jpeg", ".jpg", ".png"):
        cand = ASSETS_DIR / f"{stem}{ext}"
        if cand.is_file():
            return cand
    raise FileNotFoundError(f"No se encontró assets/{stem}.jpeg/.jpg/.png")


def _flood_transparent_background(img: Image.Image, lum_thresh: int = 212, chroma_thresh: int = 38) -> Image.Image:
    """Convierte en transparente el fondo claro conectado con los bordes exteriores."""
    rgba = img.convert("RGBA")
    w, h = rgba.size
    px = rgba.load()

    def _is_bg(r: int, g: int, b: int) -> bool:
        return min(r, g, b) >= lum_thresh and (max(r, g, b) - min(r, g, b)) <= chroma_thresh

    visited = bytearray(w * h)
    q: deque[tuple[int, int]] = deque()

    for x in range(w):
        for y in (0, h - 1):
            r, g, b, _ = px[x, y]
            if _is_bg(r, g, b):
                idx = y * w + x
                if not visited[idx]:
                    visited[idx] = 1
                    q.append((x, y))
    for y in range(h):
        for x in (0, w - 1):
            r, g, b, _ = px[x, y]
            if _is_bg(r, g, b):
                idx = y * w + x
                if not visited[idx]:
                    visited[idx] = 1
                    q.append((x, y))

    while q:
        cx, cy = q.popleft()
        px[cx, cy] = (255, 255, 255, 0)
        for nx, ny in ((cx - 1, cy), (cx + 1, cy), (cx, cy - 1), (cx, cy + 1)):
            if 0 <= nx < w and 0 <= ny < h:
                idx = ny * w + nx
                if not visited[idx]:
                    r, g, b, _ = px[nx, ny]
                    if _is_bg(r, g, b):
                        visited[idx] = 1
                        q.append((nx, ny))

    # Suavizado ligero del canal alfa para evitar dientes en bordes redondeados
    r_ch, g_ch, b_ch, a_ch = rgba.split()
    a_smooth = a_ch.filter(ImageFilter.GaussianBlur(radius=0.8))
    return Image.merge("RGBA", (r_ch, g_ch, b_ch, a_smooth))


def _trim_alpha(rgba: Image.Image, pad: int = 0) -> Image.Image:
    alpha = rgba.getchannel("A")
    # Umbral para ignorar restos de JPEG casi transparentes
    mask = alpha.point(lambda v: 255 if v > 18 else 0)
    bbox = mask.getbbox()
    if not bbox:
        return rgba
    x0, y0, x1, y1 = bbox
    x0 = max(0, x0 - pad)
    y0 = max(0, y0 - pad)
    x1 = min(rgba.width, x1 + pad)
    y1 = min(rgba.height, y1 + pad)
    return rgba.crop((x0, y0, x1, y1))


def process_icon() -> None:
    src = _find_source("praetor-icon")
    raw = Image.open(src)
    rgba = _flood_transparent_background(raw, lum_thresh=205, chroma_thresh=42)
    trimmed = _trim_alpha(rgba, pad=0)

    # Hacer cuadrado perfecto manteniendo proporciones
    side = max(trimmed.width, trimmed.height)
    square = Image.new("RGBA", (side, side), (0, 0, 0, 0))
    square.paste(trimmed, ((side - trimmed.width) // 2, (side - trimmed.height) // 2), trimmed)

    icon_512 = square.resize((512, 512), Image.Resampling.LANCZOS)
    icon_256 = square.resize((256, 256), Image.Resampling.LANCZOS)

    INSTALLER_DIR.mkdir(parents=True, exist_ok=True)
    FRONTEND_PUBLIC_DIR.mkdir(parents=True, exist_ok=True)

    ico_sizes = [(16, 16), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)]
    icon_512.save(INSTALLER_DIR / "praetor.ico", format="ICO", sizes=ico_sizes)
    icon_512.save(FRONTEND_PUBLIC_DIR / "favicon.ico", format="ICO", sizes=ico_sizes)
    icon_256.save(FRONTEND_PUBLIC_DIR / "praetor-icon.png", format="PNG")
    print(f"[OK] Icono procesado: trimmed={trimmed.size} -> ICO {ico_sizes} + PNG 256x256")


def process_logo() -> None:
    src = _find_source("praetor-logo")
    raw = Image.open(src).convert("RGB")

    # Detectar bounding box de contenido no blanco
    bg = Image.new("RGB", raw.size, (255, 255, 255))
    diff = ImageChops.difference(raw, bg).convert("L")
    mask = diff.point(lambda v: 255 if v > 18 else 0)
    bbox = mask.getbbox()
    if bbox:
        pad = 24
        x0 = max(0, bbox[0] - pad)
        y0 = max(0, bbox[1] - pad)
        x1 = min(raw.width, bbox[2] + pad)
        y1 = min(raw.height, bbox[3] + pad)
        cropped_rgb = raw.crop((x0, y0, x1, y1))
    else:
        cropped_rgb = raw

    # Versión banner blanco limpio para GitHub README (funciona en light & dark mode)
    banner_w = min(1200, cropped_rgb.width)
    banner_h = max(1, int(cropped_rgb.height * (banner_w / cropped_rgb.width)))
    banner_img = cropped_rgb.resize((banner_w, banner_h), Image.Resampling.LANCZOS)
    banner_img.save(ASSETS_DIR / "praetor-logo-banner.png", format="PNG")

    # Versión transparente para cabecera de la aplicación
    transparent_logo = _flood_transparent_background(cropped_rgb, lum_thresh=232, chroma_thresh=25)
    transparent_logo = _trim_alpha(transparent_logo, pad=8)
    target_h = 160
    target_w = max(1, int(transparent_logo.width * (target_h / transparent_logo.height)))
    header_png = transparent_logo.resize((target_w, target_h), Image.Resampling.LANCZOS)

    FRONTEND_PUBLIC_DIR.mkdir(parents=True, exist_ok=True)
    header_png.save(FRONTEND_PUBLIC_DIR / "praetor-logo.png", format="PNG")
    print(f"[OK] Logo procesado: banner={banner_img.size}, header={header_png.size}")


if __name__ == "__main__":
    process_icon()
    process_logo()
