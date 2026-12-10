"""Script de empaquetado de PRAETOR DFIR para Windows (Python 3.12 Embeddable + Inno Setup)."""

from __future__ import annotations

import argparse
import os
import shutil
import struct
import subprocess
import urllib.request
import zipfile
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
INSTALLER_DIR = ROOT_DIR / "installer"
DIST_DIR = ROOT_DIR / "dist"
BUNDLE_DIR = DIST_DIR / "PRAETOR-DFIR-bundle"
FRONTEND_DIR = ROOT_DIR / "frontend"
FRONTEND_DIST = FRONTEND_DIR / "dist"
REQUIREMENTS_FILE = ROOT_DIR / "backend" / "requirements.txt"

DEFAULT_PY_VERSION = "3.12.10"
GET_PIP_URL = "https://bootstrap.pypa.io/get-pip.py"


def create_default_ico(ico_path: Path) -> None:
    """Genera un archivo .ico válido (32x32 RGBA) sin requerir dependencias externas."""
    ico_path.parent.mkdir(parents=True, exist_ok=True)
    w, h = 32, 32
    pixels = bytearray()
    # BMP DIB en ICO va de abajo a arriba (BGRA)
    for y in range(h - 1, -1, -1):
        for x in range(w):
            is_border = x < 2 or x >= w - 2 or y < 2 or y >= h - 2
            is_p = (8 <= x <= 12 and 6 <= y <= 25) or (8 <= x <= 22 and 6 <= y <= 10) or (8 <= x <= 22 and 14 <= y <= 18) or (18 <= x <= 22 and 6 <= y <= 18)
            if is_border or is_p:
                b, g, r, a = 255, 255, 255, 255
            else:
                b, g, r, a = 186, 61, 11, 255  # #0B3DBA
            pixels.extend((b, g, r, a))

    and_mask = bytes((w // 8) * h)
    bih = struct.pack("<IIIHHIIIIII", 40, w, h * 2, 1, 32, 0, len(pixels) + len(and_mask), 0, 0, 0, 0)
    image_data = bih + bytes(pixels) + and_mask
    header = struct.pack("<HHH", 0, 1, 1)
    entry = struct.pack("<BBBBHHII", w, h, 0, 0, 1, 32, len(image_data), 6 + 16)
    ico_path.write_bytes(header + entry + image_data)


def ensure_frontend_dist() -> None:
    if (FRONTEND_DIST / "index.html").is_file():
        return
    npm_bin = shutil.which("npm") or shutil.which("npm.cmd")
    if not npm_bin:
        raise RuntimeError("Node.js/npm no encontrado y frontend/dist no existe.")
    if not (FRONTEND_DIR / "node_modules").is_dir():
        subprocess.run([npm_bin, "install"], cwd=str(FRONTEND_DIR), check=True)
    subprocess.run([npm_bin, "run", "build"], cwd=str(FRONTEND_DIR), check=True)


def _download(url: str, dest: Path) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    req = urllib.request.Request(url, headers={"User-Agent": "PRAETOR-DFIR-Builder/1.0"})
    with urllib.request.urlopen(req, timeout=120) as resp, dest.open("wb") as f:
        shutil.copyfileobj(resp, f)


def _isolated_python_env() -> dict[str, str]:
    """Entorno aislado para evitar que Python Embeddable vea site-packages del usuario host."""
    env = os.environ.copy()
    env["PYTHONNOUSERSITE"] = "1"
    env.pop("PYTHONPATH", None)
    env.pop("PYTHONHOME", None)
    return env


def verify_embeddable_bundle(python_dir: Path) -> None:
    """Verifica en modo aislado (-I + PYTHONNOUSERSITE=1) que todas las dependencias viven en el bundle."""
    py_exe = python_dir / "python.exe"
    check_code = (
        "import fastapi, uvicorn, pydantic_settings, pystray, pypff, extract_msg, "
        "dissect.target, dissect.evidence, dissect.volume, dissect.ntfs, dissect.fat, dissect.extfs, dissect.apfs; "
        "print('OK')"
    )
    proc = subprocess.run(
        [str(py_exe), "-I", "-c", check_code],
        cwd=str(python_dir),
        env=_isolated_python_env(),
        capture_output=True,
        text=True,
        errors="replace",
    )
    if proc.returncode != 0 or "OK" not in proc.stdout:
        detail = (proc.stderr or proc.stdout or f"exit {proc.returncode}").strip()
        raise RuntimeError(f"Verificación aislada del bundle fallida: {detail}")
    print("[OK] Bundle Python Embeddable verificado como 100% autocontenido.")


def prepare_embeddable_python(python_dir: Path, py_version: str) -> Path:
    """Descarga Python 3.12 Embeddable, habilita site-packages e instala dependencias aisladas."""
    python_dir.mkdir(parents=True, exist_ok=True)
    site_packages = python_dir / "Lib" / "site-packages"
    site_packages.mkdir(parents=True, exist_ok=True)

    embed_url = f"https://www.python.org/ftp/python/{py_version}/python-{py_version}-embed-amd64.zip"
    zip_path = python_dir.parent / f"python-{py_version}-embed-amd64.zip"

    print(f"[*] Descargando Python {py_version} Embeddable desde {embed_url}...")
    _download(embed_url, zip_path)
    with zipfile.ZipFile(zip_path, "r") as zf:
        zf.extractall(python_dir)
    zip_path.unlink(missing_ok=True)

    # Habilitar import site y acceso a raíz de la aplicación (..) y Lib\site-packages
    pth_files = list(python_dir.glob("python*._pth"))
    for pth in pth_files:
        lines = pth.read_text(encoding="utf-8").splitlines()
        new_lines: list[str] = []
        for line in lines:
            if line.strip() == "#import site":
                new_lines.append("import site")
            else:
                new_lines.append(line)
        for extra in ("..", "Lib\\site-packages"):
            if extra not in new_lines:
                new_lines.append(extra)
        if "import site" not in new_lines:
            new_lines.append("import site")
        pth.write_text("\n".join(new_lines) + "\n", encoding="utf-8")

    py_exe = python_dir / "python.exe"
    get_pip = python_dir.parent / "get-pip.py"
    iso_env = _isolated_python_env()

    print("[*] Instalando pip y dependencias aisladas en Lib\\site-packages...")
    _download(GET_PIP_URL, get_pip)
    subprocess.run(
        [str(py_exe), str(get_pip), "--no-warn-script-location"],
        cwd=str(python_dir),
        env=iso_env,
        check=True,
    )
    get_pip.unlink(missing_ok=True)

    subprocess.run(
        [
            str(py_exe),
            "-m",
            "pip",
            "install",
            "--no-warn-script-location",
            "--no-user",
            "--target",
            str(site_packages),
            "setuptools",
            "wheel",
        ],
        cwd=str(python_dir),
        env=iso_env,
        check=True,
    )

    subprocess.run(
        [
            str(py_exe),
            "-m",
            "pip",
            "install",
            "--no-build-isolation",
            "--no-warn-script-location",
            "--no-user",
            "--upgrade",
            "--target",
            str(site_packages),
            "-r",
            str(REQUIREMENTS_FILE),
            "pystray>=0.19.5",
            "pillow>=10.0.0",
        ],
        cwd=str(python_dir),
        env=iso_env,
        check=True,
    )

    verify_embeddable_bundle(python_dir)
    return py_exe


def copy_application_files(bundle_dir: Path) -> None:
    """Copia backend/, frontend/dist/, plugins/ e installer/ al bundle sin datos locales."""
    if bundle_dir.exists():
        # Conservar python/ si ya existe en modo incremental; limpiar código
        for sub in ("backend", "frontend", "plugins", "installer"):
            target = bundle_dir / sub
            if target.exists():
                shutil.rmtree(target)
    bundle_dir.mkdir(parents=True, exist_ok=True)

    def _ignore_backend(_src: str, names: list[str]) -> set[str]:
        ignored = {"__pycache__", ".pytest_cache", "cases", "tests"}
        return {n for n in names if n in ignored or n.endswith((".pyc", ".db", ".db-wal", ".db-shm"))}

    shutil.copytree(ROOT_DIR / "backend", bundle_dir / "backend", ignore=_ignore_backend)
    shutil.copytree(FRONTEND_DIST, bundle_dir / "frontend" / "dist")
    if (ROOT_DIR / "plugins").is_dir():
        shutil.copytree(ROOT_DIR / "plugins", bundle_dir / "plugins")
    else:
        (bundle_dir / "plugins" / "custom").mkdir(parents=True, exist_ok=True)

    inst_out = bundle_dir / "installer"
    inst_out.mkdir(parents=True, exist_ok=True)
    shutil.copy2(INSTALLER_DIR / "launcher.py", inst_out / "launcher.py")
    ico_src = INSTALLER_DIR / "praetor.ico"
    if not ico_src.is_file():
        create_default_ico(ico_src)
    shutil.copy2(ico_src, inst_out / "praetor.ico")
    png_icon_src = ROOT_DIR / "frontend" / "public" / "praetor-icon.png"
    if png_icon_src.is_file():
        shutil.copy2(png_icon_src, inst_out / "praetor-icon.png")

    for fname in ("LICENSE", "README.md"):
        src = ROOT_DIR / fname
        if src.is_file():
            shutil.copy2(src, bundle_dir / fname)

    (bundle_dir / ".installed").write_text("PRAETOR-DFIR-WINDOWS-INSTALLED\n", encoding="utf-8")


def bundle_sleuthkit_windows(bundle_dir: Path) -> None:
    """Descarga y empaqueta los binarios oficiales de The Sleuth Kit para Windows (sin ventana CMD)."""
    import json as _json
    import re as _re

    tsk_dir = bundle_dir / "sleuthkit"
    if (tsk_dir / "fls.exe").is_file() or (tsk_dir / "bin" / "fls.exe").is_file():
        print("[*] Binarios Sleuth Kit ya presentes en el bundle.")
        return

    tsk_dir.mkdir(parents=True, exist_ok=True)
    # Comprobar si ya existen localmente en tools/sleuthkit
    local_tsk = ROOT_DIR / "tools" / "sleuthkit"
    if (local_tsk / "fls.exe").is_file() or (local_tsk / "bin" / "fls.exe").is_file():
        print(f"[*] Copiando binarios Sleuth Kit desde {local_tsk}...")
        shutil.copytree(local_tsk, tsk_dir, dirs_exist_ok=True)
        return

    print("[*] Descargando binarios oficiales de The Sleuth Kit (sleuthkit/sleuthkit)...")
    rel_req = urllib.request.Request(
        "https://github.com/sleuthkit/sleuthkit/releases/latest",
        headers={"User-Agent": "PRAETOR-DFIR-Builder/1.0"},
    )
    with urllib.request.urlopen(rel_req, timeout=20) as resp:
        final_url = resp.geturl()
    tag = final_url.rstrip("/").split("/")[-1]
    assets_url = f"https://github.com/sleuthkit/sleuthkit/releases/expanded_assets/{tag}"
    assets_req = urllib.request.Request(assets_url, headers={"User-Agent": "PRAETOR-DFIR-Builder/1.0"})
    with urllib.request.urlopen(assets_req, timeout=20) as resp:
        html = resp.read().decode("utf-8", errors="replace")

    matches = _re.findall(r'href="([^"]*sleuthkit-[^"]*win32\.zip)"', html, flags=_re.IGNORECASE)
    if not matches:
        # Fallback directo a API GitHub si HTML no expone el enlace
        api_req = urllib.request.Request(
            "https://api.github.com/repos/sleuthkit/sleuthkit/releases/latest",
            headers={"User-Agent": "PRAETOR-DFIR-Builder/1.0", "Accept": "application/vnd.github+json"},
        )
        with urllib.request.urlopen(api_req, timeout=20) as resp:
            data = _json.loads(resp.read().decode("utf-8", errors="replace"))
        dl_url = next(
            (str(a["browser_download_url"]) for a in (data.get("assets") or []) if _re.search(r"win32\.zip$", str(a.get("name") or ""), _re.IGNORECASE)),
            "",
        )
    else:
        href = matches[0]
        dl_url = href if href.startswith("http") else f"https://github.com{href}"

    if not dl_url:
        raise RuntimeError("No se encontró sleuthkit-*-win32.zip en las releases de sleuthkit/sleuthkit.")

    zip_path = bundle_dir / "sleuthkit-win32.zip"
    _download(dl_url, zip_path)
    with zipfile.ZipFile(zip_path, "r") as zf:
        zf.extractall(tsk_dir)
    zip_path.unlink(missing_ok=True)

    # Aplanar carpeta contenedora única (ej. sleuthkit-4.15.0-win32/)
    entries = [p for p in tsk_dir.iterdir() if p.name != "__MACOSX"]
    if len(entries) == 1 and entries[0].is_dir():
        inner = entries[0]
        for child in inner.iterdir():
            dest = tsk_dir / child.name
            if dest.exists():
                if dest.is_dir():
                    shutil.rmtree(dest)
                else:
                    dest.unlink()
            shutil.move(str(child), str(dest))
        inner.rmdir()

    if not ((tsk_dir / "fls.exe").is_file() or (tsk_dir / "bin" / "fls.exe").is_file()):
        raise RuntimeError("La extracción de Sleuth Kit no contiene fls.exe.")
    print("[OK] Binarios Sleuth Kit empaquetados en dist/PRAETOR-DFIR-bundle/sleuthkit.")


def find_inno_setup_compiler() -> Path | None:
    in_path = shutil.which("ISCC.exe") or shutil.which("iscc")
    if in_path:
        return Path(in_path)
    local_app = os.environ.get("LOCALAPPDATA", "").strip()
    local_base = Path(local_app) if local_app else (Path.home() / "AppData" / "Local")
    candidates = [
        local_base / "Programs" / "Inno Setup 6" / "ISCC.exe",
        Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")) / "Inno Setup 6" / "ISCC.exe",
        Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Inno Setup 6" / "ISCC.exe",
        Path(r"C:\Program Files\Inno Setup 6\ISCC.exe"),
        Path(r"C:\Program Files (x86)\Inno Setup 6\ISCC.exe"),
    ]
    for c in candidates:
        if c.is_file():
            return c
    return None


def build_installer(py_version: str = DEFAULT_PY_VERSION, skip_python: bool = False) -> None:
    print("==================================================")
    print("  PRAETOR DFIR — Constructor de Instalador Windows")
    print("==================================================")

    ico_path = INSTALLER_DIR / "praetor.ico"
    if not ico_path.is_file():
        create_default_ico(ico_path)

    ensure_frontend_dist()
    copy_application_files(BUNDLE_DIR)
    bundle_sleuthkit_windows(BUNDLE_DIR)

    py_dir = BUNDLE_DIR / "python"
    if not skip_python:
        if py_dir.exists():
            shutil.rmtree(py_dir)
        prepare_embeddable_python(py_dir, py_version)
    else:
        print("[*] --skip-python activo: omitiendo descarga de Python Embeddable.")

    iscc = find_inno_setup_compiler()
    iss_file = INSTALLER_DIR / "praetor.iss"
    if iscc and iss_file.is_file():
        print(f"[*] Compilando instalador con Inno Setup ({iscc})...")
        subprocess.run([str(iscc), str(iss_file)], cwd=str(INSTALLER_DIR), check=True)
        print(f"[OK] Instalador generado en: {DIST_DIR / 'PRAETOR-DFIR-Setup.exe'}")
    else:
        print(f"[OK] Bundle preparado en: {BUNDLE_DIR}")
        print("[!] Inno Setup (ISCC.exe) no detectado. Instala Inno Setup 6 y ejecuta:")
        print(f'    ISCC.exe "{iss_file}"')


def main() -> None:
    parser = argparse.ArgumentParser(description="Genera el instalador Windows de PRAETOR DFIR")
    parser.add_argument("--python-version", default=DEFAULT_PY_VERSION, help="Versión de Python 3.12 Embeddable")
    parser.add_argument("--skip-python", action="store_true", help="Prepara el bundle sin descargar Python Embeddable")
    args = parser.parse_args()
    build_installer(py_version=args.python_version, skip_python=args.skip_python)


if __name__ == "__main__":
    main()
