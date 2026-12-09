"""Lanzador Zero-Config multiplataforma de PRAETOR DFIR."""

from __future__ import annotations

import argparse
import hashlib
import importlib
import shutil
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
import webbrowser
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent
BACKEND_DIR = ROOT_DIR / "backend"
REQUIREMENTS_FILE = BACKEND_DIR / "requirements.txt"
FRONTEND_DIR = ROOT_DIR / "frontend"
FRONTEND_DIST = FRONTEND_DIR / "dist"
VENV_DIR = ROOT_DIR / ".venv"


def _req_hash_file() -> Path:
    if VENV_DIR.is_dir():
        return VENV_DIR / ".req_hash"
    return ROOT_DIR / ".req_hash"


def _compute_file_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def ensure_backend_dependencies() -> None:
    """Verifica backend/requirements.txt mediante hash e imports clave e instala si falta algo."""
    if not REQUIREMENTS_FILE.is_file():
        return

    key_imports = ("fastapi", "uvicorn", "pydantic_settings", "yaml", "httpx", "jinja2")
    missing_import = False
    for mod in key_imports:
        try:
            importlib.import_module(mod)
        except ImportError:
            missing_import = True
            break

    expected_hash = _compute_file_sha256(REQUIREMENTS_FILE)
    hash_path = _req_hash_file()
    stored_hash = hash_path.read_text(encoding="utf-8").strip() if hash_path.is_file() else ""

    if not missing_import and stored_hash == expected_hash:
        return

    print("[*] Verificando e instalando dependencias Python de backend/requirements.txt...")
    subprocess.run(
        [sys.executable, "-m", "pip", "install", "-r", str(REQUIREMENTS_FILE)],
        cwd=str(ROOT_DIR),
        check=True,
    )
    hash_path.parent.mkdir(parents=True, exist_ok=True)
    hash_path.write_text(expected_hash, encoding="utf-8")


def _find_npm() -> str | None:
    return shutil.which("npm") or shutil.which("npm.cmd")


def ensure_frontend_built() -> bool:
    """Compila frontend/dist automáticamente si no existe index.html."""
    if (FRONTEND_DIST / "index.html").is_file():
        return True

    npm_bin = _find_npm()
    if not npm_bin:
        print("[!] Node.js/npm no encontrado y frontend/dist no existe.")
        return False

    if not (FRONTEND_DIR / "node_modules").is_dir():
        print("[*] Instalando dependencias del frontend (npm install)...")
        subprocess.run([npm_bin, "install"], cwd=str(FRONTEND_DIR), check=True)

    print("[*] Compilando interfaz web (npm run build)...")
    subprocess.run([npm_bin, "run", "build"], cwd=str(FRONTEND_DIR), check=True)
    return (FRONTEND_DIST / "index.html").is_file()


def find_free_port(start_port: int = 8765, max_tries: int = 25) -> int:
    """Busca un puerto TCP libre en 127.0.0.1 comenzando desde start_port."""
    for port in range(start_port, start_port + max_tries):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            try:
                s.bind(("127.0.0.1", port))
                return port
            except OSError:
                continue
    raise RuntimeError(f"No se encontró ningún puerto libre entre {start_port} y {start_port + max_tries - 1}.")


def wait_for_health(url: str, proc: subprocess.Popen[bytes] | None = None, timeout_sec: float = 45.0) -> bool:
    """Hace polling a GET /api/health hasta recibir HTTP 200 OK."""
    deadline = time.monotonic() + timeout_sec
    health_url = f"{url.rstrip('/')}/api/health"
    while time.monotonic() < deadline:
        if proc is not None and proc.poll() is not None:
            return False
        try:
            with urllib.request.urlopen(health_url, timeout=2) as resp:
                if resp.status == 200:
                    return True
        except (urllib.error.URLError, TimeoutError, OSError):
            pass
        time.sleep(0.35)
    return False


def main() -> None:
    parser = argparse.ArgumentParser(description="Lanzador Zero-Config de PRAETOR DFIR")
    parser.add_argument("--dev", action="store_true", help="Inicia backend + servidor Vite en caliente sin compilar dist")
    parser.add_argument("--no-browser", action="store_true", help="No abrir el navegador automáticamente")
    parser.add_argument("--port", type=int, default=8765, help="Puerto inicial preferido (por defecto 8765)")
    args = parser.parse_args()

    print("==========================================")
    print("  PRAETOR DFIR — Rigor pericial.")
    print("==========================================")

    ensure_backend_dependencies()
    port = find_free_port(start_port=args.port)
    base_url = f"http://127.0.0.1:{port}"

    if args.dev:
        npm_bin = _find_npm()
        if not npm_bin:
            raise RuntimeError("Se requiere Node.js/npm para ejecutar en modo --dev.")
        if not (FRONTEND_DIR / "node_modules").is_dir():
            print("[*] Instalando dependencias del frontend (npm install)...")
            subprocess.run([npm_bin, "install"], cwd=str(FRONTEND_DIR), check=True)
        print(f"[*] Modo desarrollo: Backend ({port}) + Frontend Vite (5173)...")
        backend_proc = subprocess.Popen(
            [sys.executable, "-m", "uvicorn", "backend.main:app", "--host", "127.0.0.1", "--port", str(port)],
            cwd=str(ROOT_DIR),
        )
        try:
            if wait_for_health(base_url, proc=backend_proc) and not args.no_browser:
                webbrowser.open("http://127.0.0.1:5173")
            subprocess.run([npm_bin, "run", "dev"], cwd=str(FRONTEND_DIR))
        finally:
            backend_proc.terminate()
            backend_proc.wait(timeout=5)
        return

    has_dist = ensure_frontend_built()
    target_url = base_url if has_dist else f"{base_url}/docs"
    mode_label = "producción integrada" if has_dist else "solo API (sin frontend/dist)"
    print(f"[*] Modo {mode_label}: iniciando servidor en {base_url}...")

    backend_proc = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "backend.main:app", "--host", "127.0.0.1", "--port", str(port)],
        cwd=str(ROOT_DIR),
    )
    try:
        if wait_for_health(base_url, proc=backend_proc):
            print(f"[OK] Servidor listo en {target_url}")
            if not args.no_browser:
                webbrowser.open(target_url)
        else:
            print("[!] Tiempo de espera agotado comprobando /api/health.")
        backend_proc.wait()
    except KeyboardInterrupt:
        print("\n[*] Deteniendo PRAETOR DFIR...")
        backend_proc.terminate()
        try:
            backend_proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            backend_proc.kill()


if __name__ == "__main__":
    main()
