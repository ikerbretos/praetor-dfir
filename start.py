"""Lanzador único multiplataforma de PRAETOR DFIR."""

import shutil
import socket
import subprocess
import sys
import time
import webbrowser
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent
FRONTEND_DIR = ROOT_DIR / "frontend"
FRONTEND_DIST = FRONTEND_DIR / "dist"


def find_free_port(candidates: list[int] | None = None) -> int:
    """Prueba hacer bind() en una lista de puertos y devuelve el primero disponible."""
    ports = candidates or [8765]
    for port in ports:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            try:
                s.bind(("127.0.0.1", port))
                return port
            except OSError:
                continue
    raise RuntimeError(f"Ninguno de los puertos {ports} está disponible.")


def main() -> None:
    print("==========================================")
    print("  PRAETOR DFIR — Rigor pericial.")
    print("==========================================")

    port = find_free_port()

    if FRONTEND_DIST.is_dir():
        url = f"http://127.0.0.1:{port}"
        print(f"[*] Modo producción: sirviendo frontend compilado desde {url}")
        webbrowser.open(url)
        subprocess.run([sys.executable, "-m", "uvicorn", "backend.main:app", "--host", "127.0.0.1", "--port", str(port)], cwd=str(ROOT_DIR))
        return

    node_bin = shutil.which("npm")
    if node_bin:
        if not (FRONTEND_DIR / "node_modules").is_dir():
            print("[*] Instalando dependencias del frontend (npm install)...")
            subprocess.run([node_bin, "install"], cwd=str(FRONTEND_DIR), check=True)
        print(f"[*] Modo desarrollo: iniciando Backend ({port}) + Frontend Vite (5173)...")
        backend_proc = subprocess.Popen(
            [sys.executable, "-m", "uvicorn", "backend.main:app", "--host", "127.0.0.1", "--port", str(port)],
            cwd=str(ROOT_DIR),
        )
        time.sleep(1.5)
        webbrowser.open("http://127.0.0.1:5173")
        try:
            subprocess.run([node_bin, "run", "dev"], cwd=str(FRONTEND_DIR))
        finally:
            backend_proc.terminate()
    else:
        url = f"http://127.0.0.1:{port}/docs"
        print("[!] Node.js/npm no encontrado y frontend/dist no existe.")
        print(f"[*] Arrancando Backend API en {url}")
        webbrowser.open(url)
        subprocess.run([sys.executable, "-m", "uvicorn", "backend.main:app", "--host", "127.0.0.1", "--port", str(port)], cwd=str(ROOT_DIR))


if __name__ == "__main__":
    main()

