"""Launcher de escritorio sin consola y con icono en bandeja del sistema para PRAETOR DFIR."""

from __future__ import annotations

import os
import socket
import sys
import threading
import time
import urllib.error
import urllib.request
import webbrowser
from pathlib import Path

APP_ROOT = Path(__file__).resolve().parent.parent
if str(APP_ROOT) not in sys.path:
    sys.path.insert(0, str(APP_ROOT))

# Activar modo instalado y aislar site-packages antes de importar backend
os.environ.setdefault("PRAETOR_INSTALLED", "1")
os.environ.setdefault("PYTHONNOUSERSITE", "1")


def _get_data_dir() -> Path:
    if sys.platform == "win32":
        local = os.environ.get("LOCALAPPDATA", "").strip()
        base = Path(local) if local else (Path.home() / "AppData" / "Local")
        return base / "PRAETOR-DFIR"
    return Path.home() / ".local" / "share" / "PRAETOR-DFIR"


def _setup_headless_logging(logs_dir: Path) -> None:
    logs_dir.mkdir(parents=True, exist_ok=True)
    log_path = logs_dir / "praetor_launcher.log"
    if sys.stdout is None or sys.stderr is None:
        log_f = open(log_path, "a", encoding="utf-8", buffering=1)
        if sys.stdout is None:
            sys.stdout = log_f  # type: ignore[assignment]
        if sys.stderr is None:
            sys.stderr = log_f  # type: ignore[assignment]


def _find_free_port(start_port: int = 8765, max_tries: int = 25) -> int:
    for port in range(start_port, start_port + max_tries):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            try:
                s.bind(("127.0.0.1", port))
                return port
            except OSError:
                continue
    raise RuntimeError("No hay puertos locales disponibles desde 8765.")


def _wait_for_health(base_url: str, timeout_sec: float = 40.0) -> bool:
    deadline = time.monotonic() + timeout_sec
    health_url = f"{base_url}/api/health"
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(health_url, timeout=2) as r:
                if r.status == 200:
                    return True
        except (urllib.error.URLError, TimeoutError, OSError):
            pass
        time.sleep(0.3)
    return False


def _create_tray_image():
    from PIL import Image

    inst_dir = Path(__file__).resolve().parent
    candidates = [
        inst_dir / "praetor-icon.png",
        inst_dir / "praetor.ico",
        APP_ROOT / "frontend" / "dist" / "praetor-icon.png",
        APP_ROOT / "frontend" / "public" / "praetor-icon.png",
    ]
    for cand in candidates:
        if cand.is_file():
            try:
                img = Image.open(cand).convert("RGBA")
                return img.resize((64, 64), Image.Resampling.LANCZOS)
            except Exception:
                continue

    return Image.new("RGBA", (64, 64), (16, 24, 43, 255))


def main() -> None:
    data_dir = _get_data_dir()
    _setup_headless_logging(data_dir / "logs")

    import uvicorn
    from backend.main import app

    port = _find_free_port(8765)
    base_url = f"http://127.0.0.1:{port}"

    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="info")
    server = uvicorn.Server(config)

    server_thread = threading.Thread(target=server.run, daemon=True)
    server_thread.start()

    if _wait_for_health(base_url):
        webbrowser.open(base_url)

    def _shutdown() -> None:
        server.should_exit = True
        server_thread.join(timeout=5)

    try:
        import pystray  # type: ignore

        def on_open(icon, item) -> None:  # noqa: ARG001
            webbrowser.open(base_url)

        def on_open_data(icon, item) -> None:  # noqa: ARG001
            data_dir.mkdir(parents=True, exist_ok=True)
            if sys.platform == "win32":
                os.startfile(str(data_dir))  # type: ignore[attr-defined]

        def on_exit(icon, item) -> None:  # noqa: ARG001
            _shutdown()
            icon.stop()

        tray_icon = pystray.Icon(
            "PRAETOR-DFIR",
            _create_tray_image(),
            f"PRAETOR DFIR ({base_url})",
            menu=pystray.Menu(
                pystray.MenuItem("Abrir PRAETOR DFIR", on_open, default=True),
                pystray.MenuItem("Abrir carpeta de datos", on_open_data),
                pystray.MenuItem("Cerrar servidor", on_exit),
            ),
        )
        tray_icon.run()
    except ImportError:
        # Fallback limpio sin pystray: esperar mientras el servidor esté activo
        try:
            while server_thread.is_alive():
                time.sleep(0.5)
        except KeyboardInterrupt:
            _shutdown()


if __name__ == "__main__":
    main()
