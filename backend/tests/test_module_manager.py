"""Pruebas unitarias para el Gestor Nativo de Módulos (GitHub Web Fallback, caché en disco, ZIP y actualizaciones)."""

from __future__ import annotations

import io
import json
import sys
import urllib.error
import zipfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from backend.core import tool_installer
from backend.core.config import settings
from backend.main import app
from backend.modules.registry import PluginRegistry, register_builtin_plugins


def _make_zip_bytes(entries: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return buf.getvalue()


class _FakeHTTPResponse:
    def __init__(self, body: bytes, status: int = 200, final_url: str = "") -> None:
        self._buf = io.BytesIO(body)
        self.status = status
        self._final_url = final_url
        self.headers = {"Content-Length": str(len(body))}

    def geturl(self) -> str:
        return self._final_url

    def read(self, n: int = -1) -> bytes:
        return self._buf.read(n)

    def __enter__(self) -> _FakeHTTPResponse:
        return self

    def __exit__(self, *args: object) -> None:
        return None


def test_kape_removed_and_modules_have_auto_install_metadata() -> None:
    statuses = tool_installer.plugin_registry.list_statuses()
    by_id = {s["module_id"]: s for s in statuses}
    assert "kape" not in by_id

    for mid, st in by_id.items():
        assert st["download_url"] == "", f"{mid} no debe exponer enlaces externos manuales"
        if st.get("category") == "custom":
            continue
        method = st.get("install_method")
        assert method in ("github", "direct_url", "pip", "builtin")
        if method != "builtin":
            has_source = bool(st.get("github_repo")) or bool(st.get("direct_url")) or method == "pip"
            assert has_source, f"{mid} debe tener fuente de descarga automática"


def test_web_fallback_and_disk_cache_without_token(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    tools_dir = tmp_path / "tools"
    monkeypatch.setattr(tool_installer, "TOOLS_DIR", tools_dir)
    monkeypatch.setattr(settings, "global_db_path", tmp_path / "reg.db")
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    monkeypatch.setattr(settings, "github_token", "")
    tool_installer.clear_github_cache()

    isolated_reg = PluginRegistry(global_db_path=tmp_path / "reg.db")
    register_builtin_plugins(isolated_reg)
    monkeypatch.setattr(tool_installer, "plugin_registry", isolated_reg)

    exe_name = "hayabusa.exe" if sys.platform == "win32" else "hayabusa"
    zip_bytes = _make_zip_bytes({
        f"hayabusa-2.17.0-win-x64/{exe_name}": b"MZ_FAKE_HAYABUSA",
        "hayabusa-2.17.0-win-x64/rules/sigma.yml": b"title: test\n",
    })

    calls = {"web_latest": 0, "expanded": 0, "download": 0, "api": 0}
    current_tag = {"tag": "v2.17.0"}

    def fake_urlopen(req, timeout=10):  # noqa: ANN001, ARG001
        url = req.full_url if hasattr(req, "full_url") else str(req)
        if "api.github.com" in url:
            calls["api"] += 1
            raise AssertionError("No debe llamarse a api.github.com cuando no hay GITHUB_TOKEN")
        if url == "https://github.com/Yamato-Security/hayabusa/releases/latest":
            calls["web_latest"] += 1
            tag = current_tag["tag"]
            return _FakeHTTPResponse(
                b"<html>Redirecting</html>",
                final_url=f"https://github.com/Yamato-Security/hayabusa/releases/tag/{tag}",
            )
        if f"/Yamato-Security/hayabusa/releases/expanded_assets/{current_tag['tag']}" in url:
            calls["expanded"] += 1
            tag = current_tag["tag"]
            html = (
                f'<a href="/Yamato-Security/hayabusa/releases/download/{tag}/hayabusa-2.17.0-win-x64.zip">'
                f"hayabusa-2.17.0-win-x64.zip</a>"
            ).encode("utf-8")
            return _FakeHTTPResponse(html, final_url=url)
        if url == "https://github.com/Yamato-Security/hayabusa/releases/download/v2.17.0/hayabusa-2.17.0-win-x64.zip":
            calls["download"] += 1
            return _FakeHTTPResponse(zip_bytes, final_url=url)
        raise AssertionError(f"URL inesperada en test: {url}")

    with patch("backend.core.tool_installer.get_host_os_arch", return_value=("windows", "x64")), \
         patch("backend.core.tool_installer.urllib.request.urlopen", side_effect=fake_urlopen):
        # 1. Buscar actualizaciones resuelve por vía web y escribe caché en disco
        rel = tool_installer.fetch_github_latest_release("Yamato-Security/hayabusa", force_refresh=False)
        assert rel["ok"] is True
        assert rel["version"] == "2.17.0"
        assert calls["api"] == 0
        assert calls["web_latest"] == 1
        assert calls["expanded"] == 1
        assert tool_installer.get_releases_cache_path().is_file()

        # 2. Simular reinicio limpiando SOLO caché en RAM; instalar debe reutilizar tools/releases_cache.json
        tool_installer.clear_github_cache(clear_disk=False)
        res = tool_installer.install_module("hayabusa")

    assert res["status"] == "installed"
    assert res["installed_version"] == "2.17.0"
    assert calls["web_latest"] == 1  # No volvió a consultar GitHub!
    assert calls["expanded"] == 1
    assert calls["download"] == 1
    assert (tools_dir / "hayabusa" / exe_name).is_file()
    assert (tools_dir / "hayabusa" / "rules" / "sigma.yml").is_file()

    # 3. Verificar manifiesto y detección de versión nueva al forzar refresco
    manifest = tool_installer.load_manifest()
    assert manifest["modules"]["hayabusa"]["installed_version"] == "2.17.0"
    current_tag["tag"] = "v2.18.0"
    with patch("backend.core.tool_installer.urllib.request.urlopen", side_effect=fake_urlopen):
        rel_fresh = tool_installer.fetch_github_latest_release("Yamato-Security/hayabusa", force_refresh=True)
    assert rel_fresh["version"] == "2.18.0"
    assert tool_installer.is_newer_version("2.17.0", "2.18.0") is True
    assert tool_installer.is_newer_version("2.18.0", "2.18.0") is False


def test_api_403_rate_limit_falls_back_to_web_release(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    tools_dir = tmp_path / "tools"
    monkeypatch.setattr(tool_installer, "TOOLS_DIR", tools_dir)
    monkeypatch.setattr(settings, "global_db_path", tmp_path / "reg.db")
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_dummy_rate_limited_token")
    tool_installer.clear_github_cache()

    calls = {"api": 0, "web": 0, "expanded": 0}

    def fake_urlopen(req, timeout=10):  # noqa: ANN001, ARG001
        url = req.full_url if hasattr(req, "full_url") else str(req)
        if "api.github.com/repos/WithSecureOpenSource/chainsaw/releases/latest" in url:
            calls["api"] += 1
            raise urllib.error.HTTPError(
                url=url,
                code=403,
                msg="rate limit exceeded",
                hdrs={},  # type: ignore[arg-type]
                fp=io.BytesIO(b'{"message":"API rate limit exceeded"}'),
            )
        if url == "https://github.com/WithSecureOpenSource/chainsaw/releases/latest":
            calls["web"] += 1
            return _FakeHTTPResponse(
                b"",
                final_url="https://github.com/WithSecureOpenSource/chainsaw/releases/tag/v2.10.1",
            )
        if url == "https://github.com/WithSecureOpenSource/chainsaw/releases/expanded_assets/v2.10.1":
            calls["expanded"] += 1
            html = (
                b'<a href="/WithSecureOpenSource/chainsaw/releases/download/v2.10.1/'
                b'chainsaw_x86_64-pc-windows-msvc.zip">chainsaw</a>'
            )
            return _FakeHTTPResponse(html, final_url=url)
        raise AssertionError(f"URL inesperada en test 403 fallback: {url}")

    with patch("backend.core.tool_installer.urllib.request.urlopen", side_effect=fake_urlopen):
        rel = tool_installer.fetch_github_latest_release("WithSecureOpenSource/chainsaw", force_refresh=True)

    assert rel["ok"] is True
    assert rel["version"] == "2.10.1"
    assert rel["source"] == "github_web"
    assert len(rel["assets"]) == 1
    assert rel["assets"][0]["browser_download_url"] == (
        "https://github.com/WithSecureOpenSource/chainsaw/releases/download/v2.10.1/chainsaw_x86_64-pc-windows-msvc.zip"
    )
    assert calls == {"api": 1, "web": 1, "expanded": 1}


def test_direct_url_modules_do_not_query_github_releases(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    tools_dir = tmp_path / "tools"
    monkeypatch.setattr(tool_installer, "TOOLS_DIR", tools_dir)
    monkeypatch.setattr(settings, "global_db_path", tmp_path / "reg.db")
    tool_installer.clear_github_cache()

    queried_repos: list[str] = []

    def fake_fetch(repo: str, force_refresh: bool = False) -> dict:  # noqa: ARG001
        queried_repos.append(repo)
        return {"ok": True, "repo": repo, "tag_name": "v1.0.0", "version": "1.0.0", "assets": [], "error": ""}

    with patch("backend.core.tool_installer.fetch_github_latest_release", side_effect=fake_fetch):
        items = tool_installer.get_all_modules_status(force_refresh=False)

    assert len(items) >= 28
    # Ninguna de las 12 EZ Tools (direct_url) ni ExifTool (direct_url) debe consultar GitHub
    for ez_repo in ("EricZimmerman/MFTECmd", "EricZimmerman/RECmd", "EricZimmerman/evtx", "exiftool/exiftool"):
        assert ez_repo not in queried_repos


def test_format_short_version_strips_commit_metadata() -> None:
    assert tool_installer.format_short_version("2026.11.1+2612386abc123") == "2026.11.1"
    assert tool_installer.format_short_version("v2026.11.1+deadbeef") == "v2026.11.1"
    assert tool_installer.format_short_version("2.17.0") == "2.17.0"


def test_zip_slip_protection_blocks_path_traversal(tmp_path: Path) -> None:
    evil_zip = tmp_path / "evil.zip"
    evil_zip.write_bytes(_make_zip_bytes({"../../evil.txt": b"pwned"}))
    with pytest.raises(ValueError, match="Path Traversal"):
        tool_installer.safe_extract_zip(evil_zip, tmp_path / "dest")


def test_autodetect_reads_version_from_local_binary(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    tools_dir = tmp_path / "tools"
    (tools_dir / "hayabusa").mkdir(parents=True)
    fake_bin = tools_dir / "hayabusa" / ("hayabusa.exe" if sys.platform == "win32" else "hayabusa")
    fake_bin.write_bytes(b"FAKE")

    monkeypatch.setattr(tool_installer, "TOOLS_DIR", tools_dir)
    monkeypatch.setattr(tool_installer.settings, "tools_dir", tools_dir)
    isolated_reg = PluginRegistry(global_db_path=tmp_path / "reg.db")
    register_builtin_plugins(isolated_reg)
    monkeypatch.setattr(tool_installer, "plugin_registry", isolated_reg)

    fake_proc = SimpleNamespace(stdout="hayabusa v2.16.4\n", stderr="", returncode=0)
    with patch("backend.core.tool_installer.subprocess.run", return_value=fake_proc):
        res = tool_installer.auto_discover_tools()

    assert "hayabusa" in res["updated_modules"]
    manifest = tool_installer.load_manifest()
    assert manifest["modules"]["hayabusa"]["installed_version"] == "2.16.4"


def test_modules_endpoints_and_system_update_check(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    tools_dir = tmp_path / "tools"
    monkeypatch.setattr(tool_installer, "TOOLS_DIR", tools_dir)
    monkeypatch.setattr(settings, "global_db_path", tmp_path / "reg.db")
    tool_installer.clear_github_cache()

    def fake_fetch(repo: str, force_refresh: bool = False) -> dict:  # noqa: ARG001
        if repo == settings.github_repo:
            return {
                "ok": True,
                "repo": repo,
                "tag_name": "v2.0.0",
                "version": "2.0.0",
                "published_at": "2026-12-08T12:00:00Z",
                "html_url": "https://github.com/ikerbretos/praetor-dfir/releases/tag/v2.0.0",
                "body": "Release de prueba",
                "assets": [],
                "error": "",
            }
        return {
            "ok": True,
            "repo": repo,
            "tag_name": "v9.9.9",
            "version": "9.9.9",
            "published_at": "2026-12-08T12:00:00Z",
            "html_url": f"https://github.com/{repo}/releases/tag/v9.9.9",
            "assets": [],
            "error": "",
        }

    client = TestClient(app)
    with patch("backend.core.tool_installer.fetch_github_latest_release", side_effect=fake_fetch):
        st_resp = client.get("/api/modules/status")
        assert st_resp.status_code == 200
        st_data = st_resp.json()
        assert st_data["total"] >= 28
        assert all(m["module_id"] != "kape" for m in st_data["modules"])

        chk_resp = client.post("/api/modules/check-updates")
        assert chk_resp.status_code == 200
        assert "updates_count" in chk_resp.json()

        sys_resp = client.get("/api/system/update-check")
        assert sys_resp.status_code == 200
        sys_data = sys_resp.json()
        assert sys_data["current_version"] == settings.app_version
        assert sys_data["latest_version"] == "2.0.0"
        assert sys_data["update_available"] is True

    # 404 para módulo inexistente
    bad_inst = client.post("/api/modules/nonexistent_mod/install")
    assert bad_inst.status_code == 404

    # Guardar y enmascarar GITHUB_TOKEN en BD temporal
    put_tok = client.put("/api/settings/github", json={"github_token": "ghp_1234567890abcdef"})
    assert put_tok.status_code == 200
    assert put_tok.json()["has_token"] is True
    assert put_tok.json()["github_token"] == "ghp_...cdef"


def test_installer_icon_generation(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from installer.build_windows_installer import (
        create_default_ico,
        find_inno_setup_compiler,
        prepare_embeddable_python,
    )

    ico = tmp_path / "praetor.ico"
    create_default_ico(ico)
    assert ico.is_file()
    assert ico.read_bytes()[:4] == b"\x00\x00\x01\x00"

    # Verificar detección de ISCC.exe en %LOCALAPPDATA%\Programs\Inno Setup 6\
    local_app = tmp_path / "localappdata"
    iscc_fake = local_app / "Programs" / "Inno Setup 6" / "ISCC.exe"
    iscc_fake.parent.mkdir(parents=True)
    iscc_fake.write_bytes(b"MZ")
    monkeypatch.setenv("LOCALAPPDATA", str(local_app))
    monkeypatch.setattr("installer.build_windows_installer.shutil.which", lambda _name: None)
    assert find_inno_setup_compiler() == iscc_fake

    # Verificar aislamiento en prepare_embeddable_python (PYTHONNOUSERSITE=1, --target, ._pth, -I check)
    py_dir = tmp_path / "bundle_python"
    fake_embed_zip = _make_zip_bytes({"python312._pth": b"python312.zip\n.\n#import site\n", "python.exe": b"MZ"})
    recorded_cmds: list[tuple[list[str], dict[str, str]]] = []

    def fake_download(url: str, dest: Path) -> None:
        dest.parent.mkdir(parents=True, exist_ok=True)
        if url.endswith(".zip"):
            dest.write_bytes(fake_embed_zip)
        else:
            dest.write_bytes(b"# get-pip")

    def fake_run(cmd, cwd=None, env=None, check=False, capture_output=False, text=False, errors=None):  # noqa: ANN001, ARG001
        recorded_cmds.append((list(cmd), dict(env or {})))
        return SimpleNamespace(returncode=0, stdout="OK\n", stderr="")

    with patch("installer.build_windows_installer._download", side_effect=fake_download), \
         patch("installer.build_windows_installer.subprocess.run", side_effect=fake_run):
        prepare_embeddable_python(py_dir, "3.12.10")

    pth_text = (py_dir / "python312._pth").read_text(encoding="utf-8")
    assert "import site" in pth_text
    assert "#import site" not in pth_text
    assert "Lib\\site-packages" in pth_text

    assert len(recorded_cmds) == 4
    build_tools_cmd, build_tools_env = recorded_cmds[1]
    assert build_tools_env.get("PYTHONNOUSERSITE") == "1"
    assert "--target" in build_tools_cmd
    assert str(py_dir / "Lib" / "site-packages") in build_tools_cmd
    assert "--no-user" in build_tools_cmd
    assert "setuptools" in build_tools_cmd
    assert "wheel" in build_tools_cmd

    pip_cmd, pip_env = recorded_cmds[2]
    assert pip_env.get("PYTHONNOUSERSITE") == "1"
    assert "--no-build-isolation" in pip_cmd
    assert "--target" in pip_cmd
    assert str(py_dir / "Lib" / "site-packages") in pip_cmd
    assert "--no-user" in pip_cmd

    verify_cmd, verify_env = recorded_cmds[3]
    assert "-I" in verify_cmd
    assert verify_env.get("PYTHONNOUSERSITE") == "1"


def test_modules_listing_endpoints_never_invoke_subprocess(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import time

    tools_dir = tmp_path / "tools"
    (tools_dir / "ez_tools").mkdir(parents=True)
    (tools_dir / "ez_tools" / "LECmd.exe").write_bytes(b"MZ")
    monkeypatch.setattr(tool_installer, "TOOLS_DIR", tools_dir)

    client = TestClient(app)

    def forbid_subprocess(*args, **kwargs):  # noqa: ANN002, ANN003
        raise AssertionError(f"subprocess prohibido al listar módulos: {args}")

    with patch("subprocess.run", side_effect=forbid_subprocess), \
         patch("subprocess.Popen", side_effect=forbid_subprocess):
        # Primera llamada (fría) sin subprocesos
        assert client.get("/api/modules").status_code == 200
        # Llamadas cacheadas: < 50 ms
        t0 = time.perf_counter()
        r1 = client.get("/api/modules")
        dt1 = (time.perf_counter() - t0) * 1000
        assert r1.status_code == 200
        assert isinstance(r1.json(), list)

        t1 = time.perf_counter()
        r2 = client.get("/api/modules/status")
        dt2 = (time.perf_counter() - t1) * 1000
        assert r2.status_code == 200
        assert r2.json()["total"] >= 28
        assert dt1 < 50 and dt2 < 50


def test_install_batch_endpoint_installs_selected_modules(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import time

    tools_dir = tmp_path / "tools"
    monkeypatch.setattr(tool_installer, "TOOLS_DIR", tools_dir)
    with tool_installer._STATE_LOCK:
        tool_installer.INSTALL_STATE["running"] = False

    client = TestClient(app)
    assert client.post("/api/modules/install-batch", json={"module_ids": []}).status_code == 422
    assert client.post("/api/modules/install-batch", json={"module_ids": ["no_existe"]}).status_code == 404

    installed_calls: list[str] = []

    def fake_install(mid: str) -> dict:
        installed_calls.append(mid)
        return {"status": "installed", "module_id": mid, "installed_version": "1.0.0", "binary_path": str(tools_dir / mid)}

    with patch("backend.core.tool_installer.install_module", side_effect=fake_install), \
         patch("backend.core.tool_installer.auto_discover_tools", return_value={"installed_count": 2}):
        resp = client.post("/api/modules/install-batch", json={"module_ids": ["hayabusa", "chainsaw"]})
        assert resp.status_code == 200
        data = resp.json()
        assert data["status"] == "started"
        assert data["queued"] == ["hayabusa", "chainsaw"]
        assert data["total"] == 2

        deadline = time.monotonic() + 5.0
        st = {}
        while time.monotonic() < deadline:
            st = client.get("/api/modules/tools/install-status").json()
            if not st.get("running") and st.get("completed_count") == 2:
                break
            time.sleep(0.05)

    assert installed_calls == ["hayabusa", "chainsaw"]
    assert st.get("success_count") == 2
    assert st.get("error_count") == 0


def test_run_modules_emits_task_id_and_completed_artifact_count(tmp_path: Path) -> None:
    import time
    from backend.api.ws import case_manager as ws_cm

    case = ws_cm.create_case("EXP-LIVE-01", "Test Live Status", "Perito")
    cid = case["case_id"]
    try:
        eml = tmp_path / "muestra_forense_phishing.eml"
        eml.write_text(
            "From: attacker@evil.test\nTo: victim@corp.test\nSubject: Urgente\nDate: Mon, 01 Dec 2026 10:00:00 +0000\n\nAdjunto\n",
            encoding="utf-8",
        )
        ev = ws_cm.register_evidence(cid, eml.name, str(eml), "raw", actor="Perito")

        client = TestClient(app)
        run_resp = client.post(
            f"/api/cases/{cid}/run-modules",
            json={
                "evidence_id": ev["evidence_id"],
                "evidence_path": str(eml),
                "selected_modules": ["email_parser"],
                "actor": "Perito",
            },
        )
        assert run_resp.status_code == 200
        run_data = run_resp.json()
        assert run_data["status"] == "queued"
        task_id = run_data["task_id"]
        assert task_id

        deadline = time.monotonic() + 10.0
        st = {}
        while time.monotonic() < deadline:
            st = client.get(f"/api/cases/{cid}/analysis-status").json()
            if st.get("status") in ("completed", "error"):
                break
            time.sleep(0.05)

        assert st["task_id"] == task_id
        assert st["status"] == "completed"
        assert st["total_artifacts"] >= 1
        assert st["module_states"]["email_parser"]["status"] == "completed"
        assert st["module_states"]["email_parser"]["records_ingested"] >= 1
        assert any("email" in e["message"].lower() or "correo" in e["message"].lower() for e in st["events"])
    finally:
        ws_cm.delete_case(cid)
