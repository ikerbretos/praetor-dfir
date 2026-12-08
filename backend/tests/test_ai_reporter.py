"""Pruebas unitarias del motor multi-proveedor IA (Gemini, OpenAI-compatible, enmascaramiento y errores HTTP)."""

from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient
import httpx

from backend.core import database as db_mod
from backend.core.ai_reporter import _call_llm, check_ai_connection
from backend.main import app


def _make_response(status_code: int, json_body: dict, url: str = "https://example.test/v1/chat/completions") -> httpx.Response:
    req = httpx.Request("POST", url)
    return httpx.Response(status_code=status_code, json=json_body, request=req)


def test_gemini_and_openai_compatible_with_httpx_mocks() -> None:
    def fake_post(self, url, json=None, headers=None, **kwargs):
        if "generativelanguage.googleapis.com" in str(url):
            assert headers.get("Authorization") == "Bearer AIzaFakeKey123456"
            return _make_response(200, {"candidates": []} if "generateContent" in str(url) else {"choices": [{"message": {"content": "Resumen Gemini OK"}}]}, str(url))
        assert headers.get("Authorization") == "Bearer sk-openai-test"
        return _make_response(200, {"choices": [{"message": {"content": "Resumen OpenAI OK"}}]}, str(url))

    with patch.object(httpx.Client, "post", fake_post):
        txt_g, used_g, warn_g = _call_llm(
            "Resume",
            provider="gemini",
            model_name="gemini-2.5-flash",
            base_url="https://generativelanguage.googleapis.com/v1beta/openai",
            api_key="AIzaFakeKey123456",
        )
        assert txt_g == "Resumen Gemini OK"
        assert used_g == "gemini:gemini-2.5-flash"
        assert warn_g == ""

        txt_o, used_o, warn_o = _call_llm(
            "Resume",
            provider="openai_compatible",
            model_name="gpt-4o-mini",
            base_url="https://api.openai.com/v1",
            api_key="sk-openai-test",
        )
        assert txt_o == "Resumen OpenAI OK"
        assert used_o == "openai_compatible:gpt-4o-mini"
        assert warn_o == ""


def test_ai_http_401_and_429_error_handling_and_test_endpoint() -> None:
    def fake_401(self, url, **kwargs):
        return _make_response(401, {"error": "Unauthorized"}, str(url))

    with patch.object(httpx.Client, "post", fake_401):
        res_401 = check_ai_connection("openai_compatible", "gpt-4o-mini", "https://api.openai.com/v1", "sk-bad-secret-9999")
    assert res_401["ok"] is False
    assert "401" in res_401["error"]
    assert "sk-bad-secret-9999" not in res_401["error"]

    def fake_429(self, url, **kwargs):
        return _make_response(429, {"error": "Quota exceeded"}, str(url))

    with patch.object(httpx.Client, "post", fake_429):
        txt, used, warn = _call_llm("Hola", "gemini", "gemini-2.5-flash", "https://generativelanguage.googleapis.com/v1beta/openai", "AIzaSecret123456")
    assert txt is None
    assert used == "deterministic_fallback"
    assert "429" in warn
    assert "AIzaSecret123456" not in warn


def test_settings_api_key_masking_and_ai_test_endpoint(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(db_mod.settings, "global_db_path", tmp_path / "reg.db")
    client = TestClient(app)

    r_put = client.put(
        "/api/settings/ai",
        json={
            "ai_provider": "gemini",
            "ai_model": "gemini-2.5-flash",
            "ai_base_url": "https://generativelanguage.googleapis.com/v1beta/openai",
            "ai_api_key": "AIzaSyTestSecretKey8f9a",
        },
    )
    assert r_put.status_code == 200
    body = r_put.json()
    assert body["has_api_key"] is True
    assert body["ai_api_key"] == "AIza...8f9a"

    r_get = client.get("/api/settings/ai").json()
    assert r_get["has_api_key"] is True
    assert r_get["ai_api_key"] == "AIza...8f9a"

    # Al guardar sin modificar la clave enmascarada, debe conservar la real
    client.put(
        "/api/settings/ai",
        json={
            "ai_provider": "gemini",
            "ai_model": "gemini-2.5-flash",
            "ai_base_url": "https://generativelanguage.googleapis.com/v1beta/openai",
            "ai_api_key": "AIza...8f9a",
        },
    )
    from backend.api.profile import get_raw_ai_settings
    assert get_raw_ai_settings()["ai_api_key"] == "AIzaSyTestSecretKey8f9a"

    orig_post = httpx.Client.post

    def fake_ok(self, url, json=None, headers=None, **kwargs):
        if str(url).startswith("https://"):
            assert headers.get("Authorization") == "Bearer AIzaSyTestSecretKey8f9a"
            return _make_response(200, {"choices": [{"message": {"content": "OK"}}]}, str(url))
        return orig_post(self, url, json=json, headers=headers, **kwargs)

    with patch.object(httpx.Client, "post", fake_ok):
        r_test = client.post("/api/ai/test", json={})
    assert r_test.status_code == 200
    tjson = r_test.json()
    assert tjson["ok"] is True
    assert tjson["provider"] == "gemini"
    assert tjson["model"] == "gemini-2.5-flash"
    assert "latency_ms" in tjson


def test_gemini_url_normalization_and_404_native_fallback() -> None:
    from backend.core.ai_reporter import _normalize_chat_completions_url

    assert (
        _normalize_chat_completions_url("https://generativelanguage.googleapis.com/v1beta/openai/", "")
        == "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions"
    )
    assert (
        _normalize_chat_completions_url("https://api.openai.com/v1/", "")
        == "https://api.openai.com/v1/chat/completions"
    )

    def fake_post(self, url, json=None, headers=None, **kwargs):
        if "/openai/chat/completions" in str(url):
            return _make_response(404, {"error": "Not Found"}, str(url))
        if ":generateContent" in str(url):
            return _make_response(200, {"candidates": [{"content": {"parts": [{"text": "OK NATIVO"}]}}]}, str(url))
        return _make_response(404, {}, str(url))

    with patch.object(httpx.Client, "post", fake_post):
        txt, used, warn = _call_llm(
            "Responde solo OK",
            provider="gemini",
            model_name="",
            base_url="https://generativelanguage.googleapis.com/v1beta/openai/",
            api_key="AIzaTestFallback1234",
        )
    assert txt == "OK NATIVO"
    assert used == "gemini:gemini-2.5-flash"
    assert warn == ""
