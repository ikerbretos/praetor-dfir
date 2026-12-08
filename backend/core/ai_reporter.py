"""Motor de Informes Multi-Proveedor (Ollama, OpenAI Compatible, Gemini, GGUF y Modo Sin IA)."""

import json
import os
import time
from pathlib import Path
from typing import Any

import httpx

from backend.core.audit import log_audit_event, utc_now_iso
from backend.core.database import get_case_db
from backend.core.report_analytics import build_dynamic_case_analytics, is_system_noise  # noqa: F401

SYSTEM_PROMPT = (
    "Eres un perito informático forense senior en España que redacta informes técnicos con PRAETOR DFIR (norma UNE 71506). "
    "REGLAS OBLIGATORIAS:\n"
    "1) Redacta EXCLUSIVAMENTE en español (castellano) formal, objetivo e impersonal, completando todas las frases sin cortes.\n"
    "2) Usa ÚNICAMENTE los hechos, fechas en hora local española (Europe/Madrid), usuarios y archivos suministrados.\n"
    "3) PROHIBIDO inventar datos, especular o mencionar 'JSON', 'EnCase' o categorías vacías.\n"
    "4) CORRELACIÓN PERICIAL: Destaca siempre indicios de alto valor si aparecen en los datos: herramientas de vigilancia o keyloggers (ej. LogKext), máquinas virtuales (.vmdk, .vbox) y volúmenes externos (/Volumes/External), cuentas eliminadas ((Deleted)), actividad residual (TerminalState) y archivos en papelera (.Trash).\n"
    "5) IDENTIDADES WEB LIMPIAS: PROHIBIDO volcar URLs crudas largas con tokens de sesión. Extrae y presenta de forma limpia los dominios visitados, correos electrónicos, nombres de usuario en redes sociales y términos de búsqueda."
)


def build_case_context_json(case_db_path: Path) -> dict[str, Any]:
    """Construye el contexto estructurado por categorías activas a partir de report_analytics."""
    analytics = build_dynamic_case_analytics(case_db_path)
    categorias_activas: dict[str, list[str]] = {}
    for cat_data in analytics["active_categories"]:
        phrases = list(dict.fromkeys(it["phrase"] for it in cat_data["items"]))[:35]
        if phrases:
            categorias_activas[cat_data["category"]] = phrases

    ctx: dict[str, Any] = {
        "caso": {
            "expediente": analytics["caso"].get("case_number", ""),
            "titulo": analytics["caso"].get("title", ""),
            "perito": analytics["caso"].get("examiner", ""),
            "herramienta": "PRAETOR DFIR",
        },
        "evidencias": [
            {"id": e["evidence_id"], "nombre": e["name"], "tipo": e["evidence_type"], "sha256": e["sha256"]}
            for e in analytics["evidences"]
        ],
        "categorias_activas": categorias_activas,
    }
    if analytics["alerts"]:
        ctx["alertas_verificadas"] = [
            {"severidad": a["severity"], "titulo": a["title"], "descripcion": a["description"], "fecha_utc": a["timestamp_utc"]}
            for a in analytics["alerts"][:25]
        ]
    return ctx



def _sanitize_narrative(text: str, category_name: str = "") -> str:
    import re
    cleaned = re.sub(r"\[\s*\{.*?\}\s*\]", "", text or "", flags=re.DOTALL)
    lines = []
    for line in cleaned.splitlines():
        s = line.strip()
        if category_name and s.lstrip("# ").lower() == category_name.lower():
            continue
        lines.append(line)
    return "\n".join(lines).strip()

def _normalize_chat_completions_url(base_url: str, default_url: str) -> str:
    url = (base_url or default_url).strip().rstrip("/")
    if url.endswith("/chat/completions"):
        return url
    if "/v1beta/openai" in url or url.endswith("/v1"):
        return f"{url}/chat/completions"
    return f"{url}/chat/completions"


def _call_gemini_native(prompt_user: str, model_name: str, api_key: str, timeout_sec: float) -> tuple[str | None, str, str]:
    chosen = model_name or "gemini-2.5-flash"
    for candidate in ([chosen, "gemini-2.5-flash"] if chosen != "gemini-2.5-flash" else [chosen]):
        url = f"https://generativelanguage.googleapis.com/v1beta/models/{candidate}:generateContent?key={api_key}"
        payload = {
            "contents": [{"parts": [{"text": f"{SYSTEM_PROMPT}\n\n{prompt_user}"}]}],
            "generationConfig": {"temperature": 0.15, "maxOutputTokens": 4096},
        }
        try:
            with httpx.Client(timeout=timeout_sec) as client:
                r = client.post(url, json=payload, headers={"Content-Type": "application/json"})
                if r.status_code == 404 and candidate != "gemini-2.5-flash":
                    continue
                r.raise_for_status()
                txt = r.json()["candidates"][0]["content"]["parts"][0]["text"].strip()
                return txt, f"gemini:{candidate}", ""
        except httpx.HTTPStatusError as exc:
            return None, "deterministic_fallback", _format_http_error(exc, "Gemini")
        except httpx.TimeoutException:
            return None, "deterministic_fallback", "Gemini: Tiempo de espera agotado (60s)."
        except Exception as exc:
            return None, "deterministic_fallback", f"Error Google Gemini: {type(exc).__name__}"
    return None, "deterministic_fallback", "Gemini: Modelo o endpoint no encontrado (HTTP 404)."


def _format_http_error(exc: httpx.HTTPStatusError, provider: str) -> str:
    code = exc.response.status_code
    if code == 401:
        return f"{provider}: Clave API inválida o no autorizada (HTTP 401)."
    if code == 429:
        return f"{provider}: Cuota agotada o límite de peticiones excedido (HTTP 429)."
    if code == 404:
        return f"{provider}: Modelo o endpoint no encontrado (HTTP 404)."
    return f"{provider}: Error HTTP {code}."


def _resolve_env_ai(provider: str, model_name: str, base_url: str, api_key: str) -> tuple[str, str, str, str]:
    prov = os.getenv("PRAETOR_AI_PROVIDER") or provider
    mod = os.getenv("PRAETOR_AI_MODEL") or model_name
    url = os.getenv("PRAETOR_AI_BASE_URL") or base_url
    key = api_key or os.getenv("PRAETOR_AI_API_KEY") or ""
    if not key:
        if prov == "gemini":
            key = os.getenv("GEMINI_API_KEY") or ""
        elif prov == "openai_compatible":
            key = os.getenv("OPENAI_API_KEY") or ""
    return prov, mod, url, key


def _call_llm(
    prompt_user: str,
    provider: str,
    model_name: str,
    base_url: str,
    api_key: str,
    gguf_path: str | None = None,
    timeout_sec: float = 60.0,
) -> tuple[str | None, str, str]:
    """Llama al proveedor configurado mediante httpx. Devuelve (texto, backend_used, warning)."""
    provider, model_name, base_url, api_key = _resolve_env_ai(provider, model_name, base_url, api_key)

    if provider in ("none", "deterministic"):
        return None, "determinista_sin_ia", ""

    if provider == "llama_cpp" and gguf_path and Path(gguf_path).is_file():
        try:
            from llama_cpp import Llama  # type: ignore

            llm = Llama(model_path=gguf_path, n_ctx=8192, verbose=False)
            resp = llm.create_chat_completion(
                messages=[{"role": "system", "content": SYSTEM_PROMPT}, {"role": "user", "content": prompt_user}],
                temperature=0.15,
                max_tokens=1024,
            )
            return resp["choices"][0]["message"]["content"].strip(), "llama_cpp", ""
        except Exception as exc:
            return None, "deterministic_fallback", f"Error llama-cpp-python: {exc}"

    if provider in ("ollama", "auto"):
        if not model_name:
            return None, "deterministic_fallback", "No hay modelo Ollama configurado."
        try:
            url = (base_url or "http://127.0.0.1:11434").rstrip("/") + "/api/generate"
            payload = {
                "model": model_name,
                "prompt": f"{SYSTEM_PROMPT}\n\n{prompt_user}",
                "stream": False,
                "options": {"temperature": 0.15, "num_ctx": 8192, "num_predict": 4096},
            }
            with httpx.Client(timeout=timeout_sec) as client:
                r = client.post(url, json=payload)
                r.raise_for_status()
                txt = (r.json().get("response") or "").strip()
                if txt:
                    return txt, f"ollama:{model_name}", ""
        except httpx.HTTPStatusError as exc:
            return None, "deterministic_fallback", _format_http_error(exc, "Ollama")
        except Exception as exc:
            return None, "deterministic_fallback", f"Ollama no accesible ({base_url}): {exc}"

    if provider in ("openai_compatible", "gemini"):
        default_url = (
            "https://generativelanguage.googleapis.com/v1beta/openai"
            if provider == "gemini"
            else "https://api.openai.com/v1"
        )
        default_model = "gemini-2.5-flash" if provider == "gemini" else "gpt-4o-mini"
        chosen_model = model_name or default_model
        raw_base = (base_url or default_url).rstrip("/")

        if provider == "gemini" and "/openai" not in raw_base and ":generateContent" not in raw_base:
            # Si el usuario dejó la URL nativa de Gemini, también la soportamos
            url = f"{raw_base}/models/{chosen_model}:generateContent"
            headers = {"Content-Type": "application/json", "x-goog-api-key": api_key}
            payload = {
                "contents": [{"parts": [{"text": f"{SYSTEM_PROMPT}\n\n{prompt_user}"}]}],
                "generationConfig": {"temperature": 0.15, "maxOutputTokens": 4096},
            }
            try:
                with httpx.Client(timeout=timeout_sec) as client:
                    r = client.post(url, json=payload, headers=headers)
                    r.raise_for_status()
                    txt = r.json()["candidates"][0]["content"]["parts"][0]["text"].strip()
                    return txt, f"gemini:{chosen_model}", ""
            except httpx.HTTPStatusError as exc:
                return None, "deterministic_fallback", _format_http_error(exc, "Gemini")
            except httpx.TimeoutException:
                return None, "deterministic_fallback", "Gemini: Tiempo de espera agotado (60s)."
            except Exception as exc:
                return None, "deterministic_fallback", f"Error Google Gemini: {type(exc).__name__}"

        url = _normalize_chat_completions_url(raw_base, default_url)
        headers = {"Content-Type": "application/json"}
        if api_key:
            headers["Authorization"] = f"Bearer {api_key}"
        payload = {
            "model": chosen_model,
            "messages": [{"role": "system", "content": SYSTEM_PROMPT}, {"role": "user", "content": prompt_user}],
            "temperature": 0.15,
            "max_tokens": 4096,
        }
        label = "Gemini" if provider == "gemini" else "OpenAI-compatible"
        try:
            with httpx.Client(timeout=timeout_sec) as client:
                r = client.post(url, json=payload, headers=headers)
                if r.status_code == 404 and (api_key.startswith("AIza") or "generativelanguage.googleapis.com" in url or provider == "gemini"):
                    return _call_gemini_native(prompt_user, chosen_model, api_key, timeout_sec)
                r.raise_for_status()
                txt = r.json()["choices"][0]["message"]["content"].strip()
                return txt, f"{provider}:{chosen_model}", ""
        except httpx.HTTPStatusError as exc:
            if exc.response.status_code == 404 and (api_key.startswith("AIza") or "generativelanguage.googleapis.com" in url or provider == "gemini"):
                return _call_gemini_native(prompt_user, chosen_model, api_key, timeout_sec)
            return None, "deterministic_fallback", _format_http_error(exc, label)
        except httpx.TimeoutException:
            return None, "deterministic_fallback", f"{label}: Tiempo de espera agotado (60s)."
        except Exception as exc:
            return None, "deterministic_fallback", f"Error {label}: {type(exc).__name__}"

    return None, "deterministic_fallback", ""


def check_ai_connection(
    provider: str,
    model_name: str = "",
    base_url: str = "",
    api_key: str = "",
) -> dict[str, Any]:
    """Prueba de conectividad mínima ('Responde solo OK') contra el proveedor de IA configurado."""
    provider, model_name, base_url, api_key = _resolve_env_ai(provider, model_name, base_url, api_key)
    if provider in ("none", "deterministic"):
        return {"ok": True, "provider": "deterministic", "model": "python-determinista", "latency_ms": 0, "reply": "Modo determinista activo"}

    t0 = time.perf_counter()
    txt, used, warn = _call_llm(
        "Responde solo OK",
        provider=provider,
        model_name=model_name,
        base_url=base_url,
        api_key=api_key,
        timeout_sec=30.0,
    )
    latency_ms = int((time.perf_counter() - t0) * 1000)
    chosen_model = model_name or ("gemini-2.5-flash" if provider == "gemini" else ("gpt-4o-mini" if provider == "openai_compatible" else ""))
    if txt and not warn:
        return {
            "ok": True,
            "provider": provider,
            "model": chosen_model or used,
            "latency_ms": latency_ms,
            "reply": txt[:100],
        }
    return {
        "ok": False,
        "provider": provider,
        "model": chosen_model,
        "latency_ms": latency_ms,
        "error": warn or "No se recibió respuesta del proveedor.",
    }


def generate_structured_report_sections(
    case_db_path: Path,
    backend: str = "auto",
    model_path: str | None = None,
    ollama_model: str = "",
    ollama_url: str = "http://127.0.0.1:11434",
    api_key: str = "",
) -> dict[str, Any]:
    """Genera Sección 2 (Resumen), Sección 6 (Hallazgos) y Sección 7 (Conclusiones) con fallback seguro."""
    if backend == "auto" and not model_path:
        try:
            from backend.api.profile import get_raw_ai_settings as get_ai_settings

            cfg = get_ai_settings()
            backend = cfg.get("ai_provider") or cfg.get("mode") or "ollama"
            ollama_model = cfg.get("ai_model") or cfg.get("model_name") or ollama_model
            ollama_url = cfg.get("ai_base_url") or cfg.get("ollama_url") or ollama_url
            api_key = cfg.get("ai_api_key") or ""
            model_path = cfg.get("gguf_path") or None
        except Exception:
            pass

    analytics = build_dynamic_case_analytics(case_db_path)
    cats = analytics["active_categories"]
    backend_used = "determinista_sin_ia" if backend in ("none", "deterministic") else "deterministic_fallback"
    warning_msg = ""

    summary_facts = {cat["category"]: [it["phrase"] for it in cat["items"][:10]] for cat in cats}
    p_resumen = (
        "Redacta exactamente 2 párrafos claros de Resumen Ejecutivo en español formal (UNE 71506) "
        "resumiendo qué ocurrió en el equipo según estos hechos reales:\n"
        + json.dumps(summary_facts, ensure_ascii=False, indent=2)
    )
    resumen_txt, used, warn = _call_llm(p_resumen, backend, ollama_model, ollama_url, api_key, model_path, timeout_sec=180.0)
    if warn:
        warning_msg = warn
    if resumen_txt:
        backend_used = used
    else:
        resumen_txt = (
            f"En el marco del expediente {analytics['caso'].get('case_number', '')}, se han analizado "
            f"{len(analytics['evidences'])} evidencia(s) mediante PRAETOR DFIR, identificando actividad en "
            f"{len(cats)} categoría(s): {', '.join(c['category'] for c in cats) or 'sin hallazgos relevantes'}."
        )

    findings_boxes: list[dict[str, str]] = []
    for cat in cats:
        cat_name = cat["category"]
        cat_txt = None
        if resumen_txt and used not in ("determinista_sin_ia", "deterministic_fallback"):
            bullets = "\n".join(f"- {it['phrase']} (módulo: {it['module']})" for it in cat["items"][:15])
            p_cat = (
                f"Para la categoría '{cat_name}', redacta brevemente estos 3 apartados exactos en español (sin repetir el título '{cat_name}'):\n"
                "Qué se encontró (hecho objetivo): ...\n"
                "Qué significa en la práctica: ...\n"
                "Respaldo técnico: ...\n"
                f"Hechos verificados:\n{bullets}"
            )
            cat_txt, _, _ = _call_llm(p_cat, backend, ollama_model, ollama_url, api_key, model_path)

        if not cat_txt:
            cat_txt = (
                f"Qué se encontró (hecho objetivo): Se registraron {cat['count']} eventos en {cat_name}. "
                f"Ejemplo principal: {cat['items'][0]['phrase']}\n"
                f"Qué significa en la práctica: Evidencia directa de actividad en {cat_name} en las fechas indicadas.\n"
                f"Respaldo técnico: Módulos {', '.join(cat['modules'])}."
            )
        findings_boxes.append({"category": cat_name, "content": _sanitize_narrative(cat_txt, cat_name)})

    conc_txt = None
    if used not in ("determinista_sin_ia", "deterministic_fallback"):
        p_conc = (
            "Redacta una lista numerada de Conclusiones Forenses en español formal (máximo 5 puntos) "
            "derivada exclusivamente de estos hallazgos:\n"
            + json.dumps([{"categoria": f["category"], "resumen": f["content"][:300]} for f in findings_boxes], ensure_ascii=False)
        )
        conc_txt, _, _ = _call_llm(p_conc, backend, ollama_model, ollama_url, api_key, model_path)

    if not conc_txt:
        conc_txt = "\n".join(
            f"{idx}. Se acredita actividad en {f['category']} conforme a los artefactos preservados."
            for idx, f in enumerate(findings_boxes, start=1)
        ) or "1. No se han identificado hallazgos concluyentes con los módulos ejecutados."

    gen_label = (
        f"Redacción asistida por {backend_used}"
        if backend_used not in ("determinista_sin_ia", "deterministic_fallback")
        else "Generación determinista local (sin IA)"
    )

    return {
        "resumen_ejecutivo": resumen_txt,
        "hallazgos": findings_boxes,
        "conclusiones": conc_txt,
        "backend_used": backend_used,
        "generation_mode": gen_label,
        "warning": warning_msg,
    }


def generate_executive_summary(
    case_db_path: Path,
    backend: str = "auto",
    model_path: str | None = None,
    ollama_model: str = "",
    ollama_url: str = "http://127.0.0.1:11434",
    actor: str = "perito",
) -> dict[str, Any]:
    """Genera el texto completo del informe y guarda las secciones estructuradas."""
    sections = generate_structured_report_sections(
        case_db_path=case_db_path,
        backend=backend,
        model_path=model_path,
        ollama_model=ollama_model,
        ollama_url=ollama_url,
    )
    parts = [sections["resumen_ejecutivo"], ""]
    for h in sections["hallazgos"]:
        parts.append(f"## {h['category']}")
        parts.append(h["content"])
        parts.append("")
    if sections["conclusiones"]:
        parts.append("## Conclusiones Forenses")
        parts.append(sections["conclusiones"])

    full_text = "\n".join(parts).strip()
    save_report_sections_json(case_db_path, sections)
    log_audit_event(
        case_db_path,
        actor,
        "ai_summary_generated",
        "ai_reporter",
        details={"backend": sections["backend_used"], "warning": sections.get("warning", "")},
    )
    return {
        "text": full_text,
        "backend_used": sections["backend_used"],
        "generation_mode": sections["generation_mode"],
        "warning": sections.get("warning", ""),
        "sections": sections,
    }


def save_report_sections_json(case_db_path: Path, sections: dict[str, Any]) -> None:
    now = utc_now_iso()
    with get_case_db(case_db_path) as conn:
        conn.execute(
            "INSERT OR REPLACE INTO case_metadata (key, value, updated_at_utc) VALUES ('report_sections_json', ?, ?)",
            (json.dumps(sections, ensure_ascii=False), now),
        )


def get_report_sections_json(case_db_path: Path) -> dict[str, Any] | None:
    with get_case_db(case_db_path) as conn:
        row = conn.execute("SELECT value FROM case_metadata WHERE key = 'report_sections_json'").fetchone()
        if row and row["value"]:
            try:
                return json.loads(row["value"])
            except Exception:
                return None
    return None


def save_executive_summary(case_db_path: Path, text: str, actor: str = "perito") -> None:
    now = utc_now_iso()
    with get_case_db(case_db_path) as conn:
        conn.execute(
            "INSERT OR REPLACE INTO case_metadata (key, value, updated_at_utc) VALUES ('executive_summary', ?, ?)",
            (text, now),
        )
    log_audit_event(case_db_path, actor, "executive_summary_saved", "ai_reporter")


def get_executive_summary(case_db_path: Path) -> str:
    with get_case_db(case_db_path) as conn:
        row = conn.execute("SELECT value FROM case_metadata WHERE key = 'executive_summary'").fetchone()
        return row["value"] if row else ""
