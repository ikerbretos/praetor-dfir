"""Generador de Informes Periciales UNE 71506 de 8 Bloques 100% Dinámico (PDF y DOCX)."""

import html as html_lib
import re
from pathlib import Path
from typing import Any

from docx import Document
from docx.shared import Pt, RGBColor
from jinja2 import Template

from backend.core.ai_reporter import get_executive_summary, get_report_sections_json
from backend.core.audit import log_audit_event, utc_now_iso
from backend.core.report_analytics import build_dynamic_case_analytics, to_madrid_time



def to_dual_timestamp(ts_str: str | None) -> tuple[str, str]:
    mad, _day, utc = to_madrid_time(ts_str)
    return (utc, mad)

def markdown_to_html(md_text: str) -> str:
    """Convierte Markdown básico a HTML limpio sin símbolos crudos."""
    if not md_text:
        return "<p>Pendiente de redacción por el perito.</p>"
    lines_out: list[str] = []
    for raw_line in md_text.splitlines():
        line = html_lib.escape(raw_line.strip())
        if not line:
            continue
        if line.startswith("### "):
            lines_out.append(f"<h4>{line[4:]}</h4>")
        elif line.startswith("## "):
            lines_out.append(f"<h3>{line[3:]}</h3>")
        elif line.startswith("# "):
            lines_out.append(f"<h3>{line[2:]}</h3>")
        else:
            line = re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", line)
            line = re.sub(r"`(.+?)`", r"<span class='mono'>\1</span>", line)
            if line.startswith("- "):
                lines_out.append(f"<p style='margin: 2px 0 2px 12px;'>• {line[2:]}</p>")
            else:
                lines_out.append(f"<p style='margin: 4px 0;'>{line}</p>")
    return "\n".join(lines_out)


def strip_markdown(md_text: str) -> str:
    txt = re.sub(r"^#{1,6}\s*", "", md_text or "", flags=re.MULTILINE)
    txt = re.sub(r"\*\*(.+?)\*\*", r"\1", txt)
    return txt.replace("`", "").strip()


HTML_8_BLOCKS_TEMPLATE = """<!DOCTYPE html>
<html lang="es">
<head>
<meta charset="utf-8" />
<style>
  @page {
    size: A4;
    margin: 18mm 16mm 18mm 16mm;
    @bottom-right {
      content: "PRAETOR DFIR — Página " counter(page) " de " counter(pages);
      font-family: Helvetica, Arial, sans-serif;
      font-size: 8pt;
      color: #6B7280;
    }
  }
  body { font-family: Helvetica, Arial, sans-serif; color: #111827; font-size: 9.5pt; line-height: 1.45; word-wrap: break-word; }
  .header-brand { border-bottom: 3px solid #0B3DBA; padding-bottom: 10px; margin-bottom: 16px; }
  .brand-title { font-size: 20pt; font-weight: bold; color: #0B3DBA; letter-spacing: 0.5px; }
  .brand-sub { font-size: 9pt; color: #4B5563; }
  h1 { font-size: 13pt; color: #0B3DBA; border-left: 4px solid #0B3DBA; padding-left: 8px; margin-top: 18px; margin-bottom: 8px; }
  h2 { font-size: 11pt; color: #111827; margin-top: 12px; margin-bottom: 6px; }
  h3 { font-size: 10pt; color: #0B3DBA; margin-top: 8px; margin-bottom: 4px; }
  h4 { font-size: 9.5pt; color: #374151; margin-top: 6px; margin-bottom: 2px; }
  table { width: 100%; border-collapse: collapse; margin: 8px 0 14px 0; font-size: 8pt; table-layout: fixed; }
  th { background-color: #0B3DBA; color: #ffffff; text-align: left; padding: 5px; }
  td { border: 1px solid #E5E7EB; padding: 5px; vertical-align: top; word-wrap: break-word; word-break: break-word; }
  tr:nth-child(even) td { background-color: #F9FAFB; }
  .mono { font-family: Courier, monospace; font-size: 7.8pt; }
  .box { background: #F9FAFB; border: 1px solid #E5E7EB; border-left: 3px solid #0B3DBA; padding: 10px; margin: 8px 0; }
  .kpi-table td { background: #F3F4F6; border: 1px solid #E5E7EB; text-align: center; padding: 8px; }
  .kpi-val { font-size: 14pt; font-weight: bold; color: #0B3DBA; }
  .kpi-lbl { font-size: 8pt; font-weight: bold; color: #111827; }
  .kpi-sub { font-size: 7pt; color: #6B7280; }
  .chart-wrap { text-align: center; margin: 10px 0; }
  .chart-wrap img { max-width: 100%; height: auto; border: 1px solid #E5E7EB; }
</style>
</head>
<body>
  <div class="header-brand">
    <div class="brand-title">PRAETOR DFIR</div>
    <div class="brand-sub">Informe Pericial Informático Forense (UNE 71506) — {{ generated_madrid }}</div>
  </div>

  <h1>1. Encabezado y Ficha Técnica</h1>
  <table>
    <tr><th style="width:20%">Expediente</th><td style="width:30%">{{ caso.case_number or 'N/D' }}</td><th style="width:20%">Título</th><td style="width:30%">{{ caso.title or 'N/D' }}</td></tr>
    <tr><th>Perito</th><td>{{ caso.examiner or 'N/D' }}</td><th>Solicitante</th><td>{{ caso.requester or 'N/D' }}</td></tr>
    <tr><th>Emisión (Madrid)</th><td class="mono">{{ generated_madrid }}</td><th>Emisión (UTC)</th><td class="mono">{{ generated_utc }}</td></tr>
    <tr><th>Zona Horaria</th><td colspan="3">Todas las marcas temporales han sido normalizadas a <strong>Europe/Madrid (UTC+1/+2)</strong> con respecto a la zona horaria original del equipo analizado.</td></tr>
    <tr><th>Sistema Operativo</th><td>{{ caso.os_label or caso.target_os or 'No consta en la evidencia analizada' }}</td><th>Modo de Redacción</th><td>{{ generation_mode }}</td></tr>
  </table>
  {% if evidences %}
  <table>
    <tr><th style="width:14%">ID</th><th style="width:24%">Evidencia</th><th style="width:12%">Tipo</th><th style="width:50%">Integridad (MD5 / SHA-256)</th></tr>
    {% for ev in evidences %}
    <tr>
      <td class="mono">{{ ev.evidence_id }}</td>
      <td>{{ ev.name }}</td>
      <td>{{ ev.evidence_type }}</td>
      <td class="mono">MD5: {{ ev.md5 or 'N/A' }}<br/>SHA256: {{ ev.sha256 or 'N/A' }}</td>
    </tr>
    {% endfor %}
  </table>
  {% endif %}

  <h1>2. Resumen Ejecutivo</h1>
  <div class="box">{{ resumen_html | safe }}</div>
  {% if kpis %}
  <table class="kpi-table">
    <tr>
      {% for k in kpis %}
      <td>
        <div class="kpi-val">{{ k.value }}</div>
        <div class="kpi-lbl">{{ k.label }}</div>
        <div class="kpi-sub">{{ k.sub }}</div>
      </td>
      {% endfor %}
    </tr>
  </table>
  {% endif %}

  {% if active_categories %}
  <h1>3. Evidencias y Categorías Analizadas</h1>
  <table>
    <tr><th style="width:45%">Categoría Forense</th><th style="width:20%">Registros</th><th style="width:35%">Módulos Fuente</th></tr>
    {% for c in active_categories %}
    <tr><td><strong>{{ c.category }}</strong></td><td>{{ c.count }}</td><td class="mono">{{ c.modules | join(', ') }}</td></tr>
    {% endfor %}
  </table>
  {% endif %}

  {% if used_modules %}
  <h1>4. Metodología y Herramientas Utilizadas</h1>
  <table>
    <tr><th style="width:28%">Herramienta / Módulo</th><th style="width:22%">Categoría</th><th style="width:50%">Descripción Metodológica</th></tr>
    {% for m in used_modules %}
    <tr><td><strong>{{ m.name }}</strong></td><td>{{ m.category }}</td><td>{{ m.description }}</td></tr>
    {% endfor %}
  </table>
  {% endif %}

  {% if timeline %}
  <h1>5. Cronología de Hechos Relevantes</h1>
  <table>
    <tr><th style="width:24%">Fecha / Hora (España)</th><th style="width:56%">Qué ocurrió</th><th style="width:20%">Respaldo</th></tr>
    {% for t in timeline %}
    <tr>
      <td class="mono">{{ t.ts_madrid }}</td>
      <td>{{ t.phrase }}</td>
      <td class="mono">{{ t.module }}</td>
    </tr>
    {% endfor %}
  </table>
  {% endif %}

  {% if hallazgos or charts %}
  <h1>6. Análisis y Hallazgos Principales</h1>
  {% for h in hallazgos %}
  <div class="box">
    <h3>{{ h.category }}</h3>
    {{ h.html | safe }}
  </div>
  {% endfor %}
  {% for ch in charts %}
  <div class="chart-wrap">
    <img src="data:image/png;base64,{{ ch.b64 }}" alt="{{ ch.title }}" />
  </div>
  {% endfor %}
  {% endif %}

  <h1>7. Conclusiones Forenses</h1>
  <div class="box">{{ conclusiones_html | safe }}</div>

  {% if active_categories %}
  <h1>8. Anexo Técnico y Glosario</h1>
  {% for c in active_categories %}
  <h2>Anexo: {{ c.category }} (Mostrando {{ [c['items']|length, 50]|min }} de {{ c.count }} registros totales)</h2>
  <table>
    <tr><th style="width:24%">Fecha (España)</th><th style="width:20%">Módulo</th><th style="width:56%">Detalle / Ruta</th></tr>
    {% for it in c['items'][:50] %}
    <tr><td class="mono">{{ it.ts_madrid }}</td><td class="mono">{{ it.module }}</td><td class="mono">{{ it.summary }}</td></tr>
    {% endfor %}
  </table>
  {% endfor %}
  <h2>Glosario de Herramientas Aplicadas</h2>
  <ul>
    {% for m in used_modules %}
    <li><strong>{{ m.name }}:</strong> {{ m.description }}</li>
    {% endfor %}
  </ul>
  {% endif %}
</body>
</html>
"""


class ReportGenerator:
    """Genera informes periciales UNE 71506 de 8 bloques en PDF y DOCX."""

    def __init__(self, case_db_path: Path) -> None:
        self.case_db_path = case_db_path

    def collect_data(self) -> dict[str, Any]:
        analytics = build_dynamic_case_analytics(self.case_db_path)
        sections = get_report_sections_json(self.case_db_path)
        raw_manual = get_executive_summary(self.case_db_path)

        if sections:
            resumen_md = sections.get("resumen_ejecutivo") or raw_manual
            hallazgos_raw = sections.get("hallazgos") or []
            conclusiones_md = sections.get("conclusiones") or ""
        else:
            resumen_md = raw_manual or "Análisis ejecutado mediante PRAETOR DFIR sobre las evidencias registradas."
            hallazgos_raw = [
                {
                    "category": c["category"],
                    "content": f"Qué se encontró (hecho objetivo): {c['count']} registros. Ejemplo: {c['items'][0]['phrase']}\nRespaldo técnico: {', '.join(c['modules'])}.",
                }
                for c in analytics["active_categories"]
            ]
            conclusiones_md = "\n".join(
                f"{idx}. Se acredita actividad en {c['category']} ({c['count']} registros)."
                for idx, c in enumerate(analytics["active_categories"], start=1)
            ) or "1. No se registraron hallazgos relevantes."

        hallazgos = [{"category": h["category"], "html": markdown_to_html(h["content"]), "plain": strip_markdown(h["content"])} for h in hallazgos_raw]
        gen_mad, _day, gen_utc = to_madrid_time(utc_now_iso())

        return {
            **analytics,
            "resumen_html": markdown_to_html(resumen_md),
            "resumen_plain": strip_markdown(resumen_md),
            "hallazgos": hallazgos,
            "conclusiones_html": markdown_to_html(conclusiones_md),
            "conclusiones_plain": strip_markdown(conclusiones_md),
            "generation_mode": (sections or {}).get("generation_mode") or "Generación determinista local (sin IA)",
            "generated_madrid": gen_mad,
            "generated_utc": gen_utc,
        }

    def export_pdf(self, output_path: Path, actor: str = "perito") -> Path:
        data = self.collect_data()
        html = Template(HTML_8_BLOCKS_TEMPLATE).render(**data)
        output_path.parent.mkdir(parents=True, exist_ok=True)

        try:
            from weasyprint import HTML  # type: ignore

            HTML(string=html).write_pdf(str(output_path))
        except Exception:
            from xhtml2pdf import pisa  # type: ignore

            with output_path.open("wb") as f:
                pisa.CreatePDF(html, dest=f)

        log_audit_event(self.case_db_path, actor, "report_exported_pdf", "report_generator", details={"path": str(output_path)})
        return output_path

    def export_docx(self, output_path: Path, actor: str = "perito") -> Path:
        data = self.collect_data()
        output_path.parent.mkdir(parents=True, exist_ok=True)

        doc = Document()
        title = doc.add_heading("PRAETOR DFIR — Informe Pericial (UNE 71506)", level=0)
        for run in title.runs:
            run.font.color.rgb = RGBColor(11, 61, 186)

        caso = data["caso"]
        doc.add_heading("1. Encabezado y Ficha Técnica", level=1)
        doc.add_paragraph(
            f"Expediente: {caso.get('case_number', 'N/D')} | Título: {caso.get('title', 'N/D')}\n"
            f"Perito: {caso.get('examiner', 'N/D')} | Solicitante: {caso.get('requester', 'N/D')}\n"
            f"Emisión: {data['generated_madrid']} ({data['generated_utc']})\nModo de redacción: {data['generation_mode']}"
        )

        doc.add_heading("2. Resumen Ejecutivo", level=1)
        doc.add_paragraph(data["resumen_plain"])

        if data["active_categories"]:
            doc.add_heading("3. Evidencias y Categorías Analizadas", level=1)
            for c in data["active_categories"]:
                doc.add_paragraph(f"• {c['category']}: {c['count']} registros ({', '.join(c['modules'])})")

        if data["used_modules"]:
            doc.add_heading("4. Metodología y Herramientas Utilizadas", level=1)
            for m in data["used_modules"]:
                doc.add_paragraph(f"• {m['name']}: {m['description']}")

        if data["timeline"]:
            doc.add_heading("5. Cronología de Hechos Relevantes", level=1)
            for t in data["timeline"][:100]:
                doc.add_paragraph(f"{t['ts_madrid']} [{t['module']}]: {t['phrase']}")

        if data["hallazgos"]:
            doc.add_heading("6. Análisis y Hallazgos Principales", level=1)
            for h in data["hallazgos"]:
                doc.add_heading(h["category"], level=2)
                doc.add_paragraph(h["plain"])

        doc.add_heading("7. Conclusiones Forenses", level=1)
        doc.add_paragraph(data["conclusiones_plain"])

        if data["active_categories"]:
            doc.add_heading("8. Anexo Técnico y Glosario", level=1)
            for c in data["active_categories"]:
                doc.add_heading(f"Anexo: {c['category']} (Mostrando {min(len(c['items']), 50)} de {c['count']} registros totales)", level=2)
                for it in c["items"][:50]:
                    p = doc.add_paragraph(f"{it['ts_madrid']} | {it['module']} | {it['summary']}")
                    p.runs[0].font.size = Pt(8)

        doc.save(str(output_path))
        log_audit_event(self.case_db_path, actor, "report_exported_docx", "report_generator", details={"path": str(output_path)})
        return output_path
