<div align="center">

# PRAETOR DFIR

**Plataforma Open Source de Análisis Forense Digital y Respuesta a Incidentes (DFIR) Multi-SO**

[![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/Backend-FastAPI-009688?logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![React](https://img.shields.io/badge/Frontend-React%20%2B%20TypeScript-61DAFB?logo=react&logoColor=black)](https://react.dev/)
[![SQLite](https://img.shields.io/badge/Storage-SQLite%20WAL%20%2B%20FTS5-003B57?logo=sqlite&logoColor=white)](https://sqlite.org/)
[![OS Support](https://img.shields.io/badge/OS-Windows%20%7C%20macOS%20%7C%20Linux-4B5563)](#cobertura-forense-multi-so)
[![License](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

*Unifica la ingesta de herramientas DFIR líderes (EZ Tools, Hayabusa, Chainsaw, mac_apt, Dissect, Volatility 3, YARA) en una interfaz web local rápida, trazable y orientada al peritaje.*

</div>

---

## Capturas de pantalla

> *(Añade aquí 2–3 capturas limpias generadas únicamente con el **Caso Demo** integrado en `docs/screenshots/`)*

<!--
![Dashboard del Caso](docs/screenshots/dashboard.png)
![Explorador y Línea de Tiempo](docs/screenshots/explorer.png)
![Grafo de Conexiones](docs/screenshots/connections.png)
-->

---

## Características principales

- **Gestión de Casos y Cadena de Custodia (UNE 71505):** Registro de evidencias con cálculo automático de hashes (`MD5`, `SHA-256`, `SHA-512`), perfilado automático del SO y log de auditoría inmutable por caso.
- **Explorador de Artefactos de Alto Rendimiento:** Búsqueda de texto completo (`SQLite FTS5`), filtrado por evidencia/SO/categoría, árbol jerárquico de 3 paneles e inspector estructurado.
- **Línea de Tiempo Forense:** Filtrado SQL indexado, gráfico de densidad temporal interactivo, análisis por ventana relativa (`±N min`) y exportación a CSV.
- **Grafo de Conexiones (Cytoscape.js):** Correlación visual de usuarios, procesos, archivos, correos, dispositivos USB y dominios a través de múltiples evidencias.
- **Análisis de Correo Electrónico:** Visor de solo lectura por cliente y carpeta con filtros de correos eliminados, adjuntos y alertas de spoofing.
- **Explorador de Sistema de Archivos y Visor Hexadecimal:** Navegación de solo lectura sobre evidencias extraídas o imágenes forenses con volcado Hex/ASCII paginado, extracción de strings y hashing bajo demanda.
- **Galería Multimedia (EXIF / GPS):** Vista de miniaturas cacheadas con inspección de metadatos EXIF y geolocalización (vía `ExifTool` o fallback nativo en Python).
- **Motor de Correlación e Informes:** Detección de patrones sospechosos (USB, anti-forensics, descargas, Sigma/YARA), marcadores forenses y exportación de informes ejecutivos en **PDF** y **DOCX** (con resumen asistido por IA opcional).

---

## Cobertura Forense Multi-SO

| Plataforma | Artefactos y Motores Soportados |
| :--- | :--- |
| **Windows** | EZ Tools (`MFTECmd`, `PECmd`, `RECmd`, `EvtxECmd`, `AmcacheParser`, `AppCompatCache`, `SRUMECmd`, `LECmd`, `JLECmd`, `RBCmd`, `SBECmd`, `WxTCmd`), `Hayabusa`, `Chainsaw`, `KAPE` |
| **macOS** | `mac_apt` (cuentas, persistencia, historial, cuarentena, logs unificados, artefactos de usuario) |
| **Linux** | Parser nativo (`auth.log`, papelera, historial, artefactos de sistema y navegadores) |
| **Transversal / Memoria / Red** | `The Sleuth Kit (pytsk3)`, `Dissect`, `Hindsight`, `Firefox Native`, `Email Forensics`, `Volatility 3`, `YARA`, `ExifTool`, `ALEAPP` / `iLEAPP`, `Plaso`, `PhotoRec`, `bulk_extractor` |

---

## Inicio Rápido

### Requisitos previos
- **Python 3.10+**
- **Node.js 18+** y `npm`

### Instalación y arranque

```bash
# 1. Clonar el repositorio
git clone https://github.com/ikerbretos/praetor-dfir.git
cd praetor-dfir

# 2. Instalar dependencias del backend
pip install -r backend/requirements.txt

# 3. Compilar el frontend
cd frontend
npm install
npm run build
cd ..

# 4. Iniciar PRAETOR DFIR (abre automáticamente en http://127.0.0.1:8765)
python start.py
```

> **Caso Demo integrado:** Al abrir la aplicación por primera vez, puedes crear el caso de demostración desde la pantalla principal para explorar todas las vistas sin necesidad de cargar una imagen forense propia.

---

## Herramientas Externas Opcionales

PRAETOR DFIR funciona de base con sus parsers nativos en Python y detecta automáticamente binarios forenses externos desde el panel **Módulos → Auto-escanear herramientas**:

- **Windows:** [Eric Zimmerman Tools](https://ericzimmerman.github.io/), [Hayabusa](https://github.com/Yamato-Security/hayabusa), [Chainsaw](https://github.com/WithSecureLabs/chainsaw)
- **Multimedia y Móvil:** [ExifTool](https://exiftool.org/), [ALEAPP](https://github.com/abrignoni/ALEAPP), [iLEAPP](https://github.com/abrignoni/iLEAPP)
- **Carving y Correo:** `bulk_extractor`, `PhotoRec`, `pffexport` / `readpst`

---

## Arquitectura

```text
PRAETOR DFIR/
├── start.py          # Lanzador Uvicorn + navegador local (puerto 8765)
├── backend/
│   ├── api/          # Endpoints REST y WebSocket (FastAPI)
│   ├── core/         # Motores SQLite WAL, caché, correlación, grafo y auditoría UNE 71505
│   ├── modules/      # 31 plugins forenses normalizados vía ArtifactRegistry
│   └── tests/        # Suite automatizada pytest
└── frontend/         # SPA en Vite + React + TypeScript + TailwindCSS + Cytoscape.js
```

---

## Aviso Legal y Licencia

Esta herramienta está diseñada exclusivamente para investigación forense digital, respuesta a incidentes, peritaje judicial y formación autorizada. El uso indebido fuera de entornos autorizados es responsabilidad exclusiva del usuario.

Distribuido bajo licencia **MIT**. Consulta el archivo [`LICENSE`](LICENSE) para más detalles.
