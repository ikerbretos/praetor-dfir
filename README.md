<div align="center">

<p align="center"><img src="assets/praetor-logo-banner.png" alt="PRAETOR DFIR" width="420" /></p>

# PRAETOR DFIR

**Plataforma Open Source de Análisis Forense Digital y Respuesta a Incidentes (DFIR) Multi-SO**

[![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/Backend-FastAPI-009688?logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![React](https://img.shields.io/badge/Frontend-React%20%2B%20TypeScript-61DAFB?logo=react&logoColor=black)](https://react.dev/)
[![SQLite](https://img.shields.io/badge/Storage-SQLite%20WAL%20%2B%20FTS5-003B57?logo=sqlite&logoColor=white)](https://sqlite.org/)
[![OS Support](https://img.shields.io/badge/OS-Windows%20%7C%20macOS%20%7C%20Linux-4B5563)](#cobertura-forense-multi-so)
[![License](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Release](https://img.shields.io/badge/Release-v1.1.0-0B3DBA)](https://github.com/ikerbretos/praetor-dfir/releases)

*Unifica la ingesta de herramientas DFIR líderes (EZ Tools, Hayabusa, Chainsaw, mac_apt, Dissect, Volatility 3, YARA) en una interfaz web local rápida, trazable y orientada al peritaje.*

</div>

---

## Capturas de pantalla


![Dashboard del Caso](docs/screenshots/dashboard.png)
![Explorador y Línea de Tiempo](docs/screenshots/explorer.png)
![Grafo de Conexiones](docs/screenshots/connections.png)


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
| **Windows** | EZ Tools (`MFTECmd`, `PECmd`, `RECmd`, `EvtxECmd`, `AmcacheParser`, `AppCompatCache`, `SRUMECmd`, `LECmd`, `JLECmd`, `RBCmd`, `SBECmd`, `WxTCmd`), `Hayabusa`, `Chainsaw` *(compatible además con carpetas/triajes extraídos por KAPE)* |
| **macOS** | `mac_apt` (cuentas, persistencia, historial, cuarentena, logs unificados, artefactos de usuario) |
| **Linux** | Parser nativo (`auth.log`, papelera, historial, artefactos de sistema y navegadores) |
| **Transversal / Memoria / Red** | `The Sleuth Kit (pytsk3)`, `Dissect`, `Hindsight`, `Firefox Native`, `Email Forensics`, `Volatility 3`, `YARA`, `ExifTool`, `ALEAPP` / `iLEAPP`, `Plaso`, `PhotoRec`, `bulk_extractor` |

---

## Inicio Rápido (Arranque Zero-Config)

### Requisitos previos
- **Windows:** Basta con hacer doble clic en `start.bat` (instala Python 3.12 vía `winget` si falta, crea `.venv\`, instala dependencias, compila el frontend y abre la aplicación).
- **Linux / macOS / Manual:** **Python 3.10+** y **Node.js 18+** (`npm`) para compilar el frontend en el primer arranque.

### Arranque automático

```bash
# Clonar el repositorio
git clone https://github.com/ikerbretos/praetor-dfir.git
cd praetor-dfir

# Windows (doble clic o terminal):
start.bat

# Linux / macOS / multiplataforma (verifica requirements, compila frontend/dist si falta, espera /api/health y abre el navegador):
python start.py

# Modo desarrollo (Backend + Vite hot-reload):
python start.py --dev
```

> **Caso Demo integrado:** Al abrir la aplicación por primera vez, puedes crear el caso de demostración desde la pantalla principal para explorar todas las vistas sin necesidad de cargar una imagen forense propia.

---

## Gestor Nativo de Módulos Forenses

Desde **Configuración → Módulos Forenses**, PRAETOR DFIR gestiona automáticamente la descarga, extracción en `tools/<modulo>/` y comprobación de actualizaciones:

- Consulta las últimas versiones en **GitHub Releases** (caché de 30 min y soporte opcional de `GITHUB_TOKEN`) o descargas oficiales automáticas (`.NET 9` EZ Tools, ExifTool).
- Muestra estado por módulo (`NO INSTALADO`, `INSTALADO · vX.Y.Z`, `ACTUALIZACIÓN · vX.Y.Z → vA.B.C`) con barra de progreso en tiempo real vía WebSocket (`/ws`).
- Permite **Instalar**, **Actualizar**, **Reinstalar**, **Actualizar todos** y **Autodetectar Locales** (leyendo `--version` / `-v` en `tools/modules_manifest.json`).
- Comprueba automáticamente nuevas releases de PRAETOR DFIR en GitHub (`/api/system/update-check`).

---

## Compilación del Instalador Windows (`PRAETOR-DFIR-Setup.exe`)

1. (Opcional) Instala [Inno Setup 6](https://jrsoftware.org/isinfo.php) si deseas generar el `.exe` instalador final.
2. Ejecuta el constructor desde la raíz del repositorio:

```powershell
python installer/build_windows_installer.py
```

El script compila `frontend/dist`, descarga **Python 3.12 Embeddable**, instala las dependencias de `backend/requirements.txt` + `pystray` + `pillow`, prepara el bundle en `dist/PRAETOR-DFIR-bundle/` y compila `installer/praetor.iss` generando `dist/PRAETOR-DFIR-Setup.exe`.

En modo instalado, PRAETOR DFIR se ejecuta en segundo plano sin ventana de consola con icono en la bandeja del sistema (`installer/launcher.py`) y guarda casos, bases de datos, logs y `tools/` en `%LOCALAPPDATA%\PRAETOR-DFIR`.

---

## Arquitectura

```text
PRAETOR DFIR/
├── start.bat         # Bootstrapper Windows Zero-Config (winget Python 3.12 + .venv)
├── start.py          # Lanzador multiplataforma (deps + build + polling /api/health)
├── installer/        # Launcher bandeja Windows + constructor Inno Setup (.exe)
├── backend/
│   ├── api/          # Endpoints REST y WebSocket (/ws y /ws/cases/{id})
│   ├── core/         # Motores SQLite WAL, caché, tool_installer, grafo y auditoría UNE 71505
│   ├── modules/      # Plugins forenses multi-SO normalizados vía ArtifactRegistry
│   └── tests/        # Suite automatizada pytest
└── frontend/         # SPA en Vite + React + TypeScript + TailwindCSS + Cytoscape.js
```

---

## Aviso Legal y Licencia

Esta herramienta está diseñada exclusivamente para investigación forense digital, respuesta a incidentes, peritaje judicial y formación autorizada. El uso indebido fuera de entornos autorizados es responsabilidad exclusiva del usuario.

Distribuido bajo licencia **MIT**. Consulta el archivo [`LICENSE`](LICENSE) para más detalles.
