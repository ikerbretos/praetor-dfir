"""Motor Unificado de Clasificación Forense Multiplataforma (Windows + macOS + Linux)."""

from __future__ import annotations

import re
from typing import Iterable

_VOLATILITY_PLUGINS = (
    "pslist",
    "pstree",
    "psscan",
    "netscan",
    "netstat",
    "cmdline",
    "consoles",
    "cmdscan",
    "dlllist",
    "handles",
    "filescan",
    "malfind",
    "hivelist",
    "printkey",
    "hashdump",
)


def normalize_logical_path(full_path: str, target_os: str = "any") -> str:
    """Limpia el prefijo del host de análisis y devuelve la ruta lógica limpia de la evidencia."""
    raw = (full_path or "").strip()
    if not raw:
        return ""

    norm = raw.replace("\\", "/")

    m = re.search(r"/extracted/[^/]+(/.*)$", norm, re.IGNORECASE)
    if m:
        logical = m.group(1)
    else:
        m_host = re.search(r"/PRAETOR DFIR/backend/cases/case_[^/]+/[^/]+(/.*)$", norm, re.IGNORECASE)
        logical = m_host.group(1) if m_host else norm

    tos = (target_os or "any").strip().lower()
    if tos == "windows":
        if re.match(r"^/[A-Za-z]:/", logical):
            logical = logical[1:]
        return logical.replace("/", "\\")

    if not logical.startswith("/") and not re.match(r"^[A-Za-z]:", logical):
        logical = "/" + logical
    return logical


def _extract_leading_tag(raw_source: str) -> str:
    m = re.search(r"^\s*\[([^\]]+)\]", raw_source or "")
    if m:
        return m.group(1).strip()
    m_any = re.search(r"\[([^\]]+)\]", raw_source or "")
    return m_any.group(1).strip() if m_any else ""


def _contains_any(blob: str, needles: Iterable[str]) -> bool:
    return any(n in blob for n in needles)


def classify_artifact(
    module_id: str,
    artifact_type: str = "",
    target_os: str = "any",
    raw_source: str = "",
    logical_path: str = "",
) -> tuple[str, str]:
    """
    Clasificación determinista en 3 niveles (prioridad estricta):
      1. Módulos dedicados multiplataforma
      2. Mapa determinista por SO (Windows / macOS / Linux) por [Tag], herramienta o archivo origen
      3. Fallback seguro (sin contaminación por palabras genéricas)
    """
    mod = (module_id or "").strip().lower()
    atype = (artifact_type or "").strip().lower()
    tos = (target_os or "any").strip().lower()
    src = (raw_source or "").strip()
    lpath = (logical_path or "").strip()
    blob = f"{src} {lpath}".lower().replace("\\", "/")

    # NIVEL 1 — Módulos Dedicados Multiplataforma
    if mod == "email_parser" or atype == "email_message":
        if "apple mail" in blob or ".emlx" in blob:
            return "Correo y Comunicaciones", "Apple Mail"
        if "thunderbird" in blob:
            return "Correo y Comunicaciones", "Thunderbird"
        if _contains_any(blob, ("outlook", ".pst", ".ost", ".msg")):
            return "Correo y Comunicaciones", "Outlook (PST/OST/MSG)"
        return "Correo y Comunicaciones", "EML"

    if mod == "hindsight":
        return "Navegación Web y Descargas", "Chromium (Chrome / Edge / Brave)"
    if mod == "firefox_native":
        return "Navegación Web y Descargas", "Mozilla Firefox"
    if mod == "yara":
        return "Logs, Red y Seguridad", "Detecciones YARA"
    if mod == "volatility3" or atype.startswith("memory_"):
        for plugin in _VOLATILITY_PLUGINS:
            if plugin in blob or plugin in atype:
                return "Memoria RAM y Móviles", plugin.capitalize()
        return "Memoria RAM y Móviles", "Volatility3"
    if mod in ("aleapp", "ileapp") or atype.startswith("mobile_"):
        return "Memoria RAM y Móviles", "Dispositivos Móviles"

    # NIVEL 2 — Mapa Determinista por Sistema Operativo
    tag = _extract_leading_tag(src).lower()
    tag_compact = tag.replace("_", "").replace(" ", "").replace("-", "")

    # B. macOS (mac_apt, Dissect)
    if tag:
        if tag_compact == "fsevents":
            return "Sistema de Archivos y Eventos", "FSEvents"
        if tag_compact.startswith("spotlight"):
            return "Sistema de Archivos y Eventos", "Spotlight"
        if tag_compact == "trash":
            return "Archivos Eliminados", "Papelera (Trash)"
        if tag_compact == "recentitems":
            return "Documentos y Actividad de Usuario", "Elementos Recientes (Recent Items)"
        if tag_compact == "dockitems":
            return "Documentos y Actividad de Usuario", "Dock / Accesos Rápidos"
        if tag_compact == "terminalstate":
            return "Ejecución, Comandos y Persistencia", "Terminal / Historial de Comandos"
        if tag_compact in ("autostart", "launchagents", "launchdaemons", "loginitems"):
            return "Ejecución, Comandos y Persistencia", "Persistencia (Launchd / Autostart)"
        if tag_compact == "quarantine":
            return "Navegación Web y Descargas", "Descargas y Cuarentena (Quarantine)"
        if tag_compact.startswith("safari"):
            return "Navegación Web y Descargas", "Safari"
        if tag_compact in ("bluetooth", "usb", "mountedvolumes"):
            return "Dispositivos USB y Almacenamiento", "Bluetooth / USB / Volúmenes"
        if tag_compact in ("messages", "imessage", "notes"):
            return "Correo y Comunicaciones", "Mensajería / Notas macOS"
        if tag_compact in ("wifi", "airport"):
            return "Logs, Red y Seguridad", "Redes Wi-Fi"
        if tag_compact in ("unifiedlogs", "asl"):
            return "Logs, Red y Seguridad", "Logs del Sistema macOS"
        if tag_compact == "users":
            return "Información del Sistema y Cuentas", "Cuentas de Usuario"
        if tag_compact in ("basicinfo", "installhistory"):
            return "Información del Sistema y Cuentas", "Información del Sistema"
        if tag_compact in ("ideviceinfo", "idevicebackups", "iosapps", "ioswifi"):
            return "Memoria RAM y Móviles", "Dispositivos iOS"

    # A. Windows (EZ Tools, Dissect, Hayabusa, Chainsaw, TSK)
    if mod == "mftecmd" or _contains_any(blob, ("$mft", "mftecmd")):
        return "Sistema de Archivos y Eventos", "MFT (Master File Table)"
    if _contains_any(blob, ("$usnjrnl", "$j", "usn journal", "usncmd")):
        return "Sistema de Archivos y Eventos", "USN Journal ($J)"
    if mod == "rbcmd" or _contains_any(blob, ("$recycle.bin", "rbcmd")):
        return "Archivos Eliminados", "Papelera ($Recycle.Bin)"
    if mod == "lecmd" or _contains_any(blob, ("lecmd", ".lnk")):
        return "Documentos y Actividad de Usuario", "Accesos Directos (.lnk)"
    if mod == "jlecmd" or _contains_any(blob, ("jlecmd", "automaticdestinations", "customdestinations")):
        return "Documentos y Actividad de Usuario", "Jump Lists"
    if mod == "sbecmd" or _contains_any(blob, ("sbecmd", "shellbags")):
        return "Documentos y Actividad de Usuario", "Shellbags"
    if _contains_any(blob, ("recentdocs", "opensavepidlmru", "lastvisitedpidlmru", "wordwheelquery")):
        return "Documentos y Actividad de Usuario", "Actividad Reciente (Registry MRU)"
    if mod == "pecmd" or _contains_any(blob, ("pecmd", "prefetch", ".pf")):
        return "Ejecución, Comandos y Persistencia", "Prefetch"
    if mod == "amcacheparser" or _contains_any(blob, ("amcacheparser", "amcache.hve")):
        return "Ejecución, Comandos y Persistencia", "Amcache"
    if mod == "appcompatcache" or _contains_any(blob, ("appcompatcacheparser", "shimcache", "appcompatcache")):
        return "Ejecución, Comandos y Persistencia", "Shimcache (AppCompatCache)"
    if mod == "srumecmd" or _contains_any(blob, ("srum", "srudb.dat")):
        return "Ejecución, Comandos y Persistencia", "SRUM"
    if _contains_any(blob, ("consolehost_history.txt", "powershell")):
        return "Ejecución, Comandos y Persistencia", "Historial PowerShell / CMD"
    if _contains_any(blob, ("\\run\\", "/run/", "\\runonce\\", "/runonce/", "scheduledtasks", "\\services\\", "wmi")):
        return "Ejecución, Comandos y Persistencia", "Persistencia (Registro / Tareas / Servicios)"
    if _contains_any(blob, ("usbstor", "mounteddevices", "setupapi.dev.log", "mountpoints2")):
        return "Dispositivos USB y Almacenamiento", "Dispositivos USB y Volúmenes"
    if mod in ("evtxecmd", "hayabusa", "chainsaw") or ".evtx" in blob:
        return "Logs, Red y Seguridad", "Event Logs (.evtx)"
    if _contains_any(blob, ("networklist", "wlan", "firewall")):
        return "Logs, Red y Seguridad", "Red y Wi-Fi Windows"
    if _contains_any(blob, ("\\sam", "/sam")) and tos in ("windows", "any"):
        return "Información del Sistema y Cuentas", "Cuentas de Usuario (SAM)"
    if _contains_any(blob, ("\\system", "\\software", "osinfo", "timezone")) and tos == "windows":
        return "Información del Sistema y Cuentas", "Información del Sistema (Registry)"

    # C. Linux (Dissect, TSK, parsers nativos)
    if _contains_any(blob, (".local/share/trash",)):
        return "Archivos Eliminados", "Papelera (Linux Trash)"
    if _contains_any(blob, ("recently-used.xbel", "viminfo", ".lesshst")):
        return "Documentos y Actividad de Usuario", "Documentos Recientes (Linux)"
    if _contains_any(blob, (".bash_history", ".zsh_history", ".sh_history")):
        if tos == "macos":
            return "Ejecución, Comandos y Persistencia", "Terminal / Historial de Comandos"
        return "Ejecución, Comandos y Persistencia", "Historial de Shell (Bash / Zsh)"
    if _contains_any(blob, ("crontab", "/etc/cron", "/etc/systemd/system", ".bashrc", ".profile", "rc.local")):
        return "Ejecución, Comandos y Persistencia", "Persistencia (Cron / Systemd)"
    if _contains_any(blob, ("auth.log", "/var/log/secure", "wtmp", "btmp", "lastlog", "utmp")):
        return "Logs, Red y Seguridad", "Logs de Autenticación y Accesos"
    if _contains_any(blob, ("syslog", "/var/log/messages", "kern.log", "journald", "audit.log")):
        return "Logs, Red y Seguridad", "Logs del Sistema (Syslog / Auditd)"
    if _contains_any(blob, ("networkmanager", "wpa_supplicant", "/etc/hosts", "known_hosts")):
        return "Logs, Red y Seguridad", "Red, Wi-Fi y SSH"
    if _contains_any(blob, ("/etc/passwd", "/etc/shadow", "/etc/group", "/etc/sudoers")):
        return "Información del Sistema y Cuentas", "Cuentas y Permisos Linux"
    if _contains_any(blob, ("/etc/os-release", "/etc/hostname", "dpkg.log", "apt/history.log")):
        return "Información del Sistema y Cuentas", "Información del Sistema y Paquetes"
    if _contains_any(blob, ("ext4", "bodyfile", "fls")) and tos in ("linux", "any"):
        return "Sistema de Archivos y Eventos", "Sistema de Archivos (Inodos / Timeline)"

    # NIVEL 3 — Fallback Seguro
    if atype in ("recycle_bin", "deleted_file", "carved_file"):
        return "Archivos Eliminados", "Papelera (Trash / Recycle Bin)"
    if atype == "usb_device":
        return "Dispositivos USB y Almacenamiento", "Dispositivos USB y Volúmenes"
    if atype in ("user_account", "system_info"):
        return "Información del Sistema y Cuentas", "Información del Sistema"
    if atype in ("security_log", "network_conn"):
        return "Logs, Red y Seguridad", "Logs de Eventos / Seguridad"
    if atype in ("process_exec", "persistence"):
        return "Ejecución, Comandos y Persistencia", "Ejecución / Persistencia"

    return "Información del Sistema y Cuentas", "Información del Sistema"
