"""Registro Central de Contratos Forenses normalizados de PRAETOR (Windows + macOS + Linux + Cross)."""

from __future__ import annotations

from dataclasses import dataclass, field
import fnmatch
import re
from typing import Iterable


@dataclass(frozen=True)
class ArtifactSpec:
    artifact_id: str
    os_family: str            # "windows" | "macos" | "linux" | "cross"
    category: str             # Categoría oficial en el árbol de PRAETOR
    artifact_type: str        # Sub-artefacto oficial en el árbol
    source_module: str        # Módulo que lo produce
    source_tags: list[str] = field(default_factory=list)
    target_paths: list[str] = field(default_factory=list)
    magic_bytes: list[bytes] = field(default_factory=list)


class ArtifactRegistry:
    """Registro inmutable de contratos de artefactos y resolución determinista en origen."""

    def __init__(self, specs: Iterable[ArtifactSpec] | None = None) -> None:
        self._specs: dict[str, ArtifactSpec] = {}
        self._by_module_tag: dict[tuple[str, str], ArtifactSpec] = {}
        self._by_tag: dict[str, ArtifactSpec] = {}
        self._by_module: dict[str, ArtifactSpec] = {}
        if specs:
            for spec in specs:
                self.register(spec)

    @staticmethod
    def _norm(val: str) -> str:
        return (val or "").strip().lower().replace("_", "").replace(" ", "").replace("-", "")

    def register(self, spec: ArtifactSpec) -> None:
        self._specs[spec.artifact_id] = spec
        mod = (spec.source_module or "").strip().lower()
        if not spec.source_tags and mod and mod not in self._by_module:
            self._by_module[mod] = spec
        for tag in spec.source_tags:
            nt = self._norm(tag)
            if mod and nt:
                self._by_module_tag[(mod, nt)] = spec
            if nt and nt not in self._by_tag:
                self._by_tag[nt] = spec
        if mod and mod not in self._by_module:
            self._by_module[mod] = spec

    def get(self, artifact_id: str) -> ArtifactSpec | None:
        return self._specs.get(artifact_id)

    def all_specs(self) -> list[ArtifactSpec]:
        return list(self._specs.values())

    def for_os(self, os_family: str) -> list[ArtifactSpec]:
        fam = (os_family or "unknown").strip().lower()
        if fam in ("unknown", "any", ""):
            return list(self._specs.values())
        return [s for s in self._specs.values() if s.os_family in (fam, "cross")]

    def get_discovery_rules(self, os_family: str) -> tuple[list[str], list[tuple[bytes, ArtifactSpec]]]:
        paths: list[str] = []
        magics: list[tuple[bytes, ArtifactSpec]] = []
        for spec in self.for_os(os_family):
            for p in spec.target_paths:
                if p not in paths:
                    paths.append(p)
            for m in spec.magic_bytes:
                if m:
                    magics.append((m, spec))
        return paths, magics

    def match_path(self, rel_path: str, os_family: str = "any") -> ArtifactSpec | None:
        norm_p = (rel_path or "").replace("\\", "/").lstrip("/").lower()
        for spec in self.for_os(os_family):
            for pat in spec.target_paths:
                npat = pat.replace("\\", "/").lstrip("/").lower()
                if fnmatch.fnmatch(norm_p, npat) or npat in norm_p:
                    return spec
        return None

    def match_magic_bytes(self, header: bytes, os_family: str = "any") -> ArtifactSpec | None:
        if not header:
            return None
        for spec in self.for_os(os_family):
            for sig in spec.magic_bytes:
                if sig and header.startswith(sig):
                    return spec
        return None

    def resolve(
        self,
        source_module: str,
        source_tag: str = "",
        os_family: str = "any",
    ) -> ArtifactSpec:
        """
        Resolución estricta en origen por (source_module, source_tag).
        Nunca evalúa palabras clave en summary o logical_path.
        """
        mod = (source_module or "").strip().lower()
        nt = self._norm(source_tag)

        # 1) Exacto (module, tag)
        if mod and nt and (mod, nt) in self._by_module_tag:
            return self._by_module_tag[(mod, nt)]

        # 2) Prefijo de tag (ej. Spotlight-DataVolume0 -> spotlight)
        if mod and nt:
            for (m_key, t_key), spec in self._by_module_tag.items():
                if m_key == mod and (nt.startswith(t_key) or t_key.startswith(nt)):
                    return spec

        # 3) Tag exacto o prefijo (ej. mac_apt / Dissect)
        if nt:
            if nt in self._by_tag:
                return self._by_tag[nt]
            for t_key, spec in self._by_tag.items():
                if nt.startswith(t_key):
                    return spec

        # 4) Módulo dedicado sin tag específico
        if mod in self._by_module:
            return self._by_module[mod]

        # 5) Fallback seguro por defecto
        return DEFAULT_FALLBACK_SPEC


DEFAULT_FALLBACK_SPEC = ArtifactSpec(
    artifact_id="cross_system_generic",
    os_family="cross",
    category="Información del Sistema y Cuentas",
    artifact_type="Información del Sistema",
    source_module="system",
)

_BUILTIN_SPECS: list[ArtifactSpec] = [
    # =========================================================================
    # TRANSVERSALES (cross)
    # =========================================================================
    ArtifactSpec(
        artifact_id="cross_apple_mail",
        os_family="cross",
        category="Correo y Comunicaciones",
        artifact_type="Apple Mail",
        source_module="email_parser",
        source_tags=["Apple Mail", "emlx", "email_apple_mail"],
        target_paths=["Users/*/Library/Mail/**/*.emlx", "Users/*/Library/Mail/**"],
    ),
    ArtifactSpec(
        artifact_id="cross_thunderbird",
        os_family="cross",
        category="Correo y Comunicaciones",
        artifact_type="Thunderbird",
        source_module="email_parser",
        source_tags=["Thunderbird", "email_thunderbird"],
        target_paths=[
            "Users/*/Library/Thunderbird/**",
            "Users/*/AppData/Roaming/Thunderbird/**",
            "home/*/.thunderbird/**",
        ],
        magic_bytes=[b"From "],
    ),
    ArtifactSpec(
        artifact_id="cross_outlook_mail",
        os_family="cross",
        category="Correo y Comunicaciones",
        artifact_type="Outlook (PST/OST/MSG)",
        source_module="email_parser",
        source_tags=["Outlook", "pst", "ost", "msg", "email_outlook"],
        target_paths=[
            "Users/*/AppData/Local/Microsoft/Outlook/*.pst",
            "Users/*/AppData/Local/Microsoft/Outlook/*.ost",
            "Users/*/Documents/Outlook Files/*.pst",
        ],
        magic_bytes=[b"!BDN"],
    ),
    ArtifactSpec(
        artifact_id="cross_eml_mbox",
        os_family="cross",
        category="Correo y Comunicaciones",
        artifact_type="EML",
        source_module="email_parser",
        source_tags=["EML", "MBOX", "email_message"],
        target_paths=["**/*.eml", "**/*.mbox"],
        magic_bytes=[b"From "],
    ),
    ArtifactSpec(
        artifact_id="cross_chromium",
        os_family="cross",
        category="Navegación Web y Descargas",
        artifact_type="Chromium (Chrome / Edge / Brave)",
        source_module="hindsight",
        source_tags=["hindsight", "chrome", "edge", "brave", "chromium"],
        target_paths=[
            "Users/*/AppData/Local/Google/Chrome/User Data/**",
            "Users/*/AppData/Local/Microsoft/Edge/User Data/**",
            "Users/*/Library/Application Support/Google/Chrome/**",
            "home/*/.config/google-chrome/**",
        ],
        magic_bytes=[b"SQLite format 3\x00"],
    ),
    ArtifactSpec(
        artifact_id="cross_firefox",
        os_family="cross",
        category="Navegación Web y Descargas",
        artifact_type="Mozilla Firefox",
        source_module="firefox_native",
        source_tags=["firefox_native", "firefox", "places.sqlite"],
        target_paths=[
            "Users/*/AppData/Roaming/Mozilla/Firefox/Profiles/**",
            "Users/*/Library/Application Support/Firefox/Profiles/**",
            "home/*/.mozilla/firefox/**",
            "home/*/snap/firefox/**",
        ],
        magic_bytes=[b"SQLite format 3\x00"],
    ),
    ArtifactSpec(
        artifact_id="cross_yara",
        os_family="cross",
        category="Logs, Red y Seguridad",
        artifact_type="Detecciones YARA",
        source_module="yara",
        source_tags=["yara", "yara_match"],
    ),
    ArtifactSpec(
        artifact_id="cross_volatility3",
        os_family="cross",
        category="Memoria RAM y Móviles",
        artifact_type="Volatility3",
        source_module="volatility3",
        source_tags=["volatility3", "pslist", "netscan", "cmdline", "pstree", "malfind"],
    ),
    ArtifactSpec(
        artifact_id="cross_mobile",
        os_family="cross",
        category="Memoria RAM y Móviles",
        artifact_type="Dispositivos Móviles",
        source_module="aleapp",
        source_tags=["aleapp", "ileapp"],
    ),

    # =========================================================================
    # WINDOWS (windows)
    # =========================================================================
    ArtifactSpec(
        artifact_id="win_mft",
        os_family="windows",
        category="Sistema de Archivos y Eventos",
        artifact_type="MFT (Master File Table)",
        source_module="mftecmd",
        source_tags=["MFTECmd", "$MFT", "mft"],
        target_paths=["$MFT"],
    ),
    ArtifactSpec(
        artifact_id="win_usn",
        os_family="windows",
        category="Sistema de Archivos y Eventos",
        artifact_type="USN Journal ($J)",
        source_module="mftecmd",
        source_tags=["USN", "$J", "$UsnJrnl"],
        target_paths=["$Extend/$UsnJrnl"],
    ),
    ArtifactSpec(
        artifact_id="win_recycle_bin",
        os_family="windows",
        category="Archivos Eliminados",
        artifact_type="Papelera ($Recycle.Bin)",
        source_module="rbcmd",
        source_tags=["RBCmd", "$Recycle.Bin", "recycle_bin"],
        target_paths=["$Recycle.Bin/**"],
    ),
    ArtifactSpec(
        artifact_id="win_lnk",
        os_family="windows",
        category="Documentos y Actividad de Usuario",
        artifact_type="Accesos Directos (.lnk)",
        source_module="lecmd",
        source_tags=["LECmd", "lnk"],
        target_paths=["Users/*/AppData/Roaming/Microsoft/Windows/Recent/*.lnk", "Users/*/Desktop/*.lnk"],
    ),
    ArtifactSpec(
        artifact_id="win_jump_lists",
        os_family="windows",
        category="Documentos y Actividad de Usuario",
        artifact_type="Jump Lists",
        source_module="jlecmd",
        source_tags=["JLECmd", "AutomaticDestinations", "CustomDestinations"],
        target_paths=[
            "Users/*/AppData/Roaming/Microsoft/Windows/Recent/AutomaticDestinations/*",
            "Users/*/AppData/Roaming/Microsoft/Windows/Recent/CustomDestinations/*",
        ],
    ),
    ArtifactSpec(
        artifact_id="win_shellbags",
        os_family="windows",
        category="Documentos y Actividad de Usuario",
        artifact_type="Shellbags",
        source_module="sbecmd",
        source_tags=["SBECmd", "Shellbags"],
        target_paths=["Users/*/AppData/Local/Microsoft/Windows/UsrClass.dat", "Users/*/NTUSER.DAT"],
        magic_bytes=[b"regf"],
    ),
    ArtifactSpec(
        artifact_id="win_prefetch",
        os_family="windows",
        category="Ejecución, Comandos y Persistencia",
        artifact_type="Prefetch",
        source_module="pecmd",
        source_tags=["PECmd", "Prefetch"],
        target_paths=["Windows/Prefetch/*.pf"],
        magic_bytes=[b"SCCA", b"MAM\x04"],
    ),
    ArtifactSpec(
        artifact_id="win_amcache",
        os_family="windows",
        category="Ejecución, Comandos y Persistencia",
        artifact_type="Amcache",
        source_module="amcacheparser",
        source_tags=["AmcacheParser", "Amcache.hve"],
        target_paths=["Windows/AppCompat/Programs/Amcache.hve"],
        magic_bytes=[b"regf"],
    ),
    ArtifactSpec(
        artifact_id="win_shimcache",
        os_family="windows",
        category="Ejecución, Comandos y Persistencia",
        artifact_type="Shimcache (AppCompatCache)",
        source_module="appcompatcache",
        source_tags=["AppCompatCacheParser", "Shimcache"],
        target_paths=["Windows/System32/config/SYSTEM"],
    ),
    ArtifactSpec(
        artifact_id="win_srum",
        os_family="windows",
        category="Ejecución, Comandos y Persistencia",
        artifact_type="SRUM",
        source_module="srumecmd",
        source_tags=["SRUM", "SRUDB.dat", "SrumECmd"],
        target_paths=["Windows/System32/sru/SRUDB.dat"],
    ),
    ArtifactSpec(
        artifact_id="win_powershell_history",
        os_family="windows",
        category="Ejecución, Comandos y Persistencia",
        artifact_type="Historial PowerShell / CMD",
        source_module="recmd",
        source_tags=["PowerShell", "ConsoleHost_history.txt"],
        target_paths=["Users/*/AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt"],
    ),
    ArtifactSpec(
        artifact_id="win_evtx",
        os_family="windows",
        category="Logs, Red y Seguridad",
        artifact_type="Event Logs (.evtx)",
        source_module="evtxecmd",
        source_tags=["EvtxECmd", "Hayabusa", "Chainsaw", "evtx"],
        target_paths=["Windows/System32/winevt/Logs/*.evtx"],
        magic_bytes=[b"ElfFile\x00"],
    ),
    ArtifactSpec(
        artifact_id="win_usb",
        os_family="windows",
        category="Dispositivos USB y Almacenamiento",
        artifact_type="Dispositivos USB y Volúmenes",
        source_module="recmd",
        source_tags=["USBSTOR", "MountedDevices", "setupapi.dev.log", "usb_device"],
        target_paths=["Windows/inf/setupapi.dev.log"],
    ),
    ArtifactSpec(
        artifact_id="win_sam_users",
        os_family="windows",
        category="Información del Sistema y Cuentas",
        artifact_type="Cuentas de Usuario (SAM)",
        source_module="recmd",
        source_tags=["SAM"],
        target_paths=["Windows/System32/config/SAM"],
        magic_bytes=[b"regf"],
    ),
    ArtifactSpec(
        artifact_id="win_system_registry",
        os_family="windows",
        category="Información del Sistema y Cuentas",
        artifact_type="Información del Sistema (Registry)",
        source_module="recmd",
        source_tags=["SYSTEM", "SOFTWARE", "OSInfo", "Timezone"],
        target_paths=["Windows/System32/config/SYSTEM", "Windows/System32/config/SOFTWARE"],
        magic_bytes=[b"regf"],
    ),

    # =========================================================================
    # macOS (macos)
    # =========================================================================
    ArtifactSpec(
        artifact_id="macos_fsevents",
        os_family="macos",
        category="Sistema de Archivos y Eventos",
        artifact_type="FSEvents",
        source_module="mac_apt",
        source_tags=["FsEvents", "FSEvents"],
        target_paths=[".fseventsd/**"],
    ),
    ArtifactSpec(
        artifact_id="macos_spotlight",
        os_family="macos",
        category="Sistema de Archivos y Eventos",
        artifact_type="Spotlight",
        source_module="mac_apt",
        source_tags=["Spotlight", "SpotlightConfig"],
        target_paths=[".Spotlight-V100/**"],
    ),
    ArtifactSpec(
        artifact_id="macos_trash",
        os_family="macos",
        category="Archivos Eliminados",
        artifact_type="Papelera (Trash)",
        source_module="mac_apt",
        source_tags=["Trash"],
        target_paths=["Users/*/.Trash/**"],
    ),
    ArtifactSpec(
        artifact_id="macos_recent_items",
        os_family="macos",
        category="Documentos y Actividad de Usuario",
        artifact_type="Elementos Recientes (Recent Items)",
        source_module="mac_apt",
        source_tags=["RecentItems", "Recent Items"],
        target_paths=["Users/*/Library/Preferences/com.apple.recentitems.plist"],
    ),
    ArtifactSpec(
        artifact_id="macos_dock_items",
        os_family="macos",
        category="Documentos y Actividad de Usuario",
        artifact_type="Dock / Accesos Rápidos",
        source_module="mac_apt",
        source_tags=["Dock Items", "DockItems"],
        target_paths=["Users/*/Library/Preferences/com.apple.dock.plist"],
    ),
    ArtifactSpec(
        artifact_id="macos_quarantine",
        os_family="macos",
        category="Navegación Web y Descargas",
        artifact_type="Descargas y Cuarentena (Quarantine)",
        source_module="mac_apt",
        source_tags=["Quarantine"],
        target_paths=["Users/*/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2"],
        magic_bytes=[b"SQLite format 3\x00"],
    ),
    ArtifactSpec(
        artifact_id="macos_safari",
        os_family="macos",
        category="Navegación Web y Descargas",
        artifact_type="Safari",
        source_module="mac_apt",
        source_tags=["Safari"],
        target_paths=["Users/*/Library/Safari/**"],
    ),
    ArtifactSpec(
        artifact_id="macos_terminal_state",
        os_family="macos",
        category="Ejecución, Comandos y Persistencia",
        artifact_type="Terminal / Historial de Comandos",
        source_module="mac_apt",
        source_tags=["TerminalState"],
        target_paths=["Users/*/.bash_history", "Users/*/.zsh_history"],
    ),
    ArtifactSpec(
        artifact_id="macos_persistence",
        os_family="macos",
        category="Ejecución, Comandos y Persistencia",
        artifact_type="Persistencia (Launchd / Autostart)",
        source_module="mac_apt",
        source_tags=["Autostart", "LaunchAgents", "LaunchDaemons", "LoginItems"],
        target_paths=["Users/*/Library/LaunchAgents/*.plist", "Library/LaunchDaemons/*.plist", "Library/LaunchAgents/*.plist"],
    ),
    ArtifactSpec(
        artifact_id="macos_wifi",
        os_family="macos",
        category="Logs, Red y Seguridad",
        artifact_type="Redes Wi-Fi",
        source_module="mac_apt",
        source_tags=["Wifi", "AirPort"],
        target_paths=["Library/Preferences/SystemConfiguration/com.apple.airport.preferences.plist"],
    ),
    ArtifactSpec(
        artifact_id="macos_logs",
        os_family="macos",
        category="Logs, Red y Seguridad",
        artifact_type="Logs del Sistema macOS",
        source_module="mac_apt",
        source_tags=["UnifiedLogs", "ASL"],
        target_paths=["private/var/log/**"],
    ),
    ArtifactSpec(
        artifact_id="macos_usb_bluetooth",
        os_family="macos",
        category="Dispositivos USB y Almacenamiento",
        artifact_type="Bluetooth / USB / Volúmenes",
        source_module="mac_apt",
        source_tags=["Bluetooth", "USB", "MountedVolumes"],
    ),
    ArtifactSpec(
        artifact_id="macos_users",
        os_family="macos",
        category="Información del Sistema y Cuentas",
        artifact_type="Cuentas de Usuario",
        source_module="mac_apt",
        source_tags=["Users"],
        target_paths=["private/var/db/dslocal/nodes/Default/users/*.plist"],
    ),
    ArtifactSpec(
        artifact_id="macos_basic_info",
        os_family="macos",
        category="Información del Sistema y Cuentas",
        artifact_type="Información del Sistema",
        source_module="mac_apt",
        source_tags=["Basic_Info", "InstallHistory"],
        target_paths=["System/Library/CoreServices/SystemVersion.plist"],
    ),
    ArtifactSpec(
        artifact_id="macos_messages_notes",
        os_family="macos",
        category="Correo y Comunicaciones",
        artifact_type="Mensajería / Notas macOS",
        source_module="mac_apt",
        source_tags=["Messages", "iMessage", "Notes"],
        target_paths=["Users/*/Library/Messages/chat.db"],
    ),

    # =========================================================================
    # LINUX (linux)
    # =========================================================================
    ArtifactSpec(
        artifact_id="linux_auth_logs",
        os_family="linux",
        category="Logs, Red y Seguridad",
        artifact_type="Logs de Autenticación y Accesos",
        source_module="linux_artifacts",
        source_tags=["auth.log", "secure", "wtmp", "btmp", "lastlog", "utmp"],
        target_paths=["var/log/auth.log*", "var/log/secure*", "var/log/wtmp*", "var/log/btmp*"],
    ),
    ArtifactSpec(
        artifact_id="linux_syslog",
        os_family="linux",
        category="Logs, Red y Seguridad",
        artifact_type="Logs del Sistema (Syslog / Auditd)",
        source_module="linux_artifacts",
        source_tags=["syslog", "messages", "kern.log", "journald", "audit.log"],
        target_paths=["var/log/syslog*", "var/log/messages*", "var/log/kern.log*", "var/log/audit/audit.log*"],
    ),
    ArtifactSpec(
        artifact_id="linux_shell_history",
        os_family="linux",
        category="Ejecución, Comandos y Persistencia",
        artifact_type="Historial de Shell (Bash / Zsh)",
        source_module="linux_artifacts",
        source_tags=["bash_history", "zsh_history", "sh_history"],
        target_paths=["home/*/.bash_history", "home/*/.zsh_history", "root/.bash_history"],
    ),
    ArtifactSpec(
        artifact_id="linux_persistence",
        os_family="linux",
        category="Ejecución, Comandos y Persistencia",
        artifact_type="Persistencia (Cron / Systemd)",
        source_module="linux_artifacts",
        source_tags=["crontab", "cron", "systemd", "bashrc", "profile"],
        target_paths=["etc/crontab", "etc/cron*/**", "var/spool/cron/**", "etc/systemd/system/**"],
    ),
    ArtifactSpec(
        artifact_id="linux_trash",
        os_family="linux",
        category="Archivos Eliminados",
        artifact_type="Papelera (Linux Trash)",
        source_module="linux_artifacts",
        source_tags=["linux_trash", "trashinfo"],
        target_paths=["home/*/.local/share/Trash/**", "root/.local/share/Trash/**"],
    ),
    ArtifactSpec(
        artifact_id="linux_recent_docs",
        os_family="linux",
        category="Documentos y Actividad de Usuario",
        artifact_type="Documentos Recientes (Linux)",
        source_module="linux_artifacts",
        source_tags=["recently-used.xbel", "viminfo", "lesshst"],
        target_paths=["home/*/.local/share/recently-used.xbel", "home/*/.viminfo"],
    ),
    ArtifactSpec(
        artifact_id="linux_network_ssh",
        os_family="linux",
        category="Logs, Red y Seguridad",
        artifact_type="Red, Wi-Fi y SSH",
        source_module="linux_artifacts",
        source_tags=["NetworkManager", "wpa_supplicant", "known_hosts", "hosts"],
        target_paths=["etc/hosts", "home/*/.ssh/known_hosts", "etc/NetworkManager/**"],
    ),
    ArtifactSpec(
        artifact_id="linux_accounts",
        os_family="linux",
        category="Información del Sistema y Cuentas",
        artifact_type="Cuentas y Permisos Linux",
        source_module="linux_artifacts",
        source_tags=["passwd", "shadow", "group", "sudoers"],
        target_paths=["etc/passwd", "etc/shadow", "etc/group", "etc/sudoers"],
    ),
    ArtifactSpec(
        artifact_id="linux_os_packages",
        os_family="linux",
        category="Información del Sistema y Cuentas",
        artifact_type="Información del Sistema y Paquetes",
        source_module="linux_artifacts",
        source_tags=["os-release", "hostname", "dpkg.log", "apt_history"],
        target_paths=["etc/os-release", "etc/hostname", "var/log/dpkg.log*", "var/log/apt/history.log*"],
    ),
]

artifact_registry = ArtifactRegistry(_BUILTIN_SPECS)


def extract_tag_from_summary(summary: str) -> str:
    m = re.search(r"^\s*\[([^\]]+)\]", summary or "")
    if m:
        return m.group(1).strip()
    m_any = re.search(r"\[([^\]]+)\]", summary or "")
    return m_any.group(1).strip() if m_any else ""
