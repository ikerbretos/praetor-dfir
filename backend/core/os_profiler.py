"""Perfilador Automático de Evidencia multiplataforma de PRAETOR (Windows + macOS + Linux)."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
import json
from pathlib import Path
import plistlib
from typing import Any

from backend.core.audit import utc_now_iso
from backend.core.database import get_case_db

_NOISE_USER_DIRS = {
    ".",
    "..",
    "shared",
    ".localized",
    "public",
    "all users",
    "default",
    "default user",
    "defaultapppool",
    "desktop.ini",
    "lost+found",
}

_TRANSVERSAL_MODULES = [
    "email_parser",
    "hindsight",
    "firefox_native",
    "exiftool",
    "yara",
    "volatility3",
    "tsk_evidence",
    "dissect_runner",
]

_OS_MODULES: dict[str, list[str]] = {
    "windows": [
        "pecmd",
        "lecmd",
        "jlecmd",
        "sbecmd",
        "amcacheparser",
        "appcompatcache",
        "srumecmd",
        "rbcmd",
        "mftecmd",
        "evtxecmd",
        "recmd",
        "wxtcmd",
        "hayabusa",
        "chainsaw",
    ],
    "macos": ["mac_apt", "plaso"],
    "linux": ["linux_artifacts", "plaso"],
    "email": ["email_parser"],
}


@dataclass
class OSProfile:
    os_family: str = "unknown"  # windows | macos | linux | unknown
    os_version: str = ""
    os_label: str = "No consta en la evidencia analizada"
    hostname: str = ""
    filesystem: str = ""
    architecture: str = ""
    timezone: str = ""
    users: list[str] = field(default_factory=list)
    recommended_modules: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _parse_macos_plist(raw_bytes: bytes) -> tuple[str, str]:
    try:
        data = plistlib.loads(raw_bytes)
        name = str(data.get("ProductName") or "macOS").strip()
        ver = str(data.get("ProductUserVisibleVersion") or data.get("ProductVersion") or "").strip()
        build = str(data.get("ProductBuildVersion") or "").strip()
        full_ver = f"{ver} ({build})".strip() if build and ver else ver
        label = f"{name} {ver}".strip() if ver else name
        return label, full_ver
    except Exception:
        return "macOS / OS X", ""


def _parse_linux_os_release(text: str) -> tuple[str, str]:
    pretty = ""
    ver = ""
    for line in text.splitlines():
        if line.startswith("PRETTY_NAME="):
            pretty = line.split("=", 1)[1].strip().strip('"').strip("'")
        elif line.startswith("VERSION_ID="):
            ver = line.split("=", 1)[1].strip().strip('"').strip("'")
    return pretty or "Linux / Unix", ver


def _parse_passwd_users(text: str) -> list[str]:
    users: list[str] = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(":")
        if len(parts) >= 7:
            uname, uid_str, shell = parts[0], parts[2], parts[6]
            try:
                uid = int(uid_str)
            except ValueError:
                uid = -1
            if uname == "root" or (uid >= 1000 and "nologin" not in shell and "false" not in shell):
                if uname not in users:
                    users.append(uname)
    return users


def _clean_user_dir_name(name: str) -> str | None:
    low = name.strip().lower()
    if not low or low in _NOISE_USER_DIRS or low.startswith("."):
        return None
    return name.strip()


class OSProfiler:
    """Detecta SO, versión, hostname, sistema de archivos e inventario de usuarios."""

    @staticmethod
    def recommend_modules(os_family: str) -> list[str]:
        fam = (os_family or "unknown").strip().lower()
        if fam == "email":
            return ["email_parser"]
        specific = _OS_MODULES.get(fam, [])
        # Sin duplicados manteniendo orden
        seen: set[str] = set()
        out: list[str] = []
        for m in [*specific, *_TRANSVERSAL_MODULES]:
            if m not in seen:
                seen.add(m)
                out.append(m)
        return out

    @classmethod
    def profile_directory(cls, root_dir: Path) -> OSProfile:
        if not root_dir.exists():
            return OSProfile(recommended_modules=cls.recommend_modules("unknown"))

        # 1) Windows
        win_sw = root_dir / "Windows" / "System32" / "config" / "SOFTWARE"
        win_sam = root_dir / "Windows" / "System32" / "config" / "SAM"
        win_mft = root_dir / "$MFT"
        has_win = (
            win_sw.is_file()
            or win_sam.is_file()
            or win_mft.is_file()
            or (root_dir / "Windows").is_dir()
        )

        # 2) macOS
        sys_plist = root_dir / "System" / "Library" / "CoreServices" / "SystemVersion.plist"
        has_macos = (
            sys_plist.is_file()
            or any(root_dir.glob("Users/*/Library"))
            or ((root_dir / "Applications").is_dir() and (root_dir / "Users").is_dir())
        )

        # 3) Linux
        os_rel = root_dir / "etc" / "os-release"
        etc_passwd = root_dir / "etc" / "passwd"
        has_linux = (
            os_rel.is_file()
            or etc_passwd.is_file()
            or ((root_dir / "etc").is_dir() and (root_dir / "var" / "log").is_dir() and not has_macos)
        )

        users: list[str] = []
        os_family = "unknown"
        os_version = ""
        os_label = "No consta en la evidencia analizada"
        hostname = ""

        if has_macos:
            os_family = "macos"
            if sys_plist.is_file():
                os_label, os_version = _parse_macos_plist(sys_plist.read_bytes())
            else:
                os_label = "macOS / OS X"
            users_dir = root_dir / "Users"
            if users_dir.is_dir():
                for child in sorted(users_dir.iterdir()):
                    if child.is_dir():
                        cleaned = _clean_user_dir_name(child.name)
                        if cleaned and cleaned not in users:
                            users.append(cleaned)
            if (root_dir / "private" / "var" / "root").is_dir() and "root" not in users:
                users.append("root")

        elif has_win and not has_linux:
            os_family = "windows"
            os_label = "Microsoft Windows"
            users_dir = root_dir / "Users"
            if users_dir.is_dir():
                for child in sorted(users_dir.iterdir()):
                    if child.is_dir():
                        cleaned = _clean_user_dir_name(child.name)
                        if cleaned and cleaned not in users:
                            users.append(cleaned)
            if "Administrator" not in users and (root_dir / "Users" / "Administrator").is_dir():
                users.append("Administrator")

        elif has_linux:
            os_family = "linux"
            if os_rel.is_file():
                os_label, os_version = _parse_linux_os_release(os_rel.read_text(encoding="utf-8", errors="replace"))
            else:
                os_label = "Linux / Unix"
            hn_file = root_dir / "etc" / "hostname"
            if hn_file.is_file():
                hostname = hn_file.read_text(encoding="utf-8", errors="replace").strip()
            if etc_passwd.is_file():
                for u in _parse_passwd_users(etc_passwd.read_text(encoding="utf-8", errors="replace")):
                    if u not in users:
                        users.append(u)
            home_dir = root_dir / "home"
            if home_dir.is_dir():
                for child in sorted(home_dir.iterdir()):
                    if child.is_dir():
                        cleaned = _clean_user_dir_name(child.name)
                        if cleaned and cleaned not in users:
                            users.append(cleaned)
            if (root_dir / "root").is_dir() and "root" not in users:
                users.append("root")

        return OSProfile(
            os_family=os_family,
            os_version=os_version,
            os_label=os_label,
            hostname=hostname,
            filesystem="",
            users=users,
            recommended_modules=cls.recommend_modules(os_family),
        )

    @classmethod
    def profile_image(cls, image_path: Path) -> OSProfile:
        from backend.core.forensic_image import ForensicImageSession

        try:
            with ForensicImageSession(image_path) as session:
                fs_label = ", ".join(session.fs_labels) or "desconocido"

                def _read_fs_file(fpath: str, max_bytes: int = 262144) -> bytes | None:
                    try:
                        chunk, _, _ = session.read_file_bytes(fpath, offset=0, length=max_bytes)
                        return chunk
                    except Exception:
                        return None

                def _list_fs_dir(dpath: str) -> list[str]:
                    out: list[str] = []
                    try:
                        for ent in session.list_dir(dpath):
                            if ent.is_dir:
                                cleaned = _clean_user_dir_name(ent.name)
                                if cleaned:
                                    out.append(cleaned)
                    except Exception:
                        pass
                    return out

                root_names = {n.lower() for n in _list_fs_dir("/")}

                # macOS
                plist_bytes = _read_fs_file("/System/Library/CoreServices/SystemVersion.plist")
                if plist_bytes is not None or fs_label.upper() in ("HFS+", "APFS") or ({"applications", "users", "library"} <= root_names):
                    os_label, os_version = _parse_macos_plist(plist_bytes) if plist_bytes else ("macOS / OS X", "")
                    users = _list_fs_dir("/Users")
                    if _list_fs_dir("/private/var/root") or "private" in root_names:
                        if "root" not in users:
                            users.append("root")
                    return OSProfile(
                        os_family="macos",
                        os_version=os_version,
                        os_label=os_label,
                        hostname="",
                        filesystem=fs_label,
                        users=users,
                        recommended_modules=cls.recommend_modules("macos"),
                    )

                # Windows
                has_win = (
                    _read_fs_file("/Windows/System32/config/SOFTWARE", 16) is not None
                    or _read_fs_file("/Windows/System32/config/SAM", 16) is not None
                    or _read_fs_file("/$MFT", 16) is not None
                    or "windows" in root_names
                )
                if has_win:
                    users = _list_fs_dir("/Users")
                    return OSProfile(
                        os_family="windows",
                        os_version="",
                        os_label=f"Microsoft Windows ({fs_label})" if fs_label else "Microsoft Windows",
                        hostname="",
                        filesystem=fs_label,
                        users=users,
                        recommended_modules=cls.recommend_modules("windows"),
                    )

                # Linux
                os_rel_bytes = _read_fs_file("/etc/os-release")
                passwd_bytes = _read_fs_file("/etc/passwd")
                if os_rel_bytes is not None or passwd_bytes is not None or ({"etc", "var"} <= root_names):
                    os_label, os_version = (
                        _parse_linux_os_release(os_rel_bytes.decode("utf-8", errors="replace"))
                        if os_rel_bytes
                        else ("Linux / Unix", "")
                    )
                    hn_bytes = _read_fs_file("/etc/hostname", 256)
                    hostname = hn_bytes.decode("utf-8", errors="replace").strip() if hn_bytes else ""
                    users = _parse_passwd_users(passwd_bytes.decode("utf-8", errors="replace")) if passwd_bytes else []
                    for u in _list_fs_dir("/home"):
                        if u not in users:
                            users.append(u)
                    if "root" in root_names and "root" not in users:
                        users.append("root")
                    return OSProfile(
                        os_family="linux",
                        os_version=os_version,
                        os_label=os_label,
                        hostname=hostname,
                        filesystem=fs_label,
                        users=users,
                        recommended_modules=cls.recommend_modules("linux"),
                    )
        except Exception:
            pass

        return OSProfile(recommended_modules=cls.recommend_modules("unknown"))

    @classmethod
    def profile(cls, evidence_path: Path) -> OSProfile:
        if evidence_path.is_dir():
            return cls.profile_directory(evidence_path)
        return cls.profile_image(evidence_path)

    @staticmethod
    def save_to_case_db(case_db_path: Path, profile: OSProfile, evidence_id: str | None = None) -> None:
        now_utc = utc_now_iso()
        profile_json = json.dumps(profile.to_dict(), ensure_ascii=False)
        with get_case_db(case_db_path) as conn:
            for k, v in (
                ("target_os", profile.os_family),
                ("os_label", profile.os_label),
                ("os_version", profile.os_version),
                ("hostname", profile.hostname),
                ("os_profile_json", profile_json),
            ):
                conn.execute(
                    "INSERT OR REPLACE INTO case_metadata (key, value, updated_at_utc) VALUES (?, ?, ?)",
                    (k, v, now_utc),
                )
            if evidence_id:
                cols = {r[1] for r in conn.execute("PRAGMA table_info(evidences)").fetchall()}
                if "os_profile_json" not in cols:
                    conn.execute("ALTER TABLE evidences ADD COLUMN os_profile_json TEXT DEFAULT '{}'")
                conn.execute(
                    "UPDATE evidences SET os_profile_json = ? WHERE evidence_id = ?",
                    (profile_json, evidence_id),
                )
