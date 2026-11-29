import json
import os
import sys
from pathlib import Path

from local_secrets import _RealDpapiAdapter, _dpapi_available

MIGRATION_MARKER = ".migration_complete"
DISCONNECT_MARKER = ".workstation_disconnected"


def get_appdata_dir() -> Path:
    """Return stable user-scoped AppData directory for VietSage Scanner."""
    if os.environ.get("VIETSAGE_RUNTIME_DIR"):
        path = Path(os.environ["VIETSAGE_RUNTIME_DIR"])
        path.mkdir(parents=True, exist_ok=True)
        return path

    appdata = os.environ.get("APPDATA")
    if appdata:
        target = Path(appdata) / "VietSage" / "Scanner"
    else:
        target = Path.home() / "AppData" / "Roaming" / "VietSage" / "Scanner"
    target.mkdir(parents=True, exist_ok=True)
    return target


def atomic_write_bytes(path: Path, data: bytes) -> None:
    """Write bytes to file atomically with fsync and rename."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_suffix(f"{path.suffix}.tmp_{os.getpid()}_{id(data)}")
    try:
        with tmp_path.open("wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)
    finally:
        if tmp_path.exists():
            try:
                tmp_path.unlink(missing_ok=True)
            except Exception:
                pass


def atomic_write_text(path: Path, text: str, encoding: str = "utf-8") -> None:
    """Write text to file atomically with fsync and rename."""
    atomic_write_bytes(path, text.encode(encoding))


def mark_explicit_disconnect(target_dir: Path) -> None:
    """Durable marker that prevents restarting from re-importing old legacy credentials."""
    target_dir = Path(target_dir)
    target_dir.mkdir(parents=True, exist_ok=True)
    atomic_write_text(target_dir / DISCONNECT_MARKER, "1")


def clear_disconnect_marker(target_dir: Path) -> None:
    """Clear disconnect marker upon explicit new pairing or enrollment."""
    marker = Path(target_dir) / DISCONNECT_MARKER
    marker.unlink(missing_ok=True)


def migrate_legacy_data(target_dir: Path, adapter=None, legacy_candidates=None) -> bool:
    """
    Safely inspect and migrate valid existing DPAPI credentials and workstation
    configuration from a single consistent legacy folder without cross-folder mixing.
    Guarantees:
      - Never re-imports if already migrated (.migration_complete).
      - Never re-imports if explicitly disconnected (.workstation_disconnected).
      - Reads token plus origin from the SAME legacy folder before committing.
      - Preserves legacy files without modification or deletion.
    """
    target_dir = Path(target_dir)
    target_dir.mkdir(parents=True, exist_ok=True)

    # Invariant: If explicitly disconnected, do not revive old credentials
    if (target_dir / DISCONNECT_MARKER).exists():
        return False

    # Invariant: One-time migration
    if (target_dir / MIGRATION_MARKER).exists():
        return False

    target_dpapi = target_dir / "workstation.dpapi"
    target_json = target_dir / "workstation.json"

    # If target already has credentials, mark complete and do not re-import
    if target_dpapi.exists():
        atomic_write_text(target_dir / MIGRATION_MARKER, "1")
        return False

    if legacy_candidates is None:
        here = Path(__file__).resolve().parent
        legacy_candidates = []
        if getattr(sys, "frozen", False):
            legacy_candidates.append(Path(sys.executable).parent / ".runtime")
        legacy_candidates.append(here.parent / ".runtime")
        legacy_candidates.append(here / ".runtime")

    if adapter is None:
        adapter = _RealDpapiAdapter() if _dpapi_available() else None

    for legacy_dir in legacy_candidates:
        if not legacy_dir.is_dir():
            continue
        try:
            if legacy_dir.resolve() == target_dir.resolve():
                continue
        except Exception:
            pass

        legacy_dpapi = legacy_dir / "workstation.dpapi"
        legacy_json = legacy_dir / "workstation.json"

        # Both token and origin must come from the SAME legacy candidate folder
        if not legacy_dpapi.is_file():
            continue

        try:
            dpapi_bytes = legacy_dpapi.read_bytes()
            if not dpapi_bytes:
                continue

            # Validate DPAPI blob decryption
            if adapter is not None:
                decrypted = adapter.unprotect(dpapi_bytes)
                if not decrypted:
                    continue

            # Read config from the same folder if present
            json_text = None
            if legacy_json.is_file():
                raw = legacy_json.read_text(encoding="utf-8")
                parsed = json.loads(raw)
                if isinstance(parsed, dict) and "baseUrl" in parsed:
                    json_text = raw

            # Commit token and origin together atomically
            atomic_write_bytes(target_dpapi, dpapi_bytes)
            if json_text:
                atomic_write_text(target_json, json_text)

            # Record durable migration marker
            atomic_write_text(target_dir / MIGRATION_MARKER, "1")
            return True
        except Exception:
            continue

    # No valid candidate found; mark migration checked
    atomic_write_text(target_dir / MIGRATION_MARKER, "1")
    return False
