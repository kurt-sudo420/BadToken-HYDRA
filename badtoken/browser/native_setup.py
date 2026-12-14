"""Register the HYDRA Live browser helper for the current Windows account."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import sys
import sysconfig
import tempfile
from typing import Any

from .launch import EXTENSION, token_directory, valid_extension_id
from .native_host import HOST_NAME

if sys.platform == "win32":
    import winreg
else:
    winreg: Any = None


KEYS = tuple(r"Software\{}\NativeMessagingHosts".format(browser) + "\\" + HOST_NAME
             for browser in (r"Google\Chrome", r"Microsoft\Edge"))


def unpacked_id(path: Path) -> str:
    """Chromium crx_file/id_util.cc uses the absolute Windows path for an unpacked extension."""
    path = path.resolve(strict=True)
    manifest = json.loads((path / "manifest.json").read_text(encoding="utf-8"))
    if (manifest.get("name") != "HYDRA Live" or "nativeMessaging" not in manifest.get("permissions", [])
            or manifest.get("key") or not (path / "panel.html").is_file() or not (path / "worker.js").is_file()):
        raise ValueError("Select the built HYDRA Live dist folder with automatic startup support.")
    raw = str(path)
    if raw[1:2] == ":":
        raw = raw[0].upper() + raw[1:]
    digest = hashlib.sha256(raw.encode("utf-16-le")).hexdigest()[:32]
    return digest.translate(str.maketrans("0123456789abcdef", "abcdefghijklmnop"))


def host_manifest(extension_id: str, executable: Path) -> dict:
    if not valid_extension_id(extension_id):
        raise ValueError("Expected the 32-letter ID on the HYDRA Live extension card.")
    if not executable.is_absolute() or not executable.is_file():
        raise ValueError('Install HYDRA in this environment first with python -m pip install -e ".[browser]".')
    return {"name": HOST_NAME, "description": "HYDRA Live local backend", "path": str(executable),
            "type": "stdio", "allowed_origins": [f"chrome-extension://{extension_id}/"]}


def _registered(key: str) -> str | None:
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key) as handle:
            path, kind = winreg.QueryValueEx(handle, "")
            if kind != winreg.REG_SZ or not isinstance(path, str):
                raise ValueError("Unexpected existing helper registration.")
            return path
    except FileNotFoundError:
        return None


def _register(key: str, manifest: Path) -> None:
    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, key) as handle:
        winreg.SetValueEx(handle, "", 0, winreg.REG_SZ, str(manifest))


def _remove(key: str, manifest: Path) -> None:
    if _registered(key) == str(manifest):
        winreg.DeleteKey(winreg.HKEY_CURRENT_USER, key)


def _write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    output = tempfile.NamedTemporaryFile(dir=path.parent, delete=False)
    tmp = Path(output.name)
    try:
        with output:
            output.write(data)
        os.replace(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)


def install(path: Path, config: dict) -> None:
    previous = path.read_bytes() if path.exists() else None
    registrations = {key: _registered(key) for key in KEYS}
    if any(value not in (None, str(path)) for value in registrations.values()):
        raise ValueError("Another HYDRA helper is registered here. Uninstall it before changing installations.")
    _write(path, json.dumps(config, indent=2).encode("utf-8"))
    try:
        for key in KEYS:
            _register(key, path)
    except OSError:
        if previous is None:
            path.unlink(missing_ok=True)
        else:
            _write(path, previous)
        for key, old in registrations.items():
            if old is None:
                _remove(key, path)
        raise


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--extension-dir", type=Path, help="The exact unpacked HYDRA Live dist folder")
    group.add_argument("--extension-id", help="The ID on the extension card, if already loaded")
    group.add_argument("--uninstall", action="store_true", help="Remove the registration, keeping reports")
    args = parser.parse_args(argv)
    if sys.platform != "win32":
        parser.error("Automatic registration is currently available on Windows. Use the manual launcher here.")
    manifest = token_directory().resolve() / "native" / (HOST_NAME + ".json")
    try:
        if args.uninstall:
            for key in KEYS:
                _remove(key, manifest)
            manifest.unlink(missing_ok=True)
            print("Automatic startup removed. Saved reports have been kept.")
            return 0
        extension_id = args.extension_id or unpacked_id(args.extension_dir or EXTENSION / "dist")
        executable = Path(sysconfig.get_path("scripts")) / "hydra-live-host.exe"
        config = host_manifest(extension_id, executable)
        import fastapi  # noqa: F401
        import uvicorn  # noqa: F401
        install(manifest, config)
        print(f"Automatic startup enabled for Chrome and Edge. HYDRA Live ID {extension_id}")
        print("Open HYDRA Live to connect. To remove, run python -m badtoken.browser.native_setup --uninstall")
        return 0
    except (ImportError, OSError, ValueError) as exc:
        print(f"Cannot set up HYDRA Live. {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
