#!/usr/bin/env python3
"""Prepare local inputs for the Windows builder and the Linux CLI."""

import argparse
from datetime import datetime, timezone
import getpass
import hashlib
import os
from pathlib import Path
import re
import runpy
import sys
import tempfile
import warnings


ROOT = Path(__file__).resolve().parents[1]
PROFILE = Path("catalog/bpi-public-discovery.json")
WIFI = Path("catalog/netis-wifi.psk")
VALIDATOR = Path("engine/netis-nx31-buildkit/validate-enrollment-profile.py")
SIGNING_KEYS = {
    "openwrt": (
        Path("engine/bpi-r4-pro-8x-buildkit/openwrt-25.12.pem"),
        "27d61d827d64ccf2f46dce5f52aec6279404d4a00686dafb22f52f3b4ee675f8",
    ),
    "awg": (
        Path("engine/netis-nx31-buildkit/overlay/etc/apk/keys/awg-openwrt-feed.pem"),
        "a71810e45492ceee99df86a72e05c78400d04c3159cc6145a23824cd66e0a239",
    ),
}


def read_input(path, limit):
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"Требуется обычный файл: {path.name}")
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    if not data or len(data) > limit:
        raise ValueError(f"Недопустимый размер файла: {path.name}")
    return data


def read_signing_key(path, expected):
    data = read_input(path, 16384)
    if hashlib.sha256(data).hexdigest() != expected:
        raise ValueError(f"SHA256 ключа проверки пакетов не совпадает: {path.name}")
    return data


def derive_psk(password):
    if re.fullmatch(r"[a-fA-F0-9]{64}", password):
        return password.lower()
    if not re.fullmatch(r"[ -~]{8,63}", password):
        raise ValueError("Пароль Wi-Fi должен содержать 8–63 печатных ASCII-символа или 64 hex-цифры PSK.")
    return hashlib.pbkdf2_hmac("sha1", password.encode("ascii"), b"Netis", 4096, 32).hex()


def write_local(relative, data, mode):
    target = ROOT / relative
    if target.resolve() != target or (target.exists() and not target.is_file()):
        raise ValueError(f"Недопустимый путь локального файла: {relative}")
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(suffix=".nx-local-tmp", dir=target.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
        os.chmod(temporary, mode)
        os.replace(temporary, target)
    finally:
        Path(temporary).unlink(missing_ok=True)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", required=True, type=Path, help="Открытый профиль обнаружения BPI")
    parser.add_argument("--openwrt-key", required=True, type=Path, help="Публичный ключ пакетов OpenWrt 25.12")
    parser.add_argument("--awg-key", required=True, type=Path, help="Публичный ключ пакетов AmneziaWG")
    args = parser.parse_args(argv)
    try:
        validator = runpy.run_path(str(ROOT / VALIDATOR))
        profile = read_input(args.profile, validator["MAX_PROFILE_SIZE"])
        validator["validate_profile"](profile, datetime.now(timezone.utc), discovery=True)
        verified_keys = {}
        for key_name, path in (("openwrt", args.openwrt_key), ("awg", args.awg_key)):
            relative, digest = SIGNING_KEYS[key_name]
            verified_keys[relative] = read_signing_key(path, digest)
        if not sys.stdin.isatty():
            raise ValueError("Запустите команду в интерактивном терминале для скрытого ввода пароля.")
        with warnings.catch_warnings():
            warnings.simplefilter("error", getpass.GetPassWarning)
            password = getpass.getpass("Пароль Wi-Fi Netis: ")
            psk = derive_psk(password)
            if getpass.getpass("Повторите пароль Wi-Fi Netis: ") != password:
                raise ValueError("Введённые пароли не совпадают.")
        for relative, data in verified_keys.items():
            write_local(relative, data, 0o644)
        write_local(WIFI, (psk + "\n").encode("ascii"), 0o600)
        write_local(PROFILE, profile, 0o644)
    except (OSError, ValueError, EOFError, getpass.GetPassWarning) as exc:
        parser.exit(1, f"Ошибка подготовки: {exc}\n")
    print("Профиль BPI, ключ Wi-Fi Netis и два ключа проверки пакетов подготовлены.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
