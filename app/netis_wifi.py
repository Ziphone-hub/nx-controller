"""Read the locally prepared WPA2 key used by the Netis GUI and CLI."""

from pathlib import Path
import re
import sys


def read_wifi_psk(root: Path) -> str:
    path = root / "catalog/netis-wifi.psk"
    try:
        if path.is_symlink() or not path.is_file():
            raise ValueError("Подготовьте пароль Netis через tools/prepare-builder-inputs.py.")
        with path.open("rb") as stream:
            data = stream.read(67)
    except OSError as exc:
        raise ValueError("Не удалось прочитать локальный ключ Wi-Fi Netis.") from exc
    if not re.fullmatch(rb"[0-9a-f]{64}(?:\r?\n)?", data):
        raise ValueError("Некорректный локальный ключ Wi-Fi Netis. Повторите подготовку сборщика.")
    return data[:64].decode("ascii")


if __name__ == "__main__":
    # The shell runner captures stdout in a temporary file accessible only to its owner.
    try:
        print(read_wifi_psk(Path(__file__).resolve().parents[1]))
    except ValueError as exc:
        sys.exit(str(exc))
