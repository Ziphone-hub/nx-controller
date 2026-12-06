"""Adapt the pinned Podkop final config writer to sing-box 1.14."""

import argparse
from pathlib import Path
import subprocess
import tempfile


MANAGER = Path("usr/lib/podkop/sing_box_config_manager.sh")
SAVE_LINE = "        > \"$filepath\"\n"
FILTER = (
    "        | jq -es --argjson generated_by_podkop true "
    "-f /usr/lib/openwrt-builder/sing-box-1.14.jq > \"$filepath\"\n"
)


def patch_manager(source: Path, destination: Path) -> None:
    content = source.read_text(encoding="utf-8")
    before, marker, save_function = content.partition("sing_box_cm_save_config_to_file() {\n")
    if not marker or save_function.partition("\n}\n")[0].count(SAVE_LINE.rstrip("\n")) != 1:
        raise ValueError("Podkop's pinned config writer has changed")
    updated = before + marker + save_function.replace(SAVE_LINE, FILTER, 1)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(updated, encoding="utf-8", newline="\n")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apk-tool", help="Extract the manager from a verified APK")
    parser.add_argument("source", type=Path, help="Podkop manager file or verified APK")
    parser.add_argument("destination", type=Path, help="Patched Podkop manager file")
    args = parser.parse_args()
    try:
        if args.apk_tool:
            with tempfile.TemporaryDirectory(prefix="podkop-apk-") as temporary:
                subprocess.run(
                    [args.apk_tool, "--allow-untrusted", "extract", "--no-chown",
                     "--destination", temporary, str(args.source)],
                    check=True,
                )
                patch_manager(Path(temporary) / MANAGER, args.destination)
        else:
            patch_manager(args.source, args.destination)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"ERROR: could not adapt the pinned Podkop package: {error}\n")


if __name__ == "__main__":
    main()
