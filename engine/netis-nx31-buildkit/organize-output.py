"""Put the upgrade image, recovery files and reports in their own locations."""

import hashlib
import json
from pathlib import Path
import sys


def sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def organize(image, final):
    output = final.parent
    if image.parent != output or not image.is_file() or image.stat().st_size == 0:
        raise ValueError(f"invalid sysupgrade image: {image}")
    if final.exists():
        raise FileExistsError(final)

    entries = sorted(output.iterdir(), key=lambda path: path.name)
    if any(path.is_symlink() or not path.is_file() for path in entries):
        raise ValueError("unexpected directory or symbolic link in the image output")

    reports = output / "Reports"
    recovery = output / "Recovery"
    reports.mkdir()
    relocated = {image.name: final.name}
    image.rename(final)
    for path in entries:
        if path == image:
            continue
        if path.suffix in (".itb", ".bin", ".fip"):
            recovery.mkdir(exist_ok=True)
            destination = recovery / path.name
        elif path.name in ("profiles.json", "sha256sums"):
            destination = reports / (path.name + ".openwrt")
        else:
            destination = reports / path.name
        path.rename(destination)
        relocated[path.name] = destination.relative_to(output).as_posix()

    # Keep OpenWrt's original report and provide one with valid paths for this
    # layout. Image names and checksum paths are relative to the output root.
    original_profiles = reports / "profiles.json.openwrt"
    if original_profiles.is_file():
        profiles = json.loads(original_profiles.read_text(encoding="utf-8"))
        for profile in profiles.get("profiles", {}).values():
            for entry in profile.get("images", []):
                name = entry.get("name")
                if name in relocated:
                    entry["name"] = relocated[name]
        (reports / "profiles.json").write_text(
            json.dumps(profiles, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
        )

    image_hash = sha256(final)
    final.with_name(final.name + ".sha256").write_text(
        f"{image_hash}  {final.name}\n", encoding="utf-8"
    )
    with (reports / "sha256sums").open("w", encoding="utf-8", newline="\n") as sums:
        for artifact in sorted(output.rglob("*")):
            if artifact.is_file() and artifact != reports / "sha256sums":
                digest = image_hash if artifact == final else sha256(artifact)
                sums.write(f"{digest}  {artifact.relative_to(output).as_posix()}\n")


if __name__ == "__main__":
    try:
        if len(sys.argv) != 3:
            raise ValueError("usage: organize-output.py ORIGINAL_IMAGE FINAL_IMAGE")
        organize(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve())
    except (OSError, ValueError) as exc:
        sys.exit(f"ERROR: could not organize build output: {exc}")
