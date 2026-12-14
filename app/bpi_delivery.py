"""Verify an operator bundle and stage only its three server-side files."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat


FILES = {"ca.pem": 32 << 10, "client.sh": 64 << 20, "token.sha256": 65}
SEED = Path("usr/share/nx-controller/installation-seed")


def local_operator():
    home = os.environ.get("LOCALAPPDATA")
    if home:
        candidates = sorted((Path(home) / "NX-Connect").glob("*/operator/router-command.txt"))
        if len(candidates) == 1:
            return candidates[0].parent
    return None


def read_bounded(path, limit):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= limit:
        raise ValueError(f"Недопустимый файл выдачи NX Connect: {path.name}")
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    if len(data) != info.st_size:
        raise ValueError("Комплект выдачи изменился во время чтения.")
    return data


def server_files(directory):
    if directory.is_symlink() or set(p.name for p in directory.iterdir()) != FILES.keys():
        raise ValueError("Каталог installation должен содержать ca.pem, client.sh и token.sha256.")
    return {name: read_bounded(directory / name, limit) for name, limit in FILES.items()}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def fingerprint(files):
    return sha(b"".join(hashlib.sha256(files[name]).digest() for name in sorted(FILES)))


def verify_operator(directory, profile):
    data = profile.read_bytes()
    profile_values = json.loads(data)
    files = server_files(directory / "installation")
    line = read_bounded(directory / "router-command.txt", 4096).decode("ascii").rstrip("\r\n")
    template = (r"""\(s=\$\(mktemp /tmp/nx\.XXXXXXXX\) && trap 'rm -f "\$s"' 0 && wget -q -O "\$s" """
                r"""https://raw\.githubusercontent\.com/Ziphone-hub/nx-controller/[0-9a-f]{40}/install-router\.sh """
                r"""&& sh "\$s" (https://[a-zA-Z0-9.:-]+) ([0-9a-f]{64}) ([0-9a-f]{64}) ([0-9a-f]{64})\)""")
    match = re.fullmatch(template, line)
    if (not match or match[1] != profile_values["controller_url"].rstrip("/")
            or files["ca.pem"] != profile_values["ca_pem"].encode("ascii")
            or match[2] != sha(files["ca.pem"]) or match[4] != sha(files["client.sh"])
            or files["token.sha256"].rstrip(b"\n") != sha(match[3].encode("ascii")).encode("ascii")
            or sha(data).encode("ascii") not in files["client.sh"].partition(b"NX_GENERIC_FEED_EOF")[0]):
        raise ValueError("Личная команда, установщик и профиль BPI должны быть из одного комплекта.")
    return fingerprint(files), line


def clean_stage(source):
    overlay = source / "files" / SEED
    journal = source.parent / ".openwrt-builder-installation-seed"
    if any(p.resolve() != p for p in (overlay, journal)):
        raise ValueError("Symlink in NX installation staging path")
    if overlay.exists():
        if not journal.is_dir():
            raise ValueError("Unrelated NX installation overlay")
        for item in overlay.iterdir():
            if item.name not in FILES or item.is_symlink() or not item.samefile(journal / item.name):
                raise ValueError("NX installation overlay belongs to another build")
        for item in overlay.iterdir():
            item.unlink()
        overlay.rmdir()
    if journal.exists():
        for item in journal.iterdir():
            if item.name not in FILES or not stat.S_ISREG(item.lstat().st_mode):
                raise ValueError("Unrelated NX installation staging file")
        for item in journal.iterdir():
            item.unlink()
        journal.rmdir()
    return overlay, journal


def stage(source, directory, expected):
    overlay, journal = clean_stage(source)
    if not directory and not expected:
        return
    files = server_files(Path(directory))
    if fingerprint(files) != expected:
        raise ValueError("NX installation bundle changed after verification")
    journal.mkdir(mode=0o700)
    overlay.mkdir(mode=0o700, parents=True)
    for name in FILES:
        path = journal / name
        with os.fdopen(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "wb") as stream:
            stream.write(files[name])
        os.link(path, overlay / name)


def verify_image(root, expected):
    folder = root / SEED
    if not expected and not folder.exists() and not folder.is_symlink():
        return
    if (folder.is_symlink() or fingerprint(server_files(folder)) != expected
            or stat.S_IMODE(folder.stat().st_mode) != 0o700
            or any(stat.S_IMODE((folder / n).stat().st_mode) != 0o600 for n in FILES)):
        raise ValueError("NX installation seed differs from the verified inputs or has incorrect permissions")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    subs = parser.add_subparsers(dest="action", required=True)
    put = subs.add_parser("stage")
    put.add_argument("source", type=Path)
    put.add_argument("directory")
    put.add_argument("fingerprint")
    remove = subs.add_parser("cleanup")
    remove.add_argument("source", type=Path)
    check = subs.add_parser("verify")
    check.add_argument("root", type=Path)
    check.add_argument("fingerprint")
    args = parser.parse_args()
    if args.action == "stage":
        stage(args.source, args.directory, args.fingerprint)
    elif args.action == "cleanup":
        clean_stage(args.source)
    else:
        verify_image(args.root, args.fingerprint)
