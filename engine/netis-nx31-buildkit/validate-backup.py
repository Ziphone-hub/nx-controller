#!/usr/bin/env python3
from __future__ import annotations

import argparse
import gzip
import io
import os
import re
import runpy
import subprocess
import tarfile
import tempfile
from pathlib import Path, PurePosixPath

MAX_MEMBERS = 20000
MAX_TOTAL_SIZE = 256 * 1024 * 1024
NX_PRIVATE_DIRS = {"etc/nx-agent", "etc/nx-controller", "etc/nx-wireguard", "etc/nx-luci-tls"}
PERSONAL_CONFIGS = {"etc/config/network", "etc/config/firewall", "etc/config/dhcp"}
CRONTAB = "etc/crontabs/root"
PERSONAL_EXCLUSIONS = {
    "etc/config/amneziawg", "etc/config/awg", "etc/config/podkop", "etc/config/sing-box",
    "etc/amneziawg", "etc/awg", "etc/podkop", "etc/sing-box", "etc/sing-box.d",
    "var/lib/amneziawg", "var/lib/awg", "var/lib/podkop", "var/lib/sing-box",
}
MAX_CONFIG_SIZE = 1024 * 1024


def _safe_member(member):
    name = member.name
    while name.startswith("./"):
        name = name[2:]
    path = PurePosixPath(name)
    if not path.parts and member.isdir():
        return None
    if not path.parts or path.is_absolute() or ".." in path.parts:
        raise ValueError(f"Недопустимый путь в архиве: {member.name!r}")
    normalized = path.as_posix()
    if normalized == "etc/rc.d" or normalized.startswith("etc/rc.d/"):
        raise ValueError("Архив не должен содержать /etc/rc.d.")
    if member.issym() or member.islnk() or member.isdev() or member.isfifo():
        raise ValueError(f"Ссылки и специальные файлы запрещены: {name}")
    if not (member.isfile() or member.isdir()):
        raise ValueError(f"Неподдерживаемый тип объекта: {name}")
    return normalized


def _excluded_service_path(path):
    if any(path == prefix or path.startswith(prefix + "/") for prefix in PERSONAL_EXCLUSIONS):
        return True
    name = PurePosixPath(path).name.lower()
    return path.startswith(("etc/hotplug.d/", "etc/nftables.d/", "etc/init.d/")) and any(
        service in name for service in ("amneziawg", "podkop", "sing-box")
    )


def _write_files(src, dst, personal_uci=None):
    count = total = skipped = unpacked = 0
    files = set()
    parents = set()
    private_dirs = set()
    config = {}
    for member in src:
        count += 1
        if count > MAX_MEMBERS:
            raise ValueError("В архиве слишком много объектов (лимит 20000).")
        normalized = _safe_member(member)
        if normalized is None:
            continue
        if member.isfile():
            unpacked += member.size
            if unpacked > MAX_TOTAL_SIZE:
                raise ValueError("Распакованный архив превышает лимит 256 МБ.")
        if normalized == "etc/uci-defaults" or normalized.startswith("etc/uci-defaults/"):
            skipped += 1
            continue
        if member.isdir():
            continue
        path = PurePosixPath(normalized)
        ancestors = {parent.as_posix() for parent in path.parents if parent.parts}
        if (
            normalized in files
            or normalized in parents
            or normalized in NX_PRIVATE_DIRS
            or ancestors & files
        ):
            raise ValueError(f"Недопустимая запись файла: {normalized!r}")
        files.add(normalized)
        parents.update(ancestors)
        if personal_uci and _excluded_service_path(normalized):
            continue

        private_dir = "/".join(path.parts[:2])
        if private_dir in NX_PRIVATE_DIRS and private_dir not in private_dirs:
            # Private NX state must remain traversable only by root on a clean target.
            private = tarfile.TarInfo(private_dir)
            private.type = tarfile.DIRTYPE
            private.mode = 0o700
            dst.addfile(private)
            private_dirs.add(private_dir)

        entry = tarfile.TarInfo(normalized)
        entry.mode = member.mode
        entry.uid, entry.gid = member.uid, member.gid
        entry.uname, entry.gname = member.uname, member.gname
        entry.mtime = member.mtime
        entry.size = member.size
        if normalized == "etc/nx-luci-tls/luci.key":
            entry.mode = 0o600
            entry.uid = entry.gid = 0
            entry.uname = entry.gname = "root"
        fileobj = src.extractfile(member)
        if fileobj is None:
            raise ValueError(f"Не удалось прочитать файл: {normalized}")
        with fileobj:
            if personal_uci and (normalized in PERSONAL_CONFIGS or normalized == CRONTAB):
                if member.size > MAX_CONFIG_SIZE:
                    raise ValueError(f"Файл настроек слишком большой: {normalized}")
                config[normalized] = (entry, fileobj.read())
            else:
                dst.addfile(entry, fileobj)
                total += entry.size

    if personal_uci:
        missing = PERSONAL_CONFIGS - config.keys()
        if missing:
            raise ValueError("В архиве отсутствуют настройки: " + ", ".join(sorted(missing)))
        filtered = personal_uci["filter_amneziawg"](
            config["etc/config/network"][1], config["etc/config/firewall"][1], config["etc/config/dhcp"][1],
        )
        if CRONTAB in config:
            own_task = re.compile(rb"^\s*(?:\S+\s+){5}(?:/usr/(?:s?bin)/)?(?:podkop|amneziawg|awg-quick|sing-box)(?=\s|$)")
            filtered[CRONTAB] = b"".join(line for line in config[CRONTAB][1].splitlines(keepends=True) if not own_task.match(line))
        for name, data in filtered.items():
            entry, _ = config[name]
            entry.size = len(data)
            dst.addfile(entry, io.BytesIO(data))
            total += entry.size

    if not files:
        raise ValueError("После исключения служебных сценариев архив не содержит восстанавливаемых файлов.")
    return count, total, skipped


def _verify_personal_archive(path, uci_options):
    with tarfile.open(path, "r:gz") as archive:
        def read(name):
            try:
                entry = archive.getmember(name)
            except KeyError:
                raise ValueError(f"Для персонального образа нужен файл /{name} из настроенного Netis.") from None
            if not entry.isfile() or not 0 < entry.size <= MAX_CONFIG_SIZE:
                raise ValueError(f"Некорректный файл в архиве настроек: /{name}")
            with archive.extractfile(entry) as stream:
                return stream.read()

        for name in (
            "etc/config/nx_agent", "etc/config/nx_wireguard", "etc/nx-agent/registration.state",
            "etc/nx-agent/registration.token", "etc/nx-agent/wireguard.key",
            "etc/nx-wireguard/plan.json", "etc/nx-wireguard/jobs-ca.pem",
        ):
            read(name)
        options = uci_options(read("etc/config/uhttpd"), "uhttpd", "main")
        cert, key = (options.get(field, "") for field in ("cert", "key"))
        if not all(name.startswith("/etc/") and ".." not in PurePosixPath(name).parts for name in (cert, key)):
            raise ValueError("В настройках uhttpd нужны пути к сертификату и ключу LuCI в /etc.")
        public = subprocess.run(["openssl", "x509", "-pubkey", "-noout"], input=read(cert[1:]), capture_output=True)
        private = subprocess.run(["openssl", "pkey", "-passin", "pass:", "-pubout"], input=read(key[1:]), capture_output=True)
        if public.returncode or private.returncode or not public.stdout or public.stdout != private.stdout:
            raise ValueError("Сертификат и ключ LuCI в архиве не образуют действующую пару.")


def sanitize(source, destination: str | Path, *, netis_personal=False) -> tuple[int, int, int]:
    target = Path(destination)
    personal_uci = runpy.run_path(str(Path(__file__).with_name("netis-personal-uci.py"))) if netis_personal else None
    temp = tempfile.NamedTemporaryFile(dir=target.parent, prefix=".backup-", suffix=".tmp", delete=False)
    try:
        with temp, (gzip.GzipFile(fileobj=source, mode="rb") if hasattr(source, "read") else gzip.open(source, "rb")) as original:
            # OpenWrt fstools matches the gzip header with all flags clear.
            with gzip.GzipFile(filename="", mode="wb", fileobj=temp, mtime=0) as compressed:
                with tarfile.open(fileobj=original, mode="r|") as src, tarfile.open(fileobj=compressed, mode="w|") as dst:
                    result = _write_files(src, dst, personal_uci)
            # Tar can stop at its end marker before gzip validates its trailer.
            while original.read(64 * 1024):
                pass
            temp.flush()
            os.fsync(temp.fileno())
        if personal_uci:
            _verify_personal_archive(temp.name, personal_uci["uci_options"])
        os.replace(temp.name, target)
        return result
    finally:
        Path(temp.name).unlink(missing_ok=True)


def validate(path: str | Path) -> tuple[int, int]:
    with tempfile.TemporaryDirectory() as tmp:
        count, total, _ = sanitize(path, Path(tmp) / "backup.tar.gz")
        return count, total


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("archive")
    parser.add_argument("--sanitize-to")
    parser.add_argument("--netis-personal", action="store_true", help="keep NX and LuCI, omit Podkop and AmneziaWG settings")
    args = parser.parse_args()
    if args.netis_personal and not args.sanitize_to:
        parser.error("--netis-personal requires --sanitize-to")
    try:
        if args.sanitize_to:
            count, total, skipped = sanitize(args.archive, args.sanitize_to, netis_personal=args.netis_personal)
            print(f"Архив обработан: {count} объектов, {total} байт; исключено сценариев /etc/uci-defaults: {skipped}.")
            if args.netis_personal:
                print("Проверена пара TLS LuCI и данные NX. Пользовательские настройки Podkop и AmneziaWG исключены.")
        else:
            count, total = validate(args.archive)
            print(f"Архив проверен: {count} объектов, {total} байт распакованных файлов.")
    except (OSError, EOFError, tarfile.TarError, ValueError) as exc:
        raise SystemExit(f"Ошибка архива резервной копии: {exc}")


if __name__ == "__main__":
    main()
