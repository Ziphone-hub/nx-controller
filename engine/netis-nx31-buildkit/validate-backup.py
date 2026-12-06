#!/usr/bin/env python3
from __future__ import annotations

import argparse
import gzip
import os
import tarfile
import tempfile
from pathlib import Path, PurePosixPath

MAX_MEMBERS = 20000
MAX_TOTAL_SIZE = 256 * 1024 * 1024
NX_PRIVATE_DIRS = {"etc/nx-agent", "etc/nx-controller", "etc/nx-wireguard"}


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


def _write_files(src, dst):
    count = total = skipped = unpacked = 0
    files = set()
    parents = set()
    private_dirs = set()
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
        total += member.size

        private_dir = "/".join(path.parts[:2])
        if private_dir in NX_PRIVATE_DIRS and private_dir not in private_dirs:
            # Private NX state must remain traversable only by root on a clean target.
            entry = tarfile.TarInfo(private_dir)
            entry.type = tarfile.DIRTYPE
            entry.mode = 0o700
            dst.addfile(entry)
            private_dirs.add(private_dir)

        entry = tarfile.TarInfo(normalized)
        entry.mode = member.mode
        entry.uid, entry.gid = member.uid, member.gid
        entry.uname, entry.gname = member.uname, member.gname
        entry.mtime = member.mtime
        entry.size = member.size
        fileobj = src.extractfile(member)
        if fileobj is None:
            raise ValueError(f"Не удалось прочитать файл: {normalized}")
        with fileobj:
            dst.addfile(entry, fileobj)
        files.add(normalized)
        parents.update(ancestors)

    if not files:
        raise ValueError("После исключения служебных сценариев архив не содержит восстанавливаемых файлов.")
    return count, total, skipped


def sanitize(source: str | Path, destination: str | Path) -> tuple[int, int, int]:
    target = Path(destination)
    temp = tempfile.NamedTemporaryFile(dir=target.parent, prefix=".backup-", suffix=".tmp", delete=False)
    try:
        with temp, gzip.open(source, "rb") as original:
            # OpenWrt fstools matches the gzip header with all flags clear.
            with gzip.GzipFile(filename="", mode="wb", fileobj=temp, mtime=0) as compressed:
                with tarfile.open(fileobj=original, mode="r|") as src, tarfile.open(fileobj=compressed, mode="w|") as dst:
                    result = _write_files(src, dst)
            # Tar can stop at its end marker before gzip validates its trailer.
            while original.read(64 * 1024):
                pass
            temp.flush()
            os.fsync(temp.fileno())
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
    args = parser.parse_args()
    try:
        if args.sanitize_to:
            count, total, skipped = sanitize(args.archive, args.sanitize_to)
            print(f"Архив обработан: {count} объектов, {total} байт; исключено сценариев /etc/uci-defaults: {skipped}.")
        else:
            count, total = validate(args.archive)
            print(f"Архив проверен: {count} объектов, {total} байт распакованных файлов.")
    except (OSError, EOFError, tarfile.TarError, ValueError) as exc:
        raise SystemExit(f"Ошибка архива резервной копии: {exc}")


if __name__ == "__main__":
    main()
