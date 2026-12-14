"""Make a private single-file installer for the operator's signed OpenWrt feed."""

import argparse
import base64
import gzip
import hashlib
import io
from pathlib import Path
import re
import shutil
import tarfile
import tempfile


TOOLS = Path(__file__).resolve().parent
ARCH = "aarch64_cortex-a53"
CLIENTS = ("nx-agent", "nx-wireguard-openwrt", "nx-bpi-connect")


def snapshot(repository, release):
    directory = repository / "releases" / release / ARCH
    ipk = release.startswith("24.10.")
    suffix, separator = ("ipk", "_") if ipk else ("apk", "-")
    key = "nx-packages.pub" if ipk else "nx-local-apk.pem"
    expected = {key, "Packages.gz", "Packages.sig"} if ipk else {key, "packages.adb"}
    for package in CLIENTS:
        found = list(directory.glob(f"{package}{separator}[0-9]*.{suffix}"))
        if len(found) != 1:
            raise ValueError(f"{release}: expected exactly one {package} package")
        expected.add(found[0].name)
    if {p.name for p in directory.iterdir()} != expected:
        raise ValueError(f"{release}: unexpected files in signed repository")
    files = {}
    for name in sorted(expected):
        source = directory / name
        if source.is_symlink() or not source.is_file() or not re.fullmatch(r"[A-Za-z0-9_.+~-]+", name):
            raise ValueError(f"Unexpected repository member: {name}")
        files[name] = source.read_bytes()
    sums = "".join(f"{hashlib.sha256(data).hexdigest()}  {name}\n" for name, data in files.items()).encode()
    files["files.sha256"] = sums
    output = io.BytesIO()
    with gzip.GzipFile(fileobj=output, mode="wb", filename="", mtime=0) as compressed:
        with tarfile.open(fileobj=compressed, mode="w") as archive:
            for name, data in files.items():
                member = tarfile.TarInfo(name)
                member.mode = 0o600
                member.size = len(data)
                archive.addfile(member, io.BytesIO(data))
    return output.getvalue(), hashlib.sha256(sums).hexdigest(), hashlib.sha256(files[key]).hexdigest()


def generate(repository, target, releases):
    cases, data_blocks, seen = [], [], set()
    for release, kernel, profile in releases:
        if (not re.fullmatch(r"(?:24\.10|25\.12)\.[0-9]+", release) or release in seen
                or not re.fullmatch(r"[0-9A-Za-z.+_~-]+", kernel) or not re.fullmatch(r"[0-9a-f]{64}", profile)):
            raise ValueError("Invalid or duplicated release metadata")
        seen.add(release)
        archive, manifest, key = snapshot(repository, release)
        marker = "NX_DATA_" + release.replace(".", "_")
        values = {"kernel": kernel, "profile": profile, "key": key, "manifest": manifest,
                  "archive_sha": hashlib.sha256(archive).hexdigest(), "marker": marker}
        cases.append("    " + release + ")\n" + "".join(f"        {k}='{v}'\n" for k, v in values.items()) + "        ;;")
        data_blocks.append(f"{marker}_BEGIN\n".encode() + base64.encodebytes(archive) + f"{marker}_END\n".encode())
    if not cases:
        raise ValueError("No OpenWrt releases selected")
    template = (TOOLS / "nx-connect-personal.sh.in").read_text(encoding="utf-8")
    generic = (TOOLS / "install-nx-connect-feed.sh").read_text(encoding="utf-8")
    script = template.replace("@RELEASE_CASES@", "\n".join(cases)).replace("@FEED_INSTALLER@", generic.rstrip())
    with tempfile.TemporaryDirectory(dir=target.parent) as temp:
        staged = Path(temp) / target.name
        with staged.open("wb") as stream:
            stream.write((script.rstrip() + "\n: <<'NX_EMBEDDED_REPOSITORIES'\n").encode())
            for block in data_blocks:
                stream.write(block)
            stream.write(b"NX_EMBEDDED_REPOSITORIES\n")
        staged.chmod(0o700)
        staged.replace(target)
    checksum = hashlib.sha256(target.read_bytes()).hexdigest()
    target.with_name(target.name + ".sha256").write_text(f"{checksum}  {target.name}\n", encoding="ascii", newline="\n")
    write_ssh_command(target, checksum)


def write_ssh_command(installer, checksum):
    template = (TOOLS / "nx-connect.cmd.in").read_text(encoding="ascii").rstrip("\n") + "\n"
    payload_line = template.count("\n") + 1
    header = template.replace("@INSTALLER_SHA256@", checksum).replace("@PAYLOAD_LINE@", str(payload_line))
    command = installer.with_name("nx-connect.cmd")
    with tempfile.TemporaryDirectory(dir=command.parent) as temp:
        staged = Path(temp) / command.name
        with staged.open("wb") as stream, installer.open("rb") as payload:
            stream.write(header.replace("\n", "\r\n").encode("ascii"))
            shutil.copyfileobj(payload, stream)
        digest = hashlib.sha256(staged.read_bytes()).hexdigest()
        staged.replace(command)
    command.with_name(command.name + ".sha256").write_text(f"{digest}  {command.name}\n", encoding="ascii", newline="\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("repository", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--release", action="append", nargs=3, required=True, metavar=("OPENWRT", "KERNEL", "PROFILE_SHA256"))
    args = parser.parse_args()
    generate(args.repository, args.output, args.release)
