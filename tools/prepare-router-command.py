#!/usr/bin/env python3
"""Prepare an operator's paste-ready router command and files for the enrollment listener."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import ssl
import tempfile
from urllib.parse import urlsplit


def build_command(origin, revision, ca_pin, grant, installer_pin):
    if not re.fullmatch(r"https://[A-Za-z0-9][A-Za-z0-9.-]*(?::[0-9]{1,5})?", origin):
        raise ValueError("Expected an HTTPS origin with a DNS name or IPv4 address")
    port = urlsplit(origin).port
    if port == 0:
        raise ValueError("Invalid controller port")
    if not re.fullmatch("[0-9a-f]{40}", revision) or not all(
        re.fullmatch("[0-9a-f]{64}", item) for item in (ca_pin, grant, installer_pin)
    ):
        raise ValueError("Invalid Git revision, fingerprint or installation code")
    url = f"https://raw.githubusercontent.com/Ziphone-hub/nx-controller/{revision}/install-router.sh"
    return ("""(s=$(mktemp /tmp/nx.XXXXXXXX) && trap 'rm -f "$s"' 0 && """
            f'wget -q -O "$s" {url} && sh "$s" {origin} {ca_pin} {grant} {installer_pin})')


def write_new(path, data):
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_BINARY", 0), 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(data)


def prepare(profile_path, installer, revision, private_output):
    profile = json.loads(profile_path.read_bytes())
    ca = profile["ca_pem"].encode("ascii")
    ca_pin = hashlib.sha256(ca).hexdigest()
    ssl.PEM_cert_to_DER_cert(ca.decode("ascii"))
    origin = profile["controller_url"].removesuffix("/")
    payload = installer.read_bytes()
    installer_pin = hashlib.sha256(payload).hexdigest()
    if not (0 < len(payload) <= 64 * 1024 * 1024):
        raise ValueError("Unexpected installer size")
    if installer.with_name(installer.name + ".sha256").read_text("ascii").split() != [installer_pin, installer.name]:
        raise ValueError("Installer SHA-256 does not match the builder output")
    # The personal installer records the exact profile digest for each included release.
    if hashlib.sha256(profile_path.read_bytes()).hexdigest().encode("ascii") not in payload.split(b"NX_GENERIC_FEED_EOF", 1)[0]:
        raise ValueError("The installer belongs to a different profile")
    grant = secrets.token_hex(32)
    line = build_command(origin, revision, ca_pin, grant, installer_pin)
    if private_output.exists():
        raise FileExistsError("Choose a new private directory to avoid replacing an existing grant")
    with tempfile.TemporaryDirectory(dir=private_output.parent) as temp:
        result = Path(temp) / "new"
        result.mkdir(mode=0o700)
        server = result / "installation"
        server.mkdir(mode=0o700)
        write_new(server / "ca.pem", ca)
        write_new(server / "client.sh", payload)
        write_new(server / "token.sha256", (hashlib.sha256(grant.encode("ascii")).hexdigest() + "\n").encode())
        write_new(result / "router-command.txt", (line + "\n").encode("ascii"))
        result.rename(private_output)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", required=True, type=Path)
    parser.add_argument("--installer", required=True, type=Path)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--private-output", required=True, type=Path, help="New directory under an existing private parent")
    args = parser.parse_args()
    prepare(args.profile, args.installer, args.revision, args.private_output)
    print("Prepared router-command.txt and installation/ for the BPI administrator.")
