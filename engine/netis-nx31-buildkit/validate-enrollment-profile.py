#!/usr/bin/env python3
"""Validate a first-boot profile without logging its contents."""

import argparse
import base64
import datetime as dt
import ipaddress
import json
import os
import re
import ssl
import stat
import sys
from urllib.parse import urlsplit


DISCOVERY_FIELDS = {"version", "controller_url", "endpoint", "server_key", "ca_pem"}
ENROLLMENT_FIELDS = DISCOVERY_FIELDS | {"wan_mac", "wireguard_key", "token", "expires_at"}
MAX_PROFILE_SIZE = 32768
SERVICE_NETWORK = ipaddress.IPv4Network("10.250.0.0/20")


def fail(field):
    raise ValueError(f"invalid {field}")


def unique_fields(items):
    result = {}
    for key, value in items:
        if key in result:
            fail("JSON (duplicate field)")
        result[key] = value
    return result


def validate_profile(data, now, *, discovery=False):
    try:
        profile = json.loads(data.decode("utf-8"), object_pairs_hook=unique_fields)
    except (UnicodeError, json.JSONDecodeError, RecursionError):
        fail("JSON")
    fields = DISCOVERY_FIELDS if discovery else ENROLLMENT_FIELDS
    if not isinstance(profile, dict) or set(profile) != fields:
        fail("profile fields")
    if type(profile["version"]) is not int or profile["version"] != 1:
        fail("profile version")
    if any(not isinstance(profile[field], str) for field in fields - {"version"}):
        fail("profile field type")

    if not discovery:
        mac = profile["wan_mac"]
        if not re.fullmatch(r"[0-9a-f]{2}(?::[0-9a-f]{2}){5}", mac):
            fail("WAN MAC")
        if int(mac[:2], 16) & 1 or mac == "00:00:00:00:00:00":
            fail("WAN MAC")

    controller = profile["controller_url"]
    if not re.fullmatch(r"https://[A-Za-z0-9.\[\]:-]+/?", controller):
        fail("controller HTTPS origin")
    try:
        url = urlsplit(controller)
        if not url.hostname or url.netloc.endswith(":") or url.port == 0:
            fail("controller HTTPS origin")
        try:
            ipaddress.ip_address(url.hostname)
        except ValueError:
            if not all(re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", label)
                       for label in url.hostname.split(".")):
                fail("controller HTTPS host")
    except ValueError:
        fail("controller HTTPS origin")

    endpoint = profile["endpoint"]
    address, separator, port = endpoint.rpartition(":")
    try:
        ip = ipaddress.IPv4Address(address)
    except ValueError:
        fail("WireGuard IPv4 endpoint")
    if (not separator or not re.fullmatch(r"[1-9][0-9]{0,4}", port)
            or int(port) > 65535 or ip in SERVICE_NETWORK
            or ip.is_unspecified or ip.is_loopback or ip.is_link_local
            or ip.is_multicast or ip == ipaddress.IPv4Address("255.255.255.255")):
        fail("WireGuard IPv4 endpoint")

    for field in ("server_key",) if discovery else ("server_key", "wireguard_key", "token"):
        encoded = profile[field]
        is_token = field == "token"
        pattern = r"[A-Za-z0-9_-]{43}" if is_token else r"[A-Za-z0-9+/]{43}="
        if not re.fullmatch(pattern, encoded):
            fail(field)
        if is_token:
            value = base64.urlsafe_b64decode(encoded + "=")
            canonical = base64.urlsafe_b64encode(value).decode().rstrip("=")
        else:
            value = base64.b64decode(encoded)
            canonical = base64.b64encode(value).decode()
        if len(value) != 32 or not any(value) or canonical != encoded:
            fail(field)
    if not discovery and profile["server_key"] == profile["wireguard_key"]:
        fail("WireGuard key pair")

    ca = profile["ca_pem"]
    if not re.fullmatch(r"-----BEGIN CERTIFICATE-----\r?\n(?:[A-Za-z0-9+/=]+\r?\n)+"
                        r"-----END CERTIFICATE-----\r?\n?", ca):
        fail("controller certificate")
    try:
        ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).load_verify_locations(cadata=ca)
    except ssl.SSLError:
        fail("controller certificate")

    if discovery:
        return

    timestamp = profile["expires_at"]
    if not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
                        r"(?:\.[0-9]{1,9})?(?:Z|[+-][0-9]{2}:[0-9]{2})", timestamp):
        fail("invitation expiry")
    try:
        expiration = dt.datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
    except ValueError:
        fail("invitation expiry")
    if expiration <= now:
        fail("invitation expiry (expired)")


def read_profile(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            fail("input (expected a regular file)")
        data = stream.read(MAX_PROFILE_SIZE + 1)
    if not data or len(data) > MAX_PROFILE_SIZE:
        fail("profile size")
    return data


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("profile")
    parser.add_argument("--discovery", action="store_true")
    copy = parser.add_mutually_exclusive_group()
    copy.add_argument("--private-copy")
    copy.add_argument("--public-copy")
    args = parser.parse_args(argv)
    if (args.discovery and args.private_copy) or (not args.discovery and args.public_copy):
        parser.error("--public-copy requires --discovery; --private-copy is for invitations")
    name = "discovery" if args.discovery else "private enrollment"
    try:
        data = read_profile(args.profile)
        validate_profile(data, dt.datetime.now(dt.timezone.utc), discovery=args.discovery)
        destination = args.public_copy or args.private_copy
        if destination:
            fd = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "wb") as stream:
                stream.write(data)
                if args.public_copy:
                    stream.flush()
                    os.fchmod(stream.fileno(), 0o644)
    except OSError:
        print(f"ERROR: could not read or stage the {name} profile.", file=sys.stderr)
        return 1
    except ValueError as exc:
        print(f"ERROR: {name} profile rejected ({exc}).", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
