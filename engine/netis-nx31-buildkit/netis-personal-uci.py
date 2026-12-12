from __future__ import annotations

import shlex


AWG_PROTOCOLS = {"amneziawg", "awg"}
AWG_PEER_PREFIXES = ("amneziawg_", "awg_")
INTERFACE_SELECTORS = {"device", "ifname", "in", "interface", "network", "out"}
PODKOP_DNS = {"127.0.0.42", "127.0.0.42#53"}
PODKOP_DNS_OPTIONS = {"podkop_server", "podkop_noresolv", "podkop_cachesize"}


def _words(line: str) -> list[str]:
    return shlex.split(line, comments=True, posix=True)


def _sections(data: bytes) -> list[list[str]]:
    sections: list[list[str]] = [[]]
    for line in data.decode("utf-8", errors="surrogateescape").splitlines(keepends=True):
        words = _words(line)
        if words and words[0] == "config":
            if len(words) not in (2, 3):
                raise ValueError("Invalid UCI section header")
            sections.append([])
        sections[-1].append(line)
    return sections


def _section_header(section: list[str]) -> tuple[str, str]:
    fields = _words(section[0])
    return fields[1], fields[2] if len(fields) == 3 else ""


def _option(line: str) -> tuple[str, str, str] | None:
    fields = _words(line)
    if len(fields) == 3 and fields[0] in {"option", "list"}:
        return fields[0], fields[1], fields[2]
    return None


def _matching_options(section: list[str], names: set[str]):
    for index, line in enumerate(section[1:], 1):
        field = _option(line)
        if field is not None and field[1] in names:
            yield index, field


def _scalar_options(section: list[str]) -> dict[str, str]:
    values = {}
    for line in section[1:]:
        field = _option(line)
        if field is not None and field[0] == "option":
            values[field[1]] = field[2]
    return values


def uci_options(data: bytes, section_type: str, section_name: str | None = None) -> dict[str, str]:
    for section in _sections(data)[1:]:
        kind, name = _section_header(section)
        if kind == section_type and (section_name is None or name == section_name):
            return _scalar_options(section)
    return {}


def _uci_line(command: str, key: str, value: str, ending: str = "\n") -> str:
    quoted = value.replace("'", "'\\''")
    return f"\t{command} {key} '{quoted}'{ending}"


def _without_selected_tokens(section: list[str], keys: set[str], excluded: set[str]):
    lines = section.copy()
    changed = set()
    for index, (command, key, value) in _matching_options(section, keys):
        tokens = value.split()
        kept = [token for token in tokens if token.removeprefix("@") not in excluded]
        if kept == tokens:
            continue
        changed.add(key)
        ending = "\r\n" if lines[index].endswith("\r\n") else "\n"
        lines[index] = _uci_line(command, key, " ".join(kept), ending) if kept else ""
    remaining = {key for _, (_, key, value) in _matching_options(lines, changed) if value}
    empty = changed - remaining
    return lines, empty


def _has_selector(section: list[str], keys: set[str], excluded: set[str]) -> bool:
    return any(
        token.removeprefix("@") in excluded
        for _, (_, _, value) in _matching_options(section, keys)
        for token in value.split()
    )


def _trailing_spacing(section: list[str]) -> list[str]:
    # Comments adjacent to the following config heading often describe that heading.
    index = len(section)
    while index > 1 and not _words(section[index - 1]):
        index -= 1
    return section[index:]


def _render(sections: list[list[str]]) -> bytes:
    return "".join(line for section in sections for line in section).encode("utf-8", errors="surrogateescape")


def _filter_network(sections: list[list[str]], awg: set[str]) -> bytes:
    result = [sections[0]]
    for section in sections[1:]:
        kind, name = _section_header(section)
        options = _scalar_options(section)
        is_awg = (
            kind.startswith(AWG_PEER_PREFIXES)
            or kind in {"alias", "interface"} and (name in awg or options.get("proto") in AWG_PROTOCOLS)
            or kind == "device" and options.get("name") in awg
            or kind in {"alias", "interface", "route", "route6", "rule", "rule6"}
            and _has_selector(section, INTERFACE_SELECTORS, awg)
        )
        if is_awg:
            result.append(_trailing_spacing(section))
        elif kind == "device":
            result.append(_without_selected_tokens(section, {"ports"}, awg)[0])
        else:
            result.append(section)
    return _render(result)


def _podkop_include(section: list[str], name: str) -> bool:
    path = _scalar_options(section).get("path", "")
    return name == "podkop" or path.startswith(("/etc/podkop/", "/usr/lib/podkop/", "/usr/share/podkop/"))


def _filter_firewall(sections: list[list[str]], awg: set[str]) -> bytes:
    result = [sections[0]]
    removed_zones = set()
    zone_sections = {}
    membership = {"network", "device", "subnet"}
    for index, section in enumerate(sections[1:], 1):
        kind, name = _section_header(section)
        if kind != "zone":
            continue
        cleaned, _ = _without_selected_tokens(section, {"network", "device"}, awg)
        if _has_selector(section, {"network", "device"}, awg) and not any(
            value for _, (_, _, value) in _matching_options(cleaned, membership)
        ):
            zone = _scalar_options(section).get("name", name)
            if zone:
                removed_zones.add(zone)
            zone_sections[index] = _trailing_spacing(section)
        else:
            zone_sections[index] = cleaned

    for index, section in enumerate(sections[1:], 1):
        kind, name = _section_header(section)
        if kind == "zone":
            result.append(zone_sections[index])
        elif kind == "include" and _podkop_include(section, name):
            result.append(_trailing_spacing(section))
        elif kind in {"forwarding", "rule", "redirect", "nat"}:
            cleaned, missing_zone = _without_selected_tokens(section, {"src", "dest"}, removed_zones)
            cleaned, missing_device = _without_selected_tokens(cleaned, {"device", "network"}, awg)
            result.append(_trailing_spacing(section) if missing_device or missing_zone else cleaned)
        else:
            result.append(section)
    return _render(result)


def _restore_dnsmasq(section: list[str]) -> list[str]:
    options = _scalar_options(section)
    entries = list(_matching_options(section, PODKOP_DNS_OPTIONS | {"server"}))
    servers = [value for _, (_, key, value) in entries if key == "server" and value not in PODKOP_DNS]
    backup_servers = [value for _, (_, key, value) in entries if key == "podkop_server" and value not in PODKOP_DNS]
    podkop_active = any(key == "server" and value in PODKOP_DNS for _, (_, key, value) in entries)
    if not podkop_active and not any(key in PODKOP_DNS_OPTIONS for _, (_, key, _) in entries):
        return section

    restored = {}
    for key, imposed, fallback in (("noresolv", "1", "0"), ("cachesize", "0", "150")):
        backup = options.get(f"podkop_{key}")
        if backup:
            restored[key] = backup
        elif podkop_active and options.get(key) == imposed:
            restored[key] = fallback
    if not servers and not backup_servers and restored.get("noresolv") == "1":
        restored["noresolv"] = "0"

    cleaned = section.copy()
    for index, (_, key, value) in entries:
        if key in PODKOP_DNS_OPTIONS or value in PODKOP_DNS:
            cleaned[index] = ""
    for index, (_, key, _) in _matching_options(section, set(restored)):
        cleaned[index] = ""

    addition = [_uci_line("list", "server", value) for value in dict.fromkeys(backup_servers) if value not in servers]
    addition.extend(_uci_line("option", key, value) for key, value in restored.items())
    if addition:
        position = len(section) - len(_trailing_spacing(section))
        ending = "\r\n" if section[0].endswith("\r\n") else "\n"
        if position and cleaned[position - 1] and not cleaned[position - 1].endswith("\n"):
            cleaned[position - 1] += ending
        cleaned[position:position] = [line.replace("\n", ending) for line in addition]
    return cleaned


def _filter_dhcp(sections: list[list[str]], awg: set[str]) -> bytes:
    result = [sections[0]]
    for section in sections[1:]:
        kind, name = _section_header(section)
        if kind == "dnsmasq":
            result.append(_restore_dnsmasq(section))
        elif kind in {"dhcp", "host", "relay"} and (name in awg or _has_selector(section, INTERFACE_SELECTORS, awg)):
            result.append(_trailing_spacing(section))
        else:
            result.append(section)
    return _render(result)


def filter_amneziawg(network: bytes, firewall: bytes | None, dhcp: bytes | None) -> dict[str, bytes]:
    sections = _sections(network)
    awg = set()
    for section in sections[1:]:
        kind, name = _section_header(section)
        if kind in {"alias", "interface"} and name and _scalar_options(section).get("proto") in AWG_PROTOCOLS:
            awg.add(name)
        for prefix in AWG_PEER_PREFIXES:
            if kind.startswith(prefix) and len(kind) > len(prefix):
                awg.add(kind[len(prefix):])

    filtered = {"etc/config/network": _filter_network(sections, awg)}
    if firewall is not None:
        filtered["etc/config/firewall"] = _filter_firewall(_sections(firewall), awg)
    if dhcp is not None:
        filtered["etc/config/dhcp"] = _filter_dhcp(_sections(dhcp), awg)
    return filtered
