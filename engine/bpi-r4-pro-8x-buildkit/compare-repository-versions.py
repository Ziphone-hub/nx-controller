#!/usr/bin/env python3
"""Compare a BPI source configuration and firmware manifest with signed APK indexes."""

import argparse
from collections import Counter, defaultdict
import csv
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import subprocess
from tempfile import TemporaryDirectory


KEY_URL = 'https://git.cdn.openwrt.org/keyring/plain/apk/openwrt-25.12.pem'
KEY_HASH = '27d61d827d64ccf2f46dce5f52aec6279404d4a00686dafb22f52f3b4ee675f8'
FEEDS = ('base', 'luci', 'packages', 'routing', 'telephony', 'video')
PACKAGE = re.compile(r'^  - name: (\S+)\n    version: (\S+)(.*?)(?=^  - name:|\Z)', re.M | re.S)
PROVIDES = re.compile(r'^    provides: [^\n]*\n((?:      - [^\n]*\n)*)', re.M)


def command(*args, data=None):
    result = subprocess.run(args, input=data, capture_output=True)
    if result.returncode:
        details = (result.stdout + result.stderr).decode('utf-8', errors='replace').strip()
        raise ValueError(f'{Path(args[0]).name} failed: {details or result.returncode}')
    return result.stdout


def fetch_signing_key():
    data = command('curl', '--fail', '--location', '--proto', '=https',
                   '--proto-redir', '=https', '--retry', '3', '--connect-timeout', '20',
                   '--max-time', '60', '--silent', '--show-error', KEY_URL)
    if hashlib.sha256(data).hexdigest() != KEY_HASH:
        raise ValueError('The official OpenWrt package signing key failed its SHA-256 check.')
    return data


def refresh_indexes(apk, release, arch, key):
    base = f'https://downloads.openwrt.org/releases/{release}'
    urls = {'target': f'{base}/targets/mediatek/filogic/packages/packages.adb'}
    urls.update({feed: f'{base}/packages/{arch}/{feed}/packages.adb' for feed in FEEDS})
    indexes, packages, aliases = {}, defaultdict(list), defaultdict(set)
    for feed, url in urls.items():
        print(f'Checking the signed OpenWrt {feed} package index...', flush=True)
        data = command('curl', '--fail', '--location', '--retry', '3', '--connect-timeout', '20',
                       '--max-time', '90', '--silent', '--show-error', url)
        try:
            command(apk, '--keys-dir', key.parent, 'verify', '/dev/stdin', data=data)
            metadata = command(apk, 'adbdump', '/dev/stdin', data=data).decode('utf-8')
        except ValueError as error:
            raise ValueError(f'{url}: {error}') from error
        entries = list(PACKAGE.finditer(metadata))
        header = re.search(r'^packages: # (\d+) items?$', metadata, re.M)
        if not entries or not header or len(entries) != int(header[1]):
            raise ValueError(f'Could not read all packages from {url}')
        indexes[feed] = {'url': url, 'sha256': hashlib.sha256(data).hexdigest(), 'count': len(entries)}
        for item in entries:
            name, version, fields = item.groups()
            packages[name].append({'version': version, 'feed': feed})
            declared = PROVIDES.search(fields)
            if declared:
                for alias in re.findall(r'^      - ([^<>=\s]+)', declared[1], re.M):
                    # Ignore unrelated virtual providers. ABI names append the ABI to the recipe name.
                    suffix = name.removeprefix(alias).removeprefix('-')
                    if name.startswith(alias) and suffix and suffix[0].isdigit():
                        aliases[alias].add(name)
    return {
        'release': release,
        'architecture': arch,
        'checked_at': datetime.now(timezone.utc).isoformat(timespec='seconds'),
        'signing_key_sha256': KEY_HASH,
        'indexes': indexes,
        'packages': packages,
        'aliases': {name: sorted(values) for name, values in aliases.items()},
    }


def modified_recipe_directories(source):
    checkouts = [(source, ('package/',))]
    for feed in FEEDS:
        checkout = source / 'feeds' / feed
        if (checkout / '.git').exists():
            checkouts.append((checkout, ()))
    changed = set()
    for checkout, paths in checkouts:
        git = ('git', '-C', checkout)
        tracked = command(*git, 'diff', '--name-only', '-z', 'HEAD', '--', *paths)
        untracked = command(*git, 'ls-files', '--others', '--exclude-standard', '-z', '--', *paths)
        for path in (tracked + untracked).decode().split('\0'):
            if path:
                changed.update((checkout / path).resolve().parents)
    return changed


def source_packages(source):
    metadata = (source / 'tmp/.packageinfo').read_text(encoding='utf-8')
    recipes = {}
    origin, package = '', ''
    for line in metadata.splitlines():
        if line.startswith('Source-Makefile: '):
            origin = line.removeprefix('Source-Makefile: ')
            package = ''
        elif line.startswith('Package: '):
            package = line.removeprefix('Package: ')
        elif package and line.startswith('Version: '):
            recipes[package] = (line.removeprefix('Version: '), origin)

    changed = modified_recipe_directories(source)
    config = (source / '.config').read_text(encoding='utf-8')
    selected = re.findall(r'^CONFIG_PACKAGE_([^=\s]+)=([ym])$', config, re.M)
    if not recipes or not selected:
        raise ValueError('The resolved source configuration and package metadata are required.')
    rows = {}
    for name, state in selected:
        version, origin = recipes.get(name, ('', ''))
        # OpenWrt includes the full Git SHA in recipe metadata and truncates it when packaging.
        version = re.sub(r'~([0-9a-f]{8})[0-9a-f]{32}(?=$|-r\d+$)', r'~\1', version)
        if version == 'x' or '<' in version:
            version = ''
        recipe_dir = (source / origin).resolve().parent
        protected = 'board-source' if origin and recipe_dir in changed else ''
        if origin.startswith('package/feeds/bpirouter/') or origin.startswith('package/boot/'):
            protected = 'board-source'
        elif origin.startswith(('package/feeds/podkop/', 'package/feeds/podkopengine/', 'package/feeds/amneziawg/')):
            protected = 'addon-source'
        rows[name] = (version, 'rootfs' if state == 'y' else 'compile-only', protected)
    return rows


def manifest_packages(path, protected):
    rows = {}
    for line in path.read_text(encoding='utf-8').splitlines():
        if not line.strip():
            continue
        name, separator, version = line.partition(' - ')
        if not separator or not name or not version or name in rows:
            raise ValueError(f'{path.name}: invalid or duplicate manifest entry: {line}')
        rows[name] = (version, 'rootfs', protected.get(name, ''))
    if not rows:
        raise ValueError(f'{path.name}: empty manifest')
    return rows


def compare_version(apk, left, right):
    result = command(apk, 'version', '-t', left, right).decode().strip()
    if result not in ('<', '=', '>'):
        raise ValueError(f'APK could not compare {left} with {right}: {result}')
    return result


def write_report(apk, snapshot, rows, path):
    counts = Counter()
    with path.open('w', encoding='utf-8', newline='') as stream:
        output = csv.writer(stream, dialect='excel-tab', lineterminator='\n')
        output.writerow(('package', 'scope', 'local_version', 'official_package',
                         'official_version', 'official_feed', 'status'))
        for name, (local, scope, protected) in sorted(rows.items()):
            names = [name] if name in snapshot['packages'] else snapshot['aliases'].get(name, [])
            best = None
            for remote_name in names:
                for entry in snapshot['packages'][remote_name]:
                    remote = entry['version']
                    if best is None or compare_version(apk, remote, best[1]) == '>':
                        best = (remote_name, remote, entry['feed'])

            if name == 'kernel' or name.startswith('kmod-'):
                status = 'local-kernel-abi'
            elif name == 'base-files' or name.startswith('bpirouter-') or name in ('libc', 'libgcc', 'libgcc1'):
                status = 'board-source'
            elif protected:
                status = protected
            elif best is None:
                status = 'not-in-official-indexes'
            elif not local:
                status = 'actual-version-deferred'
            else:
                status = {'<': 'official-newer', '=': 'equal', '>': 'local-newer'}[compare_version(apk, local, best[1])]
            counts[status] += 1
            output.writerow((name, scope, local, *(best or ('', '', '')), status))

    summary = ', '.join(f'{name}={count}' for name, count in sorted(counts.items()))
    print(f'{path.name}: {len(rows)} packages ({summary}).', flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('apk', type=Path)
    parser.add_argument('output', type=Path)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--source', type=Path)
    mode.add_argument('--manifest', type=Path)
    parser.add_argument('--version')
    parser.add_argument('--architecture')
    args = parser.parse_args()
    index_path = args.output / 'package-repositories.json'
    try:
        if args.source:
            if not re.fullmatch(r'25\.12\.\d+', args.version or '') or not re.fullmatch(r'[a-z0-9_-]+', args.architecture or ''):
                raise ValueError('A 25.12 release and OpenWrt target package architecture are required.')
            rows = source_packages(args.source)
            with TemporaryDirectory() as keys:
                trusted_key = Path(keys) / 'openwrt-25.12.pem'
                trusted_key.write_bytes(fetch_signing_key())
                snapshot = refresh_indexes(args.apk, args.version, args.architecture, trusted_key)
            snapshot['protected'] = {name: protected for name, (_, _, protected) in rows.items() if protected}
            for name, aliases in snapshot['aliases'].items():
                if name in snapshot['protected']:
                    for alias in aliases:
                        snapshot['protected'].setdefault(alias, snapshot['protected'][name])
            index_path.write_text(json.dumps(snapshot, ensure_ascii=False, sort_keys=True) + '\n', encoding='utf-8')
            write_report(args.apk, snapshot, rows, args.output / 'package-versions-preflight.tsv')
        else:
            snapshot = json.loads(index_path.read_text(encoding='utf-8'))
            rows = manifest_packages(args.manifest, snapshot['protected'])
            write_report(args.apk, snapshot, rows, args.output / 'package-versions-final.tsv')
    except (OSError, KeyError, ValueError) as error:
        parser.exit(1, f'ERROR: {error}\n')


if __name__ == '__main__':
    main()
