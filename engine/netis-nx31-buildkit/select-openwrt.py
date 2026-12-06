#!/usr/bin/env python3
"""Select a published OpenWrt 25.12.x release for the NX31 ImageBuilder."""
from __future__ import annotations
import re, sys, urllib.request
from pathlib import Path
ROOT=Path(__file__).resolve().parent
CONF=ROOT/'versions.conf'
INDEX='https://downloads.openwrt.org/releases/'
def get(url: str) -> str:
    req=urllib.request.Request(url, headers={'User-Agent':'netis-nx31-buildkit/1.0'})
    with urllib.request.urlopen(req, timeout=30) as r: return r.read().decode('utf-8','replace')
def current() -> str:
    m=re.search(r"^OPENWRT_VERSION=['\"]?([^'\"\n]+)", CONF.read_text())
    return m.group(1) if m else '25.12.6'
def main() -> int:
    print('Получаю список официальных выпусков OpenWrt 25.12.x...')
    html=get(INDEX)
    versions=sorted(set(re.findall(r'href=["\'](25\.12\.\d+)/?["\']',html)), key=lambda x:tuple(map(int,x.split('.'))), reverse=True)
    if not versions: raise RuntimeError('Не удалось получить список версий 25.12.x с downloads.openwrt.org')
    print('\nДоступные версии (только ветка 25.12, APK):')
    for i,v in enumerate(versions,1): print(f'{i:2}) {v}'+('  [текущая]' if v==current() else ''))
    print(' 0) Отмена')
    choice=input('\nВыберите номер версии: ').strip()
    if choice=='0': return 0
    if not choice.isdigit() or not 1<=int(choice)<=len(versions): raise RuntimeError('Некорректный выбор')
    version=versions[int(choice)-1]
    base=f'https://downloads.openwrt.org/releases/{version}/targets/mediatek/filogic/'
    ib=f'openwrt-imagebuilder-{version}-mediatek-filogic.Linux-x86_64.tar.zst'
    # Confirm both the ImageBuilder and its official checksum list exist before changing config.
    sums=get(base+'sha256sums')
    if not re.search(r'^[0-9a-fA-F]{64}\s+\*?'+re.escape(ib)+r'\s*$', sums, re.M):
        raise RuntimeError(f'ImageBuilder или его SHA-256 отсутствует в официальном каталоге: {base+ib}')
    text=CONF.read_text()
    new=re.sub(r"^OPENWRT_VERSION=.*$", f"OPENWRT_VERSION='{version}'", text, flags=re.M)
    if new==text and not re.search(r'^OPENWRT_VERSION=',text,re.M): new="OPENWRT_VERSION='"+version+"'\n"+text
    CONF.write_text(new)
    print(f'\nВыбрана OpenWrt {version}.')
    print('Перед сборкой ImageBuilder и его SHA-256 будут получены из официального каталога OpenWrt.')
    print('Примечание: версии 24.10.x и Snapshot здесь намеренно не предлагаются — они требуют другого формата пакетов/сборочного режима.')
    return 0
if __name__=='__main__':
    try: raise SystemExit(main())
    except Exception as e: print(f'ОШИБКА выбора OpenWrt: {e}',file=sys.stderr); raise SystemExit(1)
