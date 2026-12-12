#!/usr/bin/env python3
"""Refresh the AmneziaWG signed feed URL/key with explicit trust-key approval."""
from __future__ import annotations
import hashlib, re, sys, urllib.request
from pathlib import Path
ROOT=Path(__file__).resolve().parent
CONF=ROOT/'awg-feed.conf'
KEY=ROOT/'overlay/etc/apk/keys/awg-openwrt-feed.pem'
VERSION_CONF=ROOT/'versions.conf'
def get(url: str) -> bytes:
    req=urllib.request.Request(url,headers={'User-Agent':'netis-nx31-buildkit/1.0'})
    with urllib.request.urlopen(req,timeout=60) as r: return r.read()
def readconf():
    vals={}
    for line in CONF.read_text().splitlines():
        m=re.match(r"^([A-Z0-9_]+)=['\"]?(.*?)['\"]?$",line.strip())
        if m: vals[m.group(1)]=m.group(2)
    return vals
def main():
    cfg=readconf(); oldroot=cfg['AWG_FEED_ROOT'].rstrip('/'); oldkey=cfg['AWG_KEY_URL']; oldsha=cfg['AWG_KEY_SHA256']
    print(f"Текущий AWG feed: {oldroot}")
    newroot=input('Новый корневой URL feed (Enter — оставить текущий): ').strip().rstrip('/') or oldroot
    if not newroot.startswith('https://') or any(c in newroot for c in "'\"\n\r "):
        raise RuntimeError('Разрешён только корректный HTTPS URL без пробелов и кавычек')
    default_key=(newroot+'/keys/awg-openwrt-feed.pem')
    newkey=input(f'URL ключа подписи [Enter — {default_key}]: ').strip() or default_key
    if not newkey.startswith('https://'): raise RuntimeError('Ключ подписи должен загружаться по HTTPS')
    v=re.search(r"^OPENWRT_VERSION=['\"]?([^'\"\n]+)",VERSION_CONF.read_text(),re.M).group(1)
    feed=f'{newroot}/{v}/mediatek/filogic/packages.adb'
    print(f'\nПроверяю feed для OpenWrt {v}: {feed}')
    index=get(feed)
    if not index: raise RuntimeError('Получен пустой APK feed')
    print(f'Feed доступен, размер индекса: {len(index):,} байт')
    key=get(newkey)
    if not key or b'BEGIN' not in key[:200]: raise RuntimeError('Загруженный файл не похож на PEM ключ')
    digest=hashlib.sha256(key).hexdigest()
    if digest != oldsha:
        print('\nВНИМАНИЕ: SHA-256 ключа подписи изменился!')
        print(f'Старый: {oldsha}\nНовый:  {digest}')
        if input('Доверять новому ключу и заменить закреплённый ключ? Введите YES: ').strip()!='YES':
            raise RuntimeError('Изменение ключа отменено; текущая конфигурация сохранена')
    KEY.parent.mkdir(parents=True,exist_ok=True); KEY.write_bytes(key)
    content=("# Источник подписанного APK feed AmneziaWG.\n"
             f"AWG_FEED_ROOT='{newroot}'\nAWG_KEY_URL='{newkey}'\nAWG_KEY_SHA256='{digest}'\n")
    tmp=CONF.with_suffix('.conf.tmp'); tmp.write_text(content); tmp.replace(CONF)
    print('\nНастройки AWG feed сохранены.')
    print('При сборке ImageBuilder загрузит индекс и проверит его подпись установленным ключом; make manifest проверит наличие пакетов и совместимость kmod с ABI ядра.')
    print('Для получения новых версий amneziawg-tools, kmod-amneziawg и LuCI выберите «Собрать прошивку».')
if __name__=='__main__':
    try: main()
    except Exception as e: print(f'ОШИБКА обновления AmneziaWG: {e}',file=sys.stderr); raise SystemExit(1)
