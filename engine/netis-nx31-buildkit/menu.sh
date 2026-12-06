#!/usr/bin/env bash
set -Eeuo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"

GREEN='\033[0;32m'; RED='\033[0;31m'; CYAN='\033[0;36m'; RESET='\033[0m'
ok() { printf "${GREEN}%s${RESET}\n" "$*"; }
err() { printf "${RED}%s${RESET}\n" "$*" >&2; }
info() { printf "${CYAN}%s${RESET}\n" "$*"; }
pause() { printf '\nНажмите Enter для продолжения...'; read -r _; }

validate() {
  chmod +x check-config.sh check-package-list.py build.sh update-podkop.py update-awg.py select-openwrt.py normalize-apk-filenames.py
  ./check-config.sh
}

show_packages() {
  printf '\nПакеты и исключения из packages.txt:\n'
  awk 'NF && $1 !~ /^#/ {printf "  %3d. %s\n", ++n, $1}' packages.txt
}

add_package() {
  local p
  read -r -p "Имя APK-пакета (для исключения дефолта начните с -): " p
  [[ "$p" =~ ^-?[A-Za-z0-9][A-Za-z0-9+_.-]*$ ]] || { err "Некорректное имя пакета."; return; }
  if grep -qxF -- "$p" packages.txt; then err "Уже присутствует."; return; fi
  cp -p packages.txt "packages.txt.bak"
  printf '%s\n' "$p" >> packages.txt
  if validate; then ok "Добавлено: $p"; rm -f packages.txt.bak
  else mv -f packages.txt.bak packages.txt; err "Проверка не пройдена. Изменение отменено."; fi
}

remove_package() {
  local p tmp
  read -r -p "Точное имя пакета для удаления: " p
  [[ "$p" =~ ^-?[A-Za-z0-9][A-Za-z0-9+_.-]*$ ]] || { err "Некорректное имя."; return; }
  if ! grep -qxF -- "$p" packages.txt; then err "Такого элемента нет в packages.txt."; return; fi
  cp -p packages.txt packages.txt.bak
  tmp="$(mktemp)"
  awk -v removed="$p" '$1 != removed' packages.txt > "$tmp"
  cp "$tmp" packages.txt; rm -f "$tmp"
  if validate; then ok "Удалено: $p"; rm -f packages.txt.bak
  else mv -f packages.txt.bak packages.txt; err "Проверка не пройдена. Удаление отменено."; fi
}

package_menu() {
  while true; do
    printf '\n--- Управление пакетами ---\n1) Показать список\n2) Добавить пакет\n3) Удалить пакет\n4) Открыть packages.txt в редакторе\n0) Назад\n'
    read -r -p "Выбор: " c
    case "$c" in
      1) show_packages; pause ;;
      2) add_package; pause ;;
      3) remove_package; pause ;;
      4) "${EDITOR:-nano}" packages.txt; validate || err "Проверьте список пакетов."; pause ;;
      0) return ;;
      *) err "Неизвестный пункт." ;;
    esac
  done
}

build() {
  if ./build.sh; then
    ok "Сборка завершена."
    read -r -p "Скопировать прошивку и контрольные файлы на Windows-диск /mnt/d? [д/Н] " answer
    if [[ "$answer" =~ ^[дДyY]$ ]]; then
      if [[ -d /mnt/d ]]; then
        cp -f output/*.itb output/*.sha256 output/packages-selected.txt /mnt/d/
        cp -f output/*manifest* /mnt/d/ 2>/dev/null || true
        ok "Файлы скопированы в /mnt/d/"
      else err "Диск /mnt/d не смонтирован."; fi
    fi
  else err "Сборка завершилась с ошибкой. Смотрите build.log."; fi
  pause
}

backup() {
  local stamp dest
  stamp="$(date +%Y%m%d-%H%M%S)"
  dest="$ROOT/netis-nx31-buildkit-backup-$stamp.tar.gz"
  tar -czf "$dest" \
    --exclude='./work' --exclude='./output' --exclude='./build.log' \
    --exclude='./*.tar.gz' -C "$ROOT" .
  ok "Резервная копия создана: $dest"
  pause
}

while true; do
  clear 2>/dev/null || true
  printf '%s\n' '==================================================' \
    '       СБОРЩИК ПРОШИВОК NETIS NX31' \
    '       OpenWrt 25.12.x / mediatek / filogic' \
    '=================================================='
  printf '1) Собрать прошивку\n'
  printf '2) Управление пакетами\n'
  printf '3) Проверить актуальные релизы Podkop и AmneziaWG\n'
  printf '4) Проверить / сменить репозиторий AmneziaWG\n'
  printf '5) Выбрать версию OpenWrt 25.12.x\n'
  printf '6) Проверить конфигурацию и список пакетов\n'
  printf '7) Создать резервную копию комплекта\n'
  printf '8) Открыть README с инструкцией\n'
  printf '0) Выход\n\n'
  read -r -p "Выберите действие: " choice
  case "$choice" in
    1) build ;;
    2) package_menu ;;
    3)
      if python3 update-podkop.py; then ok "Проверка релизов завершена."; else err "Проверка релизов не удалась."; fi
      pause ;;
    4) if python3 update-awg.py; then ok "AWG feed обновлён."; else err "Настройки AWG не изменены."; fi; pause ;;
    5) python3 select-openwrt.py; pause ;;
    6) validate && ok "Проверка пройдена." || err "Есть ошибки."; pause ;;
    7) backup ;;
    8) "${PAGER:-cat}" README.md; pause ;;
    0) exit 0 ;;
    *) err "Неизвестный пункт."; pause ;;
  esac
done
