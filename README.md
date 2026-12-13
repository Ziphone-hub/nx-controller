# NX Controller

Контроллер и агент управления Netis NX31 и BPI-R4 Pro 8X через служебную сеть WireGuard.

## Сборщик прошивок

Windows-сборщик поддерживает Netis NX31 и BPI-R4 Pro 8X. Рецепты OpenWrt
находятся в `engine/`. В [руководстве сборщика](README-RU.md) описаны подготовка
WSL, запуск из исходников и упаковка Windows EXE. Для BPI см. [руководство
по установке и обновлению](engine/bpi-r4-pro-8x-buildkit/INSTALLATION.md).

## Документация

- [Установка NX Connect на OpenWrt Filogic из IPK или APK](docs/install-nx-connect-ru.md)
- [Настройка контроллера и агента](nx-controller/README.md)
- [Хранилище, резервное копирование и восстановление BPI](nx-controller/BACKUP-RU.md)
- [Техническое задание NX Controller v3.0](docs/specification/TECHNICAL_SPECIFICATION.md)
- [План реализации и приёмки](docs/specification/IMPLEMENTATION_PLAN.md)
- [Проектные инструкции Codex](docs/specification/AGENTS.md)

## Проверка исходников

Для проверок Go используйте версию из `nx-controller/go.mod`.

```sh
cd nx-controller
go test ./...
```

Рецепты OpenWrt и тесты пакетов находятся в каталогах `engine/bpi-r4-pro-8x-buildkit/package` и `engine/netis-nx31-buildkit/package`. Для подготовки каталогов `src` в дереве сборки OpenWrt используется [общий скрипт](engine/netis-nx31-buildkit/stage-nx-agent-source.sh). Он принимает путь к модулю Go, путь к каталогу `src` и имя команды `nx-controller`, `nx-agent-register` или `nx-wireguard`. Пакет `nx-wireguard-openwrt` используется на обеих платах.
