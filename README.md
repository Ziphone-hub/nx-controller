# NX Controller

NX Controller объединяет удалённые Netis NX31 в панели на BPI-R4 Pro 8X. Один общий образ Netis привязывается к контроллеру при сборке. При первом подключении по WAN каждый роутер создаёт собственный ключ и подаёт заявку. После допуска администратором BPI назначает служебный адрес WireGuard, а Netis получает сертификат для доступа к LuCI из панели.

Последний документированный комплект от **10 декабря 2026 года** включает **Windows-сборщик r28, BPI r28 и Netis r27** на OpenWrt 25.12.6. Обе платы проверены на оборудовании. В повторной проверке один из двух Netis потерял связь. В отчёте приведены время последнего рукопожатия, результаты обеих проверок и границы испытаний. [Отчёт выпуска и инструкция для оператора](docs/releases/2026-12-10.md)

## Сборщик прошивок

Рецепты OpenWrt находятся в `engine/`, интерфейс Windows в `app/`, исходники серверных служб и клиентских утилит в `nx-controller/`. Сначала подготовьте локальные данные своего контроллера. В GUI выберите «NX Controller · из исходников» для BPI и «NX Controller · с обнаружением Netis» для новых NX31. Оператор на удалённой площадке использует один собранный образ для всех NX31 этого BPI. [Локальные данные сборки](docs/local-build-inputs.md) · [Руководство сборщика](README-RU.md) · [Установка и обновление BPI](engine/bpi-r4-pro-8x-buildkit/INSTALLATION.md)

## Документация

- [Сборка пакетов NX Connect с зависимостями для OpenWrt Filogic](docs/filogic-packages-ru.md)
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
