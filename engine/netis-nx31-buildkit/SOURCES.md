# Источники и проверка пакетов

Цель комплекта — Netis NX31, mediatek/filogic, aarch64_cortex-a53. Версия OpenWrt задаётся в versions.conf.

- Сборщик берёт официальный ImageBuilder выбранного выпуска и сверяет SHA-256 с опубликованным списком OpenWrt. Для полной сборки проверяет конфигурацию ядра и ABI по данным официального релиза.
- ImageBuilder получает актуальные индексы APK для выбранного выпуска. Полная сборка обновляет рецепты совместимой стабильной ветки.
- Podkop и выбранный движок проверяются по стабильным релизам разработчиков. Для ImageBuilder скачиваются APK нужной архитектуры, проверяются их опубликованные SHA-256 и метаданные.
- AmneziaWG проверяется отдельно для выбранного выпуска и целевого ядра. ImageBuilder проверяет подпись индекса APK ключом 2Grey. Полная сборка компилирует модуль вместе с выбранным ядром.
- Установленные версии записываются в манифест. Параметры и источники конкретной сборки находятся в Reports.

## Ссылки

- [Выпуски OpenWrt](https://downloads.openwrt.org/releases/)
- [Релизы Podkop](https://github.com/itdoginfo/podkop/releases)
- [Релизы Podkop Engine](https://github.com/podkop-net/podkop-engine/releases)
- [Релизы AmneziaWG для OpenWrt](https://github.com/2Grey/awg-openwrt/releases)
- [Ключ репозитория AmneziaWG](https://2grey.github.io/awg-openwrt/keys/awg-openwrt-feed.pem)
