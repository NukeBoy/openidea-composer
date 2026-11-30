# Composer Helper для OpenIDEA (v0.1.0)

Плагин для OpenIDEA (API `^1.17`, протестирован на 0.1.53+): автодополнение, встроенные версии, аудит уязвимостей с оценками CVSS, подсветка устаревших/несинхронизированных зависимостей и запуск Composer в окне Run.

## Возможности

### Работа с `composer.json`
- **Встроенные плашки версий**: после запятой показывает установленную версию из `vendor/composer/installed.json` (с учётом `config.vendor-dir`) или залоченную версию из `composer.lock` с пометкой `(locked)`, а также доступное совместимое обновление (`updates to <version>`).
- **Автодополнение пакетов и версий**:
  - в ключах `"require"` и `"require-dev"` ищет публичные пакеты Packagist по компактному локальному каталогу;
  - в значениях версий предлагает wildcard-ветки (`4.*`, `6.4.*`), стабильные релизы по убыванию SemVer и поддерживает операторы (`^`, `~`, `>=`, `<=`, `>`, `<`, `=`).
- **Подсветка, Hover и Quick Fix (`Alt+Enter`)**:
  - подсвечивает значение уязвимой версии и показывает компактную таблицу CVE со Score, безопасной версией и ссылкой на Packagist;
  - подсвечивает заброшенные (`abandoned`) пакеты и рассинхрон `composer.lock` с constraint в `composer.json`;
  - предлагает Quick Fix **`Update to unaffected version <ver>`** (`Alt+Shift+Enter`) и **`Replace abandoned package with <replacement>`**.
- **Ссылки, переходы и gutter-иконки**: `Ctrl+Click` по имени пакета открывает страницу на Packagist, *Go to Definition* открывает локальный `composer.json` установленного пакета, а кнопки на полях обновляют пакет или запускают скрипты из `"scripts"`.
- **Команды палитры**: **Add Dependency from Packagist**, **Update Package**, **Check Package Versions** (также подгружает публичный каталог для проектов без `"repositories"`), **Show Security Details**.

### Панель **Composer Security**
- Проверяет прямые и транзитивные зависимости из `composer.lock` против `packagist.org/api/security-advisories/` (батчами до 100 пакетов) и различает подтверждённые и неподтверждённые диапазоны.
- Догружает числовые CVSS Score (`cvssV3_1`/`V3_0`/`V4_0`) и подробные описания из `cveawg.mitre.org` и `api.osv.dev` с локальным дисковым кешем (`cve-details-v1.json`).
- Отображает сводную карточку (число проблем, число пакетов, локальная дата и время проверки), кнопку **Update All Safe**, дерево зависимостей с поиском и фильтром по severity (`Critical`, `High`, `Medium`, `Low`, `Unverified`), а также детальные карточки advisory с действиями копирования, перехода и обновления.
- При наличии `"repositories"` в проекте использует публичный каталог Packagist, чтобы не отправлять приватные имена пакетов наружу.

### Запуск Composer
- **Install**, **Update**, **Show log**, **Validate composer.json**, **Simulate Update**, **Dump Autoloader**, **Audit Locked Packages** и запуск скриптов выполняются через штатное окно Run.
- Требуют подтверждения и права `process:composer` (а для **Show log** — `ide.commands`; для копирования в панели безопасности — `clipboard`).

## Сборка и установка

Из корня проекта:

```sh
cargo test
cargo build --target wasm32-wasip2 --release
```

Готовый архив пакета — `dist/composer-helper.oiplugin`. Устанавливается в OpenIDEA через **Settings → Plugins → Install Plugin from Package File**.
