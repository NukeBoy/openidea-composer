# Composer Helper for OpenIDEA

[![CI](https://github.com/NukeBoy/openidea-composer/actions/workflows/ci.yml/badge.svg)](https://github.com/NukeBoy/openidea-composer/actions/workflows/ci.yml)
[![Release](https://github.com/NukeBoy/openidea-composer/actions/workflows/release.yml/badge.svg)](https://github.com/NukeBoy/openidea-composer/actions/workflows/release.yml)

A `composer.json` assistant and Packagist security inspector for OpenIDEA (`^1.17`, tested on 0.1.53+). Provides package/version completions, inline installed/locked version hints, vulnerability diagnostics with CVSS scores, quick fixes, and IDE Run integration for Composer commands.

## Features

### `composer.json` Editor Intelligence
- **Inline Version Hints**: Displays the locally installed version from `vendor/composer/installed.json` (respecting `config.vendor-dir`) or the locked version from `composer.lock` as `(locked)`, along with the latest compatible update (`updates to <version>`).
- **Package & Version Autocompletion**:
  - Completes public Packagist package names inside `"require"` and `"require-dev"` from a compact local catalog index.
  - Suggests wildcard constraints (`4.*`, `6.4.*`), stable releases sorted descending by SemVer, and operator-prefixed constraints (`^`, `~`, `>=`, `<=`, `>`, `<`, `=`).
- **Diagnostics, Hover & Quick Fixes (`Alt+Enter`)**:
  - Highlights vulnerable version constraints and displays a compact advisory table with CVSS scores, safe update candidate versions, and Packagist links on hover.
  - Flags abandoned packages (with suggested replacements when available) and `composer.lock` version mismatches (`lock-out-of-sync`).
  - Provides **`Update to unaffected version <ver>`** (`Alt+Shift+Enter`) and **`Replace abandoned package with <replacement>`** quick fixes.
- **Navigation & Gutter Actions**:
  - `Ctrl+Click` / `Cmd+Click` package names to open them on Packagist.org; *Go to Definition* opens the installed package's `composer.json`.
  - Gutter icons trigger single-package updates or run entries from `"scripts"`.
- **Command Palette Actions**: **Add Dependency from Packagist**, **Update Package**, **Check Package Versions** (also bootstraps the public package catalog for projects without `"repositories"`), and **Show Security Details**.

### **Composer Security** Tool Window
- Scans direct and transitive dependencies in `composer.lock` against `packagist.org/api/security-advisories/` (batched up to 100 packages per request), distinguishing confirmed affected versions from unverified version ranges.
- Enriches missing CVSS scores (`cvssV3_1` / `cvssV3_0` / `cvssV4_0`) and full advisory descriptions from `cveawg.mitre.org` and `api.osv.dev`, persisted in a local disk cache (`cve-details-v1.json`).
- Features a 3-pane workspace: summary card (issue/package counts and local scan timestamp), **Update All Safe** action, searchable/filterable dependency tree (`Critical`, `High`, `Medium`, `Low`, `Unverified`), and detailed advisory cards with copy, browser link, and update actions.
- Respects custom `"repositories"` configurations by cross-checking package names against the public Packagist catalog locally before querying external APIs.

### Running Composer
- **Install**, **Update**, **Show log**, **Validate composer.json**, **Simulate Update**, **Dump Autoloader**, **Audit Locked Packages**, and script runner actions execute through the IDE Run tool window with user confirmation.
- Requires `process:composer` optional capability (`ide.commands` for **Show log**; `clipboard` for copying details in the security view).

## Permissions & Capabilities

### Required
- `editor.read` / `editor.write`: reads `composer.json` to provide completions, diagnostics, hover cards, and inline hints, and applies quick fixes (`Update to unaffected version`, `Replace abandoned package`) or dependency insertions.
- `project.read`: reads `composer.json`, `composer.lock`, `vendor/composer/installed.json`, and `config.vendor-dir` inside the open workspace.
- `events`: refreshes hints, diagnostics, and security state when files are opened, saved, focused, or modified.
- `net:packagist.org`: fetches the public Packagist package catalog (`packagist.org/packages/list.json`) and checks security advisories (`packagist.org/api/security-advisories/`) for public packages.
- `net:repo.packagist.org`: fetches package version metadata (`repo.packagist.org/p2/...`) for version completions, available updates, and abandoned-package detection.
- `net:cveawg.mitre.org`: enriches security advisories with missing CVSS scores and full vulnerability descriptions from MITRE's CVE API.
- `net:api.osv.dev`: fallback enrichment for CVSS scores and advisory descriptions when MITRE CVE records do not include them.

### Optional
- `process:composer`: runs `composer` commands (`install`, `update`, `validate`, `dump-autoload`, `audit`, and project `scripts`) in the IDE Run tool window when triggered by the user.
- `ide.commands`: invokes IDE commands such as **Show log** from the Composer toolbar actions.
- `clipboard`: copies CVE IDs and advisory details from the **Composer Security** panel.

## Installation

Download `vladislav.composer-helper-<version>.oiplugin` from the [GitHub Releases](https://github.com/NukeBoy/openidea-composer/releases) page and install it in OpenIDEA via **Settings → Plugins → Install Plugin from Package File**.

## Building from Source

Requires Rust with the `wasm32-wasip2` target and the `openidea-plugin` CLI:

```sh
rustup target add wasm32-wasip2
cargo test
openidea-plugin build
openidea-plugin pack .
```

You can also package an unsigned bundle without `openidea-plugin` using Python 3:

```sh
cargo build --target wasm32-wasip2 --release
python3 scripts/pack.py
```

## License

Licensed under the [MIT License](LICENSE).

## Authors

- **Vladislav Shirokikh** — project author & maintainer
- **Antigravity** — co-author (UI redesign, CVE/CVSS enrichment, completions, quick fixes, CI/Release automation)
