#!/usr/bin/env python3
"""Packages the release WASM binary and manifest assets into dist/composer-helper.oiplugin."""

import argparse
import pathlib
import re
import shutil
import sys
import zipfile


def read_version(path: pathlib.Path) -> str:
    text = path.read_text(encoding="utf-8")
    match = re.search(r'^version\s*=\s*"([^"]+)"', text, re.MULTILINE)
    if not match:
        raise ValueError(f"Could not find version in {path}")
    return match.group(1)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--expect-tag",
        help="Optional release tag (e.g. v0.1.1) that must match Cargo.toml and plugin.toml versions.",
    )
    parser.add_argument(
        "--check-version-only",
        action="store_true",
        help="Validate Cargo.toml, plugin.toml, and optional --expect-tag versions without packing.",
    )
    args = parser.parse_args()

    root = pathlib.Path(__file__).resolve().parent.parent
    cargo_ver = read_version(root / "Cargo.toml")
    plugin_ver = read_version(root / "plugin.toml")
    if cargo_ver != plugin_ver:
        print(
            f"Version mismatch: Cargo.toml has {cargo_ver}, plugin.toml has {plugin_ver}",
            file=sys.stderr,
        )
        return 1

    if args.expect_tag:
        tag_ver = args.expect_tag.removeprefix("v")
        if tag_ver != plugin_ver:
            print(
                f"Tag {args.expect_tag} does not match plugin version {plugin_ver}",
                file=sys.stderr,
            )
            return 1

    if args.check_version_only:
        print(f"Verified version {plugin_ver}")
        return 0

    wasm_src = root / "target/wasm32-wasip2/release/openidea_plugin_vladislav_composer_helper.wasm"
    if not wasm_src.is_file():
        print(f"Missing release WASM binary at {wasm_src}", file=sys.stderr)
        return 1

    dist_dir = root / "dist"
    dist_dir.mkdir(parents=True, exist_ok=True)
    wasm_dst = dist_dir / "plugin.wasm"
    shutil.copy2(wasm_src, wasm_dst)

    assets = [
        root / "LICENSE",
        root / "README.md",
        wasm_dst,
        root / "plugin.toml",
        root / "settings.schema.json",
        *sorted((root / "icons").glob("*.svg")),
    ]
    out_path = dist_dir / f"vladislav.composer-helper-{plugin_ver}.oiplugin"
    with zipfile.ZipFile(out_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for asset in assets:
            rel = asset.relative_to(root).as_posix()
            zf.write(asset, rel)

    print(f"Packed {out_path} ({out_path.stat().st_size} bytes) for v{plugin_ver}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
