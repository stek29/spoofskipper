#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later

import hashlib
import shutil
import stat
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path


PAGES_COMMIT = "255466981cc24030151d27abb395b2b8e0ec7cc1"
SOURCE_COMMIT = "f5c9009b2bb3af536be6f6c0cf9e91d96c95210c"
ARCHIVE_URL = f"https://github.com/MetaCubeX/Yacd-meta/archive/{PAGES_COMMIT}.zip"
ARCHIVE_SHA256 = "3e79c2ab392ddf12f83cc6ad5f30c4642085cea8d357962465c9e11f636a2fbf"
ARCHIVE_ROOT = f"Yacd-meta-{PAGES_COMMIT}"
NOTICE = "THIRD_PARTY_NOTICES.md"
NPM_NOTICES = Path(__file__).with_name("clash-ui-npm-notices.md")
UPSTREAM_COMMIT = "d37a1ffa992d45560fcdfb008a2a6a5b76062654"
LICENSES = (
    (
        "LICENSE",
        f"https://raw.githubusercontent.com/haishanh/yacd/{UPSTREAM_COMMIT}/LICENSE",
        "936739905651bad43f4d2e908accdd72596e6c5de0b287465e0db9ffab92cbfb",
    ),
    (
        "Twemoji-Mozilla-LICENSE.md",
        "https://raw.githubusercontent.com/mozilla/twemoji-colr/c0460fdb2654dee584e75c4913bfa9fd2f873338/LICENSE.md",
        "64419edc28e9163204c3be73f835a8dfc34cd6c9b8f7d067bb685f119f839a99",
    ),
)
NOTICE_TEXT = f"""# Third-party notices

This package bundles the unmodified prebuilt Yacd-meta dashboard, the default
UI that sing-box downloads for `experimental.clash_api` when `external_ui` is
empty: https://github.com/MetaCubeX/Yacd-meta

- gh-pages build commit: {PAGES_COMMIT}
- deployed from master commit: {SOURCE_COMMIT} (5 commits after v0.8.0)
- The MetaCubeX/Yacd-meta repository has no license file. Its package.json at
  the source commit declares "license": "MIT" (author MetaCubeX). It is a fork
  of haishanh/yacd, whose MIT license (LICENSE, pinned to haishanh/yacd commit
  {UPSTREAM_COMMIT}) is included here as the upstream license text.
- The minified bundle compiles in third-party npm packages (React, Chart.js and
  others); their notices are in clash-ui-npm-notices.md.
- The dashboard bundles color-emoji fonts (twemoji*.woff2); the Mozilla
  twemoji-colr license is included as Twemoji-Mozilla-LICENSE.md.
"""


def download(url, sha256, destination):
    subprocess.run(
        ["curl", "--fail", "--silent", "--show-error", "--location", "--retry", "3",
         "--proto", "=https", "--proto-redir", "=https", "--output", str(destination), url],
        check=True,
    )
    with destination.open("rb") as source:
        digest = hashlib.file_digest(source, "sha256").hexdigest()
    if digest != sha256:
        raise ValueError(f"SHA-256 mismatch for {url}")


def extract(archive, destination):
    with zipfile.ZipFile(archive) as distribution:
        paths = {}
        for member in distribution.infolist():
            path = member.filename.removesuffix("/").split("/")
            mode = stat.S_IFMT(member.external_attr >> 16)
            allowed = stat.S_IFDIR if member.is_dir() else stat.S_IFREG
            if (path[0] != ARCHIVE_ROOT or any(part in ("", ".", "..") or "\\" in part for part in path)
                    or mode not in (0, allowed) or (len(path) == 1 and not member.is_dir())):
                raise ValueError(f"unsafe dashboard archive entry {member.filename!r}")
            relative = Path(*path[1:])
            if relative in paths:
                raise ValueError(f"duplicate dashboard archive entry {member.filename!r}")
            paths[relative] = member

        entry = paths.get(Path("index.html"))
        if entry is None or entry.is_dir() or entry.file_size == 0:
            raise ValueError("missing dashboard file index.html")

        for path, entry in paths.items():
            target = destination / path
            if entry.is_dir():
                target.mkdir(parents=True, exist_ok=True)
            else:
                target.parent.mkdir(parents=True, exist_ok=True)
                with distribution.open(entry) as source, target.open("xb") as output:
                    shutil.copyfileobj(source, output)
                target.chmod(0o644)


def stage(destination):
    with tempfile.TemporaryDirectory() as temporary:
        temporary = Path(temporary)
        archive = temporary / "clash-ui.zip"
        download(ARCHIVE_URL, ARCHIVE_SHA256, archive)
        for name, url, sha256 in LICENSES:
            download(url, sha256, temporary / name)
        assets = destination / "clash-ui"
        licenses = destination / "clash-ui-licenses"
        assets.mkdir()
        licenses.mkdir()
        extract(archive, assets)
        for name, _, _ in LICENSES:
            shutil.copyfile(temporary / name, licenses / name)
        (licenses / NOTICE).write_text(NOTICE_TEXT)
        shutil.copyfile(NPM_NOTICES, licenses / NPM_NOTICES.name)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(f"usage: {sys.argv[0]} PACKAGE_SOURCE_DIR")
    try:
        stage(Path(sys.argv[1]))
    except (OSError, ValueError, zipfile.BadZipFile, subprocess.CalledProcessError) as error:
        sys.exit(f"cannot stage dashboard: {error}")
