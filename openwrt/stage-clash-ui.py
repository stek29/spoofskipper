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


VERSION = "v3.22.0"
SOURCE_COMMIT = "07e5e5ab2e0cd8966f2670c35a5a0f960511ba95"
ARCHIVE_URL = f"https://github.com/Zephyruso/zashboard/releases/download/{VERSION}/dist-no-fonts.zip"
ARCHIVE_SHA256 = "568085968af1d7266311effce22e9dbe4874da7e7b8b3dd609aac848d7d87b0b"
NOTICE = "THIRD_PARTY_NOTICES.md"
LICENSES = (
    (
        "LICENSE",
        f"https://raw.githubusercontent.com/Zephyruso/zashboard/{SOURCE_COMMIT}/LICENSE",
        "ffc390eec51f16b58506b1a42c99fe0cd9ffea1e3081aab443100fd8c20182d9",
    ),
    (
        "Noto-Emoji-OFL.txt",
        "https://raw.githubusercontent.com/googlefonts/noto-emoji/99701e07d3d1fe1bdbcdb14964547f0fd592966f/2D/fonts/LICENSE",
        "6a73f9541c2de74158c0e7cf6b0a58ef774f5a780bf191f2d7ec9cc53efe2bf2",
    ),
    (
        "Twemoji-Mozilla-LICENSE.md",
        "https://raw.githubusercontent.com/mozilla/twemoji-colr/c0460fdb2654dee584e75c4913bfa9fd2f873338/LICENSE.md",
        "64419edc28e9163204c3be73f835a8dfc34cd6c9b8f7d067bb685f119f839a99",
    ),
)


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
            if (path[0] != "dist" or any(part in ("", ".", "..") or "\\" in part for part in path)
                    or mode not in (0, allowed) or (len(path) == 1 and not member.is_dir())):
                raise ValueError(f"unsafe dashboard archive entry {member.filename!r}")
            relative = Path(*path[1:])
            if relative in paths:
                raise ValueError(f"duplicate dashboard archive entry {member.filename!r}")
            paths[relative] = member

        for name in ("index.html", NOTICE):
            entry = paths.get(Path(name))
            if entry is None or entry.is_dir() or entry.file_size == 0:
                raise ValueError(f"missing dashboard file {name}")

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
        archive = temporary / "dist.zip"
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
        shutil.copyfile(assets / NOTICE, licenses / NOTICE)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(f"usage: {sys.argv[0]} PACKAGE_SOURCE_DIR")
    try:
        stage(Path(sys.argv[1]))
    except (OSError, ValueError, zipfile.BadZipFile, subprocess.CalledProcessError) as error:
        sys.exit(f"cannot stage Clash UI: {error}")
