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


PAGES_COMMIT = "d77c2f016a7681aa1704e9f83c69139edb230c97"
SOURCE_COMMIT = "3e4bf08e5bf5b9417cf9c36e5a2d5abcb21bdd34"
ARCHIVE_URL = f"https://github.com/SagerNet/sing-box-dashboard/archive/{PAGES_COMMIT}.zip"
ARCHIVE_SHA256 = "fa3afee26f13fb5a980a8df7598d996c2dba2d5bf9aa4e1ce0b63c46c757511f"
ARCHIVE_ROOT = f"sing-box-dashboard-{PAGES_COMMIT}"
NOTICE = "THIRD_PARTY_NOTICES.md"
# sing-box treats a dashboard directory without this file as user-provided and
# never downloads or replaces it.
FORBIDDEN = ".etag"
LICENSES = (
    (
        "LICENSE",
        f"https://raw.githubusercontent.com/SagerNet/sing-box-dashboard/{SOURCE_COMMIT}/LICENSE",
        "650d5e3b99a446fb38e820fa87a49562e0c79eab868fff58618ac487a58e554c",
    ),
)
NOTICE_TEXT = f"""# Third-party notices

This package bundles the unmodified prebuilt sing-box dashboard from
https://github.com/SagerNet/sing-box-dashboard

- gh-pages build commit: {PAGES_COMMIT}
- built from source commit: {SOURCE_COMMIT}
- license: GPL-3.0-or-later with the upstream name-use clause for derivative
  works (see LICENSE); the files are not renamed or patched.
- bundled font license: licenses/NotoColorEmoji-OFL.txt inside the dashboard.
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
        if any(FORBIDDEN in path.parts for path in paths):
            raise ValueError(f"dashboard archive must not contain {FORBIDDEN}")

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
        archive = temporary / "dashboard.zip"
        download(ARCHIVE_URL, ARCHIVE_SHA256, archive)
        for name, url, sha256 in LICENSES:
            download(url, sha256, temporary / name)
        assets = destination / "dashboard"
        licenses = destination / "dashboard-licenses"
        assets.mkdir()
        licenses.mkdir()
        extract(archive, assets)
        for name, _, _ in LICENSES:
            shutil.copyfile(temporary / name, licenses / name)
        (licenses / NOTICE).write_text(NOTICE_TEXT)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(f"usage: {sys.argv[0]} PACKAGE_SOURCE_DIR")
    try:
        stage(Path(sys.argv[1]))
    except (OSError, ValueError, zipfile.BadZipFile, subprocess.CalledProcessError) as error:
        sys.exit(f"cannot stage dashboard: {error}")
