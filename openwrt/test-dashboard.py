#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later

import hashlib
import runpy
import stat
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch


script = runpy.run_path(str(Path(__file__).with_name("stage-dashboard.py")))


class StageDashboard(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def archive(self, extra=None, index=True):
        path = self.root / "fixture.zip"
        with zipfile.ZipFile(path, "w") as archive:
            root = script["ARCHIVE_ROOT"]
            if index:
                archive.writestr(f"{root}/index.html", '<script src="./assets/main.js"></script>')
            archive.writestr(f"{root}/assets/main.js", "void 0;")
            archive.writestr(f"{root}/licenses/NotoColorEmoji-OFL.txt", "font license\n")
            if extra is not None:
                archive.writestr(extra, "test")
        return path

    def test_stage_assets_and_licenses(self):
        archive = self.archive()

        def copy_fixture(url, sha256, destination):
            if url == script["ARCHIVE_URL"]:
                self.assertEqual(sha256, script["ARCHIVE_SHA256"])
                destination.write_bytes(archive.read_bytes())
            else:
                destination.write_text("license fixture\n")

        destination = self.root / "source"
        destination.mkdir()
        stage = script["stage"]
        with patch.dict(stage.__globals__, download=copy_fixture):
            stage(destination)
        assets = destination / "dashboard"
        licenses = destination / "dashboard-licenses"
        self.assertIn("./assets/main.js", (assets / "index.html").read_text())
        self.assertEqual((assets / "assets/main.js").read_text(), "void 0;")
        self.assertEqual((assets / "assets/main.js").stat().st_mode & 0o777, 0o644)
        notice = (licenses / script["NOTICE"]).read_text()
        self.assertIn(script["PAGES_COMMIT"], notice)
        self.assertIn(script["SOURCE_COMMIT"], notice)
        self.assertFalse((assets / ".etag").exists())
        self.assertEqual((licenses / "LICENSE").read_text(), "license fixture\n")

    def test_verified_download(self):
        destination = self.root / "archive"
        digest = hashlib.sha256(b"pinned content").hexdigest()

        def curl(*args, **kwargs):
            destination.write_bytes(b"pinned content")

        with patch("subprocess.run", side_effect=curl):
            script["download"](script["ARCHIVE_URL"], digest, destination)
            with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
                script["download"](script["ARCHIVE_URL"], "0" * 64, destination)

    def test_rejects_traversal_and_symlinks(self):
        root = script["ARCHIVE_ROOT"]
        symlink = zipfile.ZipInfo(f"{root}/link")
        symlink.create_system = 3
        symlink.external_attr = (stat.S_IFLNK | 0o777) << 16
        for entry in (f"{root}/../escape", f"/{root}/escape", symlink):
            with self.subTest(entry=entry):
                with self.assertRaisesRegex(ValueError, "unsafe dashboard archive entry"):
                    script["extract"](self.archive(extra=entry), self.root / "assets")
                self.assertFalse((self.root / "assets").exists())

    def test_requires_index(self):
        with self.assertRaisesRegex(ValueError, "missing dashboard file"):
            script["extract"](self.archive(index=False), self.root / "assets")

    def test_rejects_etag(self):
        root = script["ARCHIVE_ROOT"]
        with self.assertRaisesRegex(ValueError, "must not contain"):
            script["extract"](self.archive(extra=f"{root}/.etag"), self.root / "assets")

    def test_rejects_other_root(self):
        with self.assertRaisesRegex(ValueError, "unsafe dashboard archive entry"):
            script["extract"](self.archive(extra="dist/index.html"), self.root / "assets")


if __name__ == "__main__":
    unittest.main()
