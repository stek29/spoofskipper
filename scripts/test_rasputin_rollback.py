#!/usr/bin/env python3
"""Exercise the manual rollback with private temporary fixtures and mocked Docker."""

import importlib.util
import json
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("rollback", Path(__file__).with_name("rasputin-rollback.py"))
rollback = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rollback)


class RollbackTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        self.live, self.backup = root / "live", root / "backup"
        for project, value in ((self.live, "failed"), (self.backup, "saved")):
            for path in rollback.FILES:
                tree = project / path
                tree.mkdir(parents=True)
                (tree / "sentinel").write_text(value)
        self.backup.chmod(0o700)
        self.image = "ghcr.io/stek29/spoofskipper/sing-box@sha256:" + "a" * 64
        (self.backup / "image.txt").write_text(self.image)
        self.commands = []
        self.running = True
        self.available = True
        self.absent = False
        self.wrong_endpoint = False
        self.created = False
        for attribute, value in (("LIVE", self.live), ("run", self.run_command)):
            replacement = patch.object(rollback, attribute, value)
            replacement.start()
            self.addCleanup(replacement.stop)
        original_stat = Path.stat

        def root_stat(path, *args, **kwargs):
            st = original_stat(path, *args, **kwargs)
            if path == self.backup:
                return type("Metadata", (), {"st_uid": 0, "st_mode": st.st_mode})()
            return st

        replacement = patch.object(Path, "stat", root_stat)
        replacement.start()
        self.addCleanup(replacement.stop)

    def run_command(self, *args, **kwargs):
        self.commands.append(args)
        mounts = [("/config", self.live / "config/sing", False), ("/data", self.live / "data", True)]
        ipam = {"IPv4Address": "192.0.2.9", "IPv6Address": "2001:db8::9"}
        mac = "02:00:00:00:00:09"
        if args[:3] == ("docker", "image", "inspect"):
            if not self.available:
                raise rollback.RollbackError("missing image")
            return json.dumps([{"RepoDigests": [self.image], "Os": "linux", "Architecture": "arm64", "Id": "legacy"}])
        if args[:3] == ("docker", "network", "inspect"):
            return json.dumps([{"Driver": "macvlan", "Options": {"parent": "eth0"}, "EnableIPv6": True, "Id": "net"}])
        if args[:2] == ("docker", "ps"):
            if any("compose.service" in word for word in args):
                return "" if self.absent else "old\n"
            return "sibling\n" + ("legacy-container\n" if self.created else ("" if self.absent else "old\n"))
        if args[:2] == ("docker", "inspect"):
            return json.dumps([{"Id": args[-1], "Image": "legacy",
                                "State": {"Running": args[-1] == "legacy-container" or self.running},
                                "Config": {"Labels": {"com.docker.compose.project": rollback.PROJECT,
                                                      "com.docker.compose.service": rollback.SERVICE}},
                                "NetworkSettings": {"Networks": {} if self.wrong_endpoint and args[-1] == "old" else {rollback.NETWORK: {
                                    "NetworkID": "net", "IPAMConfig": ipam, "MacAddress": mac,
                                    "IPAddress": ipam["IPv4Address"], "GlobalIPv6Address": ipam["IPv6Address"]}}},
                                "Mounts": [{"Type": "bind", "Destination": target, "Source": str(source), "RW": rw}
                                           for target, source, rw in mounts]}])
        if args[0] == "cp":
            shutil.copytree(args[-2], args[-1])
        if args[:2] == ("docker", "stop"):
            self.running = False
        if args[-3:] == ("config", "--format", "json"):
            return json.dumps({"networks": {"default": {"name": rollback.NETWORK}},
                               "services": {rollback.SERVICE: {"image": self.image, "mac_address": mac,
                                   "networks": {"default": {"ipv4_address": ipam["IPv4Address"], "ipv6_address": ipam["IPv6Address"]}},
                                   "volumes": [{"type": "bind", "target": target, "source": str(source), "read_only": not rw}
                                               for target, source, rw in mounts]}}})
        if "up" in args:
            self.created = True
        if args[-3:] == ("ps", "-q", rollback.SERVICE):
            return "legacy-container\n"
        return ""

    def test_restore_pair_and_preserve_failed(self):
        rollback.rollback(self.backup)
        scratch, = self.live.parent.glob(".spoofskipper-rollback-*")
        for index, path in enumerate(rollback.FILES):
            self.assertEqual((self.live / path / "sentinel").read_text(), "saved")
            self.assertEqual((scratch / f"failed-{index}" / "sentinel").read_text(), "failed")
        up, = (cmd for cmd in self.commands if "up" in cmd)
        self.assertEqual(up[-7:], ("up", "-d", "--no-deps", "--no-build", "--pull", "never", "sing-tun"))
        self.assertIn(("docker", "rm", "old"), self.commands)

    def test_restore_when_service_is_absent(self):
        self.absent = True
        rollback.rollback(self.backup)
        self.assertNotIn(("docker", "rm", "old"), self.commands)

    def test_restore_replaces_stopped_misnetworked_service(self):
        self.wrong_endpoint = True
        self.running = False
        rollback.rollback(self.backup)
        self.assertIn(("docker", "rm", "old"), self.commands)

    def test_missing_local_image_leaves_current_service(self):
        self.available = False
        with self.assertRaises(rollback.RollbackError):
            rollback.rollback(self.backup)
        self.assertTrue(self.running)
        self.assertFalse(any("stop" in cmd or "rm" in cmd for cmd in self.commands))


if __name__ == "__main__":
    unittest.main()
