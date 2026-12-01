#!/usr/bin/env python3
"""Manually restore the quiesced rasputin sing-tun backup."""

import fcntl
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

LIVE = Path("/root/spoofskipper")
PROJECT = "spoofskipper"
NETWORK = "spoofskipper_default"
SERVICE = "sing-tun"
FILES = (Path("config/sing"), Path("data"))
DIGEST = r"ghcr\.io/stek29/spoofskipper/sing-box@sha256:[0-9a-f]{64}"


class RollbackError(Exception):
    pass


def require(condition, message):
    if not condition:
        raise RollbackError(message)


def run(*args, overlay=None, timeout=30, log=None):
    try:
        return subprocess.run(args, input=overlay, text=True, capture_output=True,
                              check=True, timeout=timeout).stdout
    except (OSError, subprocess.SubprocessError) as error:
        if log is not None:
            with log.open("ab") as output:
                stderr = getattr(error, "stderr", None)
                if stderr:
                    output.write(stderr.encode() if isinstance(stderr, str) else stderr)
        raise RollbackError("local command failed: " + " ".join(args[:2])) from None


def inspect(*args):
    return json.loads(run("docker", *args))[0]


def validate_service(item, network_id=None):
    labels = item["Config"]["Labels"]
    require(labels.get("com.docker.compose.project") == PROJECT and
            labels.get("com.docker.compose.service") == SERVICE, "wrong Compose service")
    binds = {(m["Destination"], m["Source"], m["RW"]) for m in item["Mounts"] if m["Type"] == "bind"}
    require(binds == {("/config", str(LIVE / "config/sing"), False),
                      ("/data", str(LIVE / "data"), True)}, "unexpected service bind mounts")
    if network_id is not None:
        net = item["NetworkSettings"]["Networks"]
        require(set(net) == {NETWORK} and net[NETWORK]["NetworkID"] == network_id, "wrong service network")
        return net[NETWORK]


def rollback(backup):
    root_stat = backup.stat()
    require(root_stat.st_uid == 0 and not root_stat.st_mode & 0o077,
            "backup must be root-owned and private")
    reference = (backup / "image.txt").read_text().strip()
    require(re.fullmatch(DIGEST, reference), "invalid pinned legacy image")
    image = inspect("image", "inspect", reference)
    require(reference in image["RepoDigests"] and (image["Os"], image["Architecture"]) == ("linux", "arm64"),
            "pinned legacy ARM64 image unavailable")
    network = inspect("network", "inspect", NETWORK)
    require(network["Driver"] == "macvlan" and network["Options"].get("parent") == "eth0"
            and network["EnableIPv6"], "unexpected macvlan network")

    prefix = ("docker", "compose", "--project-name", PROJECT, "--project-directory", str(LIVE),
              "--env-file", str(backup / ".env"), "-f", str(backup / "docker-compose.yml"),
              "-f", str(backup / "docker-compose.macvlan.yml"), "-f", "-")
    overlay = json.dumps({"services": {SERVICE: {"image": reference}}})
    model = json.loads(run(*prefix, "config", "--format", "json", overlay=overlay))
    service = model["services"][SERVICE]
    require(service["image"] == reference and model["networks"]["default"]["name"] == NETWORK and
            set(service["networks"]) == {"default"}, "unexpected saved Compose service")
    def sibling_ids():
        return set(run("docker", "ps", "-aq", "--no-trunc", "--filter",
                       f"label=com.docker.compose.project={PROJECT}").split())

    mounts = {(mount["target"], mount["source"], mount.get("read_only", False))
              for mount in service["volumes"] if mount["type"] == "bind"}
    require(mounts == {("/config", str(LIVE / "config/sing"), True),
                       ("/data", str(LIVE / "data"), False)}, "unexpected saved Compose mounts")
    ids = run("docker", "ps", "-aq", "--no-trunc", "--filter", f"label=com.docker.compose.project={PROJECT}",
              "--filter", f"label=com.docker.compose.service={SERVICE}").split()
    require(len(ids) <= 1, "expected at most one existing sing-tun container")
    item = inspect("inspect", ids[0]) if ids else None
    siblings = sibling_ids() - set(ids)
    if item is not None:
        validate_service(item)
    saved = service["networks"]["default"]
    expected = (saved["ipv4_address"], saved["ipv6_address"],
                service.get("mac_address") or saved.get("mac_address"))
    require(all(expected), "saved Compose static endpoint is incomplete")
    require(not (backup / "data/activating").exists() and all((backup / p).is_dir() for p in FILES),
            "quiesced backup is incomplete")

    scratch = Path(tempfile.mkdtemp(prefix=".spoofskipper-rollback-", dir=LIVE.parent))
    print(f"Recovery files: {scratch}", flush=True)
    log = scratch / "operations.log"
    for offset, path in enumerate(FILES):
        require((LIVE / path).is_dir() and (LIVE / path).stat().st_dev == scratch.stat().st_dev,
                "live tree cannot be renamed on the project filesystem")
        run("cp", "-a", str(backup / path), str(scratch / f"saved-{offset}"), timeout=90, log=log)
    if item is not None:
        run("docker", "update", "--restart=no", item["Id"], log=log)
        if item["State"]["Running"]:
            run("docker", "stop", "--time", "15", item["Id"], log=log)
        require(not inspect("inspect", item["Id"])["State"]["Running"], "state writer did not stop")
        run("docker", "rm", item["Id"], log=log)
    for offset, path in enumerate(FILES):
        (LIVE / path).rename(scratch / f"failed-{offset}")
        (scratch / f"saved-{offset}").rename(LIVE / path)
    run(*prefix, "up", "-d", "--no-deps", "--no-build", "--pull", "never", SERVICE, overlay=overlay, timeout=60, log=log)
    ids = run(*prefix, "ps", "-q", SERVICE, overlay=overlay).split()
    require(len(ids) == 1, "expected one restored service container")
    restored = inspect("inspect", ids[0])
    result = validate_service(restored, network["Id"])
    require(restored["State"]["Running"] and restored["Image"] == image["Id"] and
            (result["IPAddress"], result["GlobalIPv6Address"], result["MacAddress"]) == expected,
            "restored service identity does not match backup")
    require(sibling_ids() - {restored["Id"]} == siblings, "sibling container identity changed")
    print("Legacy container started. Verify DNS and IPv4/IPv6 routing from the LAN.")


def main():
    if len(sys.argv) != 2 or os.geteuid() != 0:
        print("Usage: sudo rasputin-rollback.py /root/QUIESCED-BACKUP", file=sys.stderr)
        return 2
    os.umask(0o077)
    try:
        backup = Path(sys.argv[1]).resolve(strict=True)
        require(backup != LIVE and LIVE not in backup.parents, "backup must be outside the live checkout")
        with Path("/run/lock/spoofskipper-rollback.lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            rollback(backup)
    except RollbackError as error:
        print(error, file=sys.stderr)
        return 1
    except (OSError, ValueError, KeyError, TypeError, IndexError):
        print("Rollback stopped on a local state or input error. See the recovery guide.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
