#!/usr/bin/env python3
"""Publish a complete versioned release before switching the Pages index."""
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

# Every release carries all packages; the stable index lists them together.
PACKAGES = ("spoofskipper", "spoofskipper-nowarp", "spoofskipper-ui", "zapret2")
UPSTREAM = Path(__file__).resolve().parents[1] / "zapret2" / "upstream.env"
TAG = re.compile(r"openwrt-v((?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*))-r1")


def package_file(name, version):
    """APK file name. zapret2 carries its upstream version and the feed's major as revision."""
    if name != "zapret2":
        return f"{name}-{version}-r1.apk"
    tag = re.search(r"^ZAPRET2_TAG=v([0-9]+(?:\.[0-9]+)+)$", UPSTREAM.read_text(), re.M)
    if not tag:
        raise ValueError("Invalid ZAPRET2_TAG")
    return f"zapret2-{tag[1]}-r{version.split('.')[0]}.apk"


def gh(*args):
    return subprocess.check_output(["gh", *map(str, args)], text=True)


def version_tuple(version):
    return tuple(map(int, version.split(".")))


def needs_release(releases, version):
    if not TAG.fullmatch(f"openwrt-v{version}-r1"):
        raise ValueError("Invalid version")
    wanted = version_tuple(version)
    return not any(
        not release["draft"] and (match := TAG.fullmatch(release["tag_name"]))
        and version_tuple(match[1]) >= wanted
        for release in releases
    )


def list_releases(repo):
    batches = json.loads(gh("api", "--paginate", "--slurp", f"repos/{repo}/releases?per_page=100"))
    return [release for batch in batches for release in batch]


def check_releases(releases, tag, revision):
    wanted = version_tuple(TAG.fullmatch(tag)[1])
    existing = None
    for release in releases:
        match = TAG.fullmatch(release["tag_name"])
        if not match:
            continue
        if not release["draft"] and version_tuple(match[1]) > wanted:
            raise ValueError(f"Refusing to move the feed behind {release['tag_name']}")
        if release["tag_name"] == tag:
            if release["target_commitish"] != revision:
                raise ValueError(f"{tag} belongs to another revision. Use a new package version.")
            existing = release
    return existing


def publish(version, signed, pages):
    revision = os.environ["GITHUB_SHA"]
    repo = os.environ["GITHUB_REPOSITORY"]
    tag = f"openwrt-v{version}-r1"
    if not TAG.fullmatch(tag):
        raise ValueError("Invalid version")
    assets = [package_file(name, version) for name in PACKAGES]
    assets += ["packages.adb", "spoofskipper.pem", "build-info.txt", "SHA256SUMS"]
    existing = check_releases(list_releases(repo), tag, revision)
    # GitHub ignores --target if a tag already exists. Resolve annotated tags
    # to their commit as well as handling lightweight tags.
    refs = subprocess.check_output(
        ["git", "ls-remote", "--tags", "origin", f"refs/tags/{tag}", f"refs/tags/{tag}^{{}}"],
        text=True,
    ).splitlines()
    if refs and refs[-1].split()[0] != revision:
        raise ValueError(f"{tag} already points to a different commit")
    if existing is None:
        gh("release", "create", tag, "--draft", "--target", revision, "--title", tag,
           "--notes", f"OpenWrt 25.12 aarch64_cortex-a53 packages from {revision}.")
    if existing is None or existing["draft"]:
        # Published assets are write-once. A failed/interrupted upload can only
        # be resumed in its unpublished draft, bound to this exact revision.
        gh("release", "upload", tag, "--clobber", *(signed / name for name in assets))
        gh("release", "edit", tag, "--draft=false", "--latest=false")
    # Recover a Pages deployment failure by reusing the original release,
    # including its original signatures and checksums.
    with tempfile.TemporaryDirectory() as tmp:
        download = Path(tmp)
        for name in assets:
            gh("release", "download", tag, "--pattern", name, "--dir", download)
        subprocess.run(["sha256sum", "--check", "--strict", "SHA256SUMS"], cwd=download, check=True)
        if (download / "spoofskipper.pem").read_bytes() != (signed / "spoofskipper.pem").read_bytes():
            raise ValueError("Released key does not match the repository trust anchor")
        if f"revision={revision}" not in (download / "build-info.txt").read_text().splitlines():
            raise ValueError("Released build provenance has unexpected revision")
        keys = download / "keys"
        keys.mkdir()
        shutil.copy(download / "spoofskipper.pem", keys)
        apk = Path(os.environ["OPENWRT_SDK_DIR"]) / "staging_dir/host/bin/apk"
        subprocess.run([apk, "verify", "--keys-dir", keys, download / "packages.adb"], check=True)
        for name in assets[:len(PACKAGES)]:
            subprocess.run([apk, "verify", "--keys-dir", keys, download / name], check=True)
        dest = pages / "openwrt/25.12/aarch64_cortex-a53"
        dest.mkdir(parents=True)
        shutil.copyfile(download / "packages.adb", dest / "packages.adb")
        shutil.copyfile(download / "spoofskipper.pem", pages / "openwrt/spoofskipper.pem")


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--needed":
        print(str(needs_release(list_releases(os.environ["GITHUB_REPOSITORY"]), sys.argv[2])).lower())
    else:
        publish(sys.argv[1], Path(sys.argv[2]), Path(sys.argv[3]))
