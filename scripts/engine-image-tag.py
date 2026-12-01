#!/usr/bin/env python3
"""Check or refresh the engine image tag in the repository's .env."""

import argparse
from pathlib import Path
import re


def derive_tag(env, go_mod):
    releases = re.findall(r"^VERSION_ENGINE=(.*)$", env, re.MULTILINE)
    if len(releases) != 1 or not re.fullmatch(r"[1-9][0-9]*", releases[0]):
        raise ValueError("VERSION_ENGINE must be a single positive integer")

    replacements = []
    in_replacements = False
    for line in go_mod.splitlines():
        fields = line.partition("//")[0].split()
        if fields == ["replace", "("]:
            in_replacements = True
            continue
        if fields == [")"]:
            in_replacements = False
        if fields[:1] == ["replace"]:
            fields = fields[1:]
        elif not in_replacements:
            continue
        if fields[:1] == ["github.com/sagernet/sing-box"]:
            replacements.append(fields[1:])

    if len(replacements) != 1 or len(replacements[0]) != 3:
        raise ValueError("engine/go.mod must replace sing-box with a single tagged fork")
    arrow, module, version = replacements[0]
    if (
        arrow != "=>"
        or module != "github.com/stek29/spoofskipper-sing-box"
        or not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+-ss\.[0-9]+", version)
    ):
        raise ValueError("engine/go.mod must pin a tagged spoofskipper-sing-box release")
    return f"v{releases[0]}-sb{version[1:]}"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="refresh ENGINE_IMAGE_TAG")
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    env_path = root / ".env"
    env = env_path.read_text(encoding="utf-8")
    try:
        tag = derive_tag(env, (root / "engine/go.mod").read_text(encoding="utf-8"))
        updated, count = re.subn(
            r"^ENGINE_IMAGE_TAG=.*$", f"ENGINE_IMAGE_TAG={tag}", env, flags=re.MULTILINE
        )
        if count != 1:
            raise ValueError(".env must contain exactly one ENGINE_IMAGE_TAG")
        if updated != env:
            if not args.write:
                raise ValueError("ENGINE_IMAGE_TAG is stale. Run scripts/engine-image-tag.py --write with Python 3.")
            env_path.write_text(updated, encoding="utf-8")
    except ValueError as error:
        parser.exit(1, f"{error}\n")
    print(tag)


if __name__ == "__main__":
    main()
