#!/usr/bin/env python3
"""Stage and compare a v1 config using saved state and trusted engine builds."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys


ENTRYPOINT = "spoofskipper.jsonnet"
PRIVATE = "local-spoofskipper.jsonnet"
LEGACY_FILES = {"sing.jsonnet", "config.jsonnet", "local-manager.json", "local-subs-config.json"}
LEGACY_SNAPSHOT = "local-subs.json"
LEGACY_TEMPLATE_SHA256 = "c6172cb6636c4dbd6f6d6b9cf11588390eac5b51cbdfe7f69585207cdbd45962"
TEMPLATE = Path(__file__).resolve().parents[1] / "config" / "sing" / ENTRYPOINT

MANAGER_FIELDS = {
    "selection": (
        "managed_selectors provider_weights outbound_providers selector_provider_weights "
        "selector_priorities shortlist_size provider_shortlist_sizes throughput_rotation_seconds "
        "provider_rotation_seconds"
    ).split(),
    "probes": (
        "probes_enabled gate_active_seconds gate_standby_seconds throttle_seconds "
        "throughput_active_seconds throughput_shortlist_seconds probe_timeout probe_stall_timeout "
        "throughput_seconds rate_cap_mbps throughput_skip_mib throughput_evidence_mib "
        "throughput_max_mib probe_workers probe_urls uplink_urls probe_ca_bundle"
    ).split(),
    "runtime": (
        "revision_timeout shutdown_timeout bootstrap_backoff_seconds bootstrap_backoff_max_seconds "
        "dashboard_listen"
    ).split(),
}
OBSOLETE_MANAGER_FIELDS = {"probe_port", "clash_api_port"}
MANAGER_KEYS = {"refresh_seconds"} | OBSOLETE_MANAGER_FIELDS | {
    name for fields in MANAGER_FIELDS.values() for name in fields
}
PROVIDER_FIELDS = (
    "url prefix refresh_seconds headers exclude_transport_types name_regex ignore_regex "
    "group_exclude_regex tag_template group_template group_fallback"
).split()
NULL_DEFAULTS = set(PROVIDER_FIELDS) - {"url", "prefix", "refresh_seconds"}
TOKENS = re.compile(
    r"""(?P<space>\s+|//[^\n]*|\#[^\n]*|/\*[\s\S]*?\*/)"""
    r"""|(?P<block>\|\|\|[^\n]*\n[\s\S]*?^[ \t]*\|\|\|)"""
    r"""|(?P<string>@'(?:[^']|'')*'|@"(?:[^"]|"")*"|'(?:\\[\s\S]|[^'\\])*'|"(?:\\[\s\S]|[^"\\])*")"""
    r"""|(?P<ident>[A-Za-z_][A-Za-z0-9_]*)|(?P<symbol>.)""",
    re.MULTILINE,
)
IMPORTS = {"import", "importstr", "importbin"}


class MigrationError(Exception):
    """Only raise with fixed messages that are safe to print."""


class Parser(argparse.ArgumentParser):
    def error(self, _message):
        self.exit(2, "Invalid migration arguments. See --help.\n")


def write_private(path, data):
    with path.open("xb") as output:
        output.write(data)


def copy_tree(source, destination):
    destination.mkdir(mode=0o700)
    for entry in source.iterdir():
        mode = entry.lstat().st_mode
        target = destination / entry.name
        if stat.S_ISDIR(mode):
            copy_tree(entry, target)
        elif stat.S_ISREG(mode):
            with entry.open("rb") as input_file, target.open("xb") as output_file:
                shutil.copyfileobj(input_file, output_file)
        else:
            raise MigrationError("The source trees must contain only regular files and directories.")


def read_object(path, *, optional=False):
    if optional and not path.exists():
        return {}
    data = json.loads(path.read_bytes(), parse_constant=reject_constant, object_pairs_hook=unique_object)
    if not isinstance(data, dict):
        raise MigrationError("A legacy metadata file must contain an object.")
    return data


def reject_constant(_value):
    raise MigrationError("A legacy metadata file contains an invalid number.")


def unique_object(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise MigrationError("A legacy metadata file contains duplicate fields.")
    return result


def require_fields(value, allowed):
    if not isinstance(value, dict):
        raise MigrationError("A legacy metadata section must contain an object.")
    if value.keys() - set(allowed):
        raise MigrationError("A legacy metadata section contains unsupported fields.")


def read_legacy_metadata(config):
    manager = read_object(config / "local-manager.json", optional=True)
    require_fields(manager, MANAGER_KEYS)
    manager = {name: value for name, value in manager.items() if name not in OBSOLETE_MANAGER_FIELDS}

    specs_path = config / "local-subs-config.json"
    specs = read_object(specs_path, optional=True)
    require_fields(specs, {"subscriptions", "outbound_settings"})
    subscriptions = specs.get("subscriptions", [] if not specs_path.exists() else None)
    if not isinstance(subscriptions, list):
        raise MigrationError("The legacy subscriptions field must contain a list.")

    normalized = []
    for entry in subscriptions:
        require_fields(entry, PROVIDER_FIELDS)
        normalized.append({
            name: value for name, value in entry.items()
            if value is not None or name not in NULL_DEFAULTS
        })
    providers = {}
    if normalized:
        providers["subscriptions"] = normalized

    if specs.get("outbound_settings") is not None:
        settings = specs["outbound_settings"]
        require_fields(settings, {"global", "types", "fingerprints"})
        settings = {
            name: value for name, value in settings.items()
            if value is not None or name == "fingerprints"
        }
        if isinstance(settings.get("types"), dict):
            settings["types"] = {name: value for name, value in settings["types"].items() if value is not None}
        if settings:
            providers["outbound_settings"] = settings

    return manager, providers


def migrate_metadata(manager, providers):
    metadata = {}
    for section, fields in MANAGER_FIELDS.items():
        values = {name: manager[name] for name in fields if name in manager}
        if "probes_enabled" in values:
            values["enabled"] = values.pop("probes_enabled")
        if values:
            metadata[section] = values
    providers = dict(providers)
    if "refresh_seconds" in manager:
        providers["refresh_seconds"] = manager["refresh_seconds"]
    if providers:
        metadata["providers"] = providers
    return metadata


def verify_metadata(private, old_manager, old_providers):
    metadata, _ = json.JSONDecoder().raw_decode(private)
    expected_sections = {"selection", "probes", "runtime", "providers"}
    manager = {**metadata.get("selection", {}), **metadata.get("runtime", {})}
    manager.update({
        "probes_enabled" if name == "enabled" else name: value
        for name, value in metadata.get("probes", {}).items()
    })
    providers = metadata.get("providers", {})
    if "refresh_seconds" in providers:
        manager["refresh_seconds"] = providers.pop("refresh_seconds")
    if metadata.keys() - expected_sections or manager != old_manager or providers != old_providers:
        raise MigrationError("Legacy and candidate metadata differ.")


def literal(token):
    source = token.group()
    if token.lastgroup != "string":
        raise MigrationError("A legacy Jsonnet import uses an unsupported path expression.")
    if source.startswith("@"):
        quote = source[1]
        return source[2:-1].replace(quote * 2, quote)
    if source.startswith("'"):
        inner = re.sub(r'\\.|"', lambda found: {
            r"\'": "'", '"': r'\"',
        }.get(found.group(), found.group()), source[1:-1], flags=re.DOTALL)
        source = '"' + inner + '"'
    return json.loads(source)


def tokenize(source):
    tokens = [token for token in TOKENS.finditer(source) if token.lastgroup != "space"]
    if any(token.group() in {"'", '"', "@"} for token in tokens):
        raise MigrationError("A legacy Jsonnet string could not be migrated.")
    return tokens


def migrate_overrides(config, use_overlay, *, container):
    entry = config / "config.jsonnet"
    visited = set()

    def rewrite(path):
        visited.add(path)
        source = path.read_text(encoding="utf-8")
        tokens = tokenize(source)
        spelling = [token.group() for token in tokens]
        argument = "_spoofskipper_subscriptions"
        while argument in spelling:
            argument += "_"

        def resolved(token):
            target = Path(literal(token))
            if target.is_absolute() and container and target.is_relative_to("/config"):
                target = config / target.relative_to("/config")
            return (path.parent / target).resolve()

        replacements = []
        index = 0
        while index < len(tokens):
            count = 0
            if (spelling[index:index + 4] == ["std", ".", "extVar", "("]
                    and index + 5 < len(tokens) and spelling[index + 5] == ")"
                    and tokens[index + 4].lastgroup == "string"):
                name = literal(tokens[index + 4])
                if name == "subscription_outbounds":
                    count = 6
                elif name == "config_dir":
                    index += 6
                    continue
                else:
                    raise MigrationError("A legacy Jsonnet external variable could not be migrated.")
            elif (use_overlay and spelling[index:index + 5] == ["std", ".", "parseJson", "(", "importstr"]
                    and index + 6 < len(tokens) and spelling[index + 6] == ")"
                    and resolved(tokens[index + 5]) == config / LEGACY_SNAPSHOT):
                count = 7
            elif spelling[index] in IMPORTS:
                if index + 1 == len(tokens):
                    raise MigrationError("A legacy Jsonnet import could not be migrated.")
                target = resolved(tokens[index + 1])
                if target == config / LEGACY_SNAPSHOT:
                    if use_overlay:
                        if spelling[index] != "import":
                            raise MigrationError("A legacy snapshot import needs explicit builder input.")
                        count = 2
                elif target in {config / name for name in LEGACY_FILES | {PRIVATE, ENTRYPOINT}}:
                    raise MigrationError("A legacy Jsonnet import points to a file replaced by migration.")
                elif not target.is_relative_to(config):
                    raise MigrationError("A legacy Jsonnet import points outside the staged config tree.")
                elif spelling[index] == "import" and target.is_file() and target not in visited:
                    rewrite(target)
            elif (spelling[index] == "extVar" or
                  (spelling[index - 1:index] == ["["] and tokens[index].lastgroup == "string"
                   and literal(tokens[index]) == "extVar")):
                raise MigrationError("A legacy Jsonnet external variable could not be migrated.")

            if count:
                if path != entry:
                    raise MigrationError("A legacy Jsonnet helper needs explicit builder input.")
                replacements.append((tokens[index].start(), tokens[index + count - 1].end(), argument))
                index += count
            else:
                index += 2 if spelling[index] in IMPORTS else 1

        for start, end, value in reversed(replacements):
            source = source[:start] + value + source[end:]
        return argument, source

    return rewrite(entry)


def migrate_config(config, *, container):
    if (config / ENTRYPOINT).exists() or (config / PRIVATE).exists():
        raise MigrationError("The source config already contains v1 files.")
    if hashlib.sha256((config / "sing.jsonnet").read_bytes()).hexdigest() != LEGACY_TEMPLATE_SHA256:
        raise MigrationError("The legacy entrypoint differs from the shipped template.")
    manager, providers = read_legacy_metadata(config)
    metadata = migrate_metadata(manager, providers)
    argument, source = migrate_overrides(config, bool(providers.get("subscriptions")), container=container)
    envelope = json.dumps(metadata, ensure_ascii=True, indent=2, allow_nan=False)
    # Keep the original object's lexical root outside the new envelope object.
    builder = ("(\nlocal build(" + argument + ") = (\n" + source +
               "\n);\n{ overrides(subscriptions):: build(subscriptions) }\n)\n")
    private = envelope + " + " + builder
    verify_metadata(private, manager, providers)
    write_private(config / PRIVATE, private.encode())
    write_private(config / ENTRYPOINT, TEMPLATE.read_bytes())
    for name in LEGACY_FILES:
        (config / name).unlink(missing_ok=True)


def invoke(engine, command, config, state, *, container):
    if container:
        if "," in str(config) or "," in str(state):
            raise MigrationError("The staging path is incompatible with container mounts.")
        argv = [
            "docker", "run", "--rm", "--pull=never", "--network=none",
            "--mount", f"type=bind,source={config},target=/config,readonly",
            "--mount", f"type=bind,source={state},target=/data,readonly",
            "--", engine, command, "-config-dir", "/config", "-state-dir", "/data",
        ]
    else:
        argv = [engine, command, "-config-dir", str(config), "-state-dir", str(state)]
    result = subprocess.run(
        argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE if command == "render" else subprocess.DEVNULL,
        stderr=subprocess.PIPE, timeout=180, check=False,
    )
    if result.returncode or b'"event":"settings_invalid"' in result.stderr:
        raise MigrationError("An engine validation command failed.")
    return result.stdout


def stage(args):
    legacy_image, candidate_image = args.legacy_image, args.candidate_image
    container = legacy_image is not None
    if container != (candidate_image is not None):
        raise MigrationError("Select one complete pair of image or binary arguments.")
    if container:
        legacy, candidate = legacy_image, candidate_image
    else:
        if not (args.legacy_binary and args.candidate_binary):
            raise MigrationError("Select one complete pair of image or binary arguments.")
        legacy = str(args.legacy_binary.resolve(strict=True))
        candidate = str(args.candidate_binary.resolve(strict=True))

    config, state = (path.resolve(strict=True) for path in (args.config_dir, args.state_dir))
    output = args.output_dir.resolve()
    if any(output.is_relative_to(source) for source in (config, state)):
        raise MigrationError("Use a new output directory outside the source trees.")
    if any((parent / ".git").exists() for parent in output.parents):
        raise MigrationError("Use a new output directory outside Git worktrees.")

    output.mkdir(mode=0o700)
    pending_backup = output / ".backup"
    pending_backup.mkdir(mode=0o700)
    backup = output / "backup"
    try:
        copy_tree(config, pending_backup / "config")
        copy_tree(state, pending_backup / "state")
        pending_backup.rename(backup)
    finally:
        if pending_backup.exists():
            shutil.rmtree(pending_backup)
    print("Private backup created.", flush=True)

    pending = output / ".candidate"
    pending.mkdir(mode=0o700)
    staged_config, staged_state = pending / "config", pending / "state"
    try:
        copy_tree(backup / "config", staged_config)
        copy_tree(backup / "state", staged_state)
        try:
            old = invoke(legacy, "render", staged_config, staged_state, container=container)
        except MigrationError:
            raise MigrationError("Legacy offline render failed.") from None
        migrate_config(staged_config, container=container)
        try:
            new = invoke(candidate, "render", staged_config, staged_state, container=container)
        except MigrationError:
            raise MigrationError("Candidate offline render failed.") from None
        if old != new or not isinstance(json.loads(new), dict):
            raise MigrationError("Legacy and candidate native renders differ.")
        try:
            invoke(candidate, "check", staged_config, staged_state, container=container)
        except MigrationError:
            raise MigrationError("Candidate managed check failed.") from None
        pending.rename(output / "candidate")
    finally:
        if pending.exists():
            shutil.rmtree(pending)
    print("Metadata and native renders matched. The staged candidate passed the managed check.")


def main():
    parser = Parser(description=__doc__)
    parser.add_argument("--config-dir", required=True, type=Path)
    parser.add_argument("--state-dir", required=True, type=Path)
    parser.add_argument("--output-dir", required=True, type=Path)
    legacy = parser.add_mutually_exclusive_group(required=True)
    legacy.add_argument("--legacy-binary", type=Path)
    legacy.add_argument("--legacy-image")
    candidate = parser.add_mutually_exclusive_group(required=True)
    candidate.add_argument("--candidate-binary", type=Path)
    candidate.add_argument("--candidate-image")
    args = parser.parse_args()
    os.umask(0o077)
    try:
        stage(args)
    except MigrationError as error:
        print(str(error), file=sys.stderr)
        return 1
    except (Exception, KeyboardInterrupt):
        # OS and subprocess failures can contain private paths or command output.
        print("Migration failed while reading, staging, or validating private inputs.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
