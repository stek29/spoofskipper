#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Compare the Go render with the Python manager's render of the same inputs.

The Python side runs sing-box/manager's compiler.render with probes disabled
(Go has no loopback probe inbound), then drops what only served the
out-of-process core: the revision outbound and an injected loopback Clash API.

Only JSON paths are printed on mismatch, never values: real configs contain
credentials.

  render-parity.py --go-binary engine/bin/spoofskipper \
      --config-dir config/sing --state-dir data
  render-parity.py --go-binary ... --fixture engine/testdata/parity
"""
import argparse
import copy
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / 'sing-box' / 'manager'))

from spoofskipper_manager import compiler  # noqa: E402
from spoofskipper_manager.settings import Settings, load_settings  # noqa: E402
from spoofskipper_manager.subscriptions import Providers  # noqa: E402

SENTINEL = 'render-parity-sentinel'
MISSING = object()


def python_render(config_dir, state_dir):
    try:
        settings = load_settings(config_dir)
    except (ValueError, OSError):
        settings = Settings()  # the manager's settings_invalid fallback
    providers = Providers(config_dir, state_dir, settings, lambda *a, **k: None)
    snapshots = dict(providers.snapshots)
    # Record the template's own experimental section and whether it had
    # outbounds before ensure_clash_api injects the loopback API (and the
    # revision marker is appended), and restore them afterwards: the injection may
    # replace an empty controller or keep a template secret, so popping the
    # injected keys would not give back what the template rendered.
    before = []
    inject = compiler.ensure_clash_api

    def record(config, port, secret):
        before.append((copy.deepcopy(config['experimental']) if 'experimental' in config else MISSING,
                       'outbounds' in config))
        inject(config, port, secret)

    compiler.ensure_clash_api = record
    try:
        with tempfile.TemporaryDirectory() as scratch:
            config = compiler.render(Path(config_dir) / 'sing.jsonnet', providers.merged(snapshots), scratch,
                                     settings.with_changes(probes_enabled=False),
                                     providers.candidates(snapshots), SENTINEL)
    finally:
        compiler.ensure_clash_api = inject
    config['outbounds'] = [o for o in config['outbounds']
                           if not o['tag'].startswith(compiler.REVISION_PREFIX)]
    if len(before) != 1:
        sys.exit('python render did not call ensure_clash_api exactly once')
    experimental, had_outbounds = before[0]
    if experimental is MISSING:
        config.pop('experimental', None)
    else:
        config['experimental'] = experimental
    # The revision marker may have created the outbounds list by itself.
    if not had_outbounds and not config['outbounds']:
        del config['outbounds']
    return config


def go_render(binary, config_dir, state_dir):
    result = subprocess.run([binary, 'render', '-config-dir', str(config_dir), '-state-dir', str(state_dir)],
                            capture_output=True)
    if result.returncode:
        sys.exit('go render failed (stderr suppressed)')
    return json.loads(result.stdout)


def diff(a, b, path='$'):
    if type(a) is not type(b):
        yield path + ' (type)'
    elif isinstance(a, dict):
        for key in sorted(a.keys() | b.keys()):
            if key not in a or key not in b:
                yield f'{path}.{key} (missing on {"python" if key not in a else "go"})'
            else:
                yield from diff(a[key], b[key], f'{path}.{key}')
    elif isinstance(a, list):
        if len(a) != len(b):
            yield path + f' (length {len(a)} vs {len(b)})'
        for i, (x, y) in enumerate(zip(a, b)):
            yield from diff(x, y, f'{path}[{i}]')
    elif a != b:
        yield path


def materialize_fixture(fixture, root):
    """Assemble a config dir (fixture + tracked sing.jsonnet) and a state dir."""
    config_dir, state_dir = root / 'config', root / 'state'
    shutil.copytree(fixture / 'config', config_dir)
    shutil.copy(REPO / 'config' / 'sing' / 'sing.jsonnet', config_dir / 'sing.jsonnet')
    providers = state_dir / 'providers'
    providers.mkdir(parents=True)
    for prefix, output in json.loads((fixture / 'snapshots.json').read_text()).items():
        name = hashlib.sha256(prefix.encode()).hexdigest() + '.json'
        (providers / name).write_text(json.dumps({'provider': prefix, 'fetched_at': 0, 'output': output}))
    return config_dir, state_dir


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--go-binary', required=True)
    parser.add_argument('--config-dir')
    parser.add_argument('--state-dir')
    parser.add_argument('--fixture', help='directory with config/ and snapshots.json')
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        if args.fixture:
            config_dir, state_dir = materialize_fixture(Path(args.fixture), Path(tmp))
        elif args.config_dir and args.state_dir:
            config_dir, state_dir = Path(args.config_dir), Path(args.state_dir)
        else:
            parser.error('give --fixture, or --config-dir and --state-dir')
        python, go = python_render(config_dir, state_dir), go_render(args.go_binary, config_dir, state_dir)
    differences = list(diff(python, go))
    for line in differences:
        print('differs:', line)
    outbounds = len(go.get('outbounds', []))
    print(f'{"MISMATCH" if differences else "equal"}: {outbounds} outbounds, '
          f'{len(go.get("route", {}).get("rules", []))} route rules')
    return 1 if differences else 0


if __name__ == '__main__':
    sys.exit(main())
