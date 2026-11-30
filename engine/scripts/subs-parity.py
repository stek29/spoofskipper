#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Compare the Go subscription parser with the Python manager's on real bodies.

Each provider's body is fetched once (Python's fetch_url, so the same headers
are sent) or read from --bodies DIR/<prefix>.txt, then rendered by both sides:
Python's render_subscription + outbound settings + fingerprints, and
`spoofskipper subs parse`. Bodies are kept in memory only.

Only provider indexes, counts and JSON paths are printed, never values or
prefixes' URLs: subscriptions carry credentials.

  subs-parity.py --go-binary engine/bin/spoofskipper --config-dir config/sing
"""
import argparse
import json
import subprocess
import sys
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / 'sing-box' / 'manager'))

from spoofskipper_manager import parser  # noqa: E402

SPECS = 'local-subs-config.json'


def diff_paths(a, b, path='$'):
    if type(a) is not type(b) and not (isinstance(a, (int, float)) and isinstance(b, (int, float))
                                       and not isinstance(a, bool) and not isinstance(b, bool)):
        return [path]
    if isinstance(a, dict):
        paths = []
        for key in sorted(a.keys() | b.keys()):
            if key not in a or key not in b:
                paths.append(f'{path}.{key}')
            else:
                paths += diff_paths(a[key], b[key], f'{path}.{key}')
        return paths
    if isinstance(a, list):
        if len(a) != len(b):
            return [f'{path}[len]']
        return [p for i, (x, y) in enumerate(zip(a, b)) for p in diff_paths(x, y, f'{path}[{i}]')]
    return [] if a == b else [path]


def python_output(config, spec, body):
    global_settings, type_settings = parser.read_outbound_settings(config)
    fingerprints = parser.read_fingerprints(config)
    with mock.patch.object(parser, 'fetch_url', return_value=body):
        output = parser.render_subscription(dict(spec))
    return parser.assign_fingerprints(parser.apply_outbound_settings(output, global_settings, type_settings),
                                      fingerprints)


def go_output(binary, config_dir, prefix, body):
    result = subprocess.run([binary, 'subs', 'parse', '-config-dir', str(config_dir), '-prefix', prefix],
                            input=body.encode(), capture_output=True, timeout=60)
    if result.returncode:
        # stderr may hold unsupported-entry counts only; errors never quote input.
        raise RuntimeError(f'go exited {result.returncode}: {result.stderr.decode(errors="replace").strip()[-300:]}')
    return json.loads(result.stdout)


def main():
    args = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    args.add_argument('--go-binary', required=True)
    args.add_argument('--config-dir', required=True, type=Path)
    args.add_argument('--bodies', type=Path, help='read <prefix>.txt bodies instead of fetching')
    options = args.parse_args()
    config = json.loads((options.config_dir / SPECS).read_text())
    failed = False
    for index, spec in enumerate(config['subscriptions']):
        spec.setdefault('prefix', '')
        label = f'provider[{index}]'
        try:
            if options.bodies:
                body = (options.bodies / f"{spec['prefix']}.txt").read_text()
            else:
                body = parser.fetch_url(spec['url'], headers=spec.get('headers'))
        except Exception as exc:  # never print the exception: it can quote the URL
            print(f'{label}: fetch failed ({type(exc).__name__}); skipped')
            continue
        try:
            expected = python_output(config, spec, body)
        except Exception as exc:
            expected = exc
        try:
            actual = go_output(options.go_binary, options.config_dir, spec['prefix'], body)
        except Exception as exc:
            actual = exc
        if isinstance(expected, Exception) or isinstance(actual, Exception):
            same = isinstance(expected, Exception) and isinstance(actual, Exception)
            print(f'{label}: python {type(expected).__name__ if isinstance(expected, Exception) else "ok"}, '
                  f'go {"error" if isinstance(actual, Exception) else "ok"}{"" if same else " MISMATCH"}')
            failed |= not same
            continue
        paths = diff_paths(expected, actual)
        print(f'{label}: {len(expected["outbounds"])} outbounds, {len(expected["groups"])} groups, '
              f'{"match" if not paths else f"{len(paths)} differing paths"}')
        for path in paths[:50]:
            print(f'  {path}')
        failed |= bool(paths)
    return 1 if failed else 0


if __name__ == '__main__':
    sys.exit(main())
