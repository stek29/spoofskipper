#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Compare the Go subscription parser with the Python manager's on real bodies.

Each provider's body is fetched once (Python's fetch_url, with redirects limited
to the same origin) or read from --bodies DIR/<prefix>.txt, then rendered by both sides:
Python's render_subscription + outbound settings + fingerprints, and
`spoofskipper subs parse`. Bodies are kept in memory only.

Only provider indexes, counts and JSON paths are printed, never values or
prefixes' URLs: subscriptions carry credentials.

  subs-parity.py --go-binary engine/bin/spoofskipper --config-dir config/sing
"""
import argparse
from collections import defaultdict
import json
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest import mock
from urllib import request
from urllib.parse import urlsplit

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / 'sing-box' / 'manager'))

from spoofskipper_manager import parser  # noqa: E402

SPECS = 'local-subs-config.json'


def origin(url):
    parts = urlsplit(url)
    port = parts.port
    if port is None:
        port = {'http': 80, 'https': 443}.get(parts.scheme)
    return parts.scheme, parts.hostname, port


class SameOriginRedirect(request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if origin(req.full_url) != origin(newurl):
            fp.close()
            raise ValueError('cross-origin subscription redirect')
        redirected = super().redirect_request(req, fp, code, msg, headers, newurl)
        # Preserve explicitly supplied headers, including Host and Content-Type.
        redirected.headers.update(req.headers)
        return redirected


def fetch_body(spec):
    opener = request.build_opener(SameOriginRedirect)
    # Inject the opener only into the parser's urllib reference for this fetch.
    local_urllib = SimpleNamespace(request=SimpleNamespace(Request=request.Request, urlopen=opener.open))
    with mock.patch.object(parser, 'urllib', local_urllib):
        return parser.fetch_url(spec['url'], headers=spec.get('headers'))


def diff_paths(a, b, path='$'):
    if type(a) is not type(b) and not (isinstance(a, (int, float)) and isinstance(b, (int, float))
                                       and not isinstance(a, bool) and not isinstance(b, bool)):
        return [path]
    if isinstance(a, dict):
        if path.endswith('.headers'):
            return [] if a == b else [f'{path}.*']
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
        raise RuntimeError(f'go exited {result.returncode}')
    return json.loads(result.stdout)


def outbounds_by_tag(output):
    grouped = defaultdict(list)
    for outbound in output['outbounds']:
        grouped[outbound['tag']].append(outbound)
    return grouped


def report(label, expected, actual):
    python_tags = outbounds_by_tag(expected)
    go_tags = outbounds_by_tag(actual)
    shared = python_tags.keys() & go_tags.keys()
    print(f'{label}: tags only-in-Python={len(python_tags.keys() - go_tags.keys())}, '
          f'only-in-Go={len(go_tags.keys() - python_tags.keys())}, both={len(shared)}')
    paths = set()
    for tag in shared:
        # Keep duplicate-tag outbounds in provider order and report a count
        # difference even when the shared occurrences match.
        paths.update(diff_paths(python_tags[tag], go_tags[tag], '$.outbounds[shared-tag]'))
    for path in sorted(paths):
        print(f'  {path}')


def main():
    args = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    args.add_argument('--go-binary', required=True)
    args.add_argument('--config-dir', required=True, type=Path)
    args.add_argument('--bodies', type=Path, help='read <prefix>.txt bodies instead of fetching')
    options = args.parse_args()
    try:
        config = json.loads((options.config_dir / SPECS).read_text())
        subscriptions = config['subscriptions']
        if not isinstance(subscriptions, list) or not all(isinstance(s, dict) for s in subscriptions):
            raise ValueError('invalid subscriptions')
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(f'config unreadable ({type(exc).__name__})')
        return 0
    for index, spec in enumerate(subscriptions):
        spec.setdefault('prefix', '')
        label = f'provider[{index}]'
        try:
            if options.bodies:
                body = (options.bodies / f"{spec['prefix']}.txt").read_text()
            else:
                body = fetch_body(spec)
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
            print(f'{label}: python {type(expected).__name__ if isinstance(expected, Exception) else "ok"}, '
                  f'go {type(actual).__name__ if isinstance(actual, Exception) else "ok"}')
            continue
        report(label, expected, actual)
    return 0


if __name__ == '__main__':
    sys.exit(main())
