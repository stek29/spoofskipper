#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Record what the Python manager's link parser makes of a synthetic corpus.

The Go port in engine/internal/subs/links must reproduce testdata/golden.json,
which holds one entry per corpus.json entry, in order. The corpus is synthetic:
never add real links, they contain credentials.

  links-golden.py           rewrite golden.json
  links-golden.py --check   fail if golden.json differs from a fresh run
"""
import argparse
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / 'sing-box' / 'manager'))

from spoofskipper_manager import parser as python  # noqa: E402

TESTDATA = REPO / 'engine' / 'internal' / 'subs' / 'links' / 'testdata'


def link_result(link):
    try:
        return {'result': python.parse_link(link)}
    except Exception as exc:  # the message may contain the link: keep the type only
        return {'error': type(exc).__name__}


def body_result(body):
    decoded = python.decode_subscription_body(body)
    return {
        'decoded': decoded,
        'links': python.extract_links(decoded),
        # The expression generate_output uses.
        'unsupported': sum(1 for line in decoded.splitlines()
                           if '://' in line and not line.strip().startswith(python.SUPPORTED_SCHEMES)),
    }


def generate():
    corpus = json.loads((TESTDATA / 'corpus.json').read_text(encoding='utf-8'))
    sections = {'links': [link_result(link) for link in corpus['links']],
                'bodies': [body_result(body) for body in corpus['bodies']]}
    # One case per line keeps diffs readable.
    return '{\n' + ',\n'.join(
        f'"{name}": [\n' + ',\n'.join(
            json.dumps(case, ensure_ascii=False, sort_keys=True, allow_nan=False) for case in cases) + '\n]'
        for name, cases in sections.items()) + '\n}\n'


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--check', action='store_true', help='compare instead of writing')
    args = parser.parse_args()
    golden = TESTDATA / 'golden.json'
    fresh = generate().encode('utf-8')
    if not args.check:
        golden.write_bytes(fresh)
        return 0
    if not golden.exists() or golden.read_bytes() != fresh:
        print('golden.json is stale: run engine/scripts/links-golden.py and review the diff')
        return 1
    print('golden.json is up to date')
    return 0


if __name__ == '__main__':
    sys.exit(main())
