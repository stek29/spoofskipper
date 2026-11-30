#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Record the Python manager's transform and settings results for the Go port.

Reads internal/subs/transform/testdata/corpus.json (synthetic cases only) and
writes golden.json beside it: for each case either Python's result or
{"error": "<ExceptionType>"}. golden_test.go asserts that Go agrees. A case
marked "unsupported" is one Go deliberately rejects although Python may not.

  transform-golden.py          rewrite golden.json
  transform-golden.py --check  fail if golden.json is out of date

Needs Python 3.11 or newer (possessive quantifiers, global-flag placement).
"""
import argparse
import copy
import json
import re
import sys
import warnings
from pathlib import Path
from unittest.mock import patch

ENGINE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ENGINE.parent / 'sing-box' / 'manager'))

from spoofskipper_manager import parser  # noqa: E402

TESTDATA = ENGINE / 'internal' / 'subs' / 'transform' / 'testdata'


def headers(case):
    return parser.read_headers(case.get('input'))


def options(case):
    """What render_subscription hands to the fetch and transform steps."""
    seen = {}

    def fetch(url, **_):
        seen['url'] = url
        return ''

    def transform(outbounds, prefix, name, tag_template, group_template, group_fallback,
                  ignore, group_exclude, exclude):
        def source(pattern):
            return pattern.pattern if pattern else ''
        seen.update(prefix=prefix, name_regex=source(name), tag_template=tag_template or '',
                    group_template=group_template or '', group_fallback=group_fallback,
                    ignore_regex=source(ignore), group_exclude_regex=source(group_exclude),
                    exclude_transport_types=sorted(exclude))

    with patch.object(parser, 'fetch_url', fetch), \
            patch.object(parser, 'extract_links', lambda _: ['link']), \
            patch.object(parser, 'parse_link', lambda _: {}), \
            patch.object(parser, 'transform_outbounds', transform):
        parser.render_subscription(copy.deepcopy(case['spec']))
    return seen


def match(case):
    with warnings.catch_warnings():
        warnings.simplefilter('ignore', FutureWarning)  # the literal "[[" case
        pattern = re.compile(case['regex'])
    return [parser.match_name_parts(tag, pattern) for tag in case['tags']]


def template(case):
    return parser.render_template(case['template'], dict(case.get('context', {})), case['fallback'])


def transform(case):
    """The whole of render_subscription, with parsed outbounds given directly."""
    source = copy.deepcopy(case['outbounds'])
    with patch.object(parser, 'fetch_url', lambda url, **_: ''), \
            patch.object(parser, 'extract_links', lambda _: list(range(len(source)))), \
            patch.object(parser, 'parse_link', source.__getitem__):
        return parser.render_subscription({'url': 'https://invalid.test/', **case.get('spec', {})})


def settings(case):
    return parser.apply_outbound_settings(copy.deepcopy(case['output']),
                                          *parser.read_outbound_settings(case['config']))


def fingerprints(case):
    pool = parser.read_fingerprints(case['config'])
    return {'pool': list(pool), 'output': parser.assign_fingerprints(copy.deepcopy(case['output']), pool)}


SECTIONS = {f.__name__: f for f in (headers, options, match, template, transform, settings, fingerprints)}


def run(section, case):
    try:
        return SECTIONS[section](case)
    except re.error:
        return {'error': 're.error'}  # renamed to PatternError in 3.13
    except Exception as exc:
        return {'error': type(exc).__name__}


def generate():
    corpus = json.loads((TESTDATA / 'corpus.json').read_text(encoding='utf-8'))
    if corpus.keys() != SECTIONS.keys():
        sys.exit('corpus sections do not match the script')
    golden = {}
    for section, cases in corpus.items():
        golden[section] = {}
        for case in cases:
            if case['name'] in golden[section]:
                sys.exit(f'duplicate case {section}/{case["name"]}')
            golden[section][case['name']] = run(section, case)
    return json.dumps(golden, ensure_ascii=False, sort_keys=True, indent=1) + '\n'


def main():
    args = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    args.add_argument('--check', action='store_true')
    check = args.parse_args().check
    if sys.version_info < (3, 11):
        sys.exit('python 3.11 or newer is required')
    golden, path = generate(), TESTDATA / 'golden.json'
    if not check:
        path.write_text(golden, encoding='utf-8')
        return 0
    if not path.exists() or path.read_text(encoding='utf-8') != golden:
        print('golden.json is out of date; rerun transform-golden.py', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
