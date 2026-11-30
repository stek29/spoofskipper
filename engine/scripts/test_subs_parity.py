# SPDX-License-Identifier: GPL-3.0-or-later
import contextlib
from email.message import Message
import importlib.util
import io
import json
from pathlib import Path
import sys
import unittest
from unittest import mock
from urllib.response import addinfourl


module_spec = importlib.util.spec_from_file_location('subs_parity', Path(__file__).with_name('subs-parity.py'))
parity = importlib.util.module_from_spec(module_spec)
module_spec.loader.exec_module(parity)

START_URL = 'http://provider.test/feed?api=synthetic-source-secret'
HEADERS = {
    'Host': 'override.test',
    'User-Agent': 'synthetic-agent',
    'Content-Type': 'text/plain',
    'X-HWID': 'synthetic-device-secret',
    'X-API-Key': 'synthetic-api-secret',
}


def response(url, code, *, location=None, body=b''):
    headers = Message()
    if location is not None:
        headers['Location'] = location
    result = addinfourl(io.BytesIO(body), headers, url, code)
    result.msg = 'synthetic response'
    return result


class FetchBodyTest(unittest.TestCase):
    def setUp(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        stack.enter_context(mock.patch.object(parity.request, 'getproxies', return_value={}))
        self.http_open = stack.enter_context(mock.patch.object(parity.request.HTTPHandler, 'http_open', autospec=True))
        self.https_open = stack.enter_context(mock.patch.object(parity.request.HTTPSHandler, 'https_open', autospec=True))

    def assert_subscription_headers(self, req):
        sent = {key.lower(): value for key, value in req.header_items()}
        for key, value in HEADERS.items():
            self.assertEqual(sent.get(key.lower()), value)
        self.assertEqual(sent.get('accept'), '*/*')

    def test_same_origin_redirect_preserves_configured_headers(self):
        target = 'http://provider.test:80/redirected'
        self.http_open.side_effect = [
            response(START_URL, 302, location=target),
            response(target, 200, body=b'  synthetic subscription body\n'),
        ]

        self.assertEqual(parity.fetch_body({'url': START_URL, 'headers': HEADERS}), 'synthetic subscription body')
        requests = [call.args[1] for call in self.http_open.call_args_list]
        self.assertEqual([req.full_url for req in requests], [START_URL, target])
        for req in requests:
            self.assert_subscription_headers(req)
        self.https_open.assert_not_called()

    def test_cross_origin_redirect_never_sends_headers_or_prints_credentials(self):
        config = json.dumps({'subscriptions': [{'url': START_URL, 'headers': HEADERS}]})
        argv = ['subs-parity.py', '--go-binary', 'unused', '--config-dir', 'unused']
        for target in (
            'http://other.test/redirected?api=synthetic-redirect-secret',
            'http://provider.test:8080/redirected?api=synthetic-redirect-secret',
            'https://provider.test:80/redirected?api=synthetic-redirect-secret',
        ):
            with self.subTest(target=target):
                self.http_open.reset_mock()
                self.http_open.return_value = response(START_URL, 302, location=target)
                stdout, stderr = io.StringIO(), io.StringIO()
                with (mock.patch.object(Path, 'read_text', return_value=config), mock.patch.object(sys, 'argv', argv),
                      contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr)):
                    self.assertEqual(parity.main(), 0)

                self.http_open.assert_called_once()
                req = self.http_open.call_args.args[1]
                self.assertEqual(req.full_url, START_URL)
                self.assert_subscription_headers(req)
                self.https_open.assert_not_called()
                self.assertEqual(stdout.getvalue(), 'provider[0]: fetch failed (ValueError); skipped\n')
                self.assertEqual(stderr.getvalue(), '')
