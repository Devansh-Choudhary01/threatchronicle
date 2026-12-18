"""Public-access behaviour: per-visitor rate limits, production host/origin rules, HSTS and admin removal.

Every check runs against an isolated temporary database and a loopback test server."""
import json
import os
import tempfile
import threading
import unittest
from collections import deque
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import intelligence as i
import server as app_server

PUBLIC = 'threatchronicle.example.org'
PRODUCTION = {'TC_ENV': 'production', 'TC_PUBLIC_HOSTS': PUBLIC, 'TC_TRUSTED_PROXY_HEADER': 'CF-Connecting-IP'}


class PublicAccess(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        database = Path(tmp.name) / 'isolated.sqlite'
        self.enterContext(patch.dict(os.environ, {'TC_ENV': 'test', 'TC_DB': str(database),
            'TC_BACKUP_DIR': str(Path(tmp.name) / 'backups'), 'TC_OFFLINE': '1', 'TC_ADMIN_TOKEN': ''}))
        self.enterContext(patch.object(i, 'DB', database))
        with i.connect():
            pass
        # Production settings below describe the web tier only; the database stays the isolated test copy.
        self.enterContext(patch.object(i, 'validate_runtime_configuration', return_value='test'))
        self.enterContext(patch.object(app_server.Handler, 'calls', {k: deque() for k in ('read', 'lookup', 'sync', 'ai', 'research')}))
        self.enterContext(patch.object(app_server.Handler, 'visitor_calls', {}))
        self.enterContext(patch.object(app_server.Handler, 'directory_root', app_server.WEB))
        self.enterContext(patch.object(app_server.Handler, 'spa', False))
        httpd = ThreadingHTTPServer(('127.0.0.1', 0), app_server.Handler)
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(httpd.server_close)
        self.addCleanup(thread.join)
        self.addCleanup(httpd.shutdown)
        self.base = 'http://127.0.0.1:' + str(httpd.server_port)

    def status(self, path, headers=None, method='GET', data=None):
        request = Request(self.base + path, headers=headers or {}, method=method, data=data)
        try:
            with urlopen(request, timeout=5) as response:
                return response.status, dict(response.headers)
        except HTTPError as error:
            return error.code, dict(error.headers)

    def test_one_visitor_reaching_the_limit_does_not_block_another(self):
        limits = {**app_server.Handler.limits, 'read': 3}
        with patch.dict(os.environ, PRODUCTION), patch.object(app_server.Handler, 'limits', limits):
            first = {'Host': PUBLIC, 'CF-Connecting-IP': '203.0.113.7'}
            other = {'Host': PUBLIC, 'CF-Connecting-IP': '198.51.100.20'}
            self.assertEqual([self.status('/api/news/coverage', first)[0] for _ in range(4)], [200, 200, 200, 429])
            self.assertEqual(self.status('/api/news/coverage', other)[0], 200)

    def test_server_ceiling_still_applies_across_visitors(self):
        with patch.dict(os.environ, PRODUCTION), patch.object(app_server.Handler, 'limits', {**app_server.Handler.limits, 'read': 5}), \
                patch.object(app_server.Handler, 'global_limits', {**app_server.Handler.global_limits, 'read': 5}):
            codes = [self.status('/api/news/coverage', {'Host': PUBLIC, 'CF-Connecting-IP': f'203.0.113.{n}'})[0] for n in range(1, 7)]
        self.assertEqual(codes, [200] * 5 + [429])

    def test_production_requires_the_public_host_and_a_visitor_address(self):
        with patch.dict(os.environ, PRODUCTION):
            self.assertEqual(self.status('/api/news/coverage', {'Host': 'evil.example'})[0], 403)
            self.assertEqual(self.status('/api/news/coverage', {'Host': PUBLIC})[0], 400)
            self.assertEqual(self.status('/api/news/coverage', {'Host': PUBLIC, 'CF-Connecting-IP': 'not-an-ip'})[0], 400)

    def test_development_ignores_proxy_headers_so_they_cannot_dodge_limits(self):
        with patch.object(app_server.Handler, 'limits', {**app_server.Handler.limits, 'read': 2}):
            host = self.base.removeprefix('http://')
            codes = [self.status('/api/news/coverage', {'Host': host, 'CF-Connecting-IP': f'203.0.113.{n}'})[0] for n in range(3)]
        self.assertEqual(codes, [200, 200, 429])

    def test_hsts_only_in_production(self):
        self.assertNotIn('Strict-Transport-Security', self.status('/')[1])
        with patch.dict(os.environ, PRODUCTION):
            self.assertEqual(self.status('/', {'Host': PUBLIC})[1]['Strict-Transport-Security'], 'max-age=86400')
        with patch.dict(os.environ, {**PRODUCTION, 'TC_HSTS_MAX_AGE': '31536000', 'TC_HSTS_INCLUDE_SUBDOMAINS': '1'}):
            self.assertEqual(self.status('/', {'Host': PUBLIC})[1]['Strict-Transport-Security'],
                             'max-age=31536000; includeSubDomains')

    def test_ai_accepts_the_https_site_origin_and_refuses_others(self):
        body = json.dumps({'record_type': 'cve', 'record_id': 'CVE-2099-0001', 'task': 'simple'}).encode()

        def post(origin):
            return self.status('/api/ai/research', {'Host': PUBLIC, 'CF-Connecting-IP': '203.0.113.9', 'Origin': origin,
                                                    'Content-Type': 'application/json'}, 'POST', body)[0]
        with patch.dict(os.environ, PRODUCTION):
            self.assertNotEqual(post('https://' + PUBLIC), 403)
            self.assertEqual(post('http://' + PUBLIC), 403)
            self.assertEqual(post('http://127.0.0.1:5173'), 403)
            self.assertEqual(post('https://evil.example'), 403)

    def test_admin_and_sync_routes_do_not_exist_on_the_public_site(self):
        token = 'public-access-test-admin-token-0123456789'
        headers = {'Host': PUBLIC, 'CF-Connecting-IP': '203.0.113.9', 'Authorization': 'Bearer ' + token}
        with patch.dict(os.environ, {**PRODUCTION, 'TC_ADMIN_TOKEN': token}):
            for path in app_server.ADMIN_PATHS:
                with self.subTest(path=path):
                    self.assertEqual(self.status(path, headers, 'POST', b'')[0], 404)

    def test_visitor_address_rules(self):
        headers = {'X-Forwarded-For': '198.51.100.1, 203.0.113.5'}
        self.assertEqual(app_server.visitor_address('127.0.0.1', headers, 'X-Forwarded-For'), '203.0.113.5')
        # A header from a non-loopback peer is never trusted.
        self.assertEqual(app_server.visitor_address('192.0.2.4', headers, 'X-Forwarded-For'), '192.0.2.4')
        v6 = {'CF-Connecting-IP': '2001:db8:1:2:aaaa::1'}
        self.assertEqual(app_server.visitor_address('127.0.0.1', v6, 'CF-Connecting-IP'), '2001:db8:1:2::/64')


if __name__ == '__main__':
    unittest.main()
