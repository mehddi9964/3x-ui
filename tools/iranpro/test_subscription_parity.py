"""Fail-closed subscription parity probe; never switches traffic or restarts services.

Usage: python3 test_subscription_parity.py --manifest /root/private.json \
    --legacy-port 9000 --candidate-port 19091
Manifest: {"requests":[{"url":"https://example.test/old-path/uuid/",
                         "user_agent":"Hiddify/2.0"}, ...]}
Both backends must be local and accept the original Host and request path.
Run against isolated test instances, not as a substitute for core traffic tests.
Exact response equality is intentionally strict. Dynamic fields can block cutover.
"""
import argparse
import http.client
import json
from pathlib import Path
import stat
import unittest
from urllib.parse import urlsplit

MAX_BODY = 8 * 1024 * 1024
HEADERS = ('content-type', 'content-encoding', 'subscription-userinfo',
           'profile-title', 'profile-update-interval', 'profile-web-page-url',
           'support-url', 'content-disposition', 'location')


def parse_case(case):
    url, ua = case['url'], case['user_agent']
    if not isinstance(url, str) or not isinstance(ua, str) or not ua:
        raise ValueError('bad_case')
    if any(ord(c) < 32 or ord(c) == 127 for c in url + ua):
        raise ValueError('bad_case')
    p = urlsplit(url)
    if p.scheme != 'https' or not p.hostname or p.username or p.password or p.fragment or not p.path:
        raise ValueError('bad_url')
    if p.port not in (None, 443):
        raise ValueError('bad_port')
    target = p.path + ('?' + p.query if p.query else '')
    if target.startswith('//'):
        raise ValueError('bad_path')
    return p.netloc, target, ua


def request(port, case):
    host, path, ua = parse_case(case)
    conn = http.client.HTTPConnection('127.0.0.1', port, timeout=12)
    try:
        conn.request('GET', path, headers={'Host':host, 'User-Agent':ua,
                     'Accept-Encoding':'identity', 'X-Forwarded-Proto':'https'})
        res = conn.getresponse()
        body = res.read(MAX_BODY + 1)
        if len(body) > MAX_BODY:
            raise ValueError('oversize_response')
        return res.status, tuple(tuple(res.headers.get_all(h, [])) for h in HEADERS), body
    finally:
        conn.close()


def compare(cases, legacy, candidate):
    if not isinstance(cases, list) or not cases or len(cases) > 20000:
        raise ValueError('bad_manifest')
    keys = [parse_case(c) for c in cases]
    if len(set(keys)) != len(keys) or legacy == candidate:
        raise ValueError('duplicate_case_or_backend')
    counts = dict(matched=0, mismatch=0, legacy_unusable=0, unavailable=0)
    for case in cases:
        try:
            a, b = request(legacy, case), request(candidate, case)
            if a[0] != 200 or not a[2]:
                counts['legacy_unusable'] += 1
            elif a != b:
                counts['mismatch'] += 1
            else:
                counts['matched'] += 1
        except (OSError, ValueError, http.client.HTTPException):
            counts['unavailable'] += 1
    return {'request_count': len(cases), **counts,
            'subscription_parity': counts['matched'] == len(cases),
            'safe_to_cutover': False}


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--manifest', required=True)
    ap.add_argument('--legacy-port', type=int, required=True)
    ap.add_argument('--candidate-port', type=int, required=True)
    args = ap.parse_args()
    try:
        path = Path(args.manifest)
        s = path.stat()
        if not stat.S_ISREG(s.st_mode) or s.st_mode & 0o077 or s.st_size > 16 * 1024 * 1024:
            raise ValueError('manifest_not_private')
        if not all(1 <= p <= 65535 for p in (args.legacy_port, args.candidate_port)):
            raise ValueError('bad_port')
        result = compare(json.loads(path.read_text())['requests'], args.legacy_port, args.candidate_port)
    except (OSError, ValueError, TypeError, KeyError, AttributeError):
        result = {'subscription_parity': False, 'safe_to_cutover': False, 'error': 'invalid_manifest_or_backend'}
    print(json.dumps(result, indent=2))
    return 0 if result['subscription_parity'] else 1


class SubscriptionParityTests(unittest.TestCase):
    def setUp(self):
        self.case = {'url':'https://example.test/legacy/user/?sub=1', 'user_agent':'Test/1'}

    def test_exact_url(self):
        self.assertEqual(parse_case(self.case), ('example.test','/legacy/user/?sub=1','Test/1'))

    def test_insecure_and_invalid_urls(self):
        for url in ('http://example.test/a','https://u:p@example.test/a','https://example.test//evil',
                    'https://example.test/a#fragment','https://example.test/a\n'):
            with self.assertRaises(ValueError):
                parse_case({**self.case, 'url':url})

    def test_good_and_bad_response(self):
        from unittest.mock import patch
        a = (200, (('text/plain',),), b'config')
        for b, expected in ((a, True), ((200,a[1],b'changed'),False), ((302,a[1],a[2]),False), ((200,(),a[2]),False)):
            with patch(__name__+'.request', side_effect=[a,b]):
                r = compare([self.case], 9000, 9001)
            self.assertEqual(r['subscription_parity'],expected)
            self.assertFalse(r['safe_to_cutover'])

    def test_legacy_error_never_passes(self):
        from unittest.mock import patch
        a = (500, (), b'error')
        with patch(__name__+'.request', return_value=a):
            self.assertFalse(compare([self.case],9000,9001)['subscription_parity'])

    def test_loopback_fixture(self):
        from http.server import BaseHTTPRequestHandler, HTTPServer
        from threading import Thread
        received = []
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                received.append((self.headers['Host'], self.path, self.headers['User-Agent']))
                self.send_response(200)
                self.send_header('Content-Type','text/plain')
                self.send_header('subscription-userinfo','upload=0; download=1; total=100')
                self.end_headers()
                self.wfile.write(b'fixture')
            def log_message(self, *args):
                pass
        servers = [HTTPServer(('127.0.0.1',0),Handler) for _ in range(2)]
        threads = [Thread(target=s.serve_forever, daemon=True) for s in servers]
        for t in threads:
            t.start()
        try:
            r = compare([self.case], *(s.server_port for s in servers))
            self.assertTrue(r['subscription_parity'])
            self.assertEqual(received, [parse_case(self.case)] * 2)
        finally:
            for s in servers:
                s.shutdown()
                s.server_close()
            for t in threads:
                t.join()

    def test_missing_and_duplicate_cases(self):
        for cases in ([], [self.case,self.case]):
            with self.assertRaises(ValueError):
                compare(cases,9000,9001)


if __name__ == '__main__':
    raise SystemExit(main())
