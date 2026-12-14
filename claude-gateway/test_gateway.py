import base64
import hashlib
import json
import re
import tempfile
import unittest
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import httpx
from starlette.testclient import TestClient

import gateway

PUBLIC = 'https://mail.example.com'
CALLBACK = gateway.CALLBACKS[0]
VERIFIER = 'v' * 64
CHALLENGE = base64.urlsafe_b64encode(hashlib.sha256(VERIFIER.encode()).digest()).rstrip(b'=').decode()


class GatewayTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.private = Path(temp.name)
        (self.private / 'backend-token').write_text('backend-secret\n')
        self.code = gateway.new_code(self.private)
        self.seen, self.logs, self.backend_status = [], [], 200

        def backend(request):
            self.seen.append(request)
            return httpx.Response(self.backend_status, json={'ok': True})
        app = gateway.create_app(self.private, PUBLIC, 'http://127.0.0.1:1/mcp', transport=httpx.MockTransport(backend),
                                 log=lambda line, flush: self.logs.append(line))
        self.provider = app.state.provider
        self.web = TestClient(app, base_url=PUBLIC, follow_redirects=False)

    def register(self, uri=CALLBACK):
        return self.web.post('/register', json={'redirect_uris': [uri], 'client_name': 'Claude',
                                                'token_endpoint_auth_method': 'none',
                                                'grant_types': ['authorization_code', 'refresh_token'],
                                                'response_types': ['code']})

    def start(self, **extra):
        client_id = self.register().json()['client_id']
        params = {'response_type': 'code', 'client_id': client_id, 'redirect_uri': CALLBACK, 'code_challenge': CHALLENGE,
                  'code_challenge_method': 'S256', 'state': 's1', 'scope': 'mail', 'resource': PUBLIC + '/mcp', **extra}
        return client_id, self.web.get('/authorize', params=params)

    def form(self, location):
        body = self.web.get(location).text
        return {k: re.search(f'name="{k}" value="([^"]+)"', body)[1] for k in ('flow', 'csrf')}

    def connect(self):
        client_id, response = self.start()
        data = {**self.form(response.headers['location']), 'code': self.code}
        back = self.web.post('/connect', data=data, headers={'Origin': PUBLIC})
        self.assertEqual(back.status_code, 303)
        self.assertTrue(back.headers['location'].startswith(CALLBACK + '?'))
        query = parse_qs(urlparse(back.headers['location']).query)
        self.assertEqual(query['state'], ['s1'])
        return client_id, query['code'][0]

    def token(self, client_id, code, verifier=VERIFIER):
        return self.web.post('/token', data={'grant_type': 'authorization_code', 'client_id': client_id, 'code': code,
                                             'redirect_uri': CALLBACK, 'code_verifier': verifier})

    def call(self, token, name='send_email'):
        return self.web.post('/mcp', headers={'Authorization': 'Bearer ' + token, 'Cookie': 'a=b', 'Origin': 'https://claude.ai'},
                             json={'jsonrpc': '2.0', 'id': 1, 'method': 'tools/call',
                                   'params': {'name': name, 'arguments': {'to': 'private@example.com'}}})

    def test_discovery(self):
        denied = self.web.post('/mcp', json={})
        self.assertEqual(denied.status_code, 401)
        url = re.search('resource_metadata="([^"]+)"', denied.headers['www-authenticate'])[1]
        resource = self.web.get(url).json()
        self.assertEqual(resource['resource'], PUBLIC + '/mcp')
        meta = self.web.get('/.well-known/oauth-authorization-server').json()
        self.assertIn('S256', meta['code_challenge_methods_supported'])
        self.assertEqual(meta['registration_endpoint'], PUBLIC + '/register')
        self.assertEqual(self.seen, [])

    def test_full_flow(self):
        client_id, code = self.connect()
        tokens = self.token(client_id, code).json()
        self.assertEqual(self.call(tokens['access_token']).status_code, 200)
        headers = self.seen[0].headers
        self.assertEqual(headers['authorization'], 'Bearer backend-secret')
        self.assertNotIn('cookie', headers)
        self.assertNotIn('origin', headers)
        self.assertIn('send_email', self.logs[-1])
        self.assertNotIn('private@example.com', ''.join(self.logs))
        self.assertEqual(self.token(client_id, code).status_code, 400)  # the code works once
        fresh = self.web.post('/token', data={'grant_type': 'refresh_token', 'client_id': client_id,
                                              'refresh_token': tokens['refresh_token']}).json()
        self.assertEqual(self.call(tokens['access_token']).status_code, 401)
        self.assertEqual(self.call(fresh['access_token']).status_code, 200)
        self.provider.revoke_all()
        self.assertEqual(self.call(fresh['access_token']).status_code, 401)

    def test_wrong_pkce(self):
        client_id, code = self.connect()
        self.assertEqual(self.token(client_id, code, 'w' * 64).status_code, 400)

    def test_owner_code_origin_and_limit(self):
        _, response = self.start()
        data = {**self.form(response.headers['location']), 'code': 'wrong'}
        self.assertEqual(self.web.post('/connect', data={**data, 'code': self.code}).status_code, 403)
        self.assertEqual(self.web.post('/connect', data={**data, 'code': self.code, 'csrf': 'x'},
                                       headers={'Origin': PUBLIC}).status_code, 400)
        statuses = [self.web.post('/connect', data=data, headers={'Origin': PUBLIC}).status_code for _ in range(8)]
        self.assertEqual(statuses, [403] * 7 + [429])

    def test_new_code_replaces_the_old_one(self):
        old, self.code = self.code, gateway.new_code(self.private)
        self.assertNotEqual(old, self.code)
        self.assertNotIn(self.code, (self.private / 'owner-code.json').read_text())
        self.connect()

    def test_only_claude_callbacks(self):
        for uri in ('https://evil.example/api/mcp/auth_callback', CALLBACK + '/x', CALLBACK + '?a=1', 'http://localhost:1/callback'):
            self.assertEqual(self.register(uri).status_code, 400, uri)

    def test_chatgpt_callbacks_connect_like_claude(self):
        for uri in ('https://chatgpt.com/connector_platform_oauth_redirect',
                    'https://chatgpt.com/connector_platform/oauth/callback',
                    'https://chatgpt.com/connector/oauth/abc_DEF-123'):
            client_id = self.register(uri).json()['client_id']
            params = {'response_type': 'code', 'client_id': client_id, 'redirect_uri': uri, 'code_challenge': CHALLENGE,
                      'code_challenge_method': 'S256', 'state': 's2', 'scope': 'mail', 'resource': PUBLIC + '/mcp'}
            response = self.web.get('/authorize', params=params)
            page = self.web.get(response.headers['location'])
            self.assertIn('https://chatgpt.com/connector/oauth/', page.headers['content-security-policy'])
            data = {**self.form(response.headers['location']), 'code': self.code}
            back = self.web.post('/connect', data=data, headers={'Origin': PUBLIC})
            self.assertTrue(back.headers['location'].startswith(uri + '?'), uri)
            code = parse_qs(urlparse(back.headers['location']).query)['code'][0]
            token = self.web.post('/token', data={'grant_type': 'authorization_code', 'client_id': client_id, 'code': code,
                                                  'redirect_uri': uri, 'code_verifier': VERIFIER})
            self.assertEqual(token.status_code, 200, token.text)

    def test_other_chatgpt_paths_rejected(self):
        for uri in ('https://chatgpt.com/evil', 'https://chatgpt.com/connector/oauth/a/b',
                    'https://chatgpt.com/connector/oauth/abc?x=1', 'http://chatgpt.com/connector_platform_oauth_redirect',
                    'https://chatgpt.com.evil.example/connector_platform_oauth_redirect'):
            self.assertEqual(self.register(uri).status_code, 400, uri)

    def test_wrong_resource(self):
        _, response = self.start(resource='https://other.example/mcp')
        self.assertIn('error=', response.headers['location'])

    def test_backend_401_does_not_ask_to_sign_in(self):
        client_id, code = self.connect()
        self.backend_status = 401
        self.assertEqual(self.call(self.token(client_id, code).json()['access_token']).status_code, 502)


if __name__ == '__main__':
    unittest.main()
