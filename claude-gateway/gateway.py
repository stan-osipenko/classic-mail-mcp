"""Built-in OAuth entry for Claude in front of classic-mail-mcp (HTTP, bearer mode).

No Google OAuth client is needed: the owner approves each connection with a personal code.
Single owner. Tokens and codes are stored only as hashes. Never logs secrets or mail data.

Settings: GATEWAY_PUBLIC_URL, GATEWAY_PRIVATE (directory), GATEWAY_BACKEND, GATEWAY_PORT.
The private directory holds backend-token, owner-code.json and oauth.sqlite3.
"""
from __future__ import annotations
import hashlib
import hmac
import html
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import sys
import time
from urllib.parse import parse_qs, urlencode, urlparse

import httpx
from mcp.server.auth.provider import (AccessToken, AuthorizationCode, AuthorizeError, RefreshToken,
                                      RegistrationError, TokenError)
from mcp.server.auth.routes import create_auth_routes, create_protected_resource_routes
from mcp.server.auth.settings import ClientRegistrationOptions, RevocationOptions
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken
from pydantic import AnyHttpUrl
from starlette.applications import Starlette
from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse, Response, StreamingResponse
from starlette.routing import Route

import mail_wait

SCOPE = 'mail'
CALLBACKS = ('https://claude.ai/api/mcp/auth_callback', 'https://claude.com/api/mcp/auth_callback')
# ChatGPT / Codex custom connectors (same rule as the Telegram connector's OAuth).
CHATGPT_CALLBACKS = ('https://chatgpt.com/connector_platform_oauth_redirect',
                     'https://chatgpt.com/connector_platform/oauth/callback')
CHATGPT_FORM_ACTIONS = CHATGPT_CALLBACKS + ('https://chatgpt.com/connector/oauth/',)


def allowed_callback(uri):
    uri = str(uri)
    if uri in CALLBACKS or uri in CHATGPT_CALLBACKS:
        return True
    u = urlparse(uri)
    return (u.scheme == 'https' and u.netloc == 'chatgpt.com' and not u.query and not u.fragment
            and not u.params and re.fullmatch(r'/connector/oauth/[A-Za-z0-9_-]+', u.path) is not None)
MAX_BODY = 12 * 1024 * 1024
ACCESS_TTL, REFRESH_TTL = 3600, 30 * 86400
FORWARD = {'accept', 'content-type', 'mcp-session-id', 'mcp-protocol-version', 'last-event-id'}
RETURN = {'content-type', 'mcp-session-id', 'mcp-protocol-version', 'retry-after', 'allow'}


def digest(value): return hashlib.sha256(value.encode()).hexdigest()


def code_hash(code, salt): return hashlib.scrypt(code.encode(), salt=salt, n=2**14, r=8, p=1).hex()


def new_code(private):
    """Replace the owner's connection code and return it once; only its hash is kept."""
    code, salt = '-'.join(secrets.token_hex(3) for _ in range(5)), secrets.token_bytes(16)
    path = private / 'owner-code.json'
    path.touch(mode=0o600)
    path.write_text(json.dumps({'salt': salt.hex(), 'hash': code_hash(code, salt)}))
    return code


class Provider:
    """OAuth storage for one owner. The SDK validates PKCE, redirect URIs and client secrets."""

    def __init__(self, private, public):
        self.path, self.public = private / 'oauth.sqlite3', public
        self.resource = public + '/mcp'
        with self.db() as db:
            db.execute('CREATE TABLE IF NOT EXISTS oauth (kind TEXT, key TEXT, data TEXT, expiry REAL, PRIMARY KEY(kind,key))')
        self.path.chmod(0o600)

    def db(self): return sqlite3.connect(self.path)

    def put(self, kind, key, data, expiry):
        with self.db() as db:
            db.execute('DELETE FROM oauth WHERE expiry<?', (time.time(),))
            db.execute('INSERT OR REPLACE INTO oauth VALUES (?,?,?,?)', (kind, key, json.dumps(data), expiry))

    def get(self, kind, key, consume=False):
        with self.db() as db:
            db.execute('BEGIN IMMEDIATE')
            row = db.execute('SELECT data,expiry FROM oauth WHERE kind=? AND key=?', (kind, key)).fetchone()
            if not row or row[1] < time.time():
                return None
            if consume:
                db.execute('DELETE FROM oauth WHERE kind=? AND key=?', (kind, key))
            return json.loads(row[0])

    async def get_client(self, client_id):
        value = self.get('client', client_id)
        return OAuthClientInformationFull.model_validate(value) if value else None

    async def register_client(self, client):
        if not client.redirect_uris or not all(allowed_callback(uri) for uri in client.redirect_uris):
            raise RegistrationError('invalid_redirect_uri', 'Only the Claude and ChatGPT callback URLs are allowed')
        with self.db() as db:
            if db.execute("SELECT COUNT(*) FROM oauth WHERE kind='client' AND expiry>?", (time.time(),)).fetchone()[0] >= 200:
                raise RegistrationError('invalid_client_metadata', 'Registration capacity reached')
        # Registrations nobody approved expire in a day; approve() extends the used one.
        self.put('client', client.client_id, client.model_dump(mode='json'), time.time() + 86400)

    async def authorize(self, client, params):
        if params.resource and params.resource.rstrip('/') not in (self.resource, self.public):
            raise AuthorizeError('invalid_request', 'Wrong resource')
        flow = secrets.token_urlsafe(32)
        self.put('flow', flow, {'client_id': client.client_id, 'params': params.model_dump(mode='json'),
                                'csrf': secrets.token_urlsafe(32)}, time.time() + 600)
        return self.public + '/connect?' + urlencode({'flow': flow})

    def approve(self, flow):
        value = self.get('flow', flow, consume=True)
        if not value:
            raise ValueError('Expired authorization request')
        client = self.get('client', value['client_id'])
        if not client:
            raise ValueError('Unknown client')
        self.put('client', value['client_id'], client, time.time() + 10 * 365 * 86400)
        p, code = value['params'], secrets.token_urlsafe(32)
        record = AuthorizationCode(code=code, scopes=p.get('scopes') or [SCOPE], expires_at=time.time() + 120,
                                   client_id=value['client_id'], code_challenge=p['code_challenge'],
                                   redirect_uri=p['redirect_uri'],
                                   redirect_uri_provided_explicitly=p['redirect_uri_provided_explicitly'],
                                   resource=self.resource)
        self.put('code', digest(code), record.model_dump(mode='json', exclude={'code'}), record.expires_at)
        args = {'code': code}
        if p.get('state') is not None:
            args['state'] = p['state']
        return p['redirect_uri'] + '?' + urlencode(args)

    async def load_authorization_code(self, client, authorization_code):
        data = self.get('code', digest(authorization_code))
        if not data or data['client_id'] != client.client_id:
            return None
        return AuthorizationCode(code=authorization_code, **data)

    def mint(self, client_id, scopes, family):
        access, refresh = secrets.token_urlsafe(48), secrets.token_urlsafe(48)
        for kind, token, ttl in (('access', access, ACCESS_TTL), ('refresh', refresh, REFRESH_TTL)):
            self.put(kind, digest(token), {'client_id': client_id, 'scopes': scopes, 'family': family,
                                           'expires_at': int(time.time()) + ttl}, time.time() + ttl)
        return OAuthToken(access_token=access, expires_in=ACCESS_TTL, refresh_token=refresh, scope=' '.join(scopes))

    async def exchange_authorization_code(self, client, authorization_code):
        data = self.get('code', digest(authorization_code.code), consume=True)
        if not data or data['client_id'] != client.client_id:
            raise TokenError('invalid_grant', 'Code expired or already used')
        return self.mint(client.client_id, data['scopes'], secrets.token_urlsafe(24))

    async def load_refresh_token(self, client, refresh_token):
        data = self.get('refresh', digest(refresh_token))
        if not data or data['client_id'] != client.client_id:
            return None
        return RefreshToken(token=refresh_token, **{k: v for k, v in data.items() if k != 'family'})

    async def exchange_refresh_token(self, client, refresh_token, scopes):
        data = self.get('refresh', digest(refresh_token.token), consume=True)
        if not data or data['client_id'] != client.client_id:
            raise TokenError('invalid_grant', 'Refresh token expired or already used')
        self.revoke_family(data['family'])
        return self.mint(client.client_id, scopes or data['scopes'], data['family'])

    async def load_access_token(self, token):
        data = self.get('access', digest(token))
        return AccessToken(token=token, resource=self.resource,
                           **{k: v for k, v in data.items() if k != 'family'}) if data else None

    def revoke_family(self, family):
        with self.db() as db:
            db.execute("DELETE FROM oauth WHERE kind IN ('access','refresh') AND json_extract(data,'$.family')=?", (family,))

    async def revoke_token(self, token):
        for kind in ('access', 'refresh'):
            data = self.get(kind, digest(token.token))
            if data:
                self.revoke_family(data['family'])

    def revoke_all(self):
        with self.db() as db:
            db.execute('DELETE FROM oauth')


def page(body, status=200):
    # Chrome applies form-action to the redirect after the form post, so the callbacks are listed.
    csp = ("default-src 'none'; style-src 'unsafe-inline'; form-action 'self' " + ' '.join(CALLBACKS + CHATGPT_FORM_ACTIONS) +
           "; frame-ancestors 'none'; base-uri 'none'")
    return HTMLResponse('<!doctype html><html lang="ru"><meta charset="utf-8">'
                        '<meta name="viewport" content="width=device-width,initial-scale=1"><title>Почта для Claude</title>'
                        '<style>body{font:17px system-ui;background:#eef3f7;color:#142337;margin:0}'
                        'main{max-width:560px;margin:40px auto;padding:28px;background:#fff;border-radius:20px}'
                        'input,button{font:inherit;box-sizing:border-box;padding:12px;margin:8px 0;width:100%;'
                        'border:1px solid #aab9c8;border-radius:8px}button{background:#175bc9;color:#fff}</style><main>'
                        + body + '</main></html>', status_code=status,
                        headers={'Cache-Control': 'no-store', 'Referrer-Policy': 'same-origin', 'X-Frame-Options': 'DENY',
                                 'X-Content-Type-Options': 'nosniff', 'Content-Security-Policy': csp})


class AsgiEndpoint:
    """Lets a plain ASGI callable serve a Starlette Route (the path stays whole)."""

    def __init__(self, app): self.app = app

    async def __call__(self, scope, receive, send): await self.app(scope, receive, send)


def tool_result(request_id, value=None, error=None):
    if error is not None:
        result = {'content': [{'type': 'text', 'text': error}], 'isError': True}
    else:
        result = {'content': [{'type': 'text', 'text': json.dumps(value, ensure_ascii=False)}], 'structuredContent': value}
    return JSONResponse({'jsonrpc': '2.0', 'id': request_id, 'result': result}, headers={'Cache-Control': 'no-store'})


def add_tools(raw, content_type, tools):
    """Append the gateway's own tools to a tools/list answer (JSON or one SSE event)."""
    def patch(message):
        result = message.get('result') if isinstance(message, dict) else None
        if isinstance(result, dict) and isinstance(result.get('tools'), list) and not result.get('nextCursor'):
            known = {t.get('name') for t in result['tools']}
            result['tools'] += [t for t in tools if t['name'] not in known]
        return message
    if 'text/event-stream' in content_type:
        lines = raw.decode().split('\n')
        for index, line in enumerate(lines):
            if line.startswith('data:'):
                try:
                    lines[index] = 'data: ' + json.dumps(patch(json.loads(line[5:])), ensure_ascii=False)
                except ValueError:
                    pass
        return '\n'.join(lines).encode()
    try:
        return json.dumps(patch(json.loads(raw)), ensure_ascii=False).encode()
    except ValueError:
        return raw


def create_app(private, public, backend, *, transport=None, log=print, mail=None):
    public = public.rstrip('/')
    provider = Provider(private, public)
    attempts = []

    async def consent(request):
        flow = request.query_params.get('flow', '')
        value = provider.get('flow', flow)
        if not value:
            return page('<h1>Запрос истёк</h1><p>Начните подключение в Claude заново.</p>', 400)
        return page('<h1>Подключить почту к Claude?</h1><p>Claude сможет <b>читать, отправлять, переносить и удалять</b> '
                    'письма в подключённых ящиках. Продолжайте, только если подключение начали Вы.</p>'
                    '<form method="post" action="/connect"><input type="hidden" name="flow" value="' + html.escape(flow, quote=True) +
                    '"><input type="hidden" name="csrf" value="' + html.escape(value['csrf'], quote=True) +
                    '"><label>Код подключения<input name="code" type="password" autocomplete="off" required></label>'
                    '<button>Разрешить</button></form>')

    async def consent_post(request):
        now = time.monotonic()
        attempts[:] = [t for t in attempts if now - t < 60]
        if request.headers.get('origin') != public:
            return Response('Forbidden', 403)
        if len(attempts) >= 8:
            return Response('Too many attempts', 429, headers={'Retry-After': '60'})
        attempts.append(now)
        raw = await request.body()
        if len(raw) > 8192:
            return Response('Too large', 413)
        values = {k: v[0] for k, v in parse_qs(raw.decode(errors='replace')).items()}
        flow = values.get('flow', '')
        record = provider.get('flow', flow)
        if not record:
            return page('<h1>Запрос истёк</h1><p>Начните подключение в Claude заново.</p>', 400)
        if not hmac.compare_digest(record['csrf'].encode(), values.get('csrf', '').encode()):
            return Response('Invalid form', 400)
        try:
            saved = json.loads((private / 'owner-code.json').read_text())
            valid = hmac.compare_digest(code_hash(values.get('code', '').strip(), bytes.fromhex(saved['salt'])), saved['hash'])
        except (OSError, ValueError, KeyError):
            valid = False
        if not valid:
            log(json.dumps({'event': 'connect_denied'}), flush=True)
            return page('<h1>Код не подошёл</h1><p>Вернитесь назад и введите его ещё раз.</p>', 403)
        log(json.dumps({'event': 'connect_approved'}), flush=True)
        return RedirectResponse(provider.approve(flow), status_code=303,
                                headers={'Cache-Control': 'no-store', 'Referrer-Policy': 'no-referrer'})

    async def proxy(request):
        auth = request.headers.get('authorization', '')
        token = await provider.load_access_token(auth[7:]) if auth.startswith('Bearer ') else None
        if not token or SCOPE not in token.scopes:
            return Response('Unauthorized', 401, headers={'Cache-Control': 'no-store', 'WWW-Authenticate':
                            f'Bearer resource_metadata="{public}/.well-known/oauth-protected-resource/mcp"'})
        chunks, size = [], 0
        async for chunk in request.stream():
            size += len(chunk)
            if size > MAX_BODY:
                return Response('Request too large', 413)
            chunks.append(chunk)
        body = b''.join(chunks)
        # Audit trail: which tool was called, never its arguments.
        method, name, message = '', '', {}
        try:
            message = json.loads(body) if body else {}
            if isinstance(message, dict):
                method = str(message.get('method', ''))
                if method == 'tools/call':
                    name = str(message.get('params', {}).get('name', ''))
                    log(json.dumps({'event': 'tool', 'name': re.sub(r'[^\w.-]', '?', name)[:80]}), flush=True)
        except (ValueError, AttributeError):
            pass
        if mail is not None and method == 'tools/call' and name in mail_wait.TOOL_NAMES:
            try:
                value = await mail.call(name, message.get('params', {}).get('arguments') or {})
            except Exception as error:  # noqa: BLE001 - a tool error, not a dropped connection
                return tool_result(message.get('id'), error=f'{type(error).__name__}: {error}'[:500])
            return tool_result(message.get('id'), value)
        headers = {k: v for k, v in request.headers.items() if k.lower() in FORWARD}
        headers.update({'Authorization': 'Bearer ' + (private / 'backend-token').read_text().strip(),
                        'Accept-Encoding': 'identity'})
        client = httpx.AsyncClient(timeout=httpx.Timeout(130, connect=5), trust_env=False, transport=transport)
        if mail is not None and method == 'tools/list':
            try:
                result = await client.request(request.method, backend, headers=headers, content=body)
            except httpx.HTTPError:
                return Response('Mail service unavailable', 503)
            finally:
                await client.aclose()
            kind = result.headers.get('content-type', '')
            content = add_tools(result.content, kind, mail_wait.TOOLS) if result.status_code == 200 else result.content
            return Response(content, status_code=502 if result.status_code == 401 else result.status_code, headers={
                **{k: v for k, v in result.headers.items() if k.lower() in RETURN},
                'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff'})
        try:
            result = await client.send(client.build_request(request.method, backend, headers=headers, content=body), stream=True)
        except httpx.HTTPError:
            await client.aclose()
            return Response('Mail service unavailable', 503)

        async def stream():
            try:
                async for data in result.aiter_bytes():
                    yield data
            finally:
                await result.aclose()
                await client.aclose()
        # A backend 401 is our own misconfiguration: do not make Claude sign in again because of it.
        status = 502 if result.status_code == 401 else result.status_code
        return StreamingResponse(stream(), status_code=status, headers={
            **{k: v for k, v in result.headers.items() if k.lower() in RETURN},
            'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff'})

    async def health(request):
        return JSONResponse({'ready': (private / 'owner-code.json').exists()})

    routes = create_auth_routes(provider=provider, issuer_url=AnyHttpUrl(public),
                                client_registration_options=ClientRegistrationOptions(
                                    enabled=True, valid_scopes=[SCOPE], default_scopes=[SCOPE]),
                                revocation_options=RevocationOptions(enabled=True))
    routes += create_protected_resource_routes(resource_url=AnyHttpUrl(public + '/mcp'),
                                               authorization_servers=[AnyHttpUrl(public)], scopes_supported=[SCOPE])
    routes += [Route('/connect', consent, methods=['GET']), Route('/connect', consent_post, methods=['POST']),
               Route('/mcp', proxy, methods=['GET', 'POST', 'DELETE']), Route('/healthz', health)]
    if mail is not None:
        routes.append(Route('/wait/{wait_id}/{secret}', AsgiEndpoint(mail.app), methods=['GET', 'POST']))
    app = Starlette(routes=routes)
    app.state.provider = provider
    app.state.mail = mail
    return app


if __name__ == '__main__':
    os.umask(0o077)
    private = Path(os.environ['GATEWAY_PRIVATE'])
    if sys.argv[1:] == ['new-code']:
        print(new_code(private))
    elif sys.argv[1:] == ['disconnect-all']:
        Provider(private, '').revoke_all()
        print('All Claude connections removed')
    else:
        import uvicorn
        public = os.environ['GATEWAY_PUBLIC_URL'].rstrip('/')
        config = Path(os.environ.get('GATEWAY_MAIL_CONFIG') or Path(__file__).resolve().parent / 'mail' / 'config.json')
        mail = None
        if config.exists():   # new-mail subscriptions need IMAP access of their own
            mail = mail_wait.MailWaits(private, public, mail_wait.load_account(config, os.environ.get('GATEWAY_MAIL_ACCOUNT', '')))
        else:
            print(json.dumps({'event': 'mail_waits_off', 'reason': 'no mail config'}), flush=True)
        uvicorn.run(create_app(private, public, os.environ['GATEWAY_BACKEND'], mail=mail),
                    host='127.0.0.1', port=int(os.environ['GATEWAY_PORT']), access_log=False, log_level='critical')
