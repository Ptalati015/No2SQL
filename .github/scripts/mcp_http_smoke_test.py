#!/usr/bin/env python3
"""Black-box HTTP smoke test of the No2SQL server process (P2-11 of the 1.2.0 spec).

usage: python3 -I mcp_http_smoke_test.py [--timeout SECONDS] [--parts token,compression,idp,builtin] -- <command that starts No2SQL>
e.g.:  python3 -I .github/scripts/mcp_http_smoke_test.py -- dotnet No2SQL/bin/Release/net10.0/linux-x64/No2SQL.dll

Python 3 standard library only; the compression part needs Python 3.14 or later for zstd. The identity
provider part needs the openssl command. MongoDB is mongo_wire_stub.py, next to this script.

token        A static bearer token and a reachable MongoDB stub. /healthz; 401 with WWW-Authenticate without
             a token and with a wrong one; initialize; 10 tools, all read-only; list_databases and
             generate_sql_schema answer from the stub; a database outside NO2SQL_ALLOWED_DATABASES and an
             unknown tool are errors with a reason, and so is a system database; Host 400, Origin 403 (also "null"), wrong
             Content-Type 415, a body over 1 MiB 413; security headers and no Server header; one audit line
             per tool call with the token's fingerprint as caller; 429 with Retry-After once the
             per-token rate limit is used up; neither the token nor the connection string's canary in
             any log line or response; exit 0 after SIGTERM.
compression  The tools work with compressors=snappy, zlib and zstd, and the stub saw that compressor
             used. (1.0.1 to 1.1.2 failed every tool call with zlib; build and stdio smoke test could not
             see it.)
idp          An external identity provider (NO2SQL_OAUTH_AUTHORITY) served over https with a throwaway CA:
             the protected resource metadata names the public URL and the provider, exactly these keys;
             WWW-Authenticate points at it; a valid RS256 token works and its subject is the audit caller;
             a token for another audience, from another issuer, or expired gets 401 and no audit line.
builtin      The built-in sign-in (NO2SQL_OAUTH_BUILTIN): the authorization server metadata has exactly the
             R2 keys and offers none and private_key_jwt with asymmetric algorithms only; the protected
             resource metadata names the server itself; registration with a shared secret is refused, and
             one that asks for private_key_jwt gives a public client; a wrong owner password gets 401; a
             client assertion without a live code is answered like any unknown code, and one sent by a
             registered client is not looked at and does not replace its PKCE verifier; register,
             authorize, login, consent and token give an access token that lists the tools with "owner"
             as audit caller; the refresh token works; `No2SQL oauth revoke-all`, run as a separate
             process while the server runs, cuts off both within 2 s; the owner password is in no log line.
"""
import base64, hashlib, http.client, http.server, json, os, re, secrets, shutil, signal, socket, ssl
import subprocess, sys, tempfile, threading, time, urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
args = sys.argv[1:]
if '--' not in args:
    sys.exit(__doc__)
COMMAND = args[args.index('--') + 1:]
opts = args[:args.index('--')]
TIMEOUT = float(opts[opts.index('--timeout') + 1]) if '--timeout' in opts else 60.0
PARTS = (opts[opts.index('--parts') + 1] if '--parts' in opts else 'token,compression,idp,builtin').split(',')
MCPH = {'Accept': 'application/json, text/event-stream', 'MCP-Protocol-Version': '2025-06-18', 'Content-Type': 'application/json'}
failures = []


def check(ok, text):
    print(('  ok    ' if ok else '  FAIL  ') + text, flush=True)
    if not ok:
        failures.append(text)


def free_port():
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


def base_env(**extra):
    env = {k: v for k, v in os.environ.items() if not k.startswith('NO2SQL_')}
    env['NO2SQL_TRANSPORT'] = 'http'
    env.update(extra)
    return env


class Server:
    """One No2SQL HTTP process with stdout and stderr captured to files."""

    def __init__(self, env, work):
        self.port = free_port()
        self.base = f'http://127.0.0.1:{self.port}'
        env = {k: v.replace('{port}', str(self.port)) for k, v in env.items()}
        env['NO2SQL_HTTP_URLS'] = self.base
        self.env = env
        self.out = open(os.path.join(work, f'server-{self.port}.out'), 'w+')
        self.err = open(os.path.join(work, f'server-{self.port}.err'), 'w+')
        self.proc = subprocess.Popen(COMMAND, env=env, stdin=subprocess.DEVNULL, stdout=self.out, stderr=self.err)
        self.bodies = []
        deadline = time.time() + TIMEOUT
        while time.time() < deadline:
            if self.proc.poll() is not None:
                raise SystemExit(f'No2SQL exited with {self.proc.returncode} at start:\n{self.log()}')
            try:
                if self.request('GET', '/healthz')[0] == 200:
                    return
            except OSError:
                time.sleep(0.2)
        raise SystemExit('No2SQL did not answer /healthz in time:\n' + self.log())

    def request(self, method, path, body=None, headers=None, host=None, form=None):
        c = http.client.HTTPConnection('127.0.0.1', self.port, timeout=TIMEOUT)
        c.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
        h = {'Host': host or f'127.0.0.1:{self.port}'}
        h.update(headers or {})
        data = None
        if form is not None:
            data = urllib.parse.urlencode(form).encode()
            h['Content-Type'] = 'application/x-www-form-urlencoded'
        elif body is not None:
            data = body if isinstance(body, bytes) else json.dumps(body).encode()
            h.setdefault('Content-Type', 'application/json')
        if data is not None:
            h['Content-Length'] = str(len(data))
        for k, v in h.items():
            c.putheader(k, v)
        c.endheaders()
        try:
            if data is not None:
                c.send(data)
            r = c.getresponse()
            text = r.read().decode(errors='replace')
        except (BrokenPipeError, ConnectionResetError) as e:
            return 'reset', {}, str(e)
        finally:
            c.close()
        self.bodies.append(text + json.dumps(r.getheaders()))
        return r.status, {k.lower(): v for k, v in r.getheaders()}, text

    def rpc(self, bearer, method, params=None, rid=1, **kw):
        headers = dict(MCPH)
        if bearer:
            headers['Authorization'] = f'Bearer {bearer}'
        headers.update(kw.pop('headers', {}))
        s, h, t = self.request('POST', '/mcp', {'jsonrpc': '2.0', 'id': rid, 'method': method, 'params': params or {}}, headers, **kw)
        line = next((l[5:].strip() for l in t.splitlines() if l.startswith('data:')), t.strip())
        try:
            return s, h, json.loads(line)
        except ValueError:
            return s, h, {}

    def call_tool(self, bearer, name, arguments, rid=10):
        return self.rpc(bearer, 'tools/call', {'name': name, 'arguments': arguments}, rid)

    def log(self):
        self.out.flush(); self.err.flush()
        self.out.seek(0); self.err.seek(0)
        return self.out.read() + self.err.read()

    def audit(self):
        return [l for l in self.log().splitlines() if 'tool call:' in l]

    def stop(self):
        if self.proc.poll() is None:
            self.proc.send_signal(signal.SIGTERM)
        try:
            return self.proc.wait(timeout=TIMEOUT)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            return 'timeout'


def text_of(reply):
    return ''.join(c.get('text', '') for c in reply.get('result', {}).get('content', []))


def is_error(reply):
    return reply.get('result', {}).get('isError') is True or 'error' in reply


class Stub:
    """mongo_wire_stub.py on a free port."""

    def __init__(self, work, compressors='snappy,zlib,zstd'):
        self.port = free_port()
        self.err = open(os.path.join(work, f'stub-{self.port}.err'), 'w+')
        self.proc = subprocess.Popen([sys.executable, '-I', os.path.join(HERE, 'mongo_wire_stub.py'), str(self.port), '--compressors', compressors],
                                     stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=self.err)
        for _ in range(100):
            if 'ready' in self.text():
                return
            time.sleep(0.05)
        raise SystemExit('the MongoDB stub did not start: ' + self.text())

    def text(self):
        self.err.flush(); self.err.seek(0)
        return self.err.read()

    def used(self, name):
        return len(re.findall(rf'^compressed {name} ', self.text(), re.M))

    def stop(self):
        self.proc.terminate(); self.proc.wait(timeout=10)


def mongo_file(work, stub, canary, extra=''):
    path = os.path.join(work, f'mongo-{secrets.token_hex(4)}.txt')
    with open(path, 'w') as f:
        f.write(f'mongodb://127.0.0.1:{stub.port}/?directConnection=true&serverSelectionTimeoutMS=5000&appName={canary}{extra}\n')
    os.chmod(path, 0o600)
    return path


def no_secret(server, secrets_, label):
    blob = server.log() + ''.join(server.bodies)
    found = [name for name, value in secrets_.items() if value in blob]
    check(not found, f'{label}: {", ".join(secrets_)} in no log line and no response' + (f' (found: {found})' if found else ''))


def part_token(work):
    print('== token: static bearer token, MongoDB stub, hardening', flush=True)
    stub = Stub(work)
    token = f'{secrets.token_hex(16)}+{secrets.token_hex(8)}/{secrets.token_hex(8)}='  # the shape openssl rand -base64 gives
    canary = f'smoke{secrets.token_hex(8)}'
    limit = 25
    server = Server(base_env(NO2SQL_HTTP_TOKEN=token, NO2SQL_MONGO_FILE=mongo_file(work, stub, canary), NO2SQL_ALLOWED_DATABASES='shop',
                             NO2SQL_HTTP_RATE_LIMIT_PER_MINUTE=str(limit)), work)
    calls = 0
    try:
        s, h, t = server.request('GET', '/healthz')
        check(s == 200 and t == '{"status":"ok"}' and h.get('x-content-type-options') == 'nosniff' and 'server' not in h,
              f'/healthz {s} {t[:30]}, nosniff, no Server header')
        s, h, _ = server.rpc(None, 'initialize')
        check(s == 401 and h.get('www-authenticate', '').startswith('Bearer'), f'/mcp without a token: {s}, WWW-Authenticate {h.get("www-authenticate")!r}')
        s, h, _ = server.rpc(secrets.token_urlsafe(40), 'initialize')
        check(s == 401 and 'invalid_token' in h.get('www-authenticate', ''), f'/mcp with a wrong token: {s}')
        s, h, r = server.rpc(token, 'initialize', {'protocolVersion': '2025-06-18', 'capabilities': {}, 'clientInfo': {'name': 'smoke', 'version': '1'}})
        info = r.get('result', {}).get('serverInfo', {})
        check(s == 200 and info.get('name') == 'No2SQL' and info.get('version'), f'initialize {s}: {info}')
        check(h.get('x-content-type-options') == 'nosniff' and h.get('x-frame-options') == 'DENY' and h.get('referrer-policy') == 'no-referrer'
              and "frame-ancestors 'none'" in h.get('content-security-policy', '') and 'no-store' in h.get('cache-control', '')
              and 'server' not in h and 'strict-transport-security' not in h,
              '/mcp security headers (nosniff, DENY, no-referrer, CSP frame-ancestors, no-store), no Server, no HSTS on plain http')
        s, _, r = server.rpc(token, 'tools/list', rid=2)
        tools = r.get('result', {}).get('tools', [])
        check(len(tools) == 10, f'tools/list: {len(tools)} tools')
        check(all(t.get('annotations', {}).get('readOnlyHint') is True and t['annotations'].get('destructiveHint') is False for t in tools),
              'every tool is annotated read-only and not destructive')
        s, _, r = server.call_tool(token, 'list_databases', {}); calls += 1
        check(s == 200 and not is_error(r) and 'shop' in text_of(r), f'list_databases answers from the stub: {text_of(r)[:50]!r}')
        s, _, r = server.call_tool(token, 'generate_sql_schema', {'databaseName': 'shop'}); calls += 1
        check(s == 200 and not is_error(r) and 'CREATE TABLE' in text_of(r), 'generate_sql_schema shop returns CREATE TABLE statements')
        s, _, r = server.call_tool(token, 'generate_sql_schema', {'databaseName': 'inventory'}); calls += 1
        check(is_error(r) and 'NO2SQL_ALLOWED_DATABASES' in text_of(r), f'a database outside the allow-list is an error with its reason: {text_of(r)[:80]!r}')
        s, _, r = server.call_tool(token, 'generate_sql_schema', {'databaseName': 'admin'}); calls += 1
        check(is_error(r) and 'system database' in text_of(r), f'a system database (admin) is an error with its reason: {text_of(r)[:80]!r}')
        s, _, r = server.call_tool(token, 'no_such_tool', {}); calls += 1
        check(is_error(r), f'an unknown tool is an error: {json.dumps(r)[:100]}')
        s, _, _ = server.rpc(token, 'tools/list', host='evil.example')
        check(s == 400, f'a foreign Host header: {s}')
        s, _, _ = server.rpc(token, 'tools/list', headers={'Origin': 'https://evil.example'})
        check(s == 403, f'a foreign Origin: {s}')
        s, _, _ = server.rpc(token, 'tools/list', headers={'Origin': 'null'})
        check(s == 403, f'Origin null: {s}')
        s, _, _ = server.rpc(token, 'tools/list', headers={'Content-Type': 'text/plain'})
        check(s == 415, f'Content-Type text/plain: {s}')
        big = {'jsonrpc': '2.0', 'id': 3, 'method': 'tools/list', 'params': {'pad': ''}}
        big['params']['pad'] = 'x' * (1048577 - len(json.dumps(big).encode()))
        s, _, _ = server.request('POST', '/mcp', json.dumps(big).encode(), {**MCPH, 'Authorization': f'Bearer {token}'})
        check(s in (413, 'reset'), f'a body of 1 MiB + 1 byte: {s}')
        audit = server.audit()
        fingerprint = hashlib.sha256(token.encode()).hexdigest()[:8]
        check(len(audit) == calls and all(f'caller="static-token:{fingerprint}"' in l for l in audit),
              f'one audit line per tool call ({len(audit)} of {calls}), caller is the token fingerprint')
        statuses = []
        for i in range(limit + 5):
            s, h, _ = server.rpc(token, 'tools/list', rid=100 + i)
            statuses.append(s)
            if s == 429:
                break
        check(statuses[-1] == 429 and int(h.get('retry-after', '0')) >= 1,
              f'429 with Retry-After {h.get("retry-after")} after {len(statuses)} more requests (limit {limit} a minute)')
    finally:
        code = server.stop()
        stub.stop()
    check(code == 0, f'exit {code} after SIGTERM')
    no_secret(server, {'the token': token, 'the connection string canary': canary}, 'token')


def part_compression(work):
    print('== compression: snappy, zlib and zstd against the stub', flush=True)
    if sys.version_info < (3, 14):
        check(False, f'zstd needs Python 3.14 or later for the stub (this is {sys.version.split()[0]})')
    stub = Stub(work)
    token = secrets.token_urlsafe(32)
    try:
        for name in ('snappy', 'zlib', 'zstd'):
            before = stub.used(name)
            server = Server(base_env(NO2SQL_HTTP_TOKEN=token, NO2SQL_MONGO_FILE=mongo_file(work, stub, 'smoke', f'&compressors={name}')), work)
            try:
                _, _, a = server.call_tool(token, 'list_databases', {})
                _, _, b = server.call_tool(token, 'generate_sql_schema', {'databaseName': 'shop'})
            finally:
                server.stop()
            used = stub.used(name) - before
            check(not is_error(a) and not is_error(b) and 'CREATE TABLE' in text_of(b) and used > 0,
                  f'compressors={name}: both tools answer, {used} compressed replies' + ('' if not is_error(a) else f' ({text_of(a)[:80]!r})'))
            check('TypeLoadException' not in server.log(), f'compressors={name}: no TypeLoadException in the log')
    finally:
        stub.stop()


def part_idp(work):
    print('== idp: external identity provider over https', flush=True)
    if not shutil.which('openssl'):
        check(False, 'the idp part needs the openssl command')
        return
    d = os.path.join(work, 'idp'); os.makedirs(d)
    sh = lambda *a: subprocess.run(a, check=True, capture_output=True, cwd=d)
    b64u = lambda b: base64.urlsafe_b64encode(b).rstrip(b'=').decode()
    sh('openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', 'ca.key', '-out', 'ca.pem', '-days', '1', '-subj', '/CN=no2sql-smoke-ca')
    sh('openssl', 'req', '-newkey', 'rsa:2048', '-nodes', '-keyout', 'srv.key', '-out', 'srv.csr', '-subj', '/CN=localhost')
    with open(os.path.join(d, 'ext.cnf'), 'w') as f:
        f.write('subjectAltName=DNS:localhost\nbasicConstraints=CA:FALSE\n')
    sh('openssl', 'x509', '-req', '-in', 'srv.csr', '-CA', 'ca.pem', '-CAkey', 'ca.key', '-CAcreateserial', '-out', 'srv.pem', '-days', '1', '-extfile', 'ext.cnf')
    sh('openssl', 'genrsa', '-out', 'sign.key', '2048')
    modulus = subprocess.run(['openssl', 'rsa', '-in', 'sign.key', '-noout', '-modulus'], capture_output=True, text=True, cwd=d).stdout.strip().split('=')[1]
    jwk = {'kty': 'RSA', 'kid': 'k1', 'use': 'sig', 'alg': 'RS256', 'n': b64u(bytes.fromhex(modulus)), 'e': 'AQAB'}
    idp_port = free_port()
    authority = f'https://localhost:{idp_port}/'

    class IdP(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            if self.path == '/.well-known/openid-configuration':
                body = {'issuer': authority, 'jwks_uri': authority + 'jwks', 'authorization_endpoint': authority + 'authorize', 'token_endpoint': authority + 'token'}
            elif self.path == '/jwks':
                body = {'keys': [jwk]}
            else:
                self.send_response(404); self.end_headers(); return
            data = json.dumps(body).encode()
            self.send_response(200); self.send_header('Content-Type', 'application/json'); self.send_header('Content-Length', str(len(data)))
            self.end_headers(); self.wfile.write(data)

    idp = http.server.ThreadingHTTPServer(('127.0.0.1', idp_port), IdP)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(os.path.join(d, 'srv.pem'), os.path.join(d, 'srv.key'))
    idp.socket = ctx.wrap_socket(idp.socket, server_side=True)
    threading.Thread(target=idp.serve_forever, daemon=True).start()
    subject = f'smoke-user-{secrets.token_hex(4)}'

    def token(aud, iss=authority, exp_in=600):
        now = int(time.time())
        head = b64u(json.dumps({'alg': 'RS256', 'kid': 'k1', 'typ': 'at+jwt'}).encode())
        body = b64u(json.dumps({'iss': iss, 'aud': aud, 'sub': subject, 'scope': 'mcp:tools', 'iat': now, 'nbf': now - 120 if exp_in < 0 else now, 'exp': now + exp_in}).encode())
        sig = subprocess.run(['openssl', 'dgst', '-sha256', '-sign', 'sign.key'], input=f'{head}.{body}'.encode(), capture_output=True, cwd=d, check=True).stdout
        return f'{head}.{body}.{b64u(sig)}'

    server = Server(base_env(NO2SQL_OAUTH_AUTHORITY=authority, NO2SQL_PUBLIC_URL='http://127.0.0.1:{port}', SSL_CERT_FILE=os.path.join(d, 'ca.pem'),
                             NO_PROXY='localhost,127.0.0.1', no_proxy='localhost,127.0.0.1'), work)
    public = server.base
    good = token(public + '/mcp')
    try:
        s, _, t = server.request('GET', '/.well-known/oauth-protected-resource/mcp')
        prm = json.loads(t) if s == 200 else {}
        check(s == 200 and set(prm) == {'resource', 'authorization_servers', 'scopes_supported', 'bearer_methods_supported', 'resource_name'}
              and prm.get('resource') == public + '/mcp' and [a.rstrip('/') for a in prm.get('authorization_servers', [])] == [authority.rstrip('/')],
              f'protected resource metadata: {s} {prm}')
        s, h, _ = server.rpc(None, 'tools/list')
        check(s == 401 and f'resource_metadata="{public}/.well-known/oauth-protected-resource/mcp"' in h.get('www-authenticate', ''),
              f'no token: {s}, WWW-Authenticate {h.get("www-authenticate")!r}')
        s, _, r = server.call_tool(good, 'test_connectivity', {})
        check(s == 200 and not is_error(r), f'a valid RS256 token from the provider: {s}')
        check(server.audit() and f'caller="{subject}"' in server.audit()[-1], 'the audit line names the token subject as caller')
        lines = len(server.audit())
        for label, bad in (('a token for another audience', token('https://other.example/mcp')), ('a token from another issuer', token(public + '/mcp', iss='https://issuer.example/')),
                           ('an expired token', token(public + '/mcp', exp_in=-600))):
            s, h, _ = server.call_tool(bad, 'test_connectivity', {})
            check(s == 401 and 'invalid_token' in h.get('www-authenticate', ''), f'{label}: {s}')
        check(len(server.audit()) == lines, 'refused calls write no audit line')
    finally:
        code = server.stop()
        idp.shutdown()
    check(code == 0, f'exit {code} after SIGTERM')
    no_secret(server, {'the access token': good}, 'idp')


def assertion(client_id, audience):
    """A client assertion in the right form, signed by nobody: 64 random bytes in place of an ES256 signature."""
    def part(value):
        return base64.urlsafe_b64encode(value if isinstance(value, bytes) else json.dumps(value).encode()).rstrip(b'=').decode()
    now = int(time.time())
    claims = {'iss': client_id, 'sub': client_id, 'aud': audience, 'iat': now, 'exp': now + 60, 'jti': secrets.token_hex(16)}
    return '.'.join([part({'alg': 'ES256', 'kid': 'smoke', 'typ': 'JWT'}), part(claims), part(secrets.token_bytes(64))])


def part_builtin(work):
    print('== builtin: the built-in sign-in', flush=True)
    password = secrets.token_urlsafe(24)
    data = os.path.join(work, 'oauth-data')
    server = Server(base_env(NO2SQL_OAUTH_BUILTIN='true', NO2SQL_OWNER_PASSWORD=password, NO2SQL_PUBLIC_URL='http://127.0.0.1:{port}', NO2SQL_DATA_DIR=data,
                             HOME=work), work)
    public = server.base
    redirect = 'http://127.0.0.1:53682/callback'
    tokens = {}

    def hidden(html, name):
        m = re.search(r'name="%s"\s+value="([^"]*)"' % name, html) or re.search(r'value="([^"]*)"\s+name="%s"' % name, html)
        return m.group(1) if m else ''

    def authorize(client_id, verifier):
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b'=').decode()
        q = urllib.parse.urlencode({'response_type': 'code', 'client_id': client_id, 'redirect_uri': redirect, 'code_challenge': challenge,
                                    'code_challenge_method': 'S256', 'resource': public + '/mcp', 'scope': 'mcp:tools offline_access', 'state': 'smoke'})
        return server.request('GET', '/authorize?' + q)

    try:
        s, _, t = server.request('GET', '/.well-known/oauth-authorization-server')
        meta = json.loads(t) if s == 200 else {}
        keys = ['issuer', 'authorization_endpoint', 'token_endpoint', 'jwks_uri', 'registration_endpoint', 'scopes_supported', 'response_types_supported',
                'grant_types_supported', 'code_challenge_methods_supported', 'token_endpoint_auth_methods_supported',
                'token_endpoint_auth_signing_alg_values_supported', 'client_id_metadata_document_supported']
        check(s == 200 and list(meta) == keys and meta['issuer'] == public and meta['token_endpoint'] == public + '/token'
              and meta['code_challenge_methods_supported'] == ['S256'],
              f'authorization server metadata has exactly the R2 keys, issuer {meta.get("issuer")}')
        algs = meta.get('token_endpoint_auth_signing_alg_values_supported', [])
        check(meta.get('token_endpoint_auth_methods_supported') == ['none', 'private_key_jwt'] and len(algs) == 9
              and all(a[:2] in ('RS', 'PS', 'ES') for a in algs),
              f'the metadata offers none and private_key_jwt, with asymmetric algorithms only: {algs}')
        s, _, t = server.request('GET', '/.well-known/oauth-protected-resource/mcp')
        prm = json.loads(t) if s == 200 else {}
        check(prm.get('resource') == public + '/mcp' and prm.get('authorization_servers') == [public], f'protected resource metadata names this server: {prm}')
        s, h, _ = server.rpc(None, 'tools/list')
        check(s == 401 and 'resource_metadata=' in h.get('www-authenticate', ''), f'no token: {s}')
        s, _, t = server.request('POST', '/register', {'redirect_uris': [redirect], 'client_name': 'Smoke', 'token_endpoint_auth_method': 'none'})
        client_id = json.loads(t).get('client_id') if s == 201 else None
        check(s == 201 and client_id, f'dynamic client registration: {s}')
        refused = [server.request('POST', '/register', {'redirect_uris': [redirect], 'token_endpoint_auth_method': m})[0]
                   for m in ('client_secret_basic', 'client_secret_post', 'client_secret_jwt')]
        check(refused == [400] * 3, f'registration with a shared secret is still refused: {refused}')
        s, _, t = server.request('POST', '/register', {'redirect_uris': [redirect], 'client_name': 'Smoke keys', 'token_endpoint_auth_method': 'private_key_jwt',
                                                       'jwks_uri': 'https://keys.example.net/jwks.json'})
        asked = json.loads(t) if s == 201 else {}
        check(s == 201 and asked.get('token_endpoint_auth_method') == 'none' and 'jwks_uri' not in asked,
              f'registration that asks for private_key_jwt gives a public client: {s} {asked.get("token_endpoint_auth_method")}')
        verifier = base64.urlsafe_b64encode(secrets.token_bytes(32)).rstrip(b'=').decode()
        s, _, page = authorize(client_id, verifier)
        s, _, _ = server.request('POST', '/login', headers={'Origin': public}, form={'request': hidden(page, 'request'), 'csrf': hidden(page, 'csrf'), 'password': 'not-the-password-' + secrets.token_hex(4)})
        check(s == 401, f'a wrong owner password: {s}')
        s, _, page = authorize(client_id, verifier)
        s, h, consent = server.request('POST', '/login', headers={'Origin': public}, form={'request': hidden(page, 'request'), 'csrf': hidden(page, 'csrf'), 'password': password})
        cookie = h.get('set-cookie', '').split(';')[0]
        s, h, _ = server.request('POST', '/consent', headers={'Origin': public, 'Cookie': cookie},
                                 form={'request': hidden(consent, 'request'), 'csrf': hidden(consent, 'csrf'), 'decision': 'approve'})
        code = urllib.parse.parse_qs(urllib.parse.urlparse(h.get('location', '')).query).get('code', [''])[0]
        # Client assertions (private_key_jwt). A client that has to send one needs a metadata document on a
        # public https host, so the unit tests cover those. Here, with a registered client: an assertion
        # that comes without a live code is answered like any unknown code, and one that comes with the
        # code is not looked at, because a registered client is a public client.
        exchange = {'grant_type': 'authorization_code', 'code': code, 'code_verifier': verifier, 'client_id': client_id,
                    'redirect_uri': redirect, 'resource': public + '/mcp'}
        asserted = {'client_assertion_type': 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer', 'client_assertion': assertion(client_id, public + '/token')}
        s, _, t = server.request('POST', '/token', form={**exchange, **asserted, 'code': secrets.token_urlsafe(32)})
        check(s == 400 and '"invalid_grant"' in t, f'a client assertion without a live code is answered like any unknown code: {s} {t[:120]}')
        s, _, t = server.request('POST', '/token', form={**exchange, **asserted, 'code_verifier': base64.urlsafe_b64encode(secrets.token_bytes(32)).rstrip(b'=').decode()})
        check(s == 400 and '"invalid_grant"' in t, f'a client assertion does not replace the PKCE verifier of a registered client: {s} {t[:120]}')
        s, _, page = authorize(client_id, verifier)
        s, h, consent = server.request('POST', '/login', headers={'Origin': public}, form={'request': hidden(page, 'request'), 'csrf': hidden(page, 'csrf'), 'password': password})
        cookie = h.get('set-cookie', '').split(';')[0]
        s, h, _ = server.request('POST', '/consent', headers={'Origin': public, 'Cookie': cookie},
                                 form={'request': hidden(consent, 'request'), 'csrf': hidden(consent, 'csrf'), 'decision': 'approve'})
        code = urllib.parse.parse_qs(urllib.parse.urlparse(h.get('location', '')).query).get('code', [''])[0]
        exchange['code'] = code
        del exchange['client_id']    # a client that believes it authenticates may leave it out: the assertion's iss stands in
        s, _, t = server.request('POST', '/token', form={**exchange, **asserted})
        tokens = json.loads(t) if s == 200 else {}
        check(s == 200 and tokens.get('token_type') == 'Bearer' and tokens.get('refresh_token'),
              f'login, consent and the token exchange, with an assertion the registered client need not send and no client_id: {s}')
        s, _, r = server.rpc(tokens.get('access_token'), 'tools/list', rid=2)
        check(s == 200 and len(r.get('result', {}).get('tools', [])) == 10, f'the access token lists the tools: {s}')
        server.call_tool(tokens.get('access_token'), 'test_connectivity', {})
        check(server.audit() and 'caller="owner"' in server.audit()[-1], 'the audit line names "owner" as caller')
        s, _, t = server.request('POST', '/token', form={'grant_type': 'refresh_token', 'refresh_token': tokens.get('refresh_token', ''), 'client_id': client_id})
        refreshed = json.loads(t) if s == 200 else {}
        check(s == 200 and server.rpc(refreshed.get('access_token'), 'tools/list', rid=3)[0] == 200, f'the refresh token gives a working access token: {s}')
        cli = subprocess.run(COMMAND + ['oauth', 'revoke-all'], env=server.env, capture_output=True, text=True, timeout=TIMEOUT)
        check(cli.returncode == 0, f'`No2SQL oauth revoke-all` as a separate process: exit {cli.returncode} {cli.stdout.strip()[:80]}')
        # The server re-reads the signing key at most once a second; the guide promises "within a second".
        started, s = time.time(), None
        while time.time() - started < 2.0:
            s = server.rpc(refreshed.get('access_token'), 'tools/list', rid=4)[0]
            if s == 401:
                break
            time.sleep(0.1)
        check(s == 401, f'within 2 s of revoke-all the access token gets {s} [{time.time() - started:.1f} s]')
        s, _, t = server.request('POST', '/token', form={'grant_type': 'refresh_token', 'refresh_token': refreshed.get('refresh_token', ''), 'client_id': client_id})
        check(s == 400 and 'invalid_grant' in t, f'and the refresh token is refused: {s}')
    finally:
        code = server.stop()
    check(code == 0, f'exit {code} after SIGTERM')
    no_secret(server, {'the owner password': password}, 'builtin')


def main():
    work = tempfile.mkdtemp(prefix='no2sql-http-smoke-')
    try:
        for part in PARTS:
            {'token': part_token, 'compression': part_compression, 'idp': part_idp, 'builtin': part_builtin}[part](work)
    finally:
        shutil.rmtree(work, ignore_errors=True)
    if failures:
        print(f'MCP HTTP smoke test FAILED ({len(failures)}):', *failures, sep='\n  ')
        sys.exit(1)
    print('MCP HTTP smoke test passed')


main()
