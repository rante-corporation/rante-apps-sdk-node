import { after, before, test } from 'node:test';
import assert from 'node:assert/strict';
import {
  FRAME_ANCESTORS, RanteAppTokenVerifier, RanteAppsError, getBearerToken, ranteAppAuth
} from '../src/index.js';
import { buildToken, loadCases, startLocalLogin } from './local-login.js';

const doc = loadCases();
const CLIENT = doc.clientId;
let login;

before(async () => {
  login = await startLocalLogin();
});

after(() => login.close());

function validToken(overrides = {}) {
  return buildToken(doc, { claims: overrides.claims, sign: overrides.sign }, login, Math.floor(Date.now() / 1000));
}

function fakeResponse() {
  return {
    statusCode: 200,
    headers: {},
    body: '',
    setHeader(name, value) { this.headers[name.toLowerCase()] = value; },
    end(body) { this.body = body || ''; }
  };
}

test('the options are checked', () => {
  const bad = [
    {},
    { clientId: 'contoso-app' },
    { clientId: CLIENT, authority: 'http://login.example.com' },
    { clientId: CLIENT, authority: 'https://login.example.com/tenant' },
    { clientId: CLIENT, algorithms: ['HS256'] },
    { clientId: CLIENT, algorithms: [] },
    { clientId: CLIENT, tenants: ['contoso'] },
    { clientId: CLIENT, clockSkew: -1 },
    { clientId: CLIENT, requiredScopes: ['two words'] }
  ];
  for (const options of bad) {
    assert.throws(() => new RanteAppTokenVerifier(options), (e) => e instanceof RanteAppsError && e.code === 'invalid_configuration',
      JSON.stringify(options));
  }
  assert.equal(new RanteAppTokenVerifier({ clientId: CLIENT.toUpperCase() }).clientId, CLIENT);
  assert.equal(new RanteAppTokenVerifier({ clientId: CLIENT }).authority, 'https://login.rante.com');
  assert.equal(new RanteAppTokenVerifier({ clientId: CLIENT, authority: 'http://localhost:8080/' }).authority, 'http://localhost:8080');
});

test('getBearerToken reads one bearer token', () => {
  assert.equal(getBearerToken('Bearer abc.def.ghi'), 'abc.def.ghi');
  assert.equal(getBearerToken('bearer   abc.def-_~+/='), 'abc.def-_~+/=');
  for (const value of [undefined, null, '', 'Basic dXNlcjpwYXNz', 'Bearer', 'Bearer a b', 'Bearer a,b', ['Bearer a']]) {
    assert.equal(getBearerToken(value), null, JSON.stringify(value));
  }
});

test('errors carry an HTTP status and a WWW-Authenticate value', () => {
  assert.equal(new RanteAppsError('missing_token', 'x').wwwAuthenticate, 'Bearer');
  assert.equal(new RanteAppsError('token_expired', 'The "token" expired.').wwwAuthenticate,
    'Bearer error="invalid_token", error_description="The \'token\' expired."');
  const scope = new RanteAppsError('insufficient_scope', 'x', { requiredScopes: ['user.read', 'auth.token'] });
  assert.equal(scope.status, 403);
  assert.equal(scope.wwwAuthenticate, 'Bearer error="insufficient_scope", scope="user.read auth.token"');
  assert.equal(new RanteAppsError('tenant_not_allowed', 'x').wwwAuthenticate, null);
  assert.equal(new RanteAppsError('network_error', 'x').status, 503);
  assert.equal(FRAME_ANCESTORS, 'frame-ancestors https://portal.rante.com');
});

test('the OpenID configuration and keys are fetched once and cached', async () => {
  const verifier = new RanteAppTokenVerifier({ clientId: CLIENT, authority: login.origin });
  const before = { ...login.counts };
  await verifier.verify(validToken());
  await verifier.verify(validToken());
  await Promise.all([verifier.verify(validToken()), verifier.verify(validToken())]);
  assert.equal(login.counts.discovery - before.discovery, 1);
  assert.equal(login.counts.jwks - before.jwks, 1);
});

test('a key published after the first fetch is picked up (key rotation)', async () => {
  const verifier = new RanteAppTokenVerifier({ clientId: CLIENT, authority: login.origin, jwksCooldownMs: 0 });
  await verifier.verify(validToken());
  login.publishSecondKey();
  const principal = await verifier.verify(validToken({ sign: 'key-2' }));
  assert.equal(principal.tenantId, doc.tenantId);
});

test('ES256 tokens are accepted when allowed', async () => {
  const verifier = new RanteAppTokenVerifier({ clientId: CLIENT, authority: login.origin, algorithms: ['RS256', 'ES256'] });
  const principal = await verifier.verify(validToken({ sign: 'es256' }));
  assert.equal(principal.userId, doc.userId);
});

test('lifecycle events (typ secevent+jwt) are refused, other typ values are not', async () => {
  const verifier = new RanteAppTokenVerifier({ clientId: CLIENT, authority: login.origin });
  const withTyp = (typ) => buildToken(doc, { header: { typ } }, login, Math.floor(Date.now() / 1000));
  for (const typ of ['secevent+jwt', 'application/secevent+jwt', 'SecEvent+JWT', 'APPLICATION/SECEVENT+JWT']) {
    await assert.rejects(verifier.verify(withTyp(typ)), { code: 'invalid_token' }, typ);
  }
  for (const typ of ['JWT', 'at+jwt', undefined]) {
    assert.equal((await verifier.verify(withTyp(typ))).tenantId, doc.tenantId, String(typ));
  }
});

test('the principal carries the claims', async () => {
  const verifier = new RanteAppTokenVerifier({ clientId: CLIENT, authority: login.origin });
  const p = await verifier.verify(validToken({ claims: { roles: ['Reader', 7], email: 'ada@example.com' } }));
  assert.equal(p.appId, CLIENT);
  assert.deepEqual([...p.roles], ['Reader']);
  assert.equal(p.email, 'ada@example.com');
  assert.ok(p.expiresAt instanceof Date && p.expiresAt > new Date());
  assert.ok(Object.isFrozen(p));
  assert.equal(p.claims.ver, '2.0');
});

test('discovery problems are reported as such', async () => {
  const status404 = new RanteAppTokenVerifier({ clientId: CLIENT, authority: 'https://login.example.com', fetch: async () => new Response('no', { status: 404 }) });
  await assert.rejects(status404.verify(validToken()), { code: 'discovery_failed' });
  const otherIssuer = new RanteAppTokenVerifier({
    clientId: CLIENT, authority: 'https://login.example.com',
    fetch: async () => Response.json({ issuer: 'https://evil.example/common/v2.0', jwks_uri: 'https://evil.example/keys' })
  });
  await assert.rejects(otherIssuer.verify(validToken()), { code: 'discovery_failed' });
  const down = new RanteAppTokenVerifier({ clientId: CLIENT, authority: 'https://login.example.com', fetch: async () => { throw new TypeError('fetch failed'); } });
  await assert.rejects(down.verify(validToken()), { code: 'network_error' });
  // A failed discovery is retried on the next call.
  let calls = 0;
  const flaky = new RanteAppTokenVerifier({
    clientId: CLIENT, authority: login.origin,
    fetch: async (url, init) => { calls++; if (calls === 1) throw new TypeError('fetch failed'); return fetch(url, init); }
  });
  await assert.rejects(flaky.verify(validToken()), { code: 'network_error' });
  assert.equal((await flaky.verify(validToken())).tenantId, doc.tenantId);
});

test('the middleware sets req.rante or answers with JSON and WWW-Authenticate', async () => {
  const verifier = new RanteAppTokenVerifier({ clientId: CLIENT, authority: login.origin, requiredScopes: ['user.read'] });
  const middleware = ranteAppAuth(verifier);

  const req = { headers: { authorization: `Bearer ${validToken()}` } };
  let nextCalled = false;
  await middleware(req, fakeResponse(), () => { nextCalled = true; });
  assert.equal(nextCalled, true);
  assert.equal(req.rante.userId, doc.userId);

  const missing = fakeResponse();
  await middleware({ headers: {} }, missing, () => assert.fail('next must not run'));
  assert.equal(missing.statusCode, 401);
  assert.equal(missing.headers['www-authenticate'], 'Bearer');
  assert.deepEqual(JSON.parse(missing.body), { error: 'missing_token', message: 'No access token was sent.' });

  const noScope = fakeResponse();
  await middleware({ headers: { authorization: `Bearer ${validToken({ claims: { scp: 'tenant.read' } })}` } }, noScope, () => assert.fail('next must not run'));
  assert.equal(noScope.statusCode, 403);
  assert.match(noScope.headers['www-authenticate'], /insufficient_scope/);

  let handled = null;
  const custom = ranteAppAuth(verifier, { onError: (error) => { handled = error.code; } });
  await custom({ headers: { authorization: 'Bearer x.y.z' } }, fakeResponse(), () => assert.fail('next must not run'));
  assert.equal(handled, 'invalid_token');
  assert.throws(() => ranteAppAuth({}), { code: 'invalid_configuration' });
});
