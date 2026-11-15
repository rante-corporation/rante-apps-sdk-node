// A local stand-in for Rante Login's key publishing, for the tests: the OpenID configuration and the JWKS on
// 127.0.0.1, with keys generated for the run, plus a signer that builds the tokens of conformance/tokens.json.

import { createHmac, generateKeyPairSync, sign } from 'node:crypto';
import { createServer } from 'node:http';
import { readFileSync } from 'node:fs';

const b64url = (buffer) => Buffer.from(buffer).toString('base64url');

export function loadCases() {
  return JSON.parse(readFileSync(new URL('./conformance/tokens.json', import.meta.url), 'utf8'));
}

export async function startLocalLogin() {
  const rsa1 = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const rsa2 = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const rsaOther = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const ec1 = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const jwk = (pair, kid, alg) => ({ ...pair.publicKey.export({ format: 'jwk' }), kid, alg, use: 'sig' });
  const published = [jwk(rsa1, 'key-1', 'RS256'), jwk(ec1, 'ec-1', 'ES256')];
  const counts = { discovery: 0, jwks: 0 };

  const server = createServer((req, res) => {
    const path = new URL(req.url, 'http://x').pathname;
    let body;
    if (path === '/common/v2.0/.well-known/openid-configuration') {
      counts.discovery++;
      body = { issuer: `${origin}/common/v2.0`, jwks_uri: `${origin}/common/discovery/v2.0/keys` };
    } else if (path === '/common/discovery/v2.0/keys') {
      counts.jwks++;
      body = { keys: published };
    } else {
      res.statusCode = 404;
      res.end();
      return;
    }
    res.setHeader('Content-Type', 'application/json');
    res.end(JSON.stringify(body));
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const origin = `http://127.0.0.1:${server.address().port}`;

  /** Signs header + claims. how: key-1 | key-2 | other-key | es256 | hs256-public-key | none */
  function token(header, claims, how = 'key-1') {
    const head = { ...header };
    if (how === 'es256') Object.assign(head, { alg: 'ES256', kid: 'ec-1' });
    if (how === 'hs256-public-key') head.alg = 'HS256';
    if (how === 'none') head.alg = 'none';
    if (how === 'key-2') head.kid = 'key-2';
    const input = `${b64url(JSON.stringify(head))}.${b64url(JSON.stringify(claims))}`;
    let signature;
    switch (how) {
      case 'none':
        signature = Buffer.alloc(0);
        break;
      case 'es256':
        signature = sign('sha256', Buffer.from(input), { key: ec1.privateKey, dsaEncoding: 'ieee-p1363' });
        break;
      case 'hs256-public-key':
        signature = createHmac('sha256', rsa1.publicKey.export({ type: 'spki', format: 'pem' })).update(input).digest();
        break;
      case 'other-key':
        signature = sign('sha256', Buffer.from(input), rsaOther.privateKey);
        break;
      case 'key-2':
        signature = sign('sha256', Buffer.from(input), rsa2.privateKey);
        break;
      default:
        signature = sign('sha256', Buffer.from(input), rsa1.privateKey);
    }
    return `${input}.${b64url(signature)}`;
  }

  return {
    origin,
    counts,
    token,
    publishSecondKey() {
      published.push(jwk(rsa2, 'key-2', 'RS256'));
    },
    close: () => new Promise((resolve) => server.close(resolve))
  };
}

/** Replaces the placeholders of conformance/tokens.json (see its description). */
export function resolve(value, ctx, now) {
  if (typeof value === 'string') {
    const m = /^\$now([+-]\d+)?$/.exec(value);
    if (m) return now + (m[1] ? Number(m[1]) : 0);
    return value
      .replace(/\$iss/g, '$authority/$tenantId/v2.0')
      .replace(/\$authority/g, ctx.authority)
      .replace(/\$CLIENTID/g, ctx.clientId.toUpperCase())
      .replace(/\$clientId/g, ctx.clientId)
      .replace(/\$TENANTID/g, ctx.tenantId.toUpperCase())
      .replace(/\$otherTenantId/g, ctx.otherTenantId)
      .replace(/\$tenantId/g, ctx.tenantId)
      .replace(/\$userId/g, ctx.userId);
  }
  if (Array.isArray(value)) return value.map((v) => resolve(v, ctx, now));
  if (value && typeof value === 'object') {
    return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, resolve(v, ctx, now)]));
  }
  return value;
}

/** Builds the token of one conformance case. */
export function buildToken(doc, testCase, login, now) {
  const ctx = { authority: login.origin, clientId: doc.clientId, tenantId: doc.tenantId, otherTenantId: doc.otherTenantId, userId: doc.userId };
  if (testCase.raw !== undefined) return testCase.raw;
  const header = resolve({ ...doc.header, ...(testCase.header || {}) }, ctx, now);
  const claims = resolve({ ...doc.claims }, ctx, now);
  for (const [k, v] of Object.entries(resolve(testCase.claims || {}, ctx, now))) {
    if (v === null) delete claims[k];
    else claims[k] = v;
  }
  let token = login.token(header, claims, testCase.sign || 'key-1');
  if (testCase.tamper) {
    const parts = token.split('.');
    parts[1] = b64url(JSON.stringify({ ...claims, oid: '00000000-aaaa-bbbb-cccc-000000000000' }));
    token = parts.join('.');
  }
  return token;
}
