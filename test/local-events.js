// A local stand-in for Rante's event key publishing, for the tests: the JWKS on 127.0.0.1, with keys generated for the
// run, plus a signer that builds the tokens of conformance/events.json.

import { createHash, createHmac, generateKeyPairSync, sign } from 'node:crypto';
import { createServer } from 'node:http';
import { readFileSync } from 'node:fs';

const b64url = (buffer) => Buffer.from(buffer).toString('base64url');

export function loadEventCases() {
  return JSON.parse(readFileSync(new URL('./conformance/events.json', import.meta.url), 'utf8'));
}

/** The RFC 7638 thumbprint of an EC public key: SHA-256 of its required members in lexicographic order. */
function thumbprint(jwk) {
  return b64url(createHash('sha256').update(JSON.stringify({ crv: jwk.crv, kty: jwk.kty, x: jwk.x, y: jwk.y })).digest());
}

function ecJwk(pair) {
  const { kty, crv, x, y } = pair.publicKey.export({ format: 'jwk' });
  return { kty, crv, x, y, kid: thumbprint({ kty, crv, x, y }), alg: 'ES256', use: 'sig' };
}

/**
 * Starts the JWKS: ec-1, ec-2 (unless publishSecond is false) and rsa-1. Set `status` to make it answer with an error.
 * @param {{ publishSecond?: boolean }} [options]
 */
export async function startLocalEventKeys(options = {}) {
  const ec1 = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const ec2 = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const other = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const rsa1 = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const first = ecJwk(ec1);
  const second = ecJwk(ec2);
  const published = [first, { ...rsa1.publicKey.export({ format: 'jwk' }), kid: 'rsa-1', alg: 'RS256', use: 'sig' }];
  if (options.publishSecond !== false) published.splice(1, 0, second);
  const counts = { jwks: 0 };

  const state = {
    status: 200,
    counts,
    published,
    kid: first.kid,
    kid2: second.kid,
    jwksUrl: '',
    token,
    publishSecondKey() {
      published.push(second);
    },
    close: () => new Promise((resolve) => server.close(resolve))
  };

  const server = createServer((req, res) => {
    if (new URL(req.url, 'http://x').pathname !== '/keys') {
      res.statusCode = 404;
      res.end();
      return;
    }
    counts.jwks++;
    res.statusCode = state.status;
    res.setHeader('Content-Type', 'application/json');
    res.end(state.status === 200 ? JSON.stringify({ keys: published }) : '{}');
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  state.jwksUrl = `http://127.0.0.1:${server.address().port}/keys`;

  /** Signs header + claims. how: es256 | es256-second | other-key | rs256 | hs256-public-key | none */
  function token(header, claims, how = 'es256') {
    const head = { ...header };
    if (how === 'es256-second') head.kid = second.kid;
    if (how === 'rs256') Object.assign(head, { alg: 'RS256', kid: 'rsa-1' });
    if (how === 'hs256-public-key') head.alg = 'HS256';
    if (how === 'none') head.alg = 'none';
    const input = `${b64url(JSON.stringify(head))}.${b64url(JSON.stringify(claims))}`;
    const es256 = (privateKey) => sign('sha256', Buffer.from(input), { key: privateKey, dsaEncoding: 'ieee-p1363' });
    let signature;
    switch (how) {
      case 'none':
        signature = Buffer.alloc(0);
        break;
      case 'es256-second':
        signature = es256(ec2.privateKey);
        break;
      case 'other-key':
        signature = es256(other.privateKey);
        break;
      case 'rs256':
        signature = sign('sha256', Buffer.from(input), rsa1.privateKey);
        break;
      case 'hs256-public-key':
        signature = createHmac('sha256', ec1.publicKey.export({ type: 'spki', format: 'pem' })).update(input).digest();
        break;
      default:
        signature = es256(ec1.privateKey);
    }
    return `${input}.${b64url(signature)}`;
  }

  return state;
}

/** The values the placeholders of conformance/events.json stand for. */
export function eventContext(doc, keys) {
  return { appId: doc.appId, tenantId: doc.tenantId, issuer: doc.issuer, kid: keys.kid, kid2: keys.kid2 };
}

/** Replaces the placeholders of conformance/events.json (see its description). */
export function resolveEvent(value, ctx, now) {
  if (typeof value === 'string') {
    const m = /^\$now([+-]\d+)?$/.exec(value);
    if (m) return now + (m[1] ? Number(m[1]) : 0);
    return value
      .replace(/\$APPID/g, ctx.appId.toUpperCase())
      .replace(/\$appId/g, ctx.appId)
      .replace(/\$tenantId/g, ctx.tenantId)
      .replace(/\$issuer/g, ctx.issuer)
      .replace(/\$kid2/g, ctx.kid2)
      .replace(/\$kid/g, ctx.kid);
  }
  if (Array.isArray(value)) return value.map((v) => resolveEvent(v, ctx, now));
  if (value && typeof value === 'object') {
    return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, resolveEvent(v, ctx, now)]));
  }
  return value;
}

/** Copies base, then sets every member of changes; a null member removes it. */
function merge(base, changes) {
  const result = { ...base };
  for (const [k, v] of Object.entries(changes || {})) {
    if (v === null) delete result[k];
    else result[k] = v;
  }
  return result;
}

/** Builds the token of one conformance case (or of a test's own case, with the same members). */
export function buildEventToken(doc, testCase, keys, now) {
  if (testCase.raw !== undefined) return testCase.raw;
  const ctx = eventContext(doc, keys);
  const header = merge(resolveEvent(doc.header, ctx, now), resolveEvent(testCase.header, ctx, now));
  const claims = merge(resolveEvent(doc.claims, ctx, now), resolveEvent(testCase.claims, ctx, now));
  if (testCase.pad !== undefined) claims.pad = 'a'.repeat(testCase.pad);
  let token = keys.token(header, claims, testCase.sign || 'es256');
  if (testCase.tamper) {
    const parts = token.split('.');
    parts[1] = b64url(JSON.stringify({ ...claims, seq: 1 }));
    token = parts.join('.');
  }
  return token;
}
