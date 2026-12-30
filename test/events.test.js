import { after, before, test } from 'node:test';
import assert from 'node:assert/strict';
import {
  DEFAULT_EVENT_ISSUER, DEFAULT_EVENT_JWKS_URL, RanteEventError, RanteEventVerifier, challengeResponse, eventErrorBody
} from '../src/index.js';
import { buildEventToken, loadEventCases, startLocalEventKeys } from './local-events.js';

const doc = loadEventCases();
let keys;

before(async () => {
  // ec-2 is published later, by the key cache test.
  keys = await startLocalEventKeys({ publishSecond: false });
});

after(() => keys.close());

const nowSeconds = () => Math.floor(Date.now() / 1000);

function verifierFor(options = {}) {
  return new RanteEventVerifier({ appId: doc.appId, issuer: doc.issuer, jwksUrl: keys.jwksUrl, ...options });
}

/** The err of the RanteEventError the promise rejects with. */
async function errOf(promise) {
  try {
    await promise;
  } catch (error) {
    assert.ok(error instanceof RanteEventError, String(error));
    return error.err;
  }
  return assert.fail('the event was accepted');
}

test('the options are checked', () => {
  const bad = [
    {},
    { appId: 'contoso-app' },
    { appId: doc.appId, jwksUrl: 'http://keys.example.com/keys' },
    { appId: doc.appId, jwksUrl: 'keys' },
    { appId: doc.appId, issuer: '' },
    { appId: doc.appId, maxAgeSeconds: 0 },
    { appId: doc.appId, maxAgeSeconds: 1.5 },
    { appId: doc.appId, clockSkewSeconds: -1 },
    { appId: doc.appId, timeoutMs: 0 },
    { appId: doc.appId, clock: 'now' },
    { appId: doc.appId, fetch: 'fetch' }
  ];
  for (const options of bad) {
    assert.throws(() => new RanteEventVerifier(options), TypeError, JSON.stringify(options));
  }
  const verifier = new RanteEventVerifier({ appId: doc.appId.toUpperCase() });
  assert.equal(verifier.appId, doc.appId);
  assert.equal(verifier.jwksUrl, 'https://api.rante.com/api/v1/app-events/keys');
  assert.equal(verifier.issuer, 'https://api.rante.com/app-events');
  assert.equal(DEFAULT_EVENT_JWKS_URL, verifier.jwksUrl);
  assert.equal(DEFAULT_EVENT_ISSUER, verifier.issuer);
  assert.equal(new RanteEventVerifier({ appId: doc.appId, jwksUrl: 'http://localhost:8787/keys' }).jwksUrl, 'http://localhost:8787/keys');
});

test('keys are kept 10 minutes, and an unknown kid fetches them again at most once per 30 seconds', async () => {
  const start = Date.UTC(2027, 0, 4, 9, 0, 0);
  let nowMs = start;
  const at = (seconds) => {
    nowMs = start + seconds * 1000;
  };
  const token = (testCase = {}) => buildEventToken(doc, testCase, keys, Math.floor(nowMs / 1000));
  const verifier = verifierFor({ clock: () => nowMs });
  const base = keys.counts.jwks;
  const fetches = () => keys.counts.jwks - base;

  // Concurrent first calls share one fetch.
  await Promise.all([verifier.verify(token()), verifier.verify(token())]);
  assert.equal(fetches(), 1);

  // ec-2 is not published yet; once it is, the keys are not fetched again until 30 s after the last fetch.
  const second = { sign: 'es256-second' };
  at(1);
  assert.equal(await errOf(verifier.verify(token(second))), 'invalid_key');
  keys.publishSecondKey();
  at(29);
  assert.equal(await errOf(verifier.verify(token(second))), 'invalid_key');
  assert.equal(fetches(), 1);
  at(30);
  assert.equal((await verifier.verify(token(second))).type, 'app.uninstalled');
  assert.equal(fetches(), 2);

  // A kid that is in no JWKS: one fetch per 30 s at most.
  const unknown = { header: { kid: 'key-unknown' } };
  for (const seconds of [30, 45, 59]) {
    at(seconds);
    assert.equal(await errOf(verifier.verify(token(unknown))), 'invalid_key');
  }
  assert.equal(fetches(), 2);
  at(60);
  assert.equal(await errOf(verifier.verify(token(unknown))), 'invalid_key');
  assert.equal(fetches(), 3);

  // The keys fetched at 60 s are used for 10 minutes, then fetched again.
  at(659);
  await verifier.verify(token());
  assert.equal(fetches(), 3);
  at(660);
  await verifier.verify(token());
  assert.equal(fetches(), 4);
});

test('a key fetch that fails is invalid_key for that call, and the next call fetches again', async () => {
  let mode = 'throw';
  const verifier = verifierFor({
    fetch: async (url, init) => {
      if (mode === 'throw') throw new TypeError('fetch failed');
      if (mode === 'status') return new Response('unavailable', { status: 503 });
      if (mode === 'html') return new Response('<html></html>', { status: 200 });
      if (mode === 'no-keys') return Response.json({ keys: 'none' });
      return fetch(url, init);
    }
  });
  for (const failure of ['throw', 'status', 'html', 'no-keys']) {
    mode = failure;
    assert.equal(await errOf(verifier.verify(buildEventToken(doc, {}, keys, nowSeconds()))), 'invalid_key', failure);
  }
  mode = 'ok';
  assert.equal((await verifier.verify(buildEventToken(doc, {}, keys, nowSeconds()))).type, 'app.uninstalled');
});

test('only EC P-256 signing keys of the JWKS are used', async () => {
  const ec1 = keys.published[0];
  for (const change of [{ use: 'enc' }, { alg: 'ES384' }, { crv: 'P-384' }, { kty: 'OKP' }, { x: 'AAAA' }]) {
    const verifier = verifierFor({ fetch: async () => Response.json({ keys: [{ ...ec1, ...change }] }) });
    assert.equal(await errOf(verifier.verify(buildEventToken(doc, {}, keys, nowSeconds()))), 'invalid_key', JSON.stringify(change));
  }
});

test('malformed bodies are invalid_request', async () => {
  const b64 = (text) => Buffer.from(text).toString('base64url');
  const bodies = [
    undefined,
    42,
    'a.b.c',
    `${b64('[]')}.${b64('{}')}.`,
    `${b64('{"alg":"ES256"}')}.${b64('[1]')}.`,
    `${Buffer.from([0xff, 0xfe]).toString('base64url')}.${b64('{}')}.`,
    `${b64('{}')}.${b64('{}')}.a`
  ];
  const verifier = verifierFor();
  for (const body of bodies) {
    assert.equal(await errOf(verifier.verify(body)), 'invalid_request', String(body));
  }
});

test('challengeResponse answers app.events.verify only', async () => {
  const verifier = verifierFor();
  const verifyEvent = (data) => verifier.verify(buildEventToken(doc, {
    claims: { seq: 0, events: { 'urn:rante:app-events:app.events.verify': data } }
  }, keys, nowSeconds()));
  const refused = (error) => error instanceof RanteEventError && error.err === 'invalid_request';

  assert.deepEqual(challengeResponse(await verifyEvent({ challenge: 'q3mJ9xV2bN8kL5pR' })), { challenge: 'q3mJ9xV2bN8kL5pR' });
  for (const data of [{}, { challenge: '' }, { challenge: 7 }]) {
    const event = await verifyEvent(data);
    assert.throws(() => challengeResponse(event), refused, JSON.stringify(data));
  }
  const other = await verifier.verify(buildEventToken(doc, {}, keys, nowSeconds()));
  assert.throws(() => challengeResponse(other), refused);
});

test('eventErrorBody gives the RFC 8935 body', async () => {
  const error = await verifierFor().verify('not-a-token').catch((e) => e);
  assert.ok(error instanceof RanteEventError);
  assert.equal(error.status, 400);
  assert.equal(error.description, error.message);
  assert.deepEqual(eventErrorBody(error), { err: 'invalid_request', description: error.message });
  assert.equal(eventErrorBody(new Error('boom')).err, 'invalid_request');
});
