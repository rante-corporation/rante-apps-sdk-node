// Runs conformance/events.json (a copy of rante-apps-sdk/conformance/events.json): the lifecycle event cases every
// Rante Apps server SDK passes, in every language.
import { after, before, test } from 'node:test';
import assert from 'node:assert/strict';
import { RanteEventVerifier, challengeResponse } from '../src/index.js';
import { buildEventToken, eventContext, loadEventCases, resolveEvent, startLocalEventKeys } from './local-events.js';

const doc = loadEventCases();
let keys;
let shared;

before(async () => {
  keys = await startLocalEventKeys();
  shared = new RanteEventVerifier({ appId: doc.appId, issuer: doc.issuer, jwksUrl: keys.jwksUrl });
});

after(() => keys.close());

/** The event's fields as events.json writes them: times in Unix seconds. */
function asWritten(event, field) {
  return field === 'occurredAt' || field === 'issuedAt' ? event[field].getTime() / 1000 : event[field];
}

for (const testCase of doc.cases) {
  test(testCase.name, async () => {
    const now = Math.floor(Date.now() / 1000);
    const ctx = eventContext(doc, keys);
    const verifier = testCase.options
      ? new RanteEventVerifier({ appId: doc.appId, issuer: doc.issuer, jwksUrl: keys.jwksUrl, ...resolveEvent(testCase.options, ctx, now) })
      : shared;
    const token = buildEventToken(doc, testCase, keys, now);
    if (testCase.expect === null) {
      const event = await verifier.verify(token);
      for (const [field, value] of Object.entries(resolveEvent(testCase.event || {}, ctx, now))) {
        if (field === 'issuedAt') continue;
        assert.deepEqual(asWritten(event, field), value, field);
      }
      if (testCase.challengeResponse !== undefined) {
        assert.deepEqual(challengeResponse(event), resolveEvent(testCase.challengeResponse, ctx, now));
      }
    } else {
      await assert.rejects(verifier.verify(token), (error) => {
        assert.equal(error.err, testCase.expect, `got ${error.err}: ${error.message}`);
        return true;
      });
    }
  });
}
