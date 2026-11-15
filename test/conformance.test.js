// Runs conformance/tokens.json (a copy of rante-apps-sdk/conformance/tokens.json): the cases every Rante Apps server
// SDK passes, in every language.
import { after, before, test } from 'node:test';
import assert from 'node:assert/strict';
import { RanteAppTokenVerifier } from '../src/index.js';
import { buildToken, loadCases, resolve, startLocalLogin } from './local-login.js';

const doc = loadCases();
let login;
let shared;

before(async () => {
  login = await startLocalLogin();
  shared = new RanteAppTokenVerifier({ clientId: doc.clientId, authority: login.origin });
});

after(() => login.close());

for (const testCase of doc.cases) {
  test(testCase.name, async () => {
    const now = Math.floor(Date.now() / 1000);
    const ctx = { authority: login.origin, clientId: doc.clientId, tenantId: doc.tenantId, otherTenantId: doc.otherTenantId, userId: doc.userId };
    const verifier = testCase.options
      ? new RanteAppTokenVerifier({ clientId: doc.clientId, authority: login.origin, ...resolve(testCase.options, ctx, now) })
      : shared;
    const token = buildToken(doc, testCase, login, now);
    if (testCase.expect === null) {
      const principal = await verifier.verify(token);
      for (const [field, value] of Object.entries(resolve(testCase.principal || {}, ctx, now))) {
        assert.deepEqual(Array.isArray(principal[field]) ? [...principal[field]] : principal[field], value, field);
      }
    } else {
      await assert.rejects(verifier.verify(token), (error) => {
        assert.equal(error.code, testCase.expect, `got ${error.code}: ${error.message}`);
        return true;
      });
    }
  });
}
