# Rante Apps server SDK for Node.js

Check, on your server, the access tokens your Rante app's frontend gets from
[`Rante.getAccessToken()`](https://github.com/rante-corporation/rante-apps-sdk/tree/main/packages/sdk), and find out
who and which tenant each request is for. Built on [jose](https://github.com/panva/jose). Node.js 20.19 or later.
It also checks the [lifecycle events](#lifecycle-events) Rante sends your app's server.

What a token contains and what is checked: [docs/tokens.md](https://github.com/rante-corporation/rante-apps-sdk/blob/main/docs/tokens.md).
The same checks, error codes and test cases exist for [Python](https://github.com/rante-corporation/rante-apps-sdk-python),
[.NET](https://github.com/rante-corporation/rante-apps-sdk-dotnet), [Java](https://github.com/rante-corporation/rante-apps-sdk-java),
[Go](https://github.com/rante-corporation/rante-apps-sdk-go) and [PHP](https://github.com/rante-corporation/rante-apps-sdk-php).

Status: 0.1.0. Rante's hosting of apps is being built to this design; tokens are issued once it is live.

## Install

From GitHub (not published to npm yet):

```bash
npm install github:rante-corporation/rante-apps-sdk-node
```

## Use

```js
import { RanteAppTokenVerifier, getBearerToken } from '@rante/apps-server';

// One verifier per app, created once: it caches Rante Login's signing keys.
const verifier = new RanteAppTokenVerifier({ clientId: process.env.RANTE_CLIENT_ID });

const principal = await verifier.verify(getBearerToken(request.headers.authorization) ?? '');
principal.userId;   // the person (oid)
principal.tenantId; // the customer's tenant (tid)
principal.scopes;   // what the tenant granted, e.g. ['user.read', 'tenant.read', 'auth.token']
```

### Express

```js
import express from 'express';
import { RanteAppTokenVerifier, ranteAppAuth, FRAME_ANCESTORS } from '@rante/apps-server';

const app = express();
const verifier = new RanteAppTokenVerifier({ clientId: process.env.RANTE_CLIENT_ID });

app.use((req, res, next) => {
  res.setHeader('Content-Security-Policy', FRAME_ANCESTORS); // only Rante may frame your pages
  next();
});

app.get('/api/me', ranteAppAuth(verifier), (req, res) => {
  res.json({ userId: req.rante.userId, tenantId: req.rante.tenantId, name: req.rante.name });
});
```

`ranteAppAuth` puts the principal on `req.rante`. When the token is missing or refused it answers with the error's
status (401, 403 or 503), a JSON body `{ "error": "<code>", "message": "..." }` and a `WWW-Authenticate` header; pass
`{ onError(error, req, res, next) }` to answer yourself. It works with plain `node:http` handlers too.

## Options

| Option | Default | |
|---|---|---|
| `clientId` | (required) | Your app's Application (client) ID. |
| `tenants` | any tenant | Accept tokens of these tenants only (`tenant_not_allowed` otherwise). |
| `requiredScopes` | none | Scopes every token must have (`insufficient_scope` otherwise). |
| `extraAudiences` | none | Audiences accepted besides the client ID, such as `api://{clientId}`. |
| `authority` | `https://login.rante.com` | http is accepted for localhost only, for tests. |
| `clockSkew` | `60` | Seconds of clock difference tolerated for `exp`, `nbf` and `iat`. |
| `algorithms` | `['RS256']` | `RS256` and `ES256` are supported. |
| `timeoutMs` | `5000` | Timeout of each request to Rante Login. |
| `jwksCooldownMs` | `30000` | Minimum time between two key fetches (an unknown `kid` triggers one). |
| `jwksCacheMaxAgeMs` | `600000` | How long fetched keys are used before they are fetched again. |
| `fetch` | `globalThis.fetch` | For proxies or tests. |

## The principal

| Field | From | |
|---|---|---|
| `userId` | `oid` | the person's object ID in the tenant |
| `tenantId` | `tid` | the customer's tenant |
| `subject` | `sub` | the person's subject for your app: stable, different for every app |
| `name` | `name` | with the `user.read` permission |
| `username`, `email` | `preferred_username`, `email` | with `user.email` |
| `appId` | `aud` | your client ID |
| `authorizedParty` | `azp` | the client that asked for the token (the Rante Portal) |
| `scopes` | `scp` | the permissions the tenant granted |
| `roles` | `roles` | |
| `issuedAt`, `expiresAt` | `iat`, `exp` | `Date` objects |
| `issuer`, `claims` | | the issuer and every claim |

## Errors

`verify` rejects with a `RanteAppsError` whose `code` is one of `missing_token`, `invalid_token`, `token_expired`
(401), `tenant_not_allowed`, `insufficient_scope` (403), `discovery_failed`, `network_error` (503) or
`invalid_configuration` (500). `error.status` is that HTTP status and `error.wwwAuthenticate` the header value to
send with it (or `null`).

A lifecycle event token (header `typ` `secevent+jwt`) is never an access token: `verify` refuses it with
`invalid_token`.

## Lifecycle events

Rante tells your app's server when something changes for it in a tenant: installed, consent updated, turned off or
on, access added or removed, uninstalled, data closed or purged, and so on. Each event is a Security Event Token
(RFC 8417) signed with ES256 and POSTed to the endpoint registered in your listing's Events tab. The event types and
their `data`: [docs/events.md](https://github.com/rante-corporation/rante-apps-sdk/blob/main/docs/events.md).

`RanteEventVerifier` checks them. It uses WebCrypto and `fetch` only, so it also runs on edge runtimes such as
Cloudflare Workers (import `src/events.js`, which has no Node.js imports).

```js
import express from 'express';
import { RanteEventError, RanteEventVerifier, challengeResponse, eventErrorBody } from '@rante/apps-server';

// One verifier per app, created once: it caches Rante's event signing keys.
const events = new RanteEventVerifier({ appId: process.env.RANTE_CLIENT_ID });

app.post('/rante/events', express.text({ type: 'application/secevent+jwt', limit: '64kb' }), async (req, res) => {
  let event;
  try {
    event = await events.verify(req.body);
  } catch (error) {
    if (!(error instanceof RanteEventError)) throw error;
    return res.status(400).json(eventErrorBody(error)); // { err, description } (RFC 8935)
  }
  if (event.type === 'app.events.verify') return res.json(challengeResponse(event)); // { challenge }
  // event.id (the same on every delivery: skip repeats), event.type ('app.uninstalled', ...), event.tenantId,
  // event.sequence, event.occurredAt and event.data
  return res.sendStatus(202);
});
```

| Option | Default | |
|---|---|---|
| `appId` | (required) | Your app's Application (client) ID: the audience of its events. |
| `jwksUrl` | `https://api.rante.com/api/v1/app-events/keys` | http is accepted for localhost only, for tests. |
| `issuer` | `https://api.rante.com/app-events` | Compared exactly. |
| `maxAgeSeconds` | `300` | How old a token's signing time (`iat`) may be. |
| `clockSkewSeconds` | `60` | How far in the future `iat` may be. It does not extend `maxAgeSeconds`. |
| `timeoutMs` | `5000` | Timeout of each request for the keys. |
| `clock` | `Date.now` | Milliseconds since 1970, for tests. |
| `fetch` | `globalThis.fetch` | For proxies or tests. |

`verify(body)` returns `{ id, type, tenantId, sequence, issuedAt, occurredAt, data }`: `type` without the
`urn:rante:app-events:` prefix, the times as `Date` objects, `data` as parsed JSON. Rante signs every delivery afresh,
so `issuedAt` is recent even when the change (`occurredAt`) is days old. The keys are kept 10 minutes; an unknown
`kid` fetches them again at most once per 30 seconds.

`verify` rejects with a `RanteEventError` whose `err` is the RFC 8935 code, decided in this order:
`invalid_request` (the body is not a JWS, is longer than 65,536 characters, or its header is not
`{"alg":"ES256","typ":"secevent+jwt","kid":...}`; `jku`, `x5u`, `jwk`, `x5c`, `crit` and `zip` are refused),
`invalid_key` (no key of the JWKS has the `kid`, or the keys could not be fetched), `authentication_failed`,
`invalid_issuer`, `invalid_audience`, then `invalid_request` for every other claim. `error.description` says why;
answer `400` with `eventErrorBody(error)`. Invalid options throw a `TypeError`.

## Examples

[examples/external-app](examples/external-app) is a complete external app on `node:http`: a page that asks Rante for a
token, an `/api/me` endpoint that checks it, and `POST /rante/events`, which receives the app's lifecycle events
(64 KiB at most; event IDs kept 7 days so that a repeated delivery is answered `202` without acting again).
[examples/events-worker](examples/events-worker) receives the events on Cloudflare Workers.

```bash
npm install
RANTE_CLIENT_ID=<your-app-id> npm run example
```

Rante opens external apps from an `https://` address, so register the server behind one in
[manifest.json](examples/external-app/manifest.json).

## Tests

```bash
npm install
npm test
```

`test/conformance/tokens.json` and `test/conformance/events.json` are copies of
[conformance/tokens.json](https://github.com/rante-corporation/rante-apps-sdk/blob/main/conformance/tokens.json) and
[conformance/events.json](https://github.com/rante-corporation/rante-apps-sdk/blob/main/conformance/events.json): the
cases every server SDK passes. The tests sign them with keys generated for the run and serve those keys from local
stand-ins for Rante Login and Rante's event keys; nothing leaves the machine.

## License

[MIT](LICENSE). Report security problems privately through this repository's Security tab.
