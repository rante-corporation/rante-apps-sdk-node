# Rante Apps server SDK for Node.js

Check, on your server, the access tokens your Rante app's frontend gets from
[`Rante.getAccessToken()`](https://github.com/rante-corporation/rante-apps-sdk/tree/main/packages/sdk), and find out
who and which tenant each request is for. Built on [jose](https://github.com/panva/jose). Node.js 20.19 or later.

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

## Example

[examples/external-app](examples/external-app) is a complete external app on `node:http`: a page that asks Rante for a
token and an `/api/me` endpoint that checks it.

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

`test/conformance/tokens.json` is a copy of
[conformance/tokens.json](https://github.com/rante-corporation/rante-apps-sdk/blob/main/conformance/tokens.json): the
cases every server SDK passes. The tests sign them with keys generated for the run and serve those keys from a local
stand-in for Rante Login; nothing leaves the machine.

## License

[MIT](LICENSE). Report security problems privately through this repository's Security tab.
