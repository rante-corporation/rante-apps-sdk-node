# Changelog

## 0.1.0 (unreleased)

- `RanteAppTokenVerifier`: checks Rante app access tokens as described in docs/tokens.md of rante-apps-sdk
  (signature from Rante Login's JWKS with key rotation, `aud`, per-tenant `iss`, `exp` / `nbf` / `iat` with clock
  skew, `oid`, `idtyp`), with optional tenant and scope requirements.
- `getBearerToken`, `ranteAppAuth` (Express and node:http middleware), `sendError`, `FRAME_ANCESTORS`.
- Passes the shared conformance cases (conformance/tokens.json).
- Example external app on node:http.
- Lifecycle events (docs/events.md of rante-apps-sdk): `RanteEventVerifier` checks the Security Event Tokens Rante
  POSTs to an app's events endpoint (ES256 only, `typ` `secevent+jwt`, no `jku` / `x5u` / `jwk` / `x5c` / `crit` /
  `zip`, keys by `kid` from Rante's JWKS cached 10 minutes with one refetch per 30 seconds, `iss`, `aud`, `iat` age
  and skew, `jti`, `toe`, `tid`, `seq`, exactly one `urn:rante:app-events:` event) and returns
  `{ id, type, tenantId, sequence, issuedAt, occurredAt, data }`, or rejects with `RanteEventError` carrying the
  RFC 8935 `err`. `challengeResponse` answers `app.events.verify`; `eventErrorBody` builds the 400 body. It lives in
  `src/events.js`, which uses WebCrypto and fetch only, so it runs on Cloudflare Workers too.
- `RanteAppTokenVerifier` refuses tokens whose header `typ` is `secevent+jwt` (with or without `application/`, in any
  case) as `invalid_token`.
- Passes the shared lifecycle event cases (conformance/events.json). The example external app receives events at
  `POST /rante/events`; examples/events-worker does the same on Cloudflare Workers.
