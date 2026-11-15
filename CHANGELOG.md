# Changelog

## 0.1.0 (unreleased)

- `RanteAppTokenVerifier`: checks Rante app access tokens as described in docs/tokens.md of rante-apps-sdk
  (signature from Rante Login's JWKS with key rotation, `aud`, per-tenant `iss`, `exp` / `nbf` / `iat` with clock
  skew, `oid`, `idtyp`), with optional tenant and scope requirements.
- `getBearerToken`, `ranteAppAuth` (Express and node:http middleware), `sendError`, `FRAME_ANCESTORS`.
- Passes the shared conformance cases (conformance/tokens.json).
- Example external app on node:http.
