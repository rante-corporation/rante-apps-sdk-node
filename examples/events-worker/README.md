# Lifecycle events on Cloudflare Workers

A Worker that receives your Rante app's lifecycle events at `POST /rante/events`: it verifies each event with
`RanteEventVerifier` ([../../src/events.js](../../src/events.js), WebCrypto and `fetch` only), answers Rante's verify
challenge, logs each event's type, ID, tenant and sequence number with `console.log`, and answers `202`. A refused
event gets `400` with `{ "err": "...", "description": "..." }` (RFC 8935).

It keeps no state beyond a best-effort, in-memory set of the event IDs it has seen. An isolate's memory is neither
shared nor kept, so keep event IDs in a store (KV, D1 or your database) before you act on events where acting twice
would matter.

## Deploy

1. In [wrangler.toml](wrangler.toml), set `name` to a name of your own and `APP_ID` (under `[vars]`) to your app's
   Application (client) ID.
2. Deploy with [Wrangler](https://developers.cloudflare.com/workers/wrangler/):

   ```bash
   cd examples/events-worker
   npx wrangler deploy
   ```

3. In the Rante Portal, open your listing's **Events** tab and register
   `https://<name>.<your subdomain>.workers.dev/rante/events`. Rante sends an `app.events.verify` event first; the
   Worker answers it with the same challenge.

Watch the events arrive with `npx wrangler tail`.

What each event type means and what its `data` holds:
[docs/events.md](https://github.com/rante-corporation/rante-apps-sdk/blob/main/docs/events.md).
