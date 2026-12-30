// A Rante app's lifecycle event endpoint on Cloudflare Workers: POST /rante/events verifies each event, answers the
// verify challenge, logs the event and answers 202. See README.md.
import { RanteEventError, RanteEventVerifier, challengeResponse, eventErrorBody } from '../../src/events.js';

const MAX_BODY_BYTES = 64 * 1024;
const KEEP_EVENT_IDS_MS = 7 * 24 * 60 * 60 * 1000;

// Best effort only: an isolate's memory is neither shared nor kept, so a repeated delivery can reach another isolate.
// Keep event IDs in a store (KV, D1, your database) when acting twice on one event would matter.
const seenEvents = new Map();
let verifier = null;

function json(status, body) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' }
  });
}

/** Reads a request body of at most `limit` bytes as text; null when it is larger. */
async function readBody(request, limit) {
  if (Number(request.headers.get('content-length')) > limit) return null;
  if (!request.body) return '';
  const reader = request.body.getReader();
  const chunks = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > limit) {
      await reader.cancel().catch(() => {});
      return null;
    }
    chunks.push(value);
  }
  const bytes = new Uint8Array(size);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return new TextDecoder().decode(bytes);
}

/** True the first time an event ID is seen in 7 days (in this isolate). */
function firstDelivery(id) {
  const now = Date.now();
  for (const [seenId, seenAt] of seenEvents) {
    if (now - seenAt <= KEEP_EVENT_IDS_MS) break;
    seenEvents.delete(seenId);
  }
  if (seenEvents.has(id)) return false;
  seenEvents.set(id, now);
  return true;
}

export default {
  async fetch(request, env) {
    const { pathname } = new URL(request.url);
    if (pathname !== '/rante/events') return new Response('Not found', { status: 404 });
    if (request.method !== 'POST') return new Response(null, { status: 405, headers: { Allow: 'POST' } });

    if (!verifier) {
      try {
        // One verifier per isolate: it caches Rante's event signing keys.
        verifier = new RanteEventVerifier({ appId: env.APP_ID });
      } catch (error) {
        console.error(`Set APP_ID to your app's Application (client) ID: ${error.message}`);
        return new Response(null, { status: 500 });
      }
    }

    const body = await readBody(request, MAX_BODY_BYTES);
    if (body === null) return json(400, { err: 'invalid_request', description: 'The body is larger than 64 KiB.' });

    let event;
    try {
      event = await verifier.verify(body);
    } catch (error) {
      if (!(error instanceof RanteEventError)) throw error;
      console.log(`Refused an event: ${error.err} (${error.description})`);
      return json(400, eventErrorBody(error));
    }

    const first = firstDelivery(event.id);
    console.log(`${event.type} id=${event.id} tenant=${event.tenantId} seq=${event.sequence}${first ? '' : ' (repeat)'}`);
    if (event.type === 'app.events.verify') return json(200, challengeResponse(event));
    // Act on the event here when `first` is true, for example forget the tenant's data after app.data.purge_scheduled.
    return new Response(null, { status: 202 });
  }
};
