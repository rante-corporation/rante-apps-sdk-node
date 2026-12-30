// An external Rante app on node:http: the page (public/) gets an access token from Rante and calls /api/me, which
// checks it with the Rante Apps server SDK. POST /rante/events receives the app's lifecycle events: register
// https://<your server>/rante/events in your listing's Events tab.
//   RANTE_CLIENT_ID=<your app's client ID> node examples/external-app/server.js
import { createServer } from 'node:http';
import { readFile } from 'node:fs/promises';
import {
  FRAME_ANCESTORS, RanteAppTokenVerifier, RanteEventError, RanteEventVerifier, challengeResponse, eventErrorBody, ranteAppAuth
} from '../../src/index.js';

const clientId = process.env.RANTE_CLIENT_ID;
if (!clientId) {
  console.error("Set RANTE_CLIENT_ID to your app's Application (client) ID.");
  process.exit(1);
}
const port = Number(process.env.PORT || 3000);
const tenants = process.env.RANTE_TENANTS ? process.env.RANTE_TENANTS.split(',').map((t) => t.trim()) : undefined;

// One verifier for the whole process: it caches Rante Login's signing keys.
const verifier = new RanteAppTokenVerifier({ clientId, tenants });
const requireRante = ranteAppAuth(verifier);

// One event verifier for the whole process too: it caches Rante's event signing keys.
const events = new RanteEventVerifier({ appId: clientId });
const MAX_EVENT_BYTES = 64 * 1024;
const KEEP_EVENT_IDS_MS = 7 * 24 * 60 * 60 * 1000;
// Event IDs (jti) seen in the last 7 days, oldest first. Rante may deliver an event more than once; a real app keeps
// these where it keeps its data, so that a restart does not forget them.
const seenEvents = new Map();

const publicDir = new URL('./public/', import.meta.url);
const files = {
  '/app.js': ['app.js', 'text/javascript; charset=utf-8'],
  '/style.css': ['style.css', 'text/css; charset=utf-8'],
  '/rante-sdk.js': ['rante-sdk.js', 'text/javascript; charset=utf-8']
};

/** Reads a request body of at most `limit` bytes as text; null when it is larger (the rest is not read). */
function readBody(req, limit) {
  return new Promise((resolve, reject) => {
    if (Number(req.headers['content-length']) > limit) {
      resolve(null);
      return;
    }
    const chunks = [];
    let size = 0;
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > limit) {
        req.pause();
        resolve(null);
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

function sendJson(res, status, body) {
  res.statusCode = status;
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('Cache-Control', 'no-store');
  res.end(JSON.stringify(body));
}

/** True the first time an event ID is seen in 7 days. */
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

async function receiveEvent(req, res) {
  const body = await readBody(req, MAX_EVENT_BYTES);
  if (body === null) {
    res.setHeader('Connection', 'close');
    sendJson(res, 400, { err: 'invalid_request', description: 'The body is larger than 64 KiB.' });
    return;
  }
  let event;
  try {
    event = await events.verify(body);
  } catch (error) {
    if (!(error instanceof RanteEventError)) throw error;
    // invalid_request, invalid_key, authentication_failed, invalid_issuer or invalid_audience (RFC 8935).
    sendJson(res, 400, eventErrorBody(error));
    return;
  }
  if (event.type === 'app.events.verify') {
    // Rante checks the endpoint when you register it: answer with the same challenge.
    sendJson(res, 200, challengeResponse(event));
    return;
  }
  if (firstDelivery(event.id)) {
    console.log(`Rante event ${event.type} ${event.id}: tenant ${event.tenantId}, seq ${event.sequence}`);
    // Act on the event here, for example forget the tenant's data after app.data.purge_scheduled. Answer quickly:
    // do slow work after answering.
  }
  res.statusCode = 202;
  res.end();
}

const server = createServer(async (req, res) => {
  const { pathname } = new URL(req.url, 'http://localhost');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');

  if (pathname === '/rante/events') {
    if (req.method !== 'POST') {
      res.statusCode = 405;
      res.setHeader('Allow', 'POST');
      res.end();
      return;
    }
    try {
      await receiveEvent(req, res);
    } catch (error) {
      console.error(error);
      if (!res.headersSent) res.statusCode = 500;
      res.end();
    }
    return;
  }

  if (req.method !== 'GET' && req.method !== 'HEAD') {
    res.statusCode = 405;
    res.end();
    return;
  }

  if (pathname === '/api/me') {
    await requireRante(req, res, () => {
      const p = req.rante;
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
      res.setHeader('Cache-Control', 'no-store');
      res.end(JSON.stringify({
        userId: p.userId,
        tenantId: p.tenantId,
        name: p.name ?? null,
        username: p.username ?? null,
        scopes: p.scopes,
        expiresAt: p.expiresAt
      }));
    });
    return;
  }

  if (pathname === '/') {
    const html = (await readFile(new URL('index.html', publicDir), 'utf8')).replace('__RANTE_CLIENT_ID__', verifier.clientId);
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    // Only Rante may frame the app; everything else loads from this server.
    res.setHeader('Content-Security-Policy', `${FRAME_ANCESTORS}; default-src 'self'; object-src 'none'; base-uri 'none'`);
    res.end(html);
    return;
  }

  const file = files[pathname];
  if (file) {
    res.setHeader('Content-Type', file[1]);
    res.end(await readFile(new URL(file[0], publicDir)));
    return;
  }
  res.statusCode = 404;
  res.end('Not found');
});

server.listen(port, () => {
  console.log(`External app example on http://localhost:${port}`);
  console.log('Rante opens external apps from an https address: put this server behind one and register it in manifest.json.');
  console.log('Lifecycle events arrive at POST /rante/events: register https://<your server>/rante/events in the Events tab.');
});
