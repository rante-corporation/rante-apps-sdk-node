// An external Rante app on node:http: the page (public/) gets an access token from Rante and calls /api/me, which
// checks it with the Rante Apps server SDK.
//   RANTE_CLIENT_ID=<your app's client ID> node examples/external-app/server.js
import { createServer } from 'node:http';
import { readFile } from 'node:fs/promises';
import { FRAME_ANCESTORS, RanteAppTokenVerifier, ranteAppAuth } from '../../src/index.js';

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

const publicDir = new URL('./public/', import.meta.url);
const files = {
  '/app.js': ['app.js', 'text/javascript; charset=utf-8'],
  '/style.css': ['style.css', 'text/css; charset=utf-8'],
  '/rante-sdk.js': ['rante-sdk.js', 'text/javascript; charset=utf-8']
};

const server = createServer(async (req, res) => {
  const { pathname } = new URL(req.url, 'http://localhost');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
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
});
