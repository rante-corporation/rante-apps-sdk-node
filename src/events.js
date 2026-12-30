// Rante Apps lifecycle events: checks the Security Event Tokens (RFC 8417) that Rante POSTs to your app's events
// endpoint, following docs/events.md of github.com/rante-corporation/rante-apps-sdk. It uses WebCrypto and fetch only
// and no Node.js module, so it runs on Node.js and on edge runtimes such as Cloudflare Workers.

/** Where Rante publishes the keys that sign lifecycle events (a JWKS). */
export const DEFAULT_EVENT_JWKS_URL = 'https://api.rante.com/api/v1/app-events/keys';
/** The issuer (iss) of every lifecycle event. */
export const DEFAULT_EVENT_ISSUER = 'https://api.rante.com/app-events';

const EVENT_PREFIX = 'urn:rante:app-events:';
const VERIFY_EVENT = 'app.events.verify';
const MAX_TOKEN_LENGTH = 65536;
const KEYS_MAX_AGE_MS = 600000;
const KEYS_COOLDOWN_MS = 30000;
const MAX_NUMERIC_DATE = 253402300799; // 9999-12-31T23:59:59Z
const GUID = /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/;
const JWS_SHAPE = /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$/;
const EVENT_TYP = /^(application\/)?secevent\+jwt$/i;
const FORBIDDEN_HEADER_MEMBERS = ['jku', 'x5u', 'jwk', 'x5c', 'crit', 'zip'];
const LOCAL_HOSTS = ['localhost', '127.0.0.1', '[::1]'];
const P256 = { name: 'ECDSA', namedCurve: 'P-256' };
const ES256 = { name: 'ECDSA', hash: 'SHA-256' };
const UTF8 = new TextDecoder('utf-8', { fatal: true });
const ENCODER = new TextEncoder();

/** A refused event, with its RFC 8935 error code (err). Answer it with 400 and eventErrorBody(error). */
export class RanteEventError extends Error {
  constructor(err, description, options = {}) {
    super(description, options.cause ? { cause: options.cause } : undefined);
    this.name = 'RanteEventError';
    this.err = err;
    this.description = description;
    this.status = 400;
  }
}

function invalidRequest(description) {
  return new RanteEventError('invalid_request', description);
}

function invalidKey(description, cause) {
  return new RanteEventError('invalid_key', description, { cause });
}

function isObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function isNumericDate(value) {
  return typeof value === 'number' && Number.isFinite(value) && value >= 0 && value <= MAX_NUMERIC_DATE;
}

/** Decodes unpadded base64url (the caller has checked the alphabet); null when it is not valid base64url. */
function base64UrlDecode(text) {
  let binary;
  try {
    binary = atob(text.replace(/-/g, '+').replace(/_/g, '/'));
  } catch {
    return null;
  }
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

/** Decodes one base64url part that holds a UTF-8 JSON object; null when it does not. */
function decodeObject(part) {
  const bytes = base64UrlDecode(part);
  if (!bytes) return null;
  try {
    const value = JSON.parse(UTF8.decode(bytes));
    return isObject(value) ? value : null;
  } catch {
    return null;
  }
}

function checkJwksUrl(value) {
  let url;
  try {
    url = new URL(value);
  } catch {
    throw new TypeError('jwksUrl must be an absolute URL.');
  }
  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && LOCAL_HOSTS.includes(url.hostname))) {
    throw new TypeError('jwksUrl must use https (http is accepted only for localhost, for tests).');
  }
  return url.href;
}

function checkHeader(header) {
  for (const name of FORBIDDEN_HEADER_MEMBERS) {
    if (Object.hasOwn(header, name)) throw invalidRequest(`The token header has ${name}, which events never carry.`);
  }
  if (typeof header.typ !== 'string' || !EVENT_TYP.test(header.typ)) {
    throw invalidRequest('The token is not a security event token (typ secevent+jwt).');
  }
  if (header.alg !== 'ES256') throw invalidRequest('The token is not signed with ES256, the only algorithm of events.');
}

/** An EC P-256 signing key with a kid: the only keys that check ES256. Every other key of the JWKS is ignored. */
function isEventKey(jwk) {
  return isObject(jwk) && jwk.kty === 'EC' && jwk.crv === 'P-256' && typeof jwk.kid === 'string' && jwk.kid.length > 0 &&
    typeof jwk.x === 'string' && typeof jwk.y === 'string' &&
    (jwk.alg === undefined || jwk.alg === 'ES256') && (jwk.use === undefined || jwk.use === 'sig');
}

/**
 * Checks Rante lifecycle events for one app. Create one per app and reuse it: it caches Rante's event signing keys
 * for 10 minutes, and an unknown kid fetches them again at most once per 30 seconds.
 */
export class RanteEventVerifier {
  #appId;
  #issuer;
  #jwksUrl;
  #maxAge;
  #clockSkew;
  #timeoutMs;
  #clock;
  #fetch;
  #keys = null;
  #lastFetchAt = null;
  #fetching = null;

  /**
   * @param {object} options
   * @param {string} options.appId Your app's Application (client) ID: the audience (aud) of its events.
   * @param {string} [options.jwksUrl] Default https://api.rante.com/api/v1/app-events/keys.
   * @param {string} [options.issuer] Default https://api.rante.com/app-events, compared exactly.
   * @param {number} [options.maxAgeSeconds] How old a token's signing time (iat) may be. Default 300.
   * @param {number} [options.clockSkewSeconds] How far in the future iat may be. Default 60.
   * @param {number} [options.timeoutMs] Timeout of each request for the keys. Default 5000.
   * @param {() => number} [options.clock] Milliseconds since 1970, like Date.now (the default). For tests.
   * @param {typeof fetch} [options.fetch] A fetch implementation (for proxies or tests).
   * @throws {TypeError} for invalid options
   */
  constructor(options = {}) {
    if (typeof options.appId !== 'string' || !GUID.test(options.appId)) {
      throw new TypeError("appId must be your app's Application (client) ID, a GUID.");
    }
    this.#appId = options.appId.toLowerCase();
    this.#issuer = options.issuer ?? DEFAULT_EVENT_ISSUER;
    if (typeof this.#issuer !== 'string' || this.#issuer.length === 0) throw new TypeError('issuer must be a non-empty string.');
    this.#jwksUrl = checkJwksUrl(options.jwksUrl ?? DEFAULT_EVENT_JWKS_URL);
    this.#maxAge = options.maxAgeSeconds ?? 300;
    if (!Number.isInteger(this.#maxAge) || this.#maxAge < 1 || this.#maxAge > 3600) {
      throw new TypeError('maxAgeSeconds must be a whole number of seconds from 1 to 3600.');
    }
    this.#clockSkew = options.clockSkewSeconds ?? 60;
    if (!Number.isInteger(this.#clockSkew) || this.#clockSkew < 0 || this.#clockSkew > 600) {
      throw new TypeError('clockSkewSeconds must be a whole number of seconds from 0 to 600.');
    }
    this.#timeoutMs = options.timeoutMs ?? 5000;
    if (!Number.isInteger(this.#timeoutMs) || this.#timeoutMs < 1) throw new TypeError('timeoutMs must be a positive whole number.');
    this.#clock = options.clock ?? Date.now;
    if (typeof this.#clock !== 'function') throw new TypeError('clock must be a function that returns milliseconds since 1970.');
    this.#fetch = options.fetch ?? null;
    if (this.#fetch !== null && typeof this.#fetch !== 'function') throw new TypeError('fetch must be a function.');
  }

  get appId() {
    return this.#appId;
  }

  get issuer() {
    return this.#issuer;
  }

  get jwksUrl() {
    return this.#jwksUrl;
  }

  /**
   * Verifies the body of a POST from Rante (the compact JWS) and returns the event.
   * @param {string} token the request body, as text
   * @returns {Promise<RanteEvent>}
   * @throws {RanteEventError}
   */
  async verify(token) {
    if (typeof token !== 'string' || token.length === 0) throw invalidRequest('The request body is empty.');
    if (token.length > MAX_TOKEN_LENGTH) throw invalidRequest('The event token is longer than 65536 characters.');
    if (!JWS_SHAPE.test(token)) throw invalidRequest('The body is not a compact JWS (three base64url parts).');
    const [headerPart, payloadPart, signaturePart] = token.split('.');
    const header = decodeObject(headerPart);
    if (!header) throw invalidRequest('The token header is not a JSON object.');
    const claims = decodeObject(payloadPart);
    if (!claims) throw invalidRequest('The token payload is not a JSON object.');
    const signature = base64UrlDecode(signaturePart);
    if (!signature) throw invalidRequest('The token signature is not base64url.');
    checkHeader(header);

    const key = await this.#key(header.kid);
    let valid = false;
    if (signature.length === 64) {
      try {
        valid = await globalThis.crypto.subtle.verify(ES256, key, signature, ENCODER.encode(`${headerPart}.${payloadPart}`));
      } catch {
        valid = false;
      }
    }
    if (!valid) throw new RanteEventError('authentication_failed', 'The token signature does not match its signing key.');
    return this.#event(claims);
  }

  #nowMs() {
    const clock = this.#clock;
    return Number(clock());
  }

  #event(claims) {
    if (claims.iss !== this.#issuer) {
      throw new RanteEventError('invalid_issuer', 'The token was not issued by Rante for app events (iss).');
    }
    const audiences = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
    if (!audiences.some((a) => typeof a === 'string' && a.toLowerCase() === this.#appId)) {
      throw new RanteEventError('invalid_audience', 'The event is for another app (aud).');
    }
    const now = Math.floor(this.#nowMs() / 1000);
    if (!isNumericDate(claims.iat)) throw invalidRequest('The token has no valid signing time (iat).');
    // The age is not extended by the clock skew: the skew only allows a signing time slightly in the future.
    if (now - claims.iat > this.#maxAge) throw invalidRequest(`The token was signed more than ${this.#maxAge} seconds ago (iat).`);
    if (claims.iat - now > this.#clockSkew) throw invalidRequest('The token was signed in the future (iat).');
    if (typeof claims.jti !== 'string' || claims.jti.length === 0) throw invalidRequest('The token has no event ID (jti).');
    if (!isNumericDate(claims.toe)) throw invalidRequest('The token has no valid time of the event (toe).');
    if (typeof claims.tid !== 'string' || !GUID.test(claims.tid)) throw invalidRequest('The token names no valid tenant (tid).');
    if (!Number.isSafeInteger(claims.seq) || claims.seq < 0) throw invalidRequest('The token has no valid sequence number (seq).');
    const names = isObject(claims.events) ? Object.keys(claims.events) : [];
    if (names.length !== 1) throw invalidRequest('The token does not carry exactly one event (events).');
    const name = names[0];
    if (!name.startsWith(EVENT_PREFIX) || name.length === EVENT_PREFIX.length) {
      throw invalidRequest(`The event is not a Rante app event (${EVENT_PREFIX}...).`);
    }
    const data = claims.events[name];
    if (!isObject(data)) throw invalidRequest('The event data is not a JSON object.');
    return Object.freeze({
      id: claims.jti,
      type: name.slice(EVENT_PREFIX.length),
      tenantId: claims.tid.toLowerCase(),
      sequence: claims.seq,
      issuedAt: new Date(claims.iat * 1000),
      occurredAt: new Date(claims.toe * 1000),
      data
    });
  }

  async #key(kid) {
    if (typeof kid !== 'string' || kid.length === 0) throw invalidKey('The token names no signing key (kid).');
    const now = this.#nowMs();
    const cached = this.#keys;
    if (cached !== null && now - cached.fetchedAt < KEYS_MAX_AGE_MS) {
      const key = cached.keys.get(kid);
      if (key) return key;
      if (this.#lastFetchAt !== null && now - this.#lastFetchAt < KEYS_COOLDOWN_MS) {
        throw invalidKey("No key of Rante's event signing keys has the token's kid.");
      }
    }
    let keys;
    try {
      keys = await this.#refresh(now);
    } catch (cause) {
      throw invalidKey("Rante's event signing keys could not be fetched.", cause);
    }
    const key = keys.keys.get(kid);
    if (!key) throw invalidKey("No key of Rante's event signing keys has the token's kid.");
    return key;
  }

  /** One fetch at a time: concurrent calls share it. A failed fetch keeps the previous keys and is retried next time. */
  #refresh(now) {
    if (!this.#fetching) {
      this.#lastFetchAt = now;
      this.#fetching = this.#fetchKeys(now)
        .then((keys) => {
          this.#keys = keys;
          return keys;
        })
        .finally(() => {
          this.#fetching = null;
        });
    }
    return this.#fetching;
  }

  async #fetchKeys(now) {
    const doFetch = this.#fetch ?? globalThis.fetch;
    const response = await doFetch(this.#jwksUrl, {
      headers: { accept: 'application/json' },
      signal: AbortSignal.timeout(this.#timeoutMs)
    });
    if (!response.ok) throw new Error(`Rante's event signing keys answered ${response.status}.`);
    const jwks = await response.json();
    if (!isObject(jwks) || !Array.isArray(jwks.keys)) throw new Error("Rante's event signing keys are not a JWKS.");
    const keys = new Map();
    for (const jwk of jwks.keys) {
      if (!isEventKey(jwk) || keys.has(jwk.kid)) continue;
      try {
        keys.set(jwk.kid, await globalThis.crypto.subtle.importKey(
          'jwk', { kty: 'EC', crv: 'P-256', x: jwk.x, y: jwk.y }, P256, false, ['verify']));
      } catch {
        // Not a point on P-256: the key is ignored.
      }
    }
    return { keys, fetchedAt: now };
  }
}

/**
 * The answer to an app.events.verify event: { challenge } with the event's challenge, to send with status 200.
 * @param {RanteEvent} event a verified event
 * @throws {RanteEventError} invalid_request for any other event type, or a verify event without a challenge
 */
export function challengeResponse(event) {
  if (!event || event.type !== VERIFY_EVENT) throw invalidRequest(`The event is not ${VERIFY_EVENT}.`);
  const challenge = isObject(event.data) ? event.data.challenge : undefined;
  if (typeof challenge !== 'string' || challenge.length === 0) throw invalidRequest('The verify event carries no challenge.');
  return { challenge };
}

/**
 * The RFC 8935 body of a refusal, { err, description }, to send with status 400.
 * @param {RanteEventError | unknown} error
 */
export function eventErrorBody(error) {
  if (error instanceof RanteEventError) return { err: error.err, description: error.description };
  return { err: 'invalid_request', description: 'The event could not be processed.' };
}

/**
 * @typedef {object} RanteEvent
 * @property {string} id the event ID (jti): the same on every delivery of the event
 * @property {string} type the event type without urn:rante:app-events:, such as app.uninstalled
 * @property {string} tenantId the tenant (tid), in lower case
 * @property {number} sequence Rante's sequence number of the event (seq); 0 for app.events.*
 * @property {Date} issuedAt when Rante signed this delivery (iat)
 * @property {Date} occurredAt when the change happened (toe)
 * @property {Record<string, unknown>} data the event's data
 */
