// Rante Apps server SDK for Node.js: checks the access tokens that Rante.getAccessToken() gives your app's frontend,
// following docs/tokens.md of github.com/rante-corporation/rante-apps-sdk. Signatures and the JWKS are handled by jose.
// The lifecycle events Rante sends your app's server are checked by ./events.js (docs/events.md), re-exported here.

import { createRemoteJWKSet, customFetch, decodeProtectedHeader, errors as joseErrors, jwtVerify } from 'jose';

export {
  DEFAULT_EVENT_ISSUER, DEFAULT_EVENT_JWKS_URL, RanteEventError, RanteEventVerifier, challengeResponse, eventErrorBody
} from './events.js';

export const VERSION = '0.1.0';
export const DEFAULT_AUTHORITY = 'https://login.rante.com';
/** The Content-Security-Policy directive an external app's pages send so that only Rante can frame them. */
export const FRAME_ANCESTORS = 'frame-ancestors https://portal.rante.com';

const GUID = /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/;
const JWT_SHAPE = /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$/;
/** The typ of lifecycle events (RFC 8417), which are never access tokens. */
const EVENT_TYP = /^(application\/)?secevent\+jwt$/i;
const SUPPORTED_ALGORITHMS = ['RS256', 'ES256'];
const LOCAL_HOSTS = ['localhost', '127.0.0.1', '[::1]'];
const STATUS = {
  missing_token: 401,
  invalid_token: 401,
  token_expired: 401,
  tenant_not_allowed: 403,
  insufficient_scope: 403,
  discovery_failed: 503,
  network_error: 503,
  invalid_configuration: 500
};

function headerText(value) {
  return String(value).replace(/["\\]/g, "'").replace(/[^\x20-\x7e]/g, ' ');
}

/** Every failure, with a stable code (see docs/tokens.md) and the HTTP status to answer with. */
export class RanteAppsError extends Error {
  constructor(code, message, options = {}) {
    super(message, options.cause ? { cause: options.cause } : undefined);
    this.name = 'RanteAppsError';
    this.code = code;
    this.status = STATUS[code] ?? 500;
    this.requiredScopes = options.requiredScopes ?? [];
  }

  /** The WWW-Authenticate header value for this error (RFC 6750), or null when none applies. */
  get wwwAuthenticate() {
    if (this.code === 'missing_token') return 'Bearer';
    if (this.code === 'invalid_token' || this.code === 'token_expired') {
      return `Bearer error="invalid_token", error_description="${headerText(this.message)}"`;
    }
    if (this.code === 'insufficient_scope') return `Bearer error="insufficient_scope", scope="${headerText(this.requiredScopes.join(' '))}"`;
    return null;
  }
}

function invalid(message, cause) {
  return new RanteAppsError('invalid_token', message, { cause });
}

function configError(message) {
  return new RanteAppsError('invalid_configuration', message);
}

function isGuid(value) {
  return typeof value === 'string' && GUID.test(value);
}

function optionalString(value) {
  return typeof value === 'string' ? value : undefined;
}

function normalizeAuthority(value) {
  let url;
  try {
    url = new URL(value);
  } catch {
    throw configError('authority must be an absolute URL such as https://login.rante.com.');
  }
  const local = LOCAL_HOSTS.includes(url.hostname);
  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && local)) {
    throw configError('authority must use https (http is accepted only for localhost, for tests).');
  }
  if ((url.pathname !== '/' && url.pathname !== '') || url.search || url.hash || url.username || url.password) {
    throw configError('authority is an origin only, such as https://login.rante.com.');
  }
  return url.origin;
}

function stringList(value, name, check) {
  if (value === undefined || value === null) return [];
  if (!Array.isArray(value)) throw configError(`${name} must be an array.`);
  return value.map((item) => {
    if (typeof item !== 'string' || !check(item)) throw configError(`${name} has an invalid entry: ${JSON.stringify(item)}.`);
    return item;
  });
}

function mapJoseError(cause) {
  if (cause instanceof RanteAppsError) return cause;
  if (!(cause instanceof joseErrors.JOSEError)) {
    return new RanteAppsError('network_error', "Rante Login's signing keys could not be fetched.", { cause });
  }
  switch (cause.code) {
    case 'ERR_JWT_EXPIRED':
      return new RanteAppsError('token_expired', 'The access token has expired.', { cause });
    case 'ERR_JWKS_TIMEOUT':
    case 'ERR_JWKS_INVALID':
    case 'ERR_JOSE_GENERIC':
      return new RanteAppsError('network_error', "Rante Login's signing keys could not be fetched.", { cause });
    case 'ERR_JWKS_NO_MATCHING_KEY':
      return invalid('No signing key of Rante Login matches the access token.', cause);
    case 'ERR_JWS_SIGNATURE_VERIFICATION_FAILED':
      return invalid('The access token signature is not valid.', cause);
    case 'ERR_JWT_CLAIM_VALIDATION_FAILED':
      return invalid(`The access token failed a claim check (${cause.claim}: ${cause.reason}).`, cause);
    default:
      return invalid(`The access token is not valid (${cause.code}).`, cause);
  }
}

/**
 * Checks Rante app access tokens for one app. Create one per app and reuse it: it caches Rante Login's signing keys.
 */
export class RanteAppTokenVerifier {
  #clientId;
  #audiences;
  #authority;
  #tenants;
  #requiredScopes;
  #clockSkew;
  #algorithms;
  #timeoutMs;
  #jwksCooldownMs;
  #jwksCacheMaxAgeMs;
  #fetch;
  #keysPromise = null;

  /**
   * @param {object} options
   * @param {string} options.clientId Your app's Application (client) ID.
   * @param {string[]} [options.tenants] Accept tokens of these tenants only.
   * @param {string[]} [options.requiredScopes] Scopes every token must have.
   * @param {string[]} [options.extraAudiences] Audiences accepted besides the client ID, such as api://{clientId}.
   * @param {string} [options.authority] Default https://login.rante.com.
   * @param {number} [options.clockSkew] Seconds of clock skew allowed. Default 60.
   * @param {string[]} [options.algorithms] Default ['RS256']; RS256 and ES256 are supported.
   * @param {number} [options.timeoutMs] Timeout of each request to Rante Login. Default 5000.
   * @param {number} [options.jwksCooldownMs] Minimum time between two key fetches. Default 30000.
   * @param {number} [options.jwksCacheMaxAgeMs] How long fetched keys are trusted. Default 600000.
   * @param {typeof fetch} [options.fetch] A fetch implementation (for proxies or tests).
   */
  constructor(options = {}) {
    if (!isGuid(options.clientId)) throw configError("clientId must be your app's Application (client) ID, a GUID.");
    this.#clientId = options.clientId.toLowerCase();
    this.#audiences = [this.#clientId, ...stringList(options.extraAudiences, 'extraAudiences', (a) => a.length > 0)
      .map((a) => a.toLowerCase())];
    this.#authority = normalizeAuthority(options.authority ?? DEFAULT_AUTHORITY);
    const tenants = stringList(options.tenants, 'tenants', isGuid).map((t) => t.toLowerCase());
    this.#tenants = tenants.length > 0 ? tenants : null;
    this.#requiredScopes = stringList(options.requiredScopes, 'requiredScopes', (s) => /^\S+$/.test(s));
    this.#clockSkew = options.clockSkew ?? 60;
    if (!Number.isInteger(this.#clockSkew) || this.#clockSkew < 0 || this.#clockSkew > 600) {
      throw configError('clockSkew must be a whole number of seconds from 0 to 600.');
    }
    this.#algorithms = options.algorithms ?? ['RS256'];
    if (!Array.isArray(this.#algorithms) || this.#algorithms.length === 0 ||
        this.#algorithms.some((a) => !SUPPORTED_ALGORITHMS.includes(a))) {
      throw configError(`algorithms must be a non-empty subset of ${SUPPORTED_ALGORITHMS.join(', ')}.`);
    }
    this.#timeoutMs = options.timeoutMs ?? 5000;
    this.#jwksCooldownMs = options.jwksCooldownMs ?? 30000;
    this.#jwksCacheMaxAgeMs = options.jwksCacheMaxAgeMs ?? 600000;
    this.#fetch = options.fetch ?? null;
  }

  get clientId() {
    return this.#clientId;
  }

  get authority() {
    return this.#authority;
  }

  /**
   * Verifies a token and returns who it is for.
   * @param {string} token the raw JWT (without "Bearer ")
   * @returns {Promise<RanteAppPrincipal>}
   * @throws {RanteAppsError}
   */
  async verify(token) {
    if (typeof token !== 'string' || token.length === 0) throw new RanteAppsError('missing_token', 'No access token was sent.');
    if (token.length > 16384 || !JWT_SHAPE.test(token)) throw invalid('The access token is not a JSON Web Token.');
    let header;
    try {
      header = decodeProtectedHeader(token);
    } catch (cause) {
      throw invalid('The access token header cannot be read.', cause);
    }
    if (typeof header.typ === 'string' && EVENT_TYP.test(header.typ)) {
      throw invalid('The token is a Rante lifecycle event (typ secevent+jwt), not an access token.');
    }
    if (!this.#algorithms.includes(header.alg)) throw invalid(`The access token is signed with ${header.alg}, which is not accepted.`);
    if (typeof header.kid !== 'string' || header.kid.length === 0) throw invalid('The access token names no signing key (kid).');

    const keys = await this.#keys();
    let payload;
    try {
      ({ payload } = await jwtVerify(token, keys, {
        algorithms: this.#algorithms,
        clockTolerance: this.#clockSkew,
        requiredClaims: ['exp']
      }));
    } catch (cause) {
      throw mapJoseError(cause);
    }
    return this.#principal(payload);
  }

  #principal(payload) {
    const now = Math.floor(Date.now() / 1000);
    if (!isGuid(payload.tid)) throw invalid('The access token names no valid tenant (tid).');
    const tenantId = payload.tid.toLowerCase();
    const issuer = `${this.#authority}/${tenantId}/v2.0`;
    if (typeof payload.iss !== 'string' || payload.iss.toLowerCase() !== issuer.toLowerCase()) {
      throw invalid("The access token was not issued by Rante Login for its tenant (iss).");
    }
    const audiences = Array.isArray(payload.aud) ? payload.aud : [payload.aud];
    if (!audiences.some((a) => typeof a === 'string' && this.#audiences.includes(a.toLowerCase()))) {
      throw invalid('The access token was issued for another app (aud).');
    }
    if (payload.iat !== undefined && payload.iat > now + this.#clockSkew) throw invalid('The access token was issued in the future (iat).');
    if (!isGuid(payload.oid)) throw invalid('The access token names no person (oid).');
    if (payload.idtyp !== undefined && payload.idtyp !== 'user') throw invalid("The access token is not a person's token (idtyp).");
    if (this.#tenants && !this.#tenants.includes(tenantId)) {
      throw new RanteAppsError('tenant_not_allowed', 'This tenant may not use this app.');
    }
    const scopes = typeof payload.scp === 'string' ? payload.scp.split(' ').filter(Boolean) : [];
    const missing = this.#requiredScopes.filter((s) => !scopes.includes(s));
    if (missing.length > 0) {
      throw new RanteAppsError('insufficient_scope', `The access token lacks the scope${missing.length > 1 ? 's' : ''} ${missing.join(', ')}.`,
        { requiredScopes: this.#requiredScopes });
    }
    return Object.freeze({
      userId: payload.oid.toLowerCase(),
      tenantId,
      subject: optionalString(payload.sub),
      name: optionalString(payload.name),
      username: optionalString(payload.preferred_username),
      email: optionalString(payload.email),
      appId: this.#clientId,
      authorizedParty: optionalString(payload.azp),
      scopes: Object.freeze(scopes),
      roles: Object.freeze(Array.isArray(payload.roles) ? payload.roles.filter((r) => typeof r === 'string') : []),
      issuedAt: typeof payload.iat === 'number' ? new Date(payload.iat * 1000) : undefined,
      expiresAt: new Date(payload.exp * 1000),
      issuer: payload.iss,
      claims: Object.freeze({ ...payload })
    });
  }

  #keys() {
    if (!this.#keysPromise) {
      this.#keysPromise = this.#loadKeys().catch((error) => {
        this.#keysPromise = null;
        throw error;
      });
    }
    return this.#keysPromise;
  }

  async #loadKeys() {
    const url = `${this.#authority}/common/v2.0/.well-known/openid-configuration`;
    const doFetch = this.#fetch ?? globalThis.fetch;
    let response;
    try {
      response = await doFetch(url, { headers: { accept: 'application/json' }, signal: AbortSignal.timeout(this.#timeoutMs) });
    } catch (cause) {
      throw new RanteAppsError('network_error', 'Rante Login could not be reached.', { cause });
    }
    if (!response.ok) throw new RanteAppsError('discovery_failed', `Rante Login's OpenID configuration answered ${response.status}.`);
    let metadata;
    try {
      metadata = await response.json();
    } catch (cause) {
      throw new RanteAppsError('discovery_failed', "Rante Login's OpenID configuration is not JSON.", { cause });
    }
    if (!metadata || metadata.issuer !== `${this.#authority}/common/v2.0`) {
      throw new RanteAppsError('discovery_failed', "Rante Login's OpenID configuration names another issuer.");
    }
    let jwksUrl;
    try {
      jwksUrl = new URL(metadata.jwks_uri);
    } catch {
      throw new RanteAppsError('discovery_failed', "Rante Login's OpenID configuration has no valid jwks_uri.");
    }
    if (jwksUrl.protocol !== 'https:' && !(jwksUrl.protocol === 'http:' && LOCAL_HOSTS.includes(jwksUrl.hostname))) {
      throw new RanteAppsError('discovery_failed', "Rante Login's jwks_uri is not https.");
    }
    const options = {
      cooldownDuration: this.#jwksCooldownMs,
      cacheMaxAge: this.#jwksCacheMaxAgeMs,
      timeoutDuration: this.#timeoutMs
    };
    if (this.#fetch) options[customFetch] = this.#fetch;
    return createRemoteJWKSet(jwksUrl, options);
  }
}

/**
 * Reads the token from an Authorization header value ("Bearer <token>"). Returns null when there is none.
 * @param {string | string[] | undefined | null} header
 */
export function getBearerToken(header) {
  if (typeof header !== 'string') return null;
  const match = /^Bearer +([A-Za-z0-9\-._~+/]+=*)$/i.exec(header.trim());
  return match ? match[1] : null;
}

/**
 * Middleware for Express and node:http-style handlers: verifies the bearer token, puts the principal on req.rante and
 * calls next(); answers 401/403/503 with a JSON body ({ error, message }) and WWW-Authenticate otherwise.
 * @param {RanteAppTokenVerifier} verifier
 * @param {{ onError?: (error: RanteAppsError, req: any, res: any, next: Function) => void }} [options]
 */
export function ranteAppAuth(verifier, options = {}) {
  if (!(verifier instanceof RanteAppTokenVerifier)) throw configError('ranteAppAuth needs a RanteAppTokenVerifier.');
  return async function ranteAppAuthMiddleware(req, res, next) {
    let principal;
    try {
      principal = await verifier.verify(getBearerToken(req.headers ? req.headers.authorization : undefined) ?? '');
    } catch (error) {
      if (!(error instanceof RanteAppsError)) return next(error);
      if (options.onError) return options.onError(error, req, res, next);
      sendError(res, error);
      return undefined;
    }
    req.rante = principal;
    return next();
  };
}

/** Writes a RanteAppsError as a JSON response with the right status and WWW-Authenticate header. */
export function sendError(res, error) {
  const challenge = error.wwwAuthenticate;
  if (challenge) res.setHeader('WWW-Authenticate', challenge);
  res.statusCode = error.status;
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('Cache-Control', 'no-store');
  res.end(JSON.stringify({ error: error.code, message: error.message }));
}

/**
 * @typedef {object} RanteAppPrincipal
 * @property {string} userId the person's object ID in the tenant (oid)
 * @property {string} tenantId the tenant (tid)
 * @property {string} [subject] the person's subject for this app (sub)
 * @property {string} [name]
 * @property {string} [username] preferred_username
 * @property {string} [email]
 * @property {string} appId your client ID
 * @property {string} [authorizedParty] azp
 * @property {readonly string[]} scopes from scp
 * @property {readonly string[]} roles
 * @property {Date} [issuedAt]
 * @property {Date} expiresAt
 * @property {string} issuer
 * @property {Readonly<Record<string, unknown>>} claims every claim of the token
 */
