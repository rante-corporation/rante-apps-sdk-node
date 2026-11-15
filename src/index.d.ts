// Type definitions for @rante/apps-server 0.1.0.

export declare const VERSION: string;
export declare const DEFAULT_AUTHORITY: string;
/** 'frame-ancestors https://portal.rante.com': send it in your pages' Content-Security-Policy. */
export declare const FRAME_ANCESTORS: string;

export type RanteAppsErrorCode =
  | 'missing_token'
  | 'invalid_token'
  | 'token_expired'
  | 'tenant_not_allowed'
  | 'insufficient_scope'
  | 'discovery_failed'
  | 'network_error'
  | 'invalid_configuration';

export declare class RanteAppsError extends Error {
  readonly name: 'RanteAppsError';
  readonly code: RanteAppsErrorCode;
  /** The HTTP status to answer with: 401, 403, 503 or 500. */
  readonly status: number;
  readonly requiredScopes: string[];
  /** The WWW-Authenticate header value (RFC 6750), or null. */
  readonly wwwAuthenticate: string | null;
  constructor(code: RanteAppsErrorCode, message: string, options?: { cause?: unknown; requiredScopes?: string[] });
}

export interface RanteAppTokenVerifierOptions {
  /** Your app's Application (client) ID. */
  clientId: string;
  /** Accept tokens of these tenants only. */
  tenants?: string[];
  /** Scopes every token must have (from its scp claim). */
  requiredScopes?: string[];
  /** Audiences accepted besides the client ID, such as api://{clientId}. */
  extraAudiences?: string[];
  /** Default https://login.rante.com. http is accepted for localhost only. */
  authority?: string;
  /** Seconds of clock skew allowed. Default 60. */
  clockSkew?: number;
  /** Default ['RS256']. */
  algorithms?: Array<'RS256' | 'ES256'>;
  /** Timeout of each request to Rante Login, in milliseconds. Default 5000. */
  timeoutMs?: number;
  /** Minimum time between two key fetches, in milliseconds. Default 30000. */
  jwksCooldownMs?: number;
  /** How long fetched keys are trusted, in milliseconds. Default 600000. */
  jwksCacheMaxAgeMs?: number;
  fetch?: typeof fetch;
}

export interface RanteAppPrincipal {
  /** The person's object ID in the tenant (oid). */
  readonly userId: string;
  /** The tenant (tid). */
  readonly tenantId: string;
  /** The person's subject for this app (sub). */
  readonly subject?: string;
  readonly name?: string;
  /** preferred_username */
  readonly username?: string;
  readonly email?: string;
  /** Your client ID. */
  readonly appId: string;
  /** azp: the client that asked for the token on the person's behalf. */
  readonly authorizedParty?: string;
  readonly scopes: readonly string[];
  readonly roles: readonly string[];
  readonly issuedAt?: Date;
  readonly expiresAt: Date;
  readonly issuer: string;
  readonly claims: Readonly<Record<string, unknown>>;
}

export declare class RanteAppTokenVerifier {
  constructor(options: RanteAppTokenVerifierOptions);
  readonly clientId: string;
  readonly authority: string;
  /** Verifies a raw JWT (without "Bearer "). Rejects with RanteAppsError. */
  verify(token: string): Promise<RanteAppPrincipal>;
}

/** The token from an Authorization header value ("Bearer <token>"), or null. */
export declare function getBearerToken(header: string | string[] | undefined | null): string | null;

export interface RanteAppAuthOptions {
  onError?(error: RanteAppsError, req: any, res: any, next: (err?: unknown) => void): void;
}

/** Express / node:http middleware: sets req.rante or answers 401/403/503 as JSON. */
export declare function ranteAppAuth(verifier: RanteAppTokenVerifier, options?: RanteAppAuthOptions):
  (req: any, res: any, next: (err?: unknown) => void) => Promise<void>;

/** Writes a RanteAppsError as a JSON response with its status and WWW-Authenticate header. */
export declare function sendError(res: { statusCode: number; setHeader(name: string, value: string): unknown; end(body: string): unknown }, error: RanteAppsError): void;
