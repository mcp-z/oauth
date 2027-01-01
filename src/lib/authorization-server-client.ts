/**
 * The authorization server a server relies on: RFC 8414 discovery, the token check (is this token good for this server?) and the
 * token exchange (this person's access at the provider, for this token).
 *
 * The token check follows what the service publishes: RFC 7662 introspection when it has an `introspection_endpoint`, otherwise
 * the token is a signed JWT (RFC 9068) checked against its `jwks_uri`. The exchange is one form request whose parts are settings.
 * Nothing here names a service or a provider.
 */

import { OAuthError, OAuthErrorCode } from '@modelcontextprotocol/server';
import type { KeySet } from './jwt-check.ts';
import { assertServiceUrl, requestJson } from './service-request.ts';

/** How the server proves who it is to the service (RFC 7591 names). */
export type ClientAuthMethod = 'client_secret_basic' | 'client_secret_post';

/** The one request that gets the person's provider token. Every part can be set; the defaults are RFC 8693. */
export interface TokenExchangeSettings {
  /** Where to send it. Default: the `token_endpoint` from the service's metadata. */
  endpoint?: string;
  /** `grant_type`. Default `urn:ietf:params:oauth:grant-type:token-exchange`. `null`: not sent (Keycloak's brokering endpoint has none). */
  grantType?: string | null;
  /** The name of the field that carries the person's MCP access token. Default `subject_token`. Keycloak's brokering endpoint: `token`. */
  subjectTokenField?: string;
  /** `subject_token_type`. Default `urn:ietf:params:oauth:token-type:access_token`. `null`: not sent. */
  subjectTokenType?: string | null;
  /** `requested_token_type`. Default `urn:ietf:params:oauth:token-type:access_token`. `null`: not sent. */
  requestedTokenType?: string | null;
  /** Further fields, for example `{ connection: 'google-oauth2' }`. They cannot carry client authentication or the token. */
  parameters?: Record<string, string>;
}

export interface AuthorizationServerClientConfig {
  /** RFC 8414 issuer of the authorization server. */
  issuer: string;
  /** Our server's client at the service. */
  clientId: string;
  clientSecret: string;
  /** Overrides how the client authenticates; by default the service's metadata decides (post when listed, else basic). */
  clientAuthMethod?: ClientAuthMethod;
  /** What a token's `aud` must be, exactly, when it is not this server's `resource` (for example an API identifier that is not an address). */
  audience?: string;
  tokenExchange?: TokenExchangeSettings;
}

/** What the token check says about a token this server accepted. */
export interface VerifiedToken {
  /** The MCP access token as the client sent it. Never send it anywhere but the authorization server. */
  token: string;
  /** `sub`, when the token has one. */
  subject?: string;
  clientId: string;
  scopes: string[];
  /** Seconds since epoch. */
  expiresAt: number;
  resource: URL;
  /** The whole introspection answer, or the JWT's claims, for claims this package does not read. */
  claims: Readonly<Record<string, unknown>>;
}

/** A provider access token for one person. */
export interface ProviderAccess {
  accessToken: string;
  /** Milliseconds since epoch, when the provider gave one. */
  expiresAt?: number;
}

const TOKEN_EXCHANGE_GRANT = 'urn:ietf:params:oauth:grant-type:token-exchange';
const ACCESS_TOKEN_TYPE = 'urn:ietf:params:oauth:token-type:access_token';
/** Fields that settings must not be able to set: they would replace our client authentication or the token itself. */
const RESERVED_FIELDS = new Set(['client_id', 'client_secret', 'client_assertion', 'client_assertion_type', 'authorization']);

/** Throws at construction when the exchange settings could replace our client authentication or the token. */
export function assertTokenExchangeSettings(settings: TokenExchangeSettings | undefined): void {
  if (!settings) return;
  if (settings.endpoint !== undefined) assertServiceUrl(settings.endpoint, 'tokenExchange.endpoint');
  const field = settings.subjectTokenField ?? 'subject_token';
  if (field === '' || RESERVED_FIELDS.has(field.toLowerCase()) || field === 'grant_type') throw new Error(`tokenExchange.subjectTokenField must not be "${field}"`);
  const named = new Set([field, 'grant_type', 'subject_token_type', 'requested_token_type']);
  for (const name of Object.keys(settings.parameters ?? {})) {
    if (RESERVED_FIELDS.has(name.toLowerCase())) throw new Error(`tokenExchange.parameters must not set "${name}": it is client authentication`);
    if (named.has(name)) throw new Error(`tokenExchange.parameters must not set "${name}": it has its own setting`);
  }
}

function clientAuthentication(config: AuthorizationServerClientConfig, body: Record<string, string>): Record<string, string> {
  if ((config.clientAuthMethod ?? 'client_secret_basic') === 'client_secret_post') {
    body.client_id = config.clientId;
    body.client_secret = config.clientSecret;
    return {};
  }
  // RFC 6749 section 2.3.1: the identifier and secret are form-urlencoded before they are joined.
  const credentials = `${encodeURIComponent(config.clientId).replace(/%20/g, '+')}:${encodeURIComponent(config.clientSecret).replace(/%20/g, '+')}`;
  return { Authorization: `Basic ${Buffer.from(credentials).toString('base64')}` };
}

function postRequest(config: AuthorizationServerClientConfig, fields: Record<string, string>): RequestInit {
  const headers = clientAuthentication(config, fields);
  return {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded', Accept: 'application/json', ...headers },
    body: new URLSearchParams(fields),
  };
}

export interface AuthorizationServerEndpoints {
  /** RFC 7662, when the service publishes one. The token check uses it first. */
  introspectionEndpoint?: string;
  /** RFC 8414 `jwks_uri`, when the service publishes one. Used when there is no introspection endpoint. */
  jwksUri?: string;
  tokenEndpoint?: string;
  /** How to authenticate at the introspection endpoint and at the token endpoint, from the metadata. */
  introspectionAuthMethod: ClientAuthMethod;
  tokenAuthMethod: ClientAuthMethod;
}

/**
 * How our client authenticates, from what the metadata lists (RFC 8414), so no setting is needed. `client_secret_post` is chosen when it is listed: it is the form
 * Auth0 and Keycloak document and the one Better Auth clients are registered for. Otherwise `client_secret_basic`, which RFC 6749 requires every server to accept
 * and which RFC 8414 names as the default when nothing is listed. A list with neither (for example only `private_key_jwt`) cannot be served.
 */
function authMethodFrom(listed: unknown, name: string): ClientAuthMethod {
  if (listed === undefined) return 'client_secret_basic';
  const methods = Array.isArray(listed) ? listed : [];
  if (methods.includes('client_secret_post')) return 'client_secret_post';
  if (methods.includes('client_secret_basic')) return 'client_secret_basic';
  throw new Error(`The authorization server's ${name} lists neither client_secret_post nor client_secret_basic, the only ways this package can authenticate`);
}

/** RFC 8414 section 3: the metadata of an issuer with a path lives at `/.well-known/<suffix>` with the path after it. Falls back to the OpenID Connect location. */
export async function discoverEndpoints(config: AuthorizationServerClientConfig): Promise<AuthorizationServerEndpoints> {
  const issuer = assertServiceUrl(config.issuer, 'issuer');
  if (issuer.search) throw new Error('issuer must not contain a query');
  const path = issuer.pathname === '/' ? '' : issuer.pathname.replace(/\/$/, '');
  const candidates = [`${issuer.origin}/.well-known/oauth-authorization-server${path}`, `${issuer.origin}/.well-known/openid-configuration${path}`, `${config.issuer.replace(/\/$/, '')}/.well-known/openid-configuration`];
  let failure: unknown;
  for (const candidate of new Set(candidates)) {
    let metadata: Record<string, unknown>;
    try {
      metadata = (await requestJson('Authorization server metadata', candidate, { headers: { Accept: 'application/json' } })) as Record<string, unknown>;
    } catch (error) {
      failure = error;
      continue;
    }
    // RFC 8414 section 3.3: the issuer in the document must be the one asked for.
    if (metadata.issuer !== config.issuer) throw new Error(`The authorization server names a different issuer than the one configured: configured ${JSON.stringify(config.issuer)}, published ${JSON.stringify(metadata.issuer)} (they must match exactly, including a trailing slash)`);
    const introspectionEndpoint = typeof metadata.introspection_endpoint === 'string' ? metadata.introspection_endpoint : undefined;
    const jwksUri = typeof metadata.jwks_uri === 'string' ? metadata.jwks_uri : undefined;
    if (!introspectionEndpoint && !jwksUri) throw new Error('The authorization server publishes neither an introspection_endpoint (RFC 7662) nor a jwks_uri, so tokens cannot be checked');
    if (introspectionEndpoint) assertServiceUrl(introspectionEndpoint, 'introspection_endpoint');
    if (jwksUri) assertServiceUrl(jwksUri, 'jwks_uri');
    const tokenEndpoint = config.tokenExchange?.endpoint ?? (typeof metadata.token_endpoint === 'string' ? metadata.token_endpoint : undefined);
    if (tokenEndpoint) assertServiceUrl(tokenEndpoint, 'token exchange endpoint');
    return {
      introspectionAuthMethod: authMethodFrom(metadata.introspection_endpoint_auth_methods_supported, 'introspection_endpoint_auth_methods_supported'),
      tokenAuthMethod: authMethodFrom(metadata.token_endpoint_auth_methods_supported, 'token_endpoint_auth_methods_supported'),
      ...(introspectionEndpoint && { introspectionEndpoint }),
      ...(jwksUri && { jwksUri }),
      ...(tokenEndpoint && { tokenEndpoint }),
    };
  }
  throw failure instanceof Error ? failure : new Error('Authorization server metadata unavailable');
}

/** The whole address, exactly: scheme, host, port, path and query. Case in the scheme and host, and one trailing slash on the path, do not count. A path below ours is another server. */
function sameResource(candidate: string, resource: URL): boolean {
  let url: URL;
  try {
    url = new URL(candidate);
  } catch {
    return false;
  }
  if (url.hash) return false;
  const identity = (u: URL): string => `${u.origin}${u.pathname.length > 1 && u.pathname.endsWith('/') ? u.pathname.slice(0, -1) : u.pathname}${u.search}`;
  return identity(url) === identity(resource);
}

function refuse(reason: string): never {
  throw new OAuthError(OAuthErrorCode.InvalidToken, reason);
}

const DISALLOWED_TOKEN_TYPES = new Set(['id', 'refresh', 'id+jwt', 'refresh+jwt', 'id_token', 'id_token+jwt', 'refresh_token', 'refresh_token+jwt']);

/** A web address as `audience` names an API. Any other identifier may also be an application's client ID. */
const isWebAddress = (value: string): boolean => /^https?:\/\//i.test(value);

/** A `typ` without its optional `application/` prefix (RFC 7515 section 4.1.9), lower case: `application/at+jwt` is `at+jwt`. */
const normalizedType = (typ: unknown): string | undefined => (typeof typ === 'string' ? typ.toLowerCase().replace(/^application\//, '') : undefined);

function assertNotDisallowedType(typ: unknown): void {
  const type = normalizedType(typ);
  if (type !== undefined && DISALLOWED_TOKEN_TYPES.has(type)) refuse('Token is not an access token');
}

/** RFC 8707 audience binding: a token with no audience, or for another server, is not for us. Returns the address the token is for. */
function audienceOf(audiences: string[], resource: URL, audience: string | undefined): URL {
  // A configured audience is compared exactly, as a string: it need not be an address.
  if (audience !== undefined) {
    if (!audiences.includes(audience)) refuse('Token was not issued for this resource');
    return resource;
  }
  const matched = audiences.find((aud) => sameResource(aud, resource));
  if (matched === undefined) refuse('Token was not issued for this resource');
  return new URL(matched);
}

const audiencesOf = (aud: unknown): string[] => (typeof aud === 'string' ? [aud] : Array.isArray(aud) ? aud.filter((a): a is string => typeof a === 'string') : []);
const scopesOf = (claims: Record<string, unknown>): string[] => (typeof claims.scope === 'string' ? claims.scope.split(' ') : Array.isArray(claims.scp) ? claims.scp.filter((a): a is string => typeof a === 'string') : typeof claims.scp === 'string' ? claims.scp.split(' ') : []).filter(Boolean);

function verifiedFrom(token: string, claims: Record<string, unknown>, expiresAt: number, resource: URL): VerifiedToken {
  return {
    token,
    ...(typeof claims.sub === 'string' && { subject: claims.sub }),
    clientId: typeof claims.client_id === 'string' ? claims.client_id : typeof claims.azp === 'string' ? claims.azp : typeof claims.appid === 'string' ? claims.appid : '',
    scopes: scopesOf(claims),
    expiresAt,
    resource,
    claims,
  };
}

/**
 * RFC 7662: ask the service whether `token` is good, and for this server only.
 * Refuses a token that is inactive, has no expiry, is not a bearer token, is not for `resource`, or comes from another issuer.
 * An outage, or our own client being refused, is a plain `Error` (the bearer gate answers 500, not 401).
 */
export async function introspect(config: AuthorizationServerClientConfig, endpoint: string, resource: URL, token: string): Promise<VerifiedToken> {
  const claims = (await requestJson('Token introspection', endpoint, postRequest(config, { token, token_type_hint: 'access_token' }))) as Record<string, unknown>;
  if (claims.active !== true) refuse('Token is not active');
  if (claims.iss !== undefined && claims.iss !== config.issuer) refuse('Token was issued by another issuer');
  if (claims.token_type !== undefined && (typeof claims.token_type !== 'string' || claims.token_type.toLowerCase() !== 'bearer')) refuse('Token is not a bearer access token');
  assertNotDisallowedType(claims.typ);
  if (typeof claims.exp !== 'number' || !Number.isFinite(claims.exp)) refuse('Token has no expiration time');
  if (claims.exp * 1000 <= Date.now()) refuse('Token has expired');
  if (typeof claims.nbf === 'number' && claims.nbf * 1000 > Date.now()) refuse('Token is not valid yet');
  return verifiedFrom(token, claims, claims.exp, audienceOf(audiencesOf(claims.aud), resource, config.audience));
}

/**
 * A signed JWT access token (RFC 9068), checked against the service's published keys: signature, issuer, expiry (required), not-before, audience.
 * Nothing is asked of the service about the token itself, so a sign-in that ended is noticed only when the token expires.
 */
export async function verifyJwt(config: AuthorizationServerClientConfig, keys: KeySet, resource: URL, token: string): Promise<VerifiedToken> {
  const { payload, protectedHeader } = await keys.verify(token, config.issuer);
  const claims = payload as Record<string, unknown>;
  assertNotDisallowedType(protectedHeader.typ);
  assertNotDisallowedType(claims.typ);
  // An ID token proves who signed in to an application; it is not for an API, even when its audience looks right.
  if (claims.nonce !== undefined || claims.at_hash !== undefined || claims.c_hash !== undefined || claims.token_use === 'id') refuse('An ID token is not an access token');
  // An ID token's audience is a client ID. Where `audience` could be one (Entra's application ID), require a sign of an access token.
  if (config.audience !== undefined && !isWebAddress(config.audience)) {
    const hasAccessTokenIndicator = normalizedType(protectedHeader.typ) === 'at+jwt' || scopesOf(claims).length > 0 || (typeof claims.client_id === 'string' && claims.client_id.length > 0) || claims.idtyp === 'app';
    if (!hasAccessTokenIndicator) refuse('Token is not an access token');
  }
  return verifiedFrom(token, claims, claims.exp as number, audienceOf(audiencesOf(claims.aud), resource, config.audience));
}

/**
 * Exchange the MCP access token for the person's provider access token, with one request that the settings describe (RFC 8693 by default).
 * The MCP token is sent to the authorization server and nowhere else.
 */
export async function exchangeToken(config: AuthorizationServerClientConfig, endpoint: string, token: string): Promise<ProviderAccess> {
  const settings = config.tokenExchange ?? {};
  const fields: Record<string, string> = { ...settings.parameters };
  const grantType = settings.grantType === undefined ? TOKEN_EXCHANGE_GRANT : settings.grantType;
  if (grantType !== null) fields.grant_type = grantType;
  const subjectTokenType = settings.subjectTokenType === undefined ? ACCESS_TOKEN_TYPE : settings.subjectTokenType;
  if (subjectTokenType !== null) fields.subject_token_type = subjectTokenType;
  const requestedTokenType = settings.requestedTokenType === undefined ? ACCESS_TOKEN_TYPE : settings.requestedTokenType;
  if (requestedTokenType !== null) fields.requested_token_type = requestedTokenType;
  fields[settings.subjectTokenField ?? 'subject_token'] = token;
  const answer = (await requestJson('Token exchange', endpoint, postRequest(config, fields))) as Record<string, unknown>;
  if (typeof answer.access_token !== 'string' || answer.access_token === '') throw new Error('Token exchange answered without an access_token');
  if (typeof answer.token_type === 'string' && answer.token_type.toLowerCase() !== 'bearer') throw new Error('Token exchange answered with a token that is not a bearer token');
  const seconds = typeof answer.expires_in === 'number' && Number.isFinite(answer.expires_in) ? answer.expires_in : undefined;
  return { accessToken: answer.access_token, ...(seconds !== undefined && { expiresAt: Date.now() + seconds * 1000 }) };
}

/**
 * The `--token-exchange-params` / `TOKEN_EXCHANGE_PARAMS` value: form-encoded (`a=b&c=d`). `grant_type`, `subject_token_type` and `requested_token_type` replace
 * those three settings, and an empty value (`grant_type=`) leaves that field out (Keycloak's brokering endpoint takes none of them). Everything else is an extra field.
 * Client authentication fields are refused, as they are in the settings.
 */
export function parseTokenExchangeParams(value: string): Pick<TokenExchangeSettings, 'grantType' | 'subjectTokenType' | 'requestedTokenType' | 'parameters'> {
  const settings: Pick<TokenExchangeSettings, 'grantType' | 'subjectTokenType' | 'requestedTokenType' | 'parameters'> = {};
  const parameters: Record<string, string> = {};
  for (const [name, fieldValue] of new URLSearchParams(value)) {
    if (RESERVED_FIELDS.has(name.toLowerCase())) throw new Error(`token exchange parameters must not set "${name}": it is client authentication`);
    if (name === 'grant_type') settings.grantType = fieldValue === '' ? null : fieldValue;
    else if (name === 'subject_token_type') settings.subjectTokenType = fieldValue === '' ? null : fieldValue;
    else if (name === 'requested_token_type') settings.requestedTokenType = fieldValue === '' ? null : fieldValue;
    else parameters[name] = fieldValue;
  }
  if (Object.keys(parameters).length > 0) settings.parameters = parameters;
  return settings;
}
