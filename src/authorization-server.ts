/**
 * Sign-in done by an authorization server, for an MCP HTTP server that is its resource server.
 * The authorization server must publish RFC 8414 metadata with an `introspection_endpoint` (RFC 7662) or a `jwks_uri` (signed JWT access tokens, RFC 9068).
 * Tested with Better Auth; settings for Auth0, Keycloak and Microsoft Entra are documented in the README.
 *
 * This server:
 * 1. checks each bearer token is good for this server: by introspection when the authorization server has an endpoint for it, otherwise as a signed JWT
 *    against its keys (RFC 8707 audience either way),
 * 2. gets the person's access token at the upstream provider for it: one form request to the authorization server, RFC 8693 token exchange by default,
 *    or the `getProviderAccess` function when there is nothing to exchange with.
 *
 * Nothing here knows which provider or which authorization server that is. The MCP access token is sent to the authorization server only,
 * and the provider's token is never shown to the MCP client.
 */

import { getOAuthProtectedResourceMetadataUrl, type OAuthTokenVerifier } from '@modelcontextprotocol/server';
import { createHash } from 'crypto';
import { type AuthorizationServerClientConfig, type AuthorizationServerEndpoints, assertTokenExchangeSettings, discoverEndpoints, exchangeToken, introspect, type ProviderAccess, type VerifiedToken, verifyJwt } from './lib/authorization-server-client.ts';
import { KeySet } from './lib/jwt-check.ts';
import { assertServiceUrl } from './lib/service-request.ts';

export type { ClientAuthMethod, ProviderAccess, TokenExchangeSettings, VerifiedToken } from './lib/authorization-server-client.ts';

export interface AuthorizationServerConfig extends AuthorizationServerClientConfig {
  /** This server's public MCP URL. Feeds the metadata document and the audience check, so it is given once. */
  resource: string;
  scopesSupported?: string[];
  /**
   * Replaces the RFC 8693 exchange: receives the validated token and returns the person's access token at the provider.
   * For services without token exchange, for example one that has its own API for it.
   */
  getProviderAccess?: (token: VerifiedToken) => Promise<ProviderAccess>;
}

/** What `bearerAuth` of `createHttpMcpRouter` (or the SDK's `requireBearerAuth`) takes. */
export interface AuthorizationServerBearerAuth {
  verifier: OAuthTokenVerifier;
  expectedResource: string;
  resourceMetadataUrl: string;
}

/** Tokens are renewed this long before they expire. */
const RENEW_BEFORE_MS = 60000;
const MAX_CACHED = 1000;

interface Cached {
  access: ProviderAccess;
  validUntil: number;
}

const digest = (value: string): string => createHash('sha256').update(value).digest('hex');

export function assertResource(resource: string): URL {
  const url = assertServiceUrl(resource, 'resource');
  if (url.search) throw new Error('resource must not contain a query');
  return url;
}

export class AuthorizationServer {
  private readonly config: AuthorizationServerConfig;
  private endpoints: Promise<AuthorizationServerEndpoints> | undefined;
  private keys: KeySet | undefined;
  // Keyed by a digest of the validated MCP token: an entry belongs to one sign-in and is looked up by nothing else, so it is never shared between people.
  private readonly access = new Map<string, Cached>();
  private readonly inFlight = new Map<string, Promise<ProviderAccess>>();
  private readonly verifiedTokens = new WeakSet<VerifiedToken>();

  constructor(config: AuthorizationServerConfig) {
    if (!config.clientId) throw new Error('clientId is required');
    if (!config.clientSecret) throw new Error('clientSecret is required');
    assertServiceUrl(config.issuer, 'issuer');
    assertResource(config.resource);
    if (config.audience !== undefined && config.audience.trim() === '') throw new Error("audience must not be empty: leave it out to require this server's address");
    assertTokenExchangeSettings(config.tokenExchange);
    this.config = config;
  }

  private discover(): Promise<AuthorizationServerEndpoints> {
    if (!this.endpoints) {
      this.endpoints = discoverEndpoints(this.config);
      // A failed lookup is tried again on the next request.
      this.endpoints.catch(() => {
        this.endpoints = undefined;
      });
    }
    return this.endpoints;
  }

  /**
   * Looks the service up now, so a service that cannot work fails at start-up and not at the first request: no `introspection_endpoint` and no `jwks_uri`,
   * or nothing to exchange with (no token endpoint and no `getProviderAccess`).
   */
  async start(): Promise<void> {
    const endpoints = await this.discover();
    if (!this.config.getProviderAccess && !endpoints.tokenEndpoint) throw new Error('The authorization server publishes no token_endpoint: set tokenExchange.endpoint or getProviderAccess');
  }

  /** What the service publishes decides how a token is checked: introspection when it has an endpoint for it, otherwise the token is a JWT checked against its keys. */
  private async check(resource: URL, token: string): Promise<VerifiedToken> {
    const endpoints = await this.discover();
    if (endpoints.introspectionEndpoint) return introspect({ ...this.config, clientAuthMethod: this.config.clientAuthMethod ?? endpoints.introspectionAuthMethod }, endpoints.introspectionEndpoint, resource, token);
    this.keys ??= new KeySet(endpoints.jwksUri as string);
    return verifyJwt(this.config, this.keys, resource, token);
  }

  /** The resource is given once, in the config: the metadata document and the audience check use the same value. */
  bearerAuth(): AuthorizationServerBearerAuth {
    const resource = assertResource(this.config.resource);
    return {
      verifier: {
        verifyAccessToken: async (token: string) => {
          const verified = await this.check(resource, token);
          this.verifiedTokens.add(verified);
          return { token, clientId: verified.clientId, scopes: verified.scopes, expiresAt: verified.expiresAt, resource: verified.resource, extra: { verifiedToken: verified } };
        },
      },
      expectedResource: this.config.resource,
      resourceMetadataUrl: getOAuthProtectedResourceMetadataUrl(resource),
    };
  }

  /** RFC 9728 metadata, at `paths` (RFC 9728 section 3.1, and the root as well). Served by the caller's HTTP framework. */
  protectedResourceMetadata(): { paths: string[]; document: Record<string, unknown> } {
    const resource = assertResource(this.config.resource);
    const path = resource.pathname === '/' ? '' : resource.pathname;
    return {
      paths: path ? [`/.well-known/oauth-protected-resource${path}`, '/.well-known/oauth-protected-resource'] : ['/.well-known/oauth-protected-resource'],
      document: { resource: resource.href, authorization_servers: [this.config.issuer], bearer_methods_supported: ['header'], ...(this.config.scopesSupported !== undefined && { scopes_supported: this.config.scopesSupported }) },
    };
  }

  /** What `bearerAuth()` verified for this request, from `ctx.http.authInfo`. Undefined when the request did not come through it. */
  static verifiedToken(authInfo: unknown): VerifiedToken | undefined {
    return (authInfo as { extra?: { verifiedToken?: VerifiedToken } } | undefined)?.extra?.verifiedToken;
  }

  /** What this instance's `bearerAuth()` verified for this request, from `ctx.http.authInfo`. Undefined when verified by another instance or forged. */
  verifiedToken(authInfo: unknown): VerifiedToken | undefined {
    const token = AuthorizationServer.verifiedToken(authInfo);
    return token && this.verifiedTokens.has(token) ? token : undefined;
  }

  private async fetchProviderAccess(verified: VerifiedToken): Promise<ProviderAccess> {
    if (this.config.getProviderAccess) {
      const access = await this.config.getProviderAccess(verified);
      // Whatever comes back is sent as the person's access, so it must be one.
      if (access === null || typeof access !== 'object' || typeof access.accessToken !== 'string' || access.accessToken === '') throw new Error('getProviderAccess must return { accessToken } with a non-empty accessToken');
      if (access.expiresAt !== undefined && (typeof access.expiresAt !== 'number' || !Number.isFinite(access.expiresAt))) throw new Error('getProviderAccess returned an expiresAt that is not a number (milliseconds since epoch)');
      return access;
    }
    const endpoints = await this.discover();
    const endpoint = endpoints.tokenEndpoint;
    if (!endpoint) throw new Error('The authorization server publishes no token_endpoint: set tokenExchange.endpoint or getProviderAccess');
    return exchangeToken({ ...this.config, clientAuthMethod: this.config.clientAuthMethod ?? endpoints.tokenAuthMethod }, endpoint, verified.token);
  }

  /** The person's current access at the provider: kept until shortly before it expires, never beyond the sign-in's own expiry. */
  async providerAccess(verified: VerifiedToken): Promise<ProviderAccess> {
    const key = digest(verified.token);
    const signInEnds = verified.expiresAt * 1000;
    if (Date.now() >= signInEnds) throw new Error('Sign-in has expired');
    const cached = this.access.get(key);
    if (cached && Date.now() < cached.validUntil) return cached.access;
    const pending = this.inFlight.get(key);
    if (pending) return pending;
    const request = this.fetchProviderAccess(verified)
      .then((access) => {
        if (access.expiresAt !== undefined) {
          if (this.access.size >= MAX_CACHED) this.access.delete(this.access.keys().next().value as string);
          this.access.set(key, { access, validUntil: Math.min(access.expiresAt - RENEW_BEFORE_MS, signInEnds) });
        }
        return access;
      })
      .finally(() => this.inFlight.delete(key));
    this.inFlight.set(key, request);
    return request;
  }
}
