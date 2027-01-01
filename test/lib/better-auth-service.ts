/**
 * An authorization server for MCP servers, built on Better Auth.
 *
 * It signs people in at the provider (`genericOAuth`), lets MCP clients register themselves (DCR, or CIMD with an HTTPS client id),
 * issues the MCP access tokens, answers RFC 7662 introspection, and hands each person's provider access token to the MCP server
 * through RFC 8693 token exchange. Better Auth has no token exchange endpoint of its own: `/exchange` below is the whole of it.
 *
 * Who may ask for a provider token is decided here and only here: the MCP servers listed in `servers`, which you set in your own
 * configuration. An MCP client that registers itself (registration is open) is never one of them, whatever secret it was issued.
 *
 * For real use, replace the in-memory database in `createAuth` with a real one, and keep the secrets in your environment.
 */

import { cimd } from '@better-auth/cimd';
import { fetchClientMetadataResource } from '@better-auth/cimd/node';
import { oauthProvider } from '@better-auth/oauth-provider';
import { betterAuth } from 'better-auth';
import { memoryAdapter } from 'better-auth/adapters/memory';
import { toNodeHandler } from 'better-auth/node';
import { genericOAuth, jwt } from 'better-auth/plugins';
import { createHash, timingSafeEqual } from 'crypto';
import express from 'express';

/** An MCP server, and the one resource its tokens are for. */
export interface McpServerClient {
  clientId: string;
  clientSecret: string;
  resource: string;
}

export interface SignInServiceOptions {
  /** Where this service is served, for example `https://auth.example.com`. */
  origin: string;
  /** At least 32 characters. */
  secret: string;
  /** The Google application people sign in with. */
  upstream: { discoveryUrl: string; clientId: string; clientSecret: string; scopes: string[]; redirectUri?: string };
  /** The MCP servers' URLs (RFC 8707 resource identifiers) this service issues tokens for. */
  resources: string[];
  /**
   * The MCP servers that may exchange their tokens for provider tokens. Nothing else may: not a client that registered itself,
   * not one server with a token issued for another. Add each with `registerServer` below, or list the id and secret of a client you registered yourself.
   */
  servers?: McpServerClient[];
  /** How Better Auth reads CIMD client metadata documents. Default: its own fetch, which refuses anything but public HTTPS hosts. */
  fetchClientMetadataResource?: typeof fetchClientMetadataResource;
  /** Lifetime of MCP access tokens in seconds. Default 3600. */
  accessTokenExpiresIn?: number;
}

export function createAuth(options: SignInServiceOptions) {
  // A database for real use replaces this in-memory one.
  const db: Record<string, unknown[]> = {};
  for (const table of ['user', 'session', 'account', 'verification', 'jwks', 'oauthClient', 'oauthAccessToken', 'oauthRefreshToken', 'oauthConsent', 'oauthResource', 'oauthClientResource', 'oauthClientAssertion']) db[table] = [];
  return betterAuth({
    baseURL: options.origin,
    secret: options.secret,
    database: memoryAdapter(db),
    disabledPaths: ['/token'],
    plugins: [
      jwt({ disableSettingJwtHeader: true }),
      genericOAuth({
        config: [
          {
            providerId: 'upstream',
            discoveryUrl: options.upstream.discoveryUrl,
            clientId: options.upstream.clientId,
            clientSecret: options.upstream.clientSecret,
            scopes: options.upstream.scopes,
            // An address already registered with the provider, if you cannot register `<origin>/api/auth/callback/upstream`. The route below passes it on to Better Auth.
            ...(options.upstream.redirectUri ? { redirectURI: options.upstream.redirectUri } : {}),
            // A refresh token, so the service can renew Google access for people who are not signed in at the moment.
            accessType: 'offline',
            prompt: 'consent',
            pkce: true,
          },
        ],
      }),
      oauthProvider({
        loginPage: '/login',
        consentPage: '/consent',
        allowDynamicClientRegistration: true,
        allowUnauthenticatedClientRegistration: true,
        resources: options.resources,
        clientRegistrationDefaultResources: options.resources,
        ...(options.accessTokenExpiresIn ? { accessTokenExpiresIn: options.accessTokenExpiresIn } : {}),
        silenceWarnings: { oauthAuthServerConfig: true, openidConfig: true },
      }),
      cimd({ fetchClientMetadataResource: options.fetchClientMetadataResource ?? fetchClientMetadataResource, metadataProfile: 'mcp-2026-07-28' }),
    ],
  });
}

const sha256 = (value: string) => createHash('sha256').update(value).digest();
const sameSecret = (given: string, expected: string) => timingSafeEqual(sha256(given), sha256(expected));
/** One trailing slash does not make another address. */
const identity = (resource: string) => resource.replace(/\/$/, '');

/** The caller's client id and secret, from the Authorization header (RFC 6749 section 2.3.1) or the body. Undefined when malformed. */
function callerCredentials(req: express.Request): { clientId: string; clientSecret: string } | undefined {
  const basic = /^Basic (.+)$/i.exec(req.headers.authorization ?? '')?.[1];
  try {
    if (basic) {
      const decoded = Buffer.from(basic, 'base64').toString();
      const colon = decoded.indexOf(':');
      if (colon < 0) return undefined;
      return { clientId: decodeURIComponent(decoded.slice(0, colon).replace(/\+/g, ' ')), clientSecret: decodeURIComponent(decoded.slice(colon + 1).replace(/\+/g, ' ')) };
    }
  } catch {
    return undefined;
  }
  const body = req.body as Record<string, string>;
  return { clientId: body.client_id ?? '', clientSecret: body.client_secret ?? '' };
}

/**
 * RFC 8693 token exchange: an MCP access token in, the person's provider access token out. The provider's own refresh happens inside `getAccessToken`.
 * Checked in this order: the caller is one of `servers`, its secret is right, the token is active, and the token is for that server's own resource.
 */
function tokenExchange(app: express.Express, auth: ReturnType<typeof createAuth>, issuer: string, servers: McpServerClient[]): void {
  app.post('/exchange', express.urlencoded({ extended: false }), async (req, res) => {
    try {
      const body = req.body as Record<string, string>;
      if (body.grant_type !== 'urn:ietf:params:oauth:grant-type:token-exchange' || !body.subject_token) return void res.status(400).json({ error: 'invalid_request' });
      const caller = callerCredentials(req);
      const server = caller && servers.find((s) => s.clientId === caller.clientId);
      if (!caller || !server || !sameSecret(caller.clientSecret, server.clientSecret)) return void res.status(401).json({ error: 'invalid_client' });
      // Is the token active? Introspection (RFC 7662) answers, and it also reports a signed-out person as inactive.
      const introspected = await fetch(`${issuer}/oauth2/introspect`, { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ client_id: server.clientId, client_secret: server.clientSecret, token: body.subject_token }) });
      const info = (await introspected.json()) as { active?: boolean; sub?: string; aud?: string | string[] };
      const audiences = typeof info.aud === 'string' ? [info.aud] : Array.isArray(info.aud) ? info.aud : [];
      // A token for another server is not this server's to exchange, however active it is.
      if (!info.active || !info.sub || !audiences.some((aud) => identity(aud) === identity(server.resource))) return void res.status(400).json({ error: 'invalid_grant' });
      const context = await auth.$context;
      const account = (await context.internalAdapter.findAccounts(info.sub)).find((a) => a.providerId === 'upstream');
      if (!account) return void res.status(400).json({ error: 'invalid_target' });
      const access = (await auth.api.getAccessToken({ body: { accountId: account.id, userId: account.userId } })) as { accessToken: string; accessTokenExpiresAt?: string | Date };
      const expiresIn = access.accessTokenExpiresAt ? Math.max(0, Math.floor((new Date(access.accessTokenExpiresAt).getTime() - Date.now()) / 1000)) : undefined;
      res.json({ access_token: access.accessToken, issued_token_type: 'urn:ietf:params:oauth:token-type:access_token', token_type: 'Bearer', expires_in: expiresIn });
    } catch {
      res.status(502).json({ error: 'server_error' });
    }
  });
}

/**
 * Register an MCP server: a confidential client that Better Auth lets introspect tokens issued for `resource`, and the entry in `servers` that lets it exchange them.
 * `headers` are those of a signed-in operator. Keep the returned id and secret in the MCP server's environment.
 */
export async function registerServer(service: ReturnType<typeof createSignInService>, headers: Headers, resource: string): Promise<McpServerClient> {
  const created = (await service.auth.api.adminCreateOAuthClient({
    headers,
    body: { client_name: `mcp-server ${resource}`, redirect_uris: ['https://mcp-server.example/unused'], token_endpoint_auth_method: 'client_secret_post', grant_types: ['authorization_code'], resources: [resource] },
  })) as { client_id: string; client_secret: string };
  const server = { clientId: created.client_id, clientSecret: created.client_secret, resource };
  service.servers.push(server);
  return server;
}

/** The service as an Express app: Better Auth at `/api/auth`, token exchange at `/exchange`. The MCP server's `issuer` is `<origin>/api/auth`. */
export function createSignInService(options: SignInServiceOptions) {
  const auth = createAuth(options);
  const app = express();
  const servers = options.servers ?? [];
  tokenExchange(app, auth, `${options.origin}/api/auth`, servers);
  const handler = toNodeHandler(auth);
  if (options.upstream.redirectUri) {
    // The provider sends people back to the registered address; Better Auth listens for them at its own callback path.
    app.get(new URL(options.upstream.redirectUri).pathname, (req, res) => {
      const query = req.url.includes('?') ? req.url.slice(req.url.indexOf('?')) : '';
      req.url = `/api/auth/callback/upstream${query}`;
      return handler(req, res);
    });
  }
  app.all('/api/auth/*splat', handler);
  return { auth, app, servers, issuer: `${options.origin}/api/auth`, tokenExchangeEndpoint: `${options.origin}/exchange` };
}
