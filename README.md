# @mcp-z/oauth

Multi-account orchestration and secure token storage for OAuth-based MCP servers.

## Common uses

- Add consistent account tools to MCP servers
- Store OAuth tokens with a shared config and storage backend
- Reuse the same account lifecycle across Google and Microsoft providers
- Let a separate authorization server sign people in, and hand each person's Google or Microsoft access to the MCP server

## Sign-in by an authorization server

`AuthorizationServer` is for an MCP HTTP server whose sign-in is done by another service. MCP clients discover that service from the server's RFC 9728 metadata and sign in with CIMD or DCR; the service is the only place either happens. The server does two things, and no service or provider is named anywhere in the package:

1. **Checks each bearer token**, the way the service's own RFC 8414 metadata allows. With an `introspection_endpoint` it asks the service (RFC 7662). Without one it checks the token as a signed JWT (RFC 9068) against the service's `jwks_uri`: asymmetric signatures only (never `none` or HS\*), issuer, expiry (required), not-before, and an ID token is refused. With neither, `start()` fails with a clear error. Either way the token must be for this server (RFC 8707 audience: the whole address, exactly).
2. **Gets the person's access at the provider** (Google, Microsoft ...) for that token with one form request to the service, RFC 8693 by default and every part of it settable. The MCP token goes to the service only. The provider's token is never shown to the MCP client.

**A revoked sign-in** is noticed at once with introspection, and only when the token expires with JWT. Choose a short token lifetime at the service if you rely on JWT.

```ts
import { AuthorizationServer } from '@mcp-z/oauth';

const signIn = new AuthorizationServer({
  issuer: 'https://auth.example.com/api/auth', // RFC 8414 issuer of the service
  resource: 'https://mcp.example.com/mcp', // this server's URL; the metadata and the audience check both use it
  clientId: process.env.AUTH_CLIENT_ID,
  clientSecret: process.env.AUTH_CLIENT_SECRET,
  // clientAuthMethod: 'client_secret_post', // by default the service's metadata decides: post when it lists it, else basic
  // audience: 'https://api.example.com', // only when the service puts its own identifier in `aud`, not this server's address; it replaces the check (exact match), never switches it off
  // tokenExchange: { ... } // the provider token request: see the settings below
});

await signIn.start(); // optional: fail at start-up, not at the first request, when the service cannot work
const metadata = signIn.protectedResourceMetadata(); // serve `metadata.document` at each of `metadata.paths`
createHttpMcpRouter({ mcpServer, logger, port, bearerAuth: signIn.bearerAuth() });

// In a tool: the person's own access at the provider.
const access = await signIn.providerAccess(AuthorizationServer.verifiedToken(ctx.http?.authInfo)!);
```

Endpoints come from the service's metadata (RFC 8414). Addresses, including the key download, must be `https`, or `http` on `localhost`, `127.0.0.1` or `[::1]`. Redirects are refused, answers are limited to 1 MiB and 30 seconds, and tokens and the secret are never logged or put in errors. Access from the provider is kept in memory for one sign-in until a minute before it expires, never beyond the sign-in's own expiry.

### `audience`

By default a token must have this server's address (`resource`) in its `aud`, compared exactly (RFC 8707). Some services put an identifier of their own there instead (Microsoft Entra v2 tokens: the API's application ID; Auth0: the API identifier you chose). Then set `audience` to that identifier: it is compared exactly and **replaces** the address check, so this server's address no longer passes, a different identifier does not pass, and a token without `aud` does not pass. It never switches the check off, and an empty value is refused. Better Auth and most other services do not need it.

### Reading the settings from arguments and environment (optional)

`AuthorizationServer` works from a plain config object; nothing else is needed. Servers that want the command-line settings can call `parseAuthorizationServerConfig(process.argv, process.env, transport)` (`transport` as `@mcp-z/server`'s `parseConfig` returns it). It returns the config for `--auth=authorization-server` and `undefined` for any other mode, and it stops with a message naming the setting when one is missing, unknown, empty, given in another mode, used over stdio, or one of the removed DCR settings. Settings: `--authorization-server-url`, `--authorization-server-client-id`, `AUTHORIZATION_SERVER_CLIENT_SECRET` (environment only), `--authorization-server-audience`, `--token-exchange-url`, `--token-exchange-params`, `--token-exchange-token-field`, each with an environment variable of the same name in capitals. This server's address is `--base-url` / `BASE_URL` plus `/mcp`, or `http://localhost:<port>/mcp`.

### The provider token request (`tokenExchange`)

| Setting | Default | Meaning |
| --- | --- | --- |
| `endpoint` | the service's `token_endpoint` | where the request goes |
| `grantType` | `urn:ietf:params:oauth:grant-type:token-exchange` | `grant_type`; `null` leaves it out |
| `subjectTokenField` | `subject_token` | name of the field that carries the person's MCP token |
| `subjectTokenType` | `urn:ietf:params:oauth:token-type:access_token` | `subject_token_type`; `null` leaves it out |
| `requestedTokenType` | `urn:ietf:params:oauth:token-type:access_token` | `requested_token_type`; `null` leaves it out |
| `parameters` | none | extra fields, for example `{ connection: 'google-oauth2' }` |

The MCP servers built on this package take these on the command line through `parseAuthorizationServerConfig` (above): `--token-exchange-url`, `--token-exchange-token-field` and `--token-exchange-params`, a form-encoded string (`a=b&c=d`) in which `grant_type`, `subject_token_type` and `requested_token_type` replace those settings, an empty value (`grant_type=`) leaves the field out, and everything else is an extra field.

The request is always a form (`application/x-www-form-urlencoded`, RFC 6749 section 3.2).

Nothing set here can replace our client authentication (`client_id`, `client_secret`, `client_assertion*`, `authorization` are refused as extra fields and as the token field's name) or the token's value. The answer must have an `access_token`; `expires_in` is used when present.

**Better Auth** (tested: this package's own tests run the example below): the defaults. Better Auth has no token exchange, so the example service adds `/exchange`; set `tokenExchange: { endpoint: 'https://auth.example.com/exchange' }`.

**Auth0 Token Vault** (written from [Auth0's documentation](https://auth0.com/docs/secure/call-apis-on-users-behalf/token-vault/access-token-exchange-with-token-vault); this package's tests check the request against that documentation with a local server, but we have not run it against Auth0, so please report problems). Auth0's issuer ends in a slash (`https://YOUR_TENANT.auth0.com/`) and must be configured exactly as published. Auth0 publishes `jwks_uri` and no introspection endpoint, so tokens are checked as JWTs. Switch on at Auth0: a Custom API Client linked to your API, with the Token Vault grant type enabled, and the Google connection with the person's account connected (Connected Accounts flow). `audience` is needed only when the API identifier you gave Auth0 is not this server's address (`resource`); when they are the same, leave it out.

```ts
new AuthorizationServer({
  issuer: 'https://YOUR_TENANT.auth0.com/',
  resource: 'https://mcp.example.com/mcp',
  // audience: 'https://api.example.com', // only if the API identifier you gave Auth0 differs from `resource`
  clientId: process.env.AUTH0_CUSTOM_API_CLIENT_ID,
  clientSecret: process.env.AUTH0_CUSTOM_API_CLIENT_SECRET,
  tokenExchange: {
    endpoint: 'https://YOUR_TENANT.auth0.com/oauth/token',
    grantType: 'urn:auth0:params:oauth:grant-type:token-exchange:federated-connection-access-token',
    requestedTokenType: 'http://auth0.com/oauth/token-type/federated-connection-access-token',
    parameters: { connection: 'google-oauth2' },
  },
});
```

**Keycloak Identity Brokering API V2** (written from [Keycloak's documentation](https://www.keycloak.org/docs/latest/server_development/index.html); checked the same way with a local server, not run against Keycloak: please report problems). Keycloak publishes an introspection endpoint, so revocation is noticed at once. Switch on at Keycloak: start the server with `--features=identity-brokering-api:v2`; on the identity provider turn on *Store tokens* and *Store token in session*; on the MCP server's confidential client turn on *Allow retrieve external tokens* and list the provider's alias under *Allowed Identity Providers for External Tokens*.

```ts
new AuthorizationServer({
  issuer: 'https://keycloak.example.com/realms/YOUR_REALM',
  resource: 'https://mcp.example.com/mcp',
  clientId: process.env.KEYCLOAK_CLIENT_ID,
  clientSecret: process.env.KEYCLOAK_CLIENT_SECRET,
  tokenExchange: {
    endpoint: 'https://keycloak.example.com/realms/YOUR_REALM/broker/google/token', // the alias of the identity provider
    grantType: null,
    subjectTokenType: null,
    requestedTokenType: null,
    subjectTokenField: 'token',
  },
});
```

**Microsoft Entra on-behalf-of** (written from [Microsoft's documentation](https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-on-behalf-of-flow); checked with a local server that answers only the documented request, not run against Entra: please report problems). Entra publishes `jwks_uri` and no introspection endpoint, so tokens are checked as JWTs and a revoked sign-in is noticed when the token expires. `audience` is required for Entra, unlike Better Auth and most other services, which put this server's address in `aud`. Its metadata is at the OpenID location of the issuer, which is used automatically. Switch on at Entra: register the MCP server as an API (Expose an API), set `accessTokenAcceptedVersion` to `2` in its manifest so tokens are v2 (`iss` is `https://login.microsoftonline.com/TENANT/v2.0`), create a client secret, add the Microsoft Graph delegated permissions to the app, and gain consent for the middle tier (the page above, "Gaining consent for the middle-tier application"). In a v2 token `aud` is the API's application (client) ID, not the MCP server's address, so `audience` is required.

```ts
new AuthorizationServer({
  issuer: 'https://login.microsoftonline.com/YOUR_TENANT_ID/v2.0',
  resource: 'https://mcp.example.com/mcp',
  audience: 'YOUR_API_APPLICATION_CLIENT_ID',
  clientId: 'YOUR_API_APPLICATION_CLIENT_ID',
  clientSecret: process.env.ENTRA_CLIENT_SECRET,
  tokenExchange: {
    grantType: 'urn:ietf:params:oauth:grant-type:jwt-bearer',
    subjectTokenField: 'assertion',
    subjectTokenType: null,
    requestedTokenType: null,
    parameters: { scope: 'https://graph.microsoft.com/Mail.Read offline_access', requested_token_use: 'on_behalf_of' },
  },
});
```

**What Entra does not offer MCP clients.** I found no statement in Microsoft's documentation that Entra's own authorization endpoint supports dynamic client registration or Client ID Metadata Documents. Microsoft's documentation of its own MCP server for IT admins ([Get started](https://learn.microsoft.com/en-us/graph/mcp-server/get-started)) says "Dynamic Client Registration (DCR) isn't supported" and that every client without CIMD needs an app registration in the tenant; that page describes that server, not Entra in general. MCP clients that rely on registering themselves therefore need a registration in the tenant or an authorization server in front of Entra that offers it.

**When the service has no token exchange**, pass `getProviderAccess(verifiedToken)`: it replaces step 2 and returns `{ accessToken, expiresAt? }`. For example:

```ts
const signIn = new AuthorizationServer({ issuer, resource, clientId, clientSecret, getProviderAccess: async (token) => fetchFromMyServiceApi(token.subject) });
```

### Example service: Better Auth

**Before you copy it:** the database in `createAuth` is in memory, so everything (people, linked accounts, registered clients, signing keys) is lost on restart: use a real database adapter. Put the secrets (`secret`, the provider's client secret, each MCP server's client secret) in your environment. `servers` is the list of MCP servers allowed to exchange tokens; it is the only thing that decides that. Registration is open, so anyone can register an MCP client, but a registered client is never in `servers`. For production, also set `app.set('trust proxy', ...)` behind TLS termination, rate-limit `/oauth2/register` (open registration) and `/exchange`, and implement the `/login` and `/consent` pages.

Better Auth signs people in, issues the tokens and answers introspection. It has no token exchange endpoint, so the example adds one (`/exchange`, about twenty lines). This is the file the tests run; it is included here as it is.

```ts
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
```

## Install

```bash
npm install @mcp-z/oauth
```

Optional storage backends:

```bash
npm install keyv-duckdb
npm install keyv-file
```

## Account tools and modes

Use `AccountServer` to add account tools to your MCP server.

### Loopback mode (multi-account)

When using loopback OAuth, these tools are added:

- `account-me`
- `account-switch`
- `account-remove`
- `account-list`

### Stateless mode (bearer)

When using stateless auth (bearer tokens), only this tool is available:

- `account-me`

## Example

```ts
import { AccountServer } from '@mcp-z/oauth';

const { tools, prompts } = AccountServer.createStateless({ service: 'gmail' });
// Register these tools and prompts with your MCP server.
```

Use `createLoopback` when the server manages multiple stored accounts. It requires a Keyv store, logger, and OAuth provider from your application. `createStateless` needs only the service name and reports the account represented by the MCP client's bearer token.

## Logging helper

Use `sanitizeForLoggingFormatter` to avoid leaking secrets in logs.

## Requirements

- Node.js >= 18

## Documentation

[API Docs](https://mcp-z.github.io/oauth)
