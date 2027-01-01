import { createServer, type Server } from 'http';
import type { AddressInfo } from 'net';
import Provider from 'oidc-provider';

export interface UpstreamStandIn {
  issuer: string;
  clientId: string;
  clientSecret: string;
  provider: Provider;
  /** Access tokens this stand-in has issued, oldest first, with whom they were issued to. */
  issued: Array<{ token: string; accountId: string; kind: 'access' | 'refresh' }>;
  /** Where the user-information API is served. */
  userInfoUrl: string;
  close(): Promise<void>;
}

/** A real oidc-provider playing Google or Microsoft: it signs people in, issues real access and refresh tokens, and serves a user-information API that answers only for tokens it issued. */
export async function startUpstreamStandIn(redirectUri: string, options: { userInfoShape?: (accountId: string) => Record<string, unknown>; accessTokenTtl?: number } = {}): Promise<UpstreamStandIn> {
  const clientId = 'google-app';
  const clientSecret = 'google-app-secret';
  const server: Server = createServer();
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const issuer = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  const issued: UpstreamStandIn['issued'] = [];

  const provider = new Provider(issuer, {
    clients: [{ client_id: clientId, client_secret: clientSecret, redirect_uris: [redirectUri], grant_types: ['authorization_code', 'refresh_token'], response_types: ['code'], token_endpoint_auth_method: 'client_secret_post' }],
    scopes: ['openid', 'email', 'offline_access'],
    claims: { openid: ['sub'], email: ['email', 'email_verified'] },
    pkce: { required: () => true },
    ttl: { AccessToken: options.accessTokenTtl ?? 3600, RefreshToken: 86400, Session: 3600, Grant: 86400, Interaction: 600, AuthorizationCode: 60, IdToken: 3600 },
    findAccount: async (_ctx, id) => ({ accountId: id, claims: async () => ({ sub: id, email: `${id}@example.test`, email_verified: true }) }),
    // Google issues a refresh token when the request has access_type=offline and prompt=consent; oidc-provider wants offline_access plus consent.
    issueRefreshToken: async () => true,
    features: { devInteractions: { enabled: true } },
  });
  provider.on('access_token.saved', (t: { jti: string; accountId?: string }) => issued.push({ token: t.jti, accountId: t.accountId ?? '', kind: 'access' }));
  const callback = provider.callback();
  server.on('request', async (req, res) => {
    if (req.url?.startsWith('/userinfo')) {
      const bearer = /^Bearer (.+)$/.exec(req.headers.authorization ?? '')?.[1];
      const found = bearer ? await provider.AccessToken.find(bearer) : undefined;
      res.setHeader('content-type', 'application/json');
      if (!found) {
        res.statusCode = 401;
        res.end(JSON.stringify({ error: 'invalid_token' }));
        return;
      }
      res.end(JSON.stringify({ id: found.accountId, email: `${found.accountId}@example.test`, ...options.userInfoShape?.(found.accountId) }));
      return;
    }
    callback(req, res);
  });

  return {
    issuer,
    clientId,
    clientSecret,
    provider,
    issued,
    userInfoUrl: `${issuer}/userinfo`,
    close: async () => {
      server.closeAllConnections?.();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    },
  };
}
