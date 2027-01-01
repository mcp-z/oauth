import { generatePKCE } from '@mcp-z/oauth';
import { type AuthInfo, OAuthError, type OAuthTokenVerifier, verifyBearerToken } from '@modelcontextprotocol/server';
import assert from 'assert';
import crypto from 'crypto';
import http from 'http';
import type { AddressInfo } from 'net';
import type { Provider as OidcProvider } from 'oidc-provider';

const NODE_MAJOR = Number(process.versions.node.split('.')[0]);

const CLIENT_ID = 'mcp-rs-test-client';
const RESOURCE_A = 'https://mcp-a.example/mcp';
const RESOURCE_B = 'https://mcp-b.example/mcp';

const listen = (server: http.Server): Promise<number> => new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve((server.address() as AddressInfo).port)));
const shutdown = (server: http.Server): Promise<void> =>
  new Promise((resolve) => {
    server.close(() => resolve());
    server.closeAllConnections();
  });

async function signInAtBrowser(url: string, redirectUri: string, email: string): Promise<void> {
  const jar = new Map<string, string>();
  let method = 'GET';
  let body: URLSearchParams | undefined;
  for (let step = 0; step < 20; step++) {
    const res = await fetch(url, { method, ...(body ? { body } : {}), redirect: 'manual', headers: { cookie: [...jar].map(([k, v]) => `${k}=${v}`).join('; ') } });
    for (const cookie of res.headers.getSetCookie()) {
      const [name, value = ''] = (cookie.split(';')[0] ?? '').split('=');
      if (name) jar.set(name, value);
    }
    const location = res.headers.get('location');
    if (location) {
      url = new URL(location, url).href;
      method = 'GET';
      body = undefined;
      if (url.startsWith(redirectUri)) return void (await (await fetch(url)).text());
      continue;
    }
    const html = await res.text();
    const action = html.match(/action="([^"]+)"/)?.[1];
    const prompt = html.match(/name="prompt" value="([^"]+)"/)?.[1];
    assert.ok(action && prompt, `unexpected page ${res.status}: ${html.slice(0, 300)}`);
    url = new URL(action, url).href;
    method = 'POST';
    body = new URLSearchParams(prompt === 'login' ? { prompt, login: email, password: 'x' } : { prompt });
  }
  throw new Error('too many sign-in steps');
}

// oidc-provider v9 requires Node 22+ (URL.parse, crypto.hash).
(NODE_MAJOR >= 22 ? describe : describe.skip)('Resource Server Bearer verification with oidc-provider (RFC 8707 + PKCE S256)', () => {
  let callbackServer: http.Server;
  let oidcServer: http.Server;
  let redirectUri: string;
  let issuer: string;
  let onCallback: ((params: URLSearchParams) => void) | undefined;

  before(async () => {
    callbackServer = http.createServer((req, res) => {
      res.end('ok');
      onCallback?.(new URL(req.url ?? '/', 'http://127.0.0.1').searchParams);
    });
    redirectUri = `http://127.0.0.1:${await listen(callbackServer)}/callback`;

    oidcServer = http.createServer();
    issuer = `http://127.0.0.1:${await listen(oidcServer)}`;
    let provider: OidcProvider;
    try {
      const { Provider } = await import('oidc-provider');
      provider = new Provider(issuer, {
        clients: [
          {
            client_id: CLIENT_ID,
            token_endpoint_auth_method: 'none',
            application_type: 'native',
            redirect_uris: [redirectUri],
            grant_types: ['authorization_code'],
            response_types: ['code'],
          },
        ],
        pkce: { required: () => true },
        claims: { openid: ['sub'], email: ['email'] },
        findAccount: async (_ctx, id) => ({ accountId: id, claims: async () => ({ sub: id, email: id }) }),
        features: {
          resourceIndicators: {
            enabled: true,
            getResourceServerInfo: (_ctx, resourceIndicator) => {
              assert.ok(resourceIndicator === RESOURCE_A || resourceIndicator === RESOURCE_B, `unexpected resource: ${resourceIndicator}`);
              return {
                scope: 'openid email',
                audience: resourceIndicator,
                accessTokenFormat: 'jwt',
              };
            },
          },
        },
      });
    } catch (err) {
      await Promise.all([shutdown(callbackServer), shutdown(oidcServer)]);
      throw err;
    }
    oidcServer.on('request', provider.callback());
  });

  after(async () => {
    await Promise.all([shutdown(callbackServer), shutdown(oidcServer)]);
  });

  async function issueTokenForResource(email: string, resource: string): Promise<string> {
    const { verifier, challenge } = generatePKCE();
    const state = crypto.randomUUID();
    const authUrl = `${issuer}/auth?${new URLSearchParams({
      client_id: CLIENT_ID,
      response_type: 'code',
      scope: 'openid email',
      redirect_uri: redirectUri,
      state,
      code_challenge: challenge,
      code_challenge_method: 'S256',
      resource,
    })}`;

    const callbackParams = new Promise<URLSearchParams>((resolve) => {
      onCallback = resolve;
    });
    await signInAtBrowser(authUrl, redirectUri, email);
    const params = await callbackParams;
    assert.strictEqual(params.get('state'), state);
    const code = params.get('code');
    assert.ok(code, `sign-in failed: ${params.get('error')}`);

    const res = await fetch(`${issuer}/token`, {
      method: 'POST',
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        client_id: CLIENT_ID,
        code,
        redirect_uri: redirectUri,
        code_verifier: verifier,
        resource,
      }),
    });
    const token = (await res.json()) as { access_token: string };
    assert.strictEqual(res.status, 200, JSON.stringify(token));
    assert.ok(token.access_token);
    return token.access_token;
  }

  function createJwksVerifier(): OAuthTokenVerifier {
    return {
      async verifyAccessToken(token: string): Promise<AuthInfo> {
        const parts = token.split('.');
        assert.strictEqual(parts.length, 3, 'expected JWT access token');
        const [headerB64, payloadB64, sigB64] = parts;
        assert.ok(headerB64 && payloadB64 && sigB64);

        const header = JSON.parse(Buffer.from(headerB64, 'base64url').toString('utf8')) as { kid?: string; alg: string };
        const jwksRes = await fetch(`${issuer}/jwks`);
        assert.strictEqual(jwksRes.status, 200);
        const { keys } = (await jwksRes.json()) as { keys: Array<crypto.JsonWebKey & { kid?: string }> };
        const jwk = keys.find((k) => !header.kid || k.kid === header.kid);
        assert.ok(jwk, 'matching JWK not found');

        const publicKey = crypto.createPublicKey({ key: jwk, format: 'jwk' });
        const verified = crypto.verify('RSA-SHA256', Buffer.from(`${headerB64}.${payloadB64}`), publicKey, Buffer.from(sigB64, 'base64url'));
        assert.strictEqual(verified, true, 'JWT signature verification failed');

        const payload = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf8')) as {
          aud?: string | string[];
          client_id: string;
          exp: number;
          scope?: string;
        };
        const aud = Array.isArray(payload.aud) ? payload.aud[0] : payload.aud;
        return {
          token,
          clientId: payload.client_id,
          scopes: payload.scope ? payload.scope.split(' ') : [],
          expiresAt: payload.exp,
          ...(aud ? { resource: new URL(aud) } : {}),
        };
      },
    };
  }

  it('accepts a token bound to its own resource and rejects a token bound to another resource', async () => {
    const verifier = createJwksVerifier();
    const tokenA = await issueTokenForResource('alice@example.com', RESOURCE_A);
    const tokenB = await issueTokenForResource('alice@example.com', RESOURCE_B);

    const authA = await verifyBearerToken(`Bearer ${tokenA}`, {
      verifier,
      expectedResource: new URL(RESOURCE_A),
    });
    assert.strictEqual(authA.clientId, CLIENT_ID);
    assert.strictEqual(authA.resource?.href, RESOURCE_A);

    await assert.rejects(
      () =>
        verifyBearerToken(`Bearer ${tokenB}`, {
          verifier,
          expectedResource: new URL(RESOURCE_A),
        }),
      (err: unknown) => err instanceof OAuthError && err.code === 'invalid_token'
    );

    const authB = await verifyBearerToken(`Bearer ${tokenB}`, {
      verifier,
      expectedResource: new URL(RESOURCE_B),
    });
    assert.strictEqual(authB.clientId, CLIENT_ID);
    assert.strictEqual(authB.resource?.href, RESOURCE_B);

    await assert.rejects(
      () =>
        verifyBearerToken(`Bearer ${tokenA}`, {
          verifier,
          expectedResource: new URL(RESOURCE_B),
        }),
      (err: unknown) => err instanceof OAuthError && err.code === 'invalid_token'
    );
  });
});
