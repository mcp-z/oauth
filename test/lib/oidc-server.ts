import type { AccountAuthProvider } from '@mcp-z/oauth';
import { AuthRequiredError, addAccount, generatePKCE, getActiveAccount, getToken, setActiveAccount, setToken } from '@mcp-z/oauth';
import assert from 'assert';
import crypto from 'crypto';
import http from 'http';
import type Keyv from 'keyv';
import type { AddressInfo } from 'net';
import type { Provider as OidcProvider } from 'oidc-provider';

const CLIENT_ID = 'test-client';

export interface OidcAuth extends AccountAuthProvider {
  /** The account the person signs in as on the next `login()`. */
  signInAs: string | undefined;
  /** When true, `login()` throws `AuthRequiredError` with the server's real authorization URL instead of signing in. */
  headless: boolean;
  /** How many times `login()` has been called. */
  logins: number;
}

export interface OidcServer {
  issuer: string;
  /** A provider that signs in to this server and keeps its tokens and accounts in `store`. */
  createAuth(store: Keyv, service: string): OidcAuth;
  close(): Promise<void>;
}

const listen = (server: http.Server): Promise<number> => new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve((server.address() as AddressInfo).port)));
const shutdown = (server: http.Server): Promise<void> =>
  new Promise((resolve) => {
    server.close(() => resolve());
    server.closeAllConnections();
  });

// The person at the browser: keeps cookies, follows redirects and submits the server's own login and consent forms.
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

/** Starts a real OAuth server (oidc-provider) and a callback listener on 127.0.0.1, both on OS-assigned ports. */
export default async function startOidcServer(): Promise<OidcServer> {
  let onCallback: ((params: URLSearchParams) => void) | undefined;
  const callback = http.createServer((req, res) => {
    res.end('ok');
    onCallback?.(new URL(req.url ?? '/', 'http://127.0.0.1').searchParams);
  });
  const redirectUri = `http://127.0.0.1:${await listen(callback)}/callback`;

  const server = http.createServer();
  const issuer = `http://127.0.0.1:${await listen(server)}`;
  // A failure after both listeners are open must close them: a listening socket keeps the test process alive, and with --no-timeouts it never exits.
  let provider: OidcProvider;
  try {
    const { Provider } = await import('oidc-provider');
    provider = new Provider(issuer, {
      clients: [{ client_id: CLIENT_ID, token_endpoint_auth_method: 'none', application_type: 'native', redirect_uris: [redirectUri], grant_types: ['authorization_code'], response_types: ['code'] }],
      pkce: { required: () => true },
      claims: { openid: ['sub'], email: ['email'] },
      findAccount: async (_ctx, id) => ({ accountId: id, claims: async () => ({ sub: id, email: id }) }),
    });
  } catch (err) {
    await Promise.all([shutdown(callback), shutdown(server)]);
    throw err;
  }
  server.on('request', provider.callback());

  async function userinfo(accessToken: string): Promise<string> {
    const res = await fetch(`${issuer}/me`, { headers: { authorization: `Bearer ${accessToken}` } });
    assert.strictEqual(res.status, 200);
    return ((await res.json()) as { email: string }).email;
  }

  return {
    issuer,
    close: async () => void (await Promise.all([shutdown(callback), shutdown(server)])),

    createAuth(store, service) {
      const auth: OidcAuth = {
        signInAs: undefined,
        headless: false,
        logins: 0,

        async login() {
          auth.logins++;
          const { verifier, challenge } = generatePKCE();
          const state = crypto.randomUUID();
          const authUrl = `${issuer}/auth?${new URLSearchParams({ client_id: CLIENT_ID, response_type: 'code', scope: 'openid email', redirect_uri: redirectUri, state, code_challenge: challenge, code_challenge_method: 'S256' })}`;
          if (auth.headless) throw new AuthRequiredError({ kind: 'auth_url', url: authUrl });
          assert.ok(auth.signInAs, 'signInAs must be set before login()');

          const callbackParams = new Promise<URLSearchParams>((resolve) => {
            onCallback = resolve;
          });
          await signInAtBrowser(authUrl, redirectUri, auth.signInAs);
          const params = await callbackParams;
          assert.strictEqual(params.get('state'), state);
          const code = params.get('code');
          assert.ok(code, `sign-in failed: ${params.get('error')}`);

          const res = await fetch(`${issuer}/token`, { method: 'POST', body: new URLSearchParams({ grant_type: 'authorization_code', client_id: CLIENT_ID, code, redirect_uri: redirectUri, code_verifier: verifier }) });
          const token = (await res.json()) as { access_token: string };
          assert.strictEqual(res.status, 200, JSON.stringify(token));

          const email = await userinfo(token.access_token);
          await setToken(store, { accountId: email, service }, { accessToken: token.access_token });
          await addAccount(store, { service, accountId: email });
          await setActiveAccount(store, { service, accountId: email });
          return email;
        },

        async getAccessToken(accountId) {
          const id = accountId ?? (await getActiveAccount(store, { service }));
          assert.ok(id, 'no active account');
          const token = await getToken<{ accessToken: string }>(store, { accountId: id, service });
          assert.ok(token, `no token stored for ${id}`);
          return token.accessToken;
        },

        async getUserEmail(accountId) {
          return userinfo(await auth.getAccessToken(accountId));
        },
      };
      return auth;
    },
  };
}
