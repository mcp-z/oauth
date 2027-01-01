import { AuthorizationServer, type AuthorizationServerConfig, type VerifiedToken } from '@mcp-z/oauth';
import { OAuthError } from '@modelcontextprotocol/server';
import assert from 'assert';
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'http';
import type { AddressInfo } from 'net';
import { requestJson } from '../../src/lib/service-request.ts';

type Handler = (req: IncomingMessage, res: ServerResponse, body: string) => void;

/** An authorization server that answers as the test says, and remembers what it was asked. */
async function startService(handlers: { introspect?: Handler; exchange?: Handler; metadata?: (origin: string) => Record<string, unknown> } = {}) {
  const requests: Array<{ url: string; headers: IncomingMessage['headers']; body: string }> = [];
  const server: Server = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on('data', (c: Buffer) => chunks.push(c));
    req.on('end', () => {
      const body = Buffer.concat(chunks).toString();
      requests.push({ url: req.url ?? '', headers: req.headers, body });
      const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
      res.setHeader('content-type', 'application/json');
      if (req.url?.startsWith('/.well-known/oauth-authorization-server')) return void res.end(JSON.stringify(handlers.metadata ? handlers.metadata(origin) : { issuer: origin, introspection_endpoint: `${origin}/introspect`, token_endpoint: `${origin}/token` }));
      if (req.url === '/introspect') return void (handlers.introspect ?? ((_q, r) => r.end(JSON.stringify({ active: false }))))(req, res, body);
      if (req.url === '/token') return void (handlers.exchange ?? ((_q, r) => r.end('{}')))(req, res, body);
      res.statusCode = 404;
      res.end('{}');
    });
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  return {
    origin,
    requests,
    close: () => {
      server.closeAllConnections();
      return new Promise<void>((resolve) => server.close(() => resolve()));
    },
  };
}

const RESOURCE = 'https://mcp.example.com/mcp';
const inFuture = () => Math.floor(Date.now() / 1000) + 3600;
const good = (origin: string, more: Record<string, unknown> = {}) => ({ active: true, iss: origin, sub: 'person-1', client_id: 'app', scope: 'a b', exp: inFuture(), aud: RESOURCE, token_type: 'Bearer', ...more });

function configFor(origin: string, more: Partial<AuthorizationServerConfig> = {}): AuthorizationServerConfig {
  return { issuer: origin, resource: RESOURCE, clientId: 'server-client', clientSecret: 'server-secret', ...more };
}

async function verify(config: AuthorizationServerConfig, token = 'token-1') {
  return new AuthorizationServer(config).bearerAuth().verifier.verifyAccessToken(token);
}

describe('unit/authorization-server', () => {
  describe('token check (RFC 7662 with RFC 8707 audience)', () => {
    const refused: Array<[string, (origin: string) => Record<string, unknown>]> = [
      ['inactive', () => ({ active: false })],
      ['reported inactive although every other claim looks right', (origin) => good(origin, { active: false })],
      ['no expiry', (origin) => good(origin, { exp: undefined })],
      ['expiry not a number', (origin) => good(origin, { exp: 'tomorrow' })],
      ['already expired', (origin) => good(origin, { exp: Math.floor(Date.now() / 1000) - 1 })],
      ['not valid yet', (origin) => good(origin, { nbf: inFuture() })],
      ['no audience (for instance a refresh token)', (origin) => good(origin, { aud: undefined })],
      ['another server', (origin) => good(origin, { aud: 'https://other.example.com/mcp' })],
      ['an audience list without this server', (origin) => good(origin, { aud: ['https://other.example.com/mcp', 'https://third.example.com/mcp'] })],
      ['for a path below this server (another server under the same host)', (origin) => good(origin, { aud: `${RESOURCE}/other-server` })],
      ['for this server with a query', (origin) => good(origin, { aud: `${RESOURCE}?x=1` })],
      ['for another host', (origin) => good(origin, { aud: 'https://mcp.example.org/mcp' })],
      ['for another port', (origin) => good(origin, { aud: 'https://mcp.example.com:444/mcp' })],
      ['for another scheme', (origin) => good(origin, { aud: 'http://mcp.example.com/mcp' })],
      ['for a sibling path', (origin) => good(origin, { aud: 'https://mcp.example.com/mcp-other' })],
      ['for the host only', (origin) => good(origin, { aud: 'https://mcp.example.com/' })],
      ['for this server with a fragment', (origin) => good(origin, { aud: `${RESOURCE}#x` })],
      ['not a bearer token', (origin) => good(origin, { token_type: 'DPoP' })],
      ['a refresh token (omitted token_type, typ Refresh)', (origin) => good(origin, { token_type: undefined, typ: 'Refresh' })],
      ['an ID token (omitted token_type, typ ID)', (origin) => good(origin, { token_type: undefined, typ: 'ID' })],
      ['another issuer', (origin) => good(origin, { iss: 'https://evil.example.com' })],
    ];
    for (const [name, answer] of refused) {
      it(`refuses a token that is ${name}`, async () => {
        const service = await startService({ introspect: (_q, res) => res.end(JSON.stringify(answer(service.origin))) });
        try {
          await assert.rejects(verify(configFor(service.origin)), (error: unknown) => error instanceof OAuthError);
        } finally {
          await service.close();
        }
      });
    }

    it('accepts a live token for this server and reports what the service said', async () => {
      const service = await startService({ introspect: (_q, res) => res.end(JSON.stringify(good(service.origin))) });
      try {
        const serverA = new AuthorizationServer(configFor(service.origin));
        const serverB = new AuthorizationServer(configFor(service.origin));
        const info = await serverA.bearerAuth().verifier.verifyAccessToken('good-token');
        assert.strictEqual(info.clientId, 'app');
        assert.deepStrictEqual(info.scopes, ['a', 'b']);
        assert.strictEqual(info.resource?.href, RESOURCE);
        assert.strictEqual(AuthorizationServer.verifiedToken(info)?.subject, 'person-1');
        assert.strictEqual(serverA.verifiedToken(info)?.subject, 'person-1');
        assert.strictEqual(serverB.verifiedToken(info), undefined);
      } finally {
        await service.close();
      }
    });

    it('accepts the address of this server, written with a trailing slash or other case in the host', async () => {
      for (const aud of [`${RESOURCE}/`, 'HTTPS://MCP.EXAMPLE.COM/mcp', 'https://mcp.example.com:443/mcp']) {
        const service = await startService({ introspect: (_q, res) => res.end(JSON.stringify(good(service.origin, { aud }))) });
        try {
          assert.strictEqual((await verify(configFor(service.origin))).resource?.origin, 'https://mcp.example.com');
        } finally {
          await service.close();
        }
      }
    });

    it('accepts a token whose audience list includes this server', async () => {
      const service = await startService({ introspect: (_q, res) => res.end(JSON.stringify(good(service.origin, { aud: ['https://other.example.com/mcp', RESOURCE] }))) });
      try {
        assert.strictEqual((await verify(configFor(service.origin))).resource?.href, RESOURCE);
      } finally {
        await service.close();
      }
    });

    it('answers an outage, or a refusal of this server itself, with a plain Error and not as a bad token', async () => {
      for (const status of [500, 401, 403]) {
        const service = await startService({
          introspect: (_q, res) => {
            res.statusCode = status;
            res.end(JSON.stringify({ error: 'invalid_client' }));
          },
        });
        try {
          await assert.rejects(verify(configFor(service.origin)), (error: unknown) => error instanceof Error && !(error instanceof OAuthError));
        } finally {
          await service.close();
        }
      }
    });

    it('authenticates with the client id and secret, form-encoded as RFC 6749 says, and sends the token in the body', async () => {
      const service = await startService({ introspect: (_q, res) => res.end(JSON.stringify(good(service.origin))) });
      try {
        await verify(configFor(service.origin, { clientId: 'id with space', clientSecret: 's:/ecret' }), 'the-token');
        const asked = service.requests.find((r) => r.url === '/introspect');
        assert.strictEqual(asked?.headers.authorization, `Basic ${Buffer.from('id+with+space:s%3A%2Fecret').toString('base64')}`);
        assert.strictEqual(new URLSearchParams(asked?.body).get('token'), 'the-token');
      } finally {
        await service.close();
      }
    });

    it('can send the client credentials in the body instead', async () => {
      const service = await startService({ introspect: (_q, res) => res.end(JSON.stringify(good(service.origin))) });
      try {
        await verify(configFor(service.origin, { clientAuthMethod: 'client_secret_post' }));
        const asked = service.requests.find((r) => r.url === '/introspect');
        assert.strictEqual(asked?.headers.authorization, undefined);
        assert.strictEqual(new URLSearchParams(asked?.body).get('client_secret'), 'server-secret');
      } finally {
        await service.close();
      }
    });
  });

  describe('audience', () => {
    const withAudience = async (aud: unknown, audience = 'api://the-identifier') => {
      const service = await startService({ introspect: (_q, res) => res.end(JSON.stringify(good(service.origin, { aud }))) });
      try {
        return await verify(configFor(service.origin, { audience }));
      } finally {
        await service.close();
      }
    };
    it('accepts exactly the configured identifier, alone or in a list', async () => {
      await withAudience('api://the-identifier');
      await withAudience(['x', 'api://the-identifier']);
    });
    it("refuses another identifier, a prefix of it, no audience, and this server's own address once an identifier is set", async () => {
      for (const aud of ['api://other', 'api://the-identifier/more', 'api://the', undefined, [], RESOURCE]) await assert.rejects(withAudience(aud), /not issued for this resource/);
    });
    it('refuses an empty identifier at construction, as it would switch the check off', () => {
      for (const audience of ['', '  ']) assert.throws(() => new AuthorizationServer(configFor('https://auth.example.com', { audience })), /audience must not be empty/);
    });
  });

  describe('how the client authenticates, from the metadata and without a setting', () => {
    const asked = async (listed: string[] | undefined, more: Partial<AuthorizationServerConfig> = {}) => {
      const service = await startService({
        introspect: (_q, res) => res.end(JSON.stringify(good(service.origin))),
        metadata: (origin) => ({ issuer: origin, introspection_endpoint: `${origin}/introspect`, token_endpoint: `${origin}/token`, ...(listed && { introspection_endpoint_auth_methods_supported: listed }) }),
      });
      try {
        await verify(configFor(service.origin, more));
        const request = service.requests.find((r) => r.url === '/introspect');
        return request?.headers.authorization ? 'basic' : new URLSearchParams(request?.body).has('client_secret') ? 'post' : 'none';
      } finally {
        await service.close();
      }
    };
    it('uses post when the service lists it, even beside basic', async () => {
      assert.strictEqual(await asked(['client_secret_basic', 'client_secret_post']), 'post');
      assert.strictEqual(await asked(['client_secret_post']), 'post');
    });
    it('uses basic when only basic is listed, and when nothing is listed (the RFC 8414 default)', async () => {
      assert.strictEqual(await asked(['client_secret_basic']), 'basic');
      assert.strictEqual(await asked(undefined), 'basic');
    });
    it('lets the code-level setting win', async () => {
      assert.strictEqual(await asked(['client_secret_basic', 'client_secret_post'], { clientAuthMethod: 'client_secret_basic' }), 'basic');
    });
    it('says so at start-up when the service lists only methods this package cannot use', async () => {
      const service = await startService({ metadata: (origin) => ({ issuer: origin, introspection_endpoint: `${origin}/introspect`, token_endpoint: `${origin}/token`, introspection_endpoint_auth_methods_supported: ['private_key_jwt'] }) });
      try {
        await assert.rejects(new AuthorizationServer(configFor(service.origin)).start(), /neither client_secret_post nor client_secret_basic/);
      } finally {
        await service.close();
      }
    });
  });

  describe('the service and its endpoints', () => {
    it('refuses metadata that names another issuer (RFC 8414 section 3.3)', async () => {
      const service = await startService({ metadata: () => ({ issuer: 'https://other.example.com', introspection_endpoint: 'https://other.example.com/i', token_endpoint: 'https://other.example.com/t' }) });
      try {
        await assert.rejects(verify(configFor(service.origin)), (error: unknown) => error instanceof Error && /different issuer/.test(error.message) && error.message.includes(`"${service.origin}"`) && error.message.includes('"https://other.example.com"'));
      } finally {
        await service.close();
      }
    });

    it('shows a trailing slash that differs, as Auth0 issuers end in one', async () => {
      const service = await startService({ metadata: (origin) => ({ issuer: `${origin}/`, introspection_endpoint: `${origin}/introspect`, token_endpoint: `${origin}/token` }) });
      try {
        await assert.rejects(verify(configFor(service.origin)), (error: unknown) => error instanceof Error && error.message.includes(`"${service.origin}"`) && error.message.includes(`"${service.origin}/"`) && /trailing slash/.test(error.message));
      } finally {
        await service.close();
      }
    });

    it('says at start-up that a service publishing neither an introspection endpoint nor keys cannot work', async () => {
      const service = await startService({ metadata: (origin) => ({ issuer: origin, token_endpoint: `${origin}/token` }) });
      try {
        await assert.rejects(new AuthorizationServer(configFor(service.origin)).start(), /neither an introspection_endpoint .* nor a jwks_uri/);
      } finally {
        await service.close();
      }
    });

    it('refuses an introspection endpoint that is not https or loopback', async () => {
      const service = await startService({ metadata: (origin) => ({ issuer: origin, introspection_endpoint: 'http://auth.example.com/introspect', token_endpoint: `${origin}/token` }) });
      try {
        await assert.rejects(verify(configFor(service.origin)), /must use https/);
      } finally {
        await service.close();
      }
    });

    it('refuses to follow a redirect from the introspection endpoint', async () => {
      const target = await startService({ introspect: (_q, res) => res.end(JSON.stringify(good(target.origin))) });
      const service = await startService({
        introspect: (_q, res) => {
          res.statusCode = 302;
          res.setHeader('location', `${target.origin}/introspect`);
          res.end();
        },
      });
      try {
        await assert.rejects(verify(configFor(service.origin)));
        assert.strictEqual(target.requests.filter((r) => r.url === '/introspect').length, 0, 'the redirect was not followed');
      } finally {
        await service.close();
        await target.close();
      }
    });

    it('stops reading an answer that is too large', async () => {
      const service = await startService({ introspect: (_q, res) => res.end(JSON.stringify({ ...good(service.origin), padding: 'x'.repeat(2 * 1024 * 1024) })) });
      try {
        await assert.rejects(verify(configFor(service.origin)), /larger than/);
      } finally {
        await service.close();
      }
    });

    it('stops waiting for an answer that never ends', async () => {
      const service = await startService({ introspect: (_q, res) => void res.write('{') });
      try {
        await assert.rejects(requestJson('Token introspection', `${service.origin}/introspect`, { method: 'POST' }, { timeoutMs: 200 }), /timed out after 200ms/);
      } finally {
        await service.close();
      }
    });

    it('never puts the token or the secret in an error', async () => {
      const service = await startService({
        introspect: (_q, res) => {
          res.statusCode = 500;
          res.end(JSON.stringify({ error: 'server_error', error_description: 'the-token server-secret' }));
        },
      });
      try {
        await assert.rejects(verify(configFor(service.origin), 'the-token'), (error: unknown) => {
          const text = `${(error as Error).message} ${(error as Error).stack}`;
          return !text.includes('the-token') && !text.includes('server-secret');
        });
      } finally {
        await service.close();
      }
    });
  });

  describe('settings', () => {
    const base = { issuer: 'https://auth.example.com', resource: RESOURCE, clientId: 'c', clientSecret: 's' };
    it('requires https, except for loopback', () => {
      assert.throws(() => new AuthorizationServer({ ...base, issuer: 'http://auth.example.com' }), /issuer must use https/);
      assert.throws(() => new AuthorizationServer({ ...base, resource: 'http://mcp.example.com/mcp' }), /resource must use https/);
      assert.throws(() => new AuthorizationServer({ ...base, tokenExchange: { endpoint: 'http://auth.example.com/x' } }), /tokenExchange.endpoint must use https/);
      new AuthorizationServer({ ...base, issuer: 'http://127.0.0.1:3000', resource: 'http://localhost:3001/mcp' });
    });
    it('refuses credentials, fragments and queries in the addresses', () => {
      assert.throws(() => new AuthorizationServer({ ...base, issuer: 'https://user:pw@auth.example.com' }), /credentials/);
      assert.throws(() => new AuthorizationServer({ ...base, resource: `${RESOURCE}#x` }), /fragment/);
      assert.throws(() => new AuthorizationServer({ ...base, resource: `${RESOURCE}?x=1` }), /query/);
    });
    it('requires a client id and secret', () => {
      assert.throws(() => new AuthorizationServer({ ...base, clientSecret: '' }), /clientSecret/);
      assert.throws(() => new AuthorizationServer({ ...base, clientId: '' }), /clientId/);
    });
    it('gives the metadata document and the audience check the one resource it was given', () => {
      const signIn = new AuthorizationServer({ ...base, resource: 'https://mcp.example.com/api/mcp' });
      const { paths, document } = signIn.protectedResourceMetadata();
      assert.deepStrictEqual(paths, ['/.well-known/oauth-protected-resource/api/mcp', '/.well-known/oauth-protected-resource']);
      assert.strictEqual(document.resource, 'https://mcp.example.com/api/mcp');
      assert.deepStrictEqual(document.authorization_servers, ['https://auth.example.com']);
      const auth = signIn.bearerAuth();
      assert.strictEqual(auth.expectedResource, 'https://mcp.example.com/api/mcp');
      assert.strictEqual(auth.resourceMetadataUrl, 'https://mcp.example.com/.well-known/oauth-protected-resource/api/mcp');
    });
  });

  describe('provider access (RFC 8693 token exchange, or the replacing function)', () => {
    const verified = (token: string, expiresAt = inFuture()): VerifiedToken => ({ token, clientId: 'app', scopes: [], expiresAt, resource: new URL(RESOURCE), claims: {} });

    it('exchanges the token as RFC 8693 says and reads the answer', async () => {
      const service = await startService({ exchange: (_q, res) => res.end(JSON.stringify({ access_token: 'provider-access', token_type: 'Bearer', expires_in: 3600, issued_token_type: 'urn:ietf:params:oauth:token-type:access_token' })) });
      try {
        const signIn = new AuthorizationServer(configFor(service.origin, { tokenExchange: { parameters: { connection: 'upstream' } } }));
        const before = Date.now();
        const access = await signIn.providerAccess(verified('mcp-token'));
        assert.strictEqual(access.accessToken, 'provider-access');
        assert.ok(access.expiresAt !== undefined && access.expiresAt >= before + 3600 * 1000 - 5000);
        const form = new URLSearchParams(service.requests.find((r) => r.url === '/token')?.body);
        assert.strictEqual(form.get('grant_type'), 'urn:ietf:params:oauth:grant-type:token-exchange');
        assert.strictEqual(form.get('subject_token'), 'mcp-token');
        assert.strictEqual(form.get('subject_token_type'), 'urn:ietf:params:oauth:token-type:access_token');
        assert.strictEqual(form.get('requested_token_type'), 'urn:ietf:params:oauth:token-type:access_token');
        assert.strictEqual(form.get('connection'), 'upstream');
      } finally {
        await service.close();
      }
    });

    it('sends the exchange to the address it was told to, not the metadata one', async () => {
      const other = await startService({ exchange: (_q, res) => res.end(JSON.stringify({ access_token: 'from-override', token_type: 'Bearer' })) });
      const service = await startService();
      try {
        const signIn = new AuthorizationServer(configFor(service.origin, { tokenExchange: { endpoint: `${other.origin}/token` } }));
        assert.strictEqual((await signIn.providerAccess(verified('t'))).accessToken, 'from-override');
        assert.strictEqual(service.requests.filter((r) => r.url === '/token').length, 0);
      } finally {
        await service.close();
        await other.close();
      }
    });

    for (const [name, answer] of [
      ['no access_token', {}],
      ['an empty access_token', { access_token: '' }],
      ['a token that is not a bearer token', { access_token: 'x', token_type: 'N_A' }],
    ] as const) {
      it(`refuses an exchange answered with ${name}`, async () => {
        const service = await startService({ exchange: (_q, res) => res.end(JSON.stringify(answer)) });
        try {
          await assert.rejects(new AuthorizationServer(configFor(service.origin)).providerAccess(verified('t')));
        } finally {
          await service.close();
        }
      });
    }

    it('reports a refused exchange without the token or the secret', async () => {
      const service = await startService({
        exchange: (_q, res) => {
          res.statusCode = 400;
          res.end(JSON.stringify({ error: 'invalid_target', error_description: 'mcp-token server-secret' }));
        },
      });
      try {
        await assert.rejects(new AuthorizationServer(configFor(service.origin)).providerAccess(verified('mcp-token')), (error: unknown) => {
          const message = (error as Error).message;
          return /invalid_target/.test(message) && !message.includes('mcp-token') && !message.includes('server-secret');
        });
      } finally {
        await service.close();
      }
    });

    for (const [name, returned] of [
      ['nothing', undefined],
      ['null', null],
      ['an empty object', {}],
      ['an empty access token', { accessToken: '' }],
      ['an access token that is not a string', { accessToken: 42 }],
      ['an expiry that is not a number', { accessToken: 'x', expiresAt: 'tomorrow' }],
      ['an expiry that is not finite', { accessToken: 'x', expiresAt: Number.NaN }],
    ] as const) {
      it(`refuses a getProviderAccess that returns ${name}`, async () => {
        const signIn = new AuthorizationServer({ issuer: 'https://auth.example.com', resource: RESOURCE, clientId: 'c', clientSecret: 's', getProviderAccess: async () => returned as never });
        await assert.rejects(signIn.providerAccess(verified('t')), /getProviderAccess/);
      });
    }

    it('uses the replacing function instead of the exchange, and gives it the validated token', async () => {
      const seen: VerifiedToken[] = [];
      const signIn = new AuthorizationServer({
        issuer: 'https://auth.example.com',
        resource: RESOURCE,
        clientId: 'c',
        clientSecret: 's',
        getProviderAccess: async (token) => {
          seen.push(token);
          return { accessToken: 'from-function' };
        },
      });
      const token = verified('t');
      assert.strictEqual((await signIn.providerAccess(token)).accessToken, 'from-function');
      assert.strictEqual(seen[0], token);
    });

    describe('keeping the access in memory', () => {
      const counting = () => {
        const calls: string[] = [];
        let next: (token: string) => { accessToken: string; expiresAt?: number } = (token) => ({ accessToken: `access-for-${token}-${calls.length}`, expiresAt: Date.now() + 3600 * 1000 });
        const signIn = new AuthorizationServer({
          issuer: 'https://auth.example.com',
          resource: RESOURCE,
          clientId: 'c',
          clientSecret: 's',
          getProviderAccess: async (t) => {
            calls.push(t.token);
            return next(t.token);
          },
        });
        return { signIn, calls, set: (f: typeof next) => (next = f) };
      };

      it('asks once for one sign-in, and not again while the access is good', async () => {
        const { signIn, calls } = counting();
        const a = await signIn.providerAccess(verified('t1'));
        const b = await signIn.providerAccess(verified('t1'));
        assert.strictEqual(a.accessToken, b.accessToken);
        assert.strictEqual(calls.length, 1);
      });

      it('never gives one sign-in the access that was fetched for another', async () => {
        const { signIn, calls } = counting();
        const alice = await signIn.providerAccess(verified('alice-token'));
        const bob = await signIn.providerAccess(verified('bob-token'));
        assert.notStrictEqual(alice.accessToken, bob.accessToken);
        assert.deepStrictEqual(calls, ['alice-token', 'bob-token']);
        assert.strictEqual((await signIn.providerAccess(verified('alice-token'))).accessToken, alice.accessToken);
      });

      it('asks again once the access is within a minute of expiring', async () => {
        const { signIn, calls, set } = counting();
        set(() => ({ accessToken: 'soon-gone', expiresAt: Date.now() + 30 * 1000 }));
        await signIn.providerAccess(verified('t'));
        await signIn.providerAccess(verified('t'));
        assert.strictEqual(calls.length, 2);
      });

      it('does not keep access that says nothing about its expiry', async () => {
        const { signIn, calls, set } = counting();
        set(() => ({ accessToken: 'no-expiry' }));
        await signIn.providerAccess(verified('t'));
        await signIn.providerAccess(verified('t'));
        assert.strictEqual(calls.length, 2);
      });

      it('never keeps access beyond the sign-in it belongs to', async () => {
        const { signIn, calls } = counting();
        const endsSoon = verified('t', Math.floor(Date.now() / 1000) + 2);
        await signIn.providerAccess(endsSoon);
        // An hour of provider access, but the sign-in ends in two seconds: the entry ends with the sign-in.
        await signIn.providerAccess({ ...endsSoon, expiresAt: Math.floor(Date.now() / 1000) - 1 }).then(
          () => assert.fail('a finished sign-in must not get access'),
          (error: Error) => assert.match(error.message, /expired/)
        );
        assert.strictEqual(calls.length, 1);
      });

      it('makes one request for concurrent calls of the same sign-in', async () => {
        const { signIn, calls } = counting();
        const results = await Promise.all([signIn.providerAccess(verified('t')), signIn.providerAccess(verified('t')), signIn.providerAccess(verified('t'))]);
        assert.strictEqual(calls.length, 1);
        assert.strictEqual(new Set(results.map((r) => r.accessToken)).size, 1);
      });

      it('tries again after a failure', async () => {
        const { signIn, calls, set } = counting();
        set(() => {
          throw new Error('service down');
        });
        await assert.rejects(signIn.providerAccess(verified('t')), /service down/);
        set(() => ({ accessToken: 'back', expiresAt: Date.now() + 3600 * 1000 }));
        assert.strictEqual((await signIn.providerAccess(verified('t'))).accessToken, 'back');
        assert.strictEqual(calls.length, 2);
      });
    });
  });
});
