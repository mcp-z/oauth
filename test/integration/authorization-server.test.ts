import assert from 'assert';
import { CIMD_CLIENT_ID, type Stack, startStack } from '../lib/authorization-server-stack.ts';
import { signInWithSdk } from '../lib/sdk-sign-in.ts';

const NODE_MAJOR = Number(process.versions.node.split('.')[0]);

const initialize = (url: string, headers: Record<string, string>) =>
  fetch(url, {
    method: 'POST',
    headers: { 'content-type': 'application/json', accept: 'application/json, text/event-stream', 'mcp-protocol-version': '2025-06-18', ...headers },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 't', version: '0' } } }),
  });

const expiryOf = (jwt: string): number => (JSON.parse(Buffer.from(jwt.split('.')[1] as string, 'base64url').toString()) as { exp: number }).exp;

// The services need more than the package does: oidc-provider 9 requires Node 22 (URL.parse, crypto.hash), the SDK client Node 20, Better Auth a current Node.
(NODE_MAJOR >= 22 ? describe : describe.skip)('integration/authorization-server: the official SDK client signs in through an authorization server', () => {
  let stack: Stack;
  before(async () => {
    stack = await startStack();
  });
  after(async () => {
    await stack.close();
  });

  for (const method of ['dcr', 'cimd'] as const) {
    describe(`as a ${method.toUpperCase()} client`, () => {
      it('gives each person their own account and never shows the MCP client the provider token', async () => {
        const alice = await signInWithSdk(stack, `alice-${method}`, method);
        const bob = await signInWithSdk(stack, `bob-${method}`, method);
        if (method === 'cimd') {
          assert.strictEqual(alice.clientId, CIMD_CLIENT_ID, 'the service knows the client by its metadata document address');
        } else {
          assert.notStrictEqual(alice.clientId, CIMD_CLIENT_ID);
          assert.ok(alice.clientId, 'the client registered itself');
        }
        assert.notStrictEqual(alice.accessToken, bob.accessToken);
        const fromAlice = await alice.callTool();
        const fromBob = await bob.callTool();
        assert.deepStrictEqual(fromAlice.structuredContent, { email: `alice-${method}@example.test` });
        assert.deepStrictEqual(fromBob.structuredContent, { email: `bob-${method}@example.test` });
        for (const { token, kind } of stack.upstream.issued) {
          if (kind !== 'access') continue;
          for (const seen of [fromAlice.text, fromBob.text, alice.accessToken, bob.accessToken]) assert.ok(!seen.includes(token), 'the provider token reached the MCP client');
        }
      });

      it('refuses a token the service issued for another server', async () => {
        const carol = await signInWithSdk(stack, `carol-${method}`, method, stack.otherServerUrl);
        const res = await initialize(stack.serverUrl, { authorization: `Bearer ${carol.accessToken}` });
        assert.strictEqual(res.status, 401);
        assert.match(res.headers.get('www-authenticate') ?? '', /error="invalid_token"/);
      });

      it('refuses a revoked sign-in', async () => {
        const erin = await signInWithSdk(stack, `erin-${method}`, method);
        assert.deepStrictEqual((await erin.callTool()).structuredContent, { email: `erin-${method}@example.test` });
        await erin.signOut();
        const res = await initialize(stack.serverUrl, { authorization: `Bearer ${erin.accessToken}` });
        assert.strictEqual(res.status, 401);
      });
    });
  }

  it('refuses a request with no token, and points to the metadata the SDK client signs in from', async () => {
    const res = await initialize(stack.serverUrl, {});
    assert.strictEqual(res.status, 401);
    assert.match(res.headers.get('www-authenticate') ?? '', /resource_metadata="[^"]*\/\.well-known\/oauth-protected-resource\/mcp"/);
  });

  it('ignores identity headers: the person is the one the validated token names', async () => {
    const dave = await signInWithSdk(stack, 'dave', 'dcr');
    const forged = { 'x-forwarded-email': 'alice-dcr@example.test', 'x-forwarded-user': 'alice', 'x-forwarded-access-token': stack.upstream.issued[0]?.token ?? 'x' };
    assert.strictEqual((await initialize(stack.serverUrl, forged)).status, 401, 'headers alone must not authenticate');
    const { Client, StreamableHTTPClientTransport } = await import('@modelcontextprotocol/client');
    const mcp = new Client({ name: 't', version: '0' });
    await mcp.connect(new StreamableHTTPClientTransport(new URL(stack.serverUrl), { requestInit: { headers: { authorization: `Bearer ${dave.accessToken}`, ...forged } } }));
    try {
      assert.deepStrictEqual((await mcp.callTool({ name: 'whoami', arguments: {} })).structuredContent, { email: 'dave@example.test' });
    } finally {
      await mcp.close();
    }
  });
});

(NODE_MAJOR >= 22 ? describe : describe.skip)('integration/authorization-server: who may exchange a token for the provider token (the example service)', () => {
  let stack: Stack;
  before(async () => {
    stack = await startStack();
  });
  after(async () => {
    await stack.close();
  });

  const exchange = async (token: string, credentials?: { clientId: string; clientSecret: string }, as: 'basic' | 'body' = 'body', rawBasic?: string) => {
    const headers: Record<string, string> = { 'content-type': 'application/x-www-form-urlencoded' };
    const body = new URLSearchParams({ grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange', subject_token: token, subject_token_type: 'urn:ietf:params:oauth:token-type:access_token' });
    if (rawBasic !== undefined) headers.authorization = `Basic ${rawBasic}`;
    else if (credentials && as === 'basic') headers.authorization = `Basic ${Buffer.from(`${encodeURIComponent(credentials.clientId)}:${encodeURIComponent(credentials.clientSecret)}`).toString('base64')}`;
    else if (credentials) {
      body.set('client_id', credentials.clientId);
      body.set('client_secret', credentials.clientSecret);
    }
    const res = await fetch(stack.service.tokenExchangeEndpoint, { method: 'POST', headers, body });
    return { status: res.status, text: await res.text() };
  };
  const refusedWithNoProviderToken = (answer: { status: number; text: string }, status: number) => {
    assert.strictEqual(answer.status, status, `answered ${answer.status}`);
    assert.strictEqual(JSON.parse(answer.text).access_token, undefined);
    for (const { token } of stack.upstream.issued) assert.ok(!answer.text.includes(token), 'the answer carries a provider token');
  };

  it('hands the provider token to the MCP server the token was issued for, and to nobody else', async () => {
    const [ours, other] = stack.service.servers;
    assert.ok(ours && other, 'both MCP servers are registered');
    const alice = await signInWithSdk(stack, 'alice-x', 'dcr');
    const bob = await signInWithSdk(stack, 'bob-x', 'cimd');
    const forOther = await signInWithSdk(stack, 'carol-x', 'dcr', stack.otherServerUrl);

    // The control: our own server, its own person, both ways of sending the credentials.
    for (const as of ['body', 'basic'] as const) {
      const answer = await exchange(alice.accessToken, ours, as);
      assert.strictEqual(answer.status, 200, `answered ${answer.status}`);
      assert.ok(
        stack.upstream.issued.some((t) => t.token === JSON.parse(answer.text).access_token),
        'the provider token'
      );
    }

    // An MCP client that registered itself, asking for a secret, however it sends it.
    for (const method of ['client_secret_post', 'client_secret_basic']) {
      const registered = await fetch(`${stack.service.issuer}/oauth2/register`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ client_name: 'app', redirect_uris: ['https://app.example/cb'], token_endpoint_auth_method: method, grant_types: ['authorization_code'] }) });
      const client = (await registered.json()) as { client_id: string; client_secret?: string };
      if (!client.client_secret) continue;
      for (const as of ['body', 'basic'] as const) refusedWithNoProviderToken(await exchange(alice.accessToken, { clientId: client.client_id, clientSecret: client.client_secret }, as), 401);
    }
    // The MCP clients themselves: a public DCR client and a CIMD client (id only).
    refusedWithNoProviderToken(await exchange(alice.accessToken, { clientId: alice.clientId, clientSecret: '' }), 401);
    refusedWithNoProviderToken(await exchange(bob.accessToken, { clientId: bob.clientId, clientSecret: '' }), 401);
    // No client at all, a wrong secret, a malformed Authorization header.
    refusedWithNoProviderToken(await exchange(alice.accessToken), 401);
    refusedWithNoProviderToken(await exchange(alice.accessToken, { clientId: ours.clientId, clientSecret: 'wrong' }), 401);
    refusedWithNoProviderToken(await exchange(alice.accessToken, undefined, 'basic', '%:%'), 401);
    refusedWithNoProviderToken(await exchange(alice.accessToken, undefined, 'basic', Buffer.from('no-colon').toString('base64')), 401);
    // The other MCP server's client with our token, and our client with the other server's token.
    refusedWithNoProviderToken(await exchange(alice.accessToken, other), 400);
    refusedWithNoProviderToken(await exchange(forOther.accessToken, ours), 400);
    // And the other server's own person at the other server's client works: the refusals above are about whose token it is.
    assert.strictEqual((await exchange(forOther.accessToken, other)).status, 200);
  });
});

(NODE_MAJOR >= 22 ? describe : describe.skip)('integration/authorization-server: an expired MCP access token', () => {
  let stack: Stack;
  before(async () => {
    stack = await startStack({ accessTokenExpiresIn: 5 });
  });
  after(async () => {
    await stack.close();
  });

  it('is refused', async () => {
    const gina = await signInWithSdk(stack, 'gina', 'dcr');
    const exp = expiryOf(gina.accessToken);
    while (Date.now() / 1000 <= exp) await new Promise((resolve) => setTimeout(resolve, 100));
    assert.strictEqual((await initialize(stack.serverUrl, { authorization: `Bearer ${gina.accessToken}` })).status, 401);
  });
});

(NODE_MAJOR >= 22 ? describe : describe.skip)('integration/authorization-server: a short-lived provider access token', () => {
  let stack: Stack;
  before(async () => {
    // Shorter than the time the package renews ahead, so it never keeps the access and asks the service every time.
    stack = await startStack({ upstreamAccessTokenTtl: 30 });
  });
  after(async () => {
    await stack.close();
  });

  it('is renewed by the service when it has expired, and the person still gets their own account', async () => {
    const frank = await signInWithSdk(stack, 'frank', 'dcr');
    assert.deepStrictEqual((await frank.callTool()).structuredContent, { email: 'frank@example.test' });
    const before = stack.upstream.issued.filter((t) => t.kind === 'access').length;
    const context = await stack.service.auth.$context;
    const user = (await context.internalAdapter.listUsers()).find((u) => u.email === 'frank@example.test');
    assert.ok(user, 'frank has a user at the service');
    for (const account of await context.internalAdapter.findAccounts(user.id)) await context.internalAdapter.updateAccount(account.id, { accessTokenExpiresAt: new Date(Date.now() - 60_000) });
    assert.deepStrictEqual((await frank.callTool()).structuredContent, { email: 'frank@example.test' });
    assert.ok(stack.upstream.issued.filter((t) => t.kind === 'access').length > before, 'the service asked the provider for a new access token');
  });
});
