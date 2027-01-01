import { AuthorizationServer, type AuthorizationServerConfig } from '@mcp-z/oauth';
import { OAuthError } from '@modelcontextprotocol/server';
import assert from 'assert';
import { createServer, type Server } from 'http';
import { exportJWK, generateKeyPair, type JWK, type KeyLike, SignJWT } from 'jose5';
import type { AddressInfo } from 'net';
import { KeySet } from '../../src/lib/jwt-check.ts';

const RESOURCE = 'https://mcp.example.com/mcp';
const inSeconds = (s: number) => Math.floor(Date.now() / 1000) + s;

interface Key {
  privateKey: KeyLike;
  jwk: JWK;
}
async function newKey(kid: string, alg = 'RS256'): Promise<Key> {
  const { privateKey, publicKey } = await generateKeyPair(alg, { extractable: true });
  return { privateKey, jwk: { ...(await exportJWK(publicKey)), kid, alg, use: 'sig' } };
}

/** A service that publishes only keys (no introspection), as Auth0 and Microsoft Entra do. It serves whatever key set the test gives it and counts what it is asked. */
async function startKeyService() {
  const state = { keys: [] as JWK[], metadata: undefined as undefined | ((origin: string) => Record<string, unknown>), requests: [] as string[], jwks: undefined as undefined | ((res: import('http').ServerResponse) => void) };
  const server: Server = createServer((req, res) => {
    state.requests.push(req.url ?? '');
    const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
    res.setHeader('content-type', 'application/json');
    if (req.url?.includes('.well-known')) return void res.end(JSON.stringify(state.metadata ? state.metadata(origin) : { issuer: origin, jwks_uri: `${origin}/keys`, token_endpoint: `${origin}/token` }));
    if (req.url === '/keys') return void (state.jwks ? state.jwks(res) : res.end(JSON.stringify({ keys: state.keys })));
    res.statusCode = 404;
    res.end('{}');
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  return {
    origin,
    state,
    close: () => {
      server.closeAllConnections();
      return new Promise<void>((resolve) => server.close(() => resolve()));
    },
  };
}

type Claims = Record<string, unknown>;
async function sign(key: Key, claims: Claims, options: { alg?: string; kid?: string; typ?: string } = {}): Promise<string> {
  return new SignJWT(claims as never).setProtectedHeader({ alg: options.alg ?? 'RS256', kid: options.kid ?? (key.jwk.kid as string), typ: options.typ ?? 'at+jwt' }).sign(key.privateKey);
}
const good = (issuer: string, more: Claims = {}): Claims => ({ iss: issuer, sub: 'person-1', aud: RESOURCE, client_id: 'app', scope: 'a b', exp: inSeconds(3600), ...more });
const configFor = (origin: string, more: Partial<AuthorizationServerConfig> = {}): AuthorizationServerConfig => ({ issuer: origin, resource: RESOURCE, clientId: 'c', clientSecret: 's', ...more });
const verify = (config: AuthorizationServerConfig, token: string) => new AuthorizationServer(config).bearerAuth().verifier.verifyAccessToken(token);
const refused = (error: unknown) => error instanceof OAuthError;

describe('unit/authorization-server: a service that publishes keys and no introspection (Auth0, Microsoft Entra)', () => {
  let service: Awaited<ReturnType<typeof startKeyService>>;
  let key: Key;
  beforeEach(async () => {
    service = await startKeyService();
    key = await newKey('key-1');
    service.state.keys = [key.jwk];
  });
  afterEach(async () => {
    await service.close();
  });

  it('accepts a token signed with a published key, and reads the claims', async () => {
    const info = await verify(configFor(service.origin), await sign(key, good(service.origin, { scp: undefined })));
    assert.strictEqual(info.clientId, 'app');
    assert.deepStrictEqual(info.scopes, ['a', 'b']);
    assert.strictEqual(info.resource?.href, RESOURCE);
    assert.strictEqual(AuthorizationServer.verifiedToken(info)?.subject, 'person-1');
  });

  it('accepts other asymmetric algorithms, and Entra-style scp and appid claims', async () => {
    const ec = await newKey('ec-1', 'ES256');
    service.state.keys = [key.jwk, ec.jwk];
    const info = await verify(configFor(service.origin), await sign(ec, good(service.origin, { scope: undefined, scp: 'read write', client_id: undefined, appid: 'entra-app' }), { alg: 'ES256' }));
    assert.deepStrictEqual(info.scopes, ['read', 'write']);
    assert.strictEqual(info.clientId, 'entra-app');
  });

  it('asks the service for its keys and for nothing about the token', async () => {
    const token = await sign(key, good(service.origin));
    await verify(configFor(service.origin), token);
    assert.ok(
      service.state.requests.every((url) => !url.includes(token)),
      'the token was sent to the service'
    );
    assert.ok(service.state.requests.some((url) => url === '/keys'));
  });

  const refusals: Array<[string, (origin: string, key: Key) => Promise<string>]> = [
    ['signed with a key that is not published (same key id)', async (origin) => sign(await newKey('key-1'), good(origin))],
    ['signed with a key id the service does not publish', async (origin, k) => sign(k, good(origin), { kid: 'unknown' })],
    ['expired', (origin, k) => sign(k, good(origin, { exp: inSeconds(-5) }))],
    ['without an expiry', (origin, k) => sign(k, good(origin, { exp: undefined }))],
    ['not valid yet', (origin, k) => sign(k, good(origin, { nbf: inSeconds(600) }))],
    ['from another issuer', (_origin, k) => sign(k, good('https://evil.example.com'))],
    ['without an issuer', (origin, k) => sign(k, good(origin, { iss: undefined }))],
    ['for another audience', (origin, k) => sign(k, good(origin, { aud: 'https://other.example.com/mcp' }))],
    ['for a path below this server', (origin, k) => sign(k, good(origin, { aud: `${RESOURCE}/other-server` }))],
    ['without an audience', (origin, k) => sign(k, good(origin, { aud: undefined }))],
    ['an ID token for this server', (origin, k) => sign(k, good(origin, { nonce: 'n', at_hash: 'h' }), { typ: 'JWT' })],
    ['an ID token for the application', (origin, k) => sign(k, good(origin, { aud: 'app', nonce: 'n' }), { typ: 'JWT' })],
    ['an ID token with header typ id+jwt', (origin, k) => sign(k, good(origin), { typ: 'id+jwt' })],
    ['a refresh JWT with payload typ Refresh', (origin, k) => sign(k, good(origin, { typ: 'Refresh' }), { typ: 'JWT' })],
    ['a refresh JWT with header typ refresh+jwt', (origin, k) => sign(k, good(origin), { typ: 'refresh+jwt' })],
    ['not a JWT at all', async () => 'an-opaque-token'],
  ];
  for (const [name, make] of refusals) {
    it(`refuses a token that is ${name}`, async () => {
      await assert.rejects(verify(configFor(service.origin), await make(service.origin, key)), refused);
    });
  }

  describe('is it an access token', () => {
    const bare = (origin: string, more: Claims = {}) => good(origin, { scope: undefined, client_id: undefined, ...more });
    it("accepts a token for this server's own address with no scope, no roles and no client id", async () => {
      assert.ok(await verify(configFor(service.origin), await sign(key, bare(service.origin), { typ: 'JWT' })));
    });
    it('accepts `application/at+jwt` as at+jwt when the audience is an identifier and not an address', async () => {
      const config = configFor(service.origin, { audience: '00001111-aaaa-2222-bbbb-3333cccc4444' });
      assert.ok(await verify(config, await sign(key, bare(service.origin, { aud: '00001111-aaaa-2222-bbbb-3333cccc4444' }), { typ: 'application/at+jwt' })));
      assert.ok(await verify(config, await sign(key, bare(service.origin, { aud: '00001111-aaaa-2222-bbbb-3333cccc4444' }), { typ: 'at+jwt' })));
    });
    it('refuses an Entra-shaped ID token with no nonce (including one with roles) when audience is configured', async () => {
      const clientId = '00001111-aaaa-2222-bbbb-3333cccc4444';
      const idToken = await sign(key, bare(service.origin, { aud: clientId, name: 'A Person', oid: 'o', tid: 't', preferred_username: 'a@example.com' }), { typ: 'JWT' });
      await assert.rejects(verify(configFor(service.origin, { audience: clientId }), idToken), refused);
      // roles alone is also present on Entra ID tokens, so it is not accepted as an access-token indicator
      const idTokenWithRoles = await sign(key, bare(service.origin, { aud: clientId, roles: ['Admin'] }), { typ: 'JWT' });
      await assert.rejects(verify(configFor(service.origin, { audience: clientId }), idTokenWithRoles), refused);
      // Entra's api:// form of an application ID is no web address, so it needs the sign too
      const bareApiToken = await sign(key, bare(service.origin, { aud: 'api://the-api' }), { typ: 'JWT' });
      await assert.rejects(verify(configFor(service.origin, { audience: 'api://the-api' }), bareApiToken), refused);
      // With a sign of an access token (a scope, client_id, idtyp: 'app', or at+jwt) the same audience passes.
      for (const more of [{ scp: 'Mail.Read' }, { client_id: 'app' }, { idtyp: 'app' }]) {
        assert.ok(await verify(configFor(service.origin, { audience: clientId }), await sign(key, bare(service.origin, { aud: clientId, ...more }), { typ: 'JWT' })));
      }
    });
    it('accepts an access token with no scope when audience is a web address, as Auth0 issues for an API without scopes', async () => {
      const audience = 'https://api.example.com';
      assert.ok(await verify(configFor(service.origin, { audience }), await sign(key, bare(service.origin, { aud: audience, azp: 'an-app' }), { typ: 'JWT' })));
    });
    it('always refuses a nonce, at_hash, c_hash, token_use "id", and id/refresh types, whatever the audience', async () => {
      const clientId = '00001111-aaaa-2222-bbbb-3333cccc4444';
      for (const [config, aud] of [
        [configFor(service.origin), RESOURCE],
        [configFor(service.origin, { audience: clientId }), clientId],
        [configFor(service.origin, { audience: 'https://api.example.com' }), 'https://api.example.com'],
      ] as const) {
        for (const more of [{ nonce: 'n' }, { at_hash: 'h' }, { c_hash: 'h' }, { token_use: 'id' }]) await assert.rejects(verify(config, await sign(key, good(service.origin, { aud, ...more }))), refused);
        for (const typ of ['id+jwt', 'application/id+jwt', 'refresh+jwt', 'ID_TOKEN', 'id_token+jwt', 'application/refresh+jwt']) await assert.rejects(verify(config, await sign(key, good(service.origin, { aud }), { typ })), refused);
        await assert.rejects(verify(config, await sign(key, good(service.origin, { aud, typ: 'refresh' }))), refused);
      }
    });
  });

  it('refuses a token with algorithm "none"', async () => {
    const part = (o: object) => Buffer.from(JSON.stringify(o)).toString('base64url');
    const token = `${part({ alg: 'none', typ: 'JWT', kid: 'key-1' })}.${part(good(service.origin))}.`;
    await assert.rejects(verify(configFor(service.origin), token), refused);
  });

  it('refuses HS256 signed with the published public key as the secret', async () => {
    const { createHmac } = await import('crypto');
    const part = (o: object) => Buffer.from(JSON.stringify(o)).toString('base64url');
    for (const secret of [JSON.stringify(service.state.keys[0] as JWK), String(key.jwk.n)]) {
      const signing = `${part({ alg: 'HS256', typ: 'JWT', kid: 'key-1' })}.${part(good(service.origin))}`;
      const token = `${signing}.${createHmac('sha256', secret).update(signing).digest('base64url')}`;
      await assert.rejects(verify(configFor(service.origin), token), refused);
    }
  });

  it('accepts an audience that is not an address when it is the configured one, exactly', async () => {
    const config = configFor(service.origin, { audience: 'api://the-api' });
    assert.strictEqual((await verify(config, await sign(key, good(service.origin, { aud: 'api://the-api' })))).resource?.href, RESOURCE);
    await assert.rejects(verify(config, await sign(key, good(service.origin, { aud: 'api://the-api/other' }))), refused);
    await assert.rejects(verify(config, await sign(key, good(service.origin, { aud: RESOURCE }))), refused);
  });

  it('follows a key the service rotated in, but only looks again when the last look is old enough', async () => {
    const next = await newKey('key-2');
    const keys = new KeySet(`${service.origin}/keys`, { cooldownMs: 0 });
    const token = await sign(next, good(service.origin), { kid: 'key-2' });
    await assert.rejects(keys.verify(await sign(key, good(service.origin)), 'https://other.example.com'), refused, 'wrong issuer');
    // The service publishes the new key after the first key set was downloaded.
    service.state.keys = [key.jwk, next.jwk];
    assert.strictEqual((await keys.verify(token, service.origin)).payload.sub, 'person-1');
    // With the default wait, a key that appeared since the last look is not fetched for.
    const waiting = new KeySet(`${service.origin}/keys`);
    service.state.keys = [key.jwk];
    await waiting.verify(await sign(key, good(service.origin)), service.origin);
    service.state.keys = [key.jwk, next.jwk];
    const before = service.state.requests.filter((r) => r === '/keys').length;
    await assert.rejects(waiting.verify(token, service.origin), refused);
    assert.strictEqual(service.state.requests.filter((r) => r === '/keys').length, before, 'no new download');
  });

  it('answers an outage of the key download with a plain Error, not as a bad token', async () => {
    service.state.jwks = (res) => {
      res.statusCode = 500;
      res.end('{}');
    };
    await assert.rejects(verify(configFor(service.origin), await sign(key, good(service.origin))), (error: unknown) => error instanceof Error && !(error instanceof OAuthError));
  });

  it('applies the address, redirect and size limits to the key download', async () => {
    const token = await sign(key, good(service.origin));
    service.state.jwks = (res) => {
      res.statusCode = 302;
      res.setHeader('location', `${service.origin}/elsewhere`);
      res.end();
    };
    await assert.rejects(verify(configFor(service.origin), token), (error: unknown) => !(error instanceof OAuthError));
    service.state.jwks = (res) => void res.end(JSON.stringify({ keys: [key.jwk], padding: 'x'.repeat(2 * 1024 * 1024) }));
    await assert.rejects(verify(configFor(service.origin), token), /larger than/);
    service.state.metadata = (origin) => ({ issuer: origin, jwks_uri: 'http://keys.example.com/keys', token_endpoint: `${origin}/token` });
    await assert.rejects(verify(configFor(service.origin), token), /jwks_uri must use https/);
  });

  it('does not notice a sign-in that ended until the token expires (the price of not asking the service)', async () => {
    // A JWT is valid for as long as it is unexpired: that is what it is. Introspection is the way to notice at once.
    const token = await sign(key, good(service.origin, { exp: inSeconds(600) }));
    assert.strictEqual(((await verify(configFor(service.origin), token)).expiresAt ?? 0) > Date.now() / 1000, true);
  });

  describe('how long the keys are trusted', () => {
    const MINUTE = 60 * 1000;
    const realDateNow = Date.now;
    const realPerfNow = performance.now.bind(performance);
    const origPerfDesc = Object.getOwnPropertyDescriptor(performance, 'now');
    afterEach(() => {
      Date.now = realDateNow;
      if (origPerfDesc) Object.defineProperty(performance, 'now', origPerfDesc);
      else Reflect.deleteProperty(performance, 'now');
    });
    const later = (ms: number) => {
      Date.now = () => realDateNow() + ms;
      Object.defineProperty(performance, 'now', { value: () => realPerfNow() + ms, configurable: true, writable: true });
    };
    const downloads = () => service.state.requests.filter((r) => r === '/keys').length;
    const long = (origin: string, more: Claims = {}) => good(origin, { exp: inSeconds(20 * 3600), ...more });
    const down = () => {
      service.state.jwks = (res) => {
        res.statusCode = 503;
        res.end('{}');
      };
    };
    const plainError = (error: unknown) => error instanceof Error && !(error instanceof OAuthError);

    it('stops trusting a key the service has withdrawn, within ten minutes', async () => {
      const signIn = new AuthorizationServer(configFor(service.origin));
      const verifier = signIn.bearerAuth().verifier;
      const token = await sign(key, long(service.origin));
      await verifier.verifyAccessToken(token);
      const next = await newKey('key-2');
      service.state.keys = [next.jwk]; // the service withdraws key-1 (it leaked)
      later(9 * MINUTE);
      await verifier.verifyAccessToken(token); // still inside the ten minutes: no new download, still accepted
      assert.strictEqual(downloads(), 1);
      later(11 * MINUTE);
      await assert.rejects(verifier.verifyAccessToken(token), refused);
      assert.strictEqual(downloads(), 2);
      later(9 * 3600 * 1000);
      await assert.rejects(verifier.verifyAccessToken(token), refused);
      await verifier.verifyAccessToken(await sign(next, long(service.origin), { kid: 'key-2' }));
    });

    it('keeps the old keys for five more minutes when the service is down at renewal, and then cannot check tokens', async () => {
      const verifier = new AuthorizationServer(configFor(service.origin)).bearerAuth().verifier;
      const token = await sign(key, long(service.origin));
      await verifier.verifyAccessToken(token);
      down();
      later(11 * MINUTE);
      await verifier.verifyAccessToken(token); // renewal failed; the old keys are used for a short time
      later(14 * MINUTE);
      await verifier.verifyAccessToken(token);
      later(16 * MINUTE);
      await assert.rejects(verifier.verifyAccessToken(token), plainError);
      service.state.jwks = undefined; // the service is back, and the next check after the pause works again
      later(17 * MINUTE);
      await verifier.verifyAccessToken(token);
    });

    it('counts a failed download for the 30 second pause: 20 tokens with an unknown key make one download', async () => {
      const verifier = new AuthorizationServer(configFor(service.origin)).bearerAuth().verifier;
      await verifier.verifyAccessToken(await sign(key, long(service.origin)));
      down();
      const stranger = await newKey('stranger');
      later(1 * MINUTE);
      const before = downloads();
      for (let i = 0; i < 20; i++) await assert.rejects(verifier.verifyAccessToken(await sign(stranger, long(service.origin))), refused);
      assert.strictEqual(downloads() - before, 1);
    });

    it('counts a failed first download too', async () => {
      down();
      const verifier = new AuthorizationServer(configFor(service.origin)).bearerAuth().verifier;
      const token = await sign(key, long(service.origin));
      for (let i = 0; i < 20; i++) await assert.rejects(verifier.verifyAccessToken(token), plainError);
      assert.strictEqual(downloads(), 1);
    });

    it('makes one download for concurrent requests', async () => {
      service.state.jwks = (res) => {
        setTimeout(() => res.end(JSON.stringify({ keys: service.state.keys })), 100);
      };
      const verifier = new AuthorizationServer(configFor(service.origin)).bearerAuth().verifier;
      const token = await sign(key, long(service.origin));
      await Promise.all(Array.from({ length: 10 }, () => verifier.verifyAccessToken(token)));
      assert.strictEqual(downloads(), 1);
    });
  });

  describe('a key download that stops halfway', () => {
    it('fails in time, and the next download works once the service is healthy', async () => {
      // Headers and the start of the key set, then nothing: the body never ends.
      service.state.jwks = (res) => {
        res.write('{"keys":[');
      };
      const keys = new KeySet(`${service.origin}/keys`, { downloadTimeoutMs: 300, cooldownMs: 0 });
      const token = await sign(key, good(service.origin));
      const started = Date.now();
      await assert.rejects(keys.verify(token, service.origin), (error: unknown) => error instanceof Error && !(error instanceof OAuthError) && /timed out/.test(error.message));
      assert.ok(Date.now() - started < 5000, 'it did not wait for the body');
      service.state.jwks = undefined; // the service is healthy again
      assert.strictEqual((await keys.verify(token, service.origin)).payload.sub, 'person-1');
    });
  });
});
