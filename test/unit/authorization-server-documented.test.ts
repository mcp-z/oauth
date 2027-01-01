/**
 * The provider token request of services that are not RFC 8693 as it is, set by settings alone. Each local server below accepts only the request
 * its service documents (read 2026-12-31) and refuses anything else, so a field too many or too few, or the wrong encoding, fails.
 *   Auth0 Token Vault: https://auth0.com/docs/secure/call-apis-on-users-behalf/token-vault/access-token-exchange-with-token-vault
 *     (its example is JSON, but Auth0's token endpoint documents a form body, https://auth0.com/docs/api/authentication/authorization-code-flow/get-token, and RFC 6749 requires one)
 *   Keycloak Identity Brokering API V2: https://www.keycloak.org/docs/latest/server_development/index.html (Identity Brokering APIs)
 */
import { AuthorizationServer, type AuthorizationServerConfig, type VerifiedToken } from '@mcp-z/oauth';
import assert from 'assert';
import { createServer, type IncomingMessage, type Server } from 'http';
import type { AddressInfo } from 'net';
import { parseTokenExchangeParams } from '../../src/lib/authorization-server-client.ts';

const RESOURCE = 'https://mcp.example.com/mcp';
const MCP_TOKEN = 'mcp-access-token-1';
const PROVIDER_TOKEN = 'provider-access-token-1';
const verified = (token = MCP_TOKEN): VerifiedToken => ({ token, subject: 'person-1', clientId: 'app', scopes: [], expiresAt: Math.floor(Date.now() / 1000) + 3600, resource: new URL(RESOURCE), claims: {} });

async function body(req: IncomingMessage): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const chunk of req) chunks.push(chunk as Buffer);
  return Buffer.concat(chunks).toString();
}

interface Seen {
  method?: string;
  url?: string;
  contentType?: string;
  authorization?: string;
  fields: Record<string, string>;
}

/** A service that answers metadata, and answers `accept` at `path` only when it returns true for exactly the documented request. */
async function startService(path: string, accept: (seen: Seen) => boolean, answer: Record<string, unknown>) {
  const calls: Seen[] = [];
  const server: Server = createServer(async (req, res) => {
    const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
    res.setHeader('content-type', 'application/json');
    if (req.url?.includes('.well-known')) return void res.end(JSON.stringify({ issuer: `${origin}/realms/r`, introspection_endpoint: `${origin}/introspect`, token_endpoint: `${origin}/realms/r/protocol/openid-connect/token`, token_endpoint_auth_methods_supported: ['client_secret_basic', 'client_secret_post'] }));
    const raw = await body(req);
    const contentType = req.headers['content-type'];
    const json = contentType?.startsWith('application/json') ?? false;
    const seen: Seen = { method: req.method, url: req.url, contentType, authorization: req.headers.authorization, fields: json ? JSON.parse(raw) : Object.fromEntries(new URLSearchParams(raw)) };
    calls.push(seen);
    if (req.url === path && accept(seen)) return void res.end(JSON.stringify(answer));
    res.statusCode = 400;
    res.end(JSON.stringify({ error: 'invalid_request' }));
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  return {
    origin,
    calls,
    close: () => {
      server.closeAllConnections();
      return new Promise<void>((resolve) => server.close(() => resolve()));
    },
  };
}

/** Exactly these fields: no more, no fewer. A boolean, so that a wrong request is answered with a refusal and not an exception in the server. */
const sameKeys = (fields: Record<string, string>, expected: string[]) => JSON.stringify(Object.keys(fields).sort()) === JSON.stringify([...expected].sort());
const configFor = (origin: string, more: Partial<AuthorizationServerConfig>): AuthorizationServerConfig => ({ issuer: `${origin}/realms/r`, resource: RESOURCE, clientId: 'api-client', clientSecret: 'api-secret', ...more });

describe('unit/authorization-server: the provider token request, by settings alone', () => {
  describe('Auth0 Token Vault', () => {
    const documented = (seen: Seen) => {
      if (seen.method !== 'POST' || seen.contentType !== 'application/x-www-form-urlencoded' || seen.authorization) return false;
      const f = seen.fields;
      return (
        sameKeys(f, ['client_id', 'client_secret', 'subject_token', 'grant_type', 'subject_token_type', 'requested_token_type', 'connection']) &&
        f.client_id === 'api-client' &&
        f.client_secret === 'api-secret' &&
        f.subject_token === MCP_TOKEN &&
        f.grant_type === 'urn:auth0:params:oauth:grant-type:token-exchange:federated-connection-access-token' &&
        f.subject_token_type === 'urn:ietf:params:oauth:token-type:access_token' &&
        f.requested_token_type === 'http://auth0.com/oauth/token-type/federated-connection-access-token' &&
        f.connection === 'google-oauth2'
      );
    };
    const auth0Settings = (origin: string): Partial<AuthorizationServerConfig> => ({
      tokenExchange: {
        endpoint: `${origin}/oauth/token`,
        grantType: 'urn:auth0:params:oauth:grant-type:token-exchange:federated-connection-access-token',
        requestedTokenType: 'http://auth0.com/oauth/token-type/federated-connection-access-token',
        parameters: { connection: 'google-oauth2' },
      },
    });

    it('sends exactly the documented request and reads the documented answer', async () => {
      const service = await startService('/oauth/token', documented, { access_token: PROVIDER_TOKEN, scope: 'openid', expires_in: 1377, issued_token_type: 'http://auth0.com/oauth/token-type/federated-connection-access-token', token_type: 'Bearer' });
      try {
        const access = await new AuthorizationServer(configFor(service.origin, auth0Settings(service.origin))).providerAccess(verified());
        assert.strictEqual(access.accessToken, PROVIDER_TOKEN);
        assert.ok(access.expiresAt && access.expiresAt > Date.now() && access.expiresAt <= Date.now() + 1377 * 1000);
        assert.strictEqual(service.calls.length, 1);
      } finally {
        await service.close();
      }
    });

    it('is refused by that server when any part differs (so the test above proves the request, not the server)', async () => {
      const service = await startService('/oauth/token', documented, { access_token: PROVIDER_TOKEN, token_type: 'Bearer' });
      try {
        const changes: Partial<AuthorizationServerConfig>[] = [
          { clientAuthMethod: 'client_secret_basic' as const },
          { tokenExchange: { ...auth0Settings(service.origin).tokenExchange, grantType: 'urn:ietf:params:oauth:grant-type:token-exchange' } },
          { tokenExchange: { ...auth0Settings(service.origin).tokenExchange, parameters: {} } },
          { tokenExchange: { ...auth0Settings(service.origin).tokenExchange, parameters: { connection: 'google-oauth2', login_hint: 'x' } } },
        ];
        for (const change of changes) {
          await assert.rejects(new AuthorizationServer(configFor(service.origin, { ...auth0Settings(service.origin), ...change })).providerAccess(verified()), /Token exchange/);
        }
      } finally {
        await service.close();
      }
    });
  });

  describe('Keycloak Identity Brokering API V2', () => {
    const documented = (seen: Seen) => {
      if (seen.method !== 'POST' || seen.contentType !== 'application/x-www-form-urlencoded' || seen.authorization) return false;
      return sameKeys(seen.fields, ['client_id', 'client_secret', 'token']) && seen.fields.client_id === 'api-client' && seen.fields.client_secret === 'api-secret' && seen.fields.token === MCP_TOKEN;
    };
    const keycloakSettings = (origin: string): Partial<AuthorizationServerConfig> => ({
      tokenExchange: { endpoint: `${origin}/realms/r/broker/google/token`, grantType: null, subjectTokenType: null, requestedTokenType: null, subjectTokenField: 'token' },
    });

    it('sends exactly the documented request and reads the documented answer', async () => {
      const service = await startService('/realms/r/broker/google/token', documented, { access_token: PROVIDER_TOKEN, expires_in: 3599, token_type: 'Bearer', scope: 'openid' });
      try {
        const access = await new AuthorizationServer(configFor(service.origin, keycloakSettings(service.origin))).providerAccess(verified());
        assert.strictEqual(access.accessToken, PROVIDER_TOKEN);
        assert.strictEqual(service.calls.length, 1);
      } finally {
        await service.close();
      }
    });

    it('works from the command-line settings alone: a URL, the params string and the token field name', async () => {
      const service = await startService('/realms/r/broker/google/token', documented, { access_token: PROVIDER_TOKEN });
      try {
        const tokenExchange = { endpoint: `${service.origin}/realms/r/broker/google/token`, subjectTokenField: 'token', ...parseTokenExchangeParams('grant_type=&subject_token_type=&requested_token_type=') };
        assert.strictEqual((await new AuthorizationServer(configFor(service.origin, { tokenExchange })).providerAccess(verified())).accessToken, PROVIDER_TOKEN);
      } finally {
        await service.close();
      }
    });

    it('reads an answer with no expiry and no token_type, as the brokering endpoint may give for other providers', async () => {
      const service = await startService('/realms/r/broker/google/token', documented, { access_token: PROVIDER_TOKEN });
      try {
        const access = await new AuthorizationServer(configFor(service.origin, keycloakSettings(service.origin))).providerAccess(verified());
        assert.deepStrictEqual(access, { accessToken: PROVIDER_TOKEN });
      } finally {
        await service.close();
      }
    });

    it('is refused by that server when any part differs, and an error answer is not a token', async () => {
      const service = await startService('/realms/r/broker/google/token', documented, { access_token: PROVIDER_TOKEN });
      try {
        const changes: Partial<AuthorizationServerConfig>[] = [
          { tokenExchange: { ...keycloakSettings(service.origin).tokenExchange, subjectTokenField: 'subject_token' } },
          { tokenExchange: { ...keycloakSettings(service.origin).tokenExchange, grantType: 'urn:ietf:params:oauth:grant-type:token-exchange' } },
          { tokenExchange: { ...keycloakSettings(service.origin).tokenExchange, requestedTokenType: 'urn:ietf:params:oauth:token-type:access_token' } },
          { clientAuthMethod: 'client_secret_basic' as const },
        ];
        for (const change of changes) {
          await assert.rejects(new AuthorizationServer(configFor(service.origin, { ...keycloakSettings(service.origin), ...change })).providerAccess(verified()), /Token exchange/);
        }
      } finally {
        await service.close();
      }
    });
  });

  describe('what settings cannot do', () => {
    const base = { issuer: 'https://auth.example.com', resource: RESOURCE, clientId: 'c', clientSecret: 's' };
    for (const name of ['client_id', 'client_secret', 'Client_Secret', 'client_assertion', 'client_assertion_type', 'authorization']) {
      it(`refuses to set ${name} as an extra field`, () => {
        assert.throws(() => new AuthorizationServer({ ...base, tokenExchange: { parameters: { [name]: 'x' } } }), /client authentication/);
      });
      it(`refuses ${name} as the name of the field that carries the token`, () => {
        assert.throws(() => new AuthorizationServer({ ...base, tokenExchange: { subjectTokenField: name } }), /subjectTokenField/);
      });
    }
    it('refuses an extra field that has a setting of its own, and the token field as an extra field', () => {
      for (const name of ['grant_type', 'subject_token_type', 'requested_token_type', 'subject_token']) {
        assert.throws(() => new AuthorizationServer({ ...base, tokenExchange: { parameters: { [name]: 'x' } } }), /own setting/);
      }
      assert.throws(() => new AuthorizationServer({ ...base, tokenExchange: { subjectTokenField: 'token', parameters: { token: 'x' } } }), /own setting/);
    });
  });

  describe('the --token-exchange-params string', () => {
    it('reads the Auth0 settings', () => {
      assert.deepStrictEqual(parseTokenExchangeParams('grant_type=urn%3Aauth0%3Aparams%3Aoauth%3Agrant-type%3Atoken-exchange%3Afederated-connection-access-token&requested_token_type=http%3A%2F%2Fauth0.com%2Foauth%2Ftoken-type%2Ffederated-connection-access-token&connection=google-oauth2'), {
        grantType: 'urn:auth0:params:oauth:grant-type:token-exchange:federated-connection-access-token',
        requestedTokenType: 'http://auth0.com/oauth/token-type/federated-connection-access-token',
        parameters: { connection: 'google-oauth2' },
      });
    });
    it('leaves a field out when its value is empty (Keycloak)', () => {
      assert.deepStrictEqual(parseTokenExchangeParams('grant_type=&subject_token_type=&requested_token_type='), { grantType: null, subjectTokenType: null, requestedTokenType: null });
    });
    it('is empty for an empty string, and refuses client authentication fields', () => {
      assert.deepStrictEqual(parseTokenExchangeParams(''), {});
      assert.throws(() => parseTokenExchangeParams('client_secret=x'), /client authentication/);
      assert.throws(() => parseTokenExchangeParams('a=b&Client_Id=x'), /client authentication/);
    });
  });
});
