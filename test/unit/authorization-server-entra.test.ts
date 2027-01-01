/**
 * Microsoft Entra, by settings alone: tokens checked as JWTs against its v2 keys (Entra publishes a `jwks_uri` and no introspection endpoint),
 * and the person's Microsoft Graph access through the on-behalf-of flow (read 2026-12-31):
 * https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-on-behalf-of-flow, "First case: Access token request with a shared secret".
 * The local server below answers only that request, and Entra's v2 metadata layout: the issuer has a path, and its metadata is at the OpenID location only.
 */
import { AuthorizationServer } from '@mcp-z/oauth';
import assert from 'assert';
import { createServer, type Server } from 'http';
import { exportJWK, generateKeyPair, type JWK, SignJWT } from 'jose5';
import type { AddressInfo } from 'net';

const RESOURCE = 'https://mcp.example.com/mcp';
/** The API's application (client) ID: what `aud` is in a v2 access token, whatever the MCP server's address is. */
const API_CLIENT_ID = '00001111-aaaa-2222-bbbb-3333cccc4444';
const TENANT = '72f988bf-86f1-41af-91ab-2d7cd011db47';
const GRAPH_ACCESS_TOKEN = 'graph-access-token-1';

describe('unit/authorization-server: Microsoft Entra (tokens as JWTs, on-behalf-of for Microsoft Graph)', () => {
  let server: Server;
  let origin: string;
  let issuer: string;
  let jwk: JWK;
  let privateKey: Awaited<ReturnType<typeof generateKeyPair>>['privateKey'];
  const tokenRequests: Array<{ contentType?: string; authorization?: string; fields: Record<string, string> }> = [];
  const metadataRequests: string[] = [];

  before(async () => {
    const keys = await generateKeyPair('RS256');
    privateKey = keys.privateKey;
    jwk = { ...(await exportJWK(keys.publicKey)), kid: 'entra-key', alg: 'RS256', use: 'sig' };
    server = createServer(async (req, res) => {
      res.setHeader('content-type', 'application/json');
      const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
      if (req.url?.includes('.well-known')) {
        metadataRequests.push(req.url);
        // Entra v2: the metadata is at <issuer>/.well-known/openid-configuration only (no RFC 8414 location).
        if (req.url !== `/${TENANT}/v2.0/.well-known/openid-configuration`) {
          res.statusCode = 404;
          return void res.end('{}');
        }
        return void res.end(
          JSON.stringify({
            issuer: `${base}/${TENANT}/v2.0`,
            jwks_uri: `${base}/${TENANT}/discovery/v2.0/keys`,
            token_endpoint: `${base}/${TENANT}/oauth2/v2.0/token`,
            token_endpoint_auth_methods_supported: ['client_secret_post', 'private_key_jwt', 'client_secret_basic'],
          })
        );
      }
      if (req.url === `/${TENANT}/discovery/v2.0/keys`) return void res.end(JSON.stringify({ keys: [jwk] }));
      if (req.url === `/${TENANT}/oauth2/v2.0/token` && req.method === 'POST') {
        const chunks: Buffer[] = [];
        for await (const chunk of req) chunks.push(chunk as Buffer);
        const fields = Object.fromEntries(new URLSearchParams(Buffer.concat(chunks).toString()));
        tokenRequests.push({ contentType: req.headers['content-type'], authorization: req.headers.authorization, fields });
        const documented =
          req.headers['content-type'] === 'application/x-www-form-urlencoded' &&
          !req.headers.authorization &&
          JSON.stringify(Object.keys(fields).sort()) === JSON.stringify(['assertion', 'client_id', 'client_secret', 'grant_type', 'requested_token_use', 'scope']) &&
          fields.grant_type === 'urn:ietf:params:oauth:grant-type:jwt-bearer' &&
          fields.client_id === API_CLIENT_ID &&
          fields.client_secret === 'api-secret' &&
          fields.requested_token_use === 'on_behalf_of' &&
          fields.scope === 'https://graph.microsoft.com/Mail.Read offline_access' &&
          fields.assertion.split('.').length === 3;
        if (documented) return void res.end(JSON.stringify({ token_type: 'Bearer', scope: 'https://graph.microsoft.com/Mail.Read', expires_in: 3599, access_token: GRAPH_ACCESS_TOKEN, refresh_token: 'not-used' }));
        res.statusCode = 400;
        return void res.end(JSON.stringify({ error: 'invalid_request' }));
      }
      res.statusCode = 404;
      res.end('{}');
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
    issuer = `${origin}/${TENANT}/v2.0`;
  });
  after(async () => {
    server.closeAllConnections();
    await new Promise<void>((resolve) => server.close(() => resolve()));
  });

  const sign = (claims: Record<string, unknown>) =>
    new SignJWT({ ver: '2.0', scp: 'Mail.Read', azp: 'the-mcp-client-app', ...claims })
      .setProtectedHeader({ alg: 'RS256', kid: 'entra-key', typ: 'JWT' })
      .setIssuer((claims.iss as string) ?? issuer)
      .setAudience((claims.aud as string) ?? API_CLIENT_ID)
      .setSubject('person-oid')
      .setExpirationTime('1h')
      .sign(privateKey);
  const settings = () => ({
    issuer,
    resource: RESOURCE,
    audience: API_CLIENT_ID,
    clientId: API_CLIENT_ID,
    clientSecret: 'api-secret',
    tokenExchange: {
      grantType: 'urn:ietf:params:oauth:grant-type:jwt-bearer',
      subjectTokenField: 'assertion',
      subjectTokenType: null,
      requestedTokenType: null,
      parameters: { scope: 'https://graph.microsoft.com/Mail.Read offline_access', requested_token_use: 'on_behalf_of' },
    },
  });

  it('checks an Entra v2 access token, whose audience is the API application ID, and gets the person Graph access on behalf of them', async () => {
    const signIn = new AuthorizationServer(settings());
    const token = await sign({});
    const info = await signIn.bearerAuth().verifier.verifyAccessToken(token);
    assert.deepStrictEqual(info.scopes, ['Mail.Read']);
    assert.strictEqual(info.clientId, 'the-mcp-client-app');
    const access = await signIn.providerAccess(AuthorizationServer.verifiedToken(info) as never);
    assert.strictEqual(access.accessToken, GRAPH_ACCESS_TOKEN);
    assert.ok(access.expiresAt && access.expiresAt > Date.now());
    assert.ok(
      metadataRequests.some((url) => url === `/${TENANT}/v2.0/.well-known/openid-configuration`),
      'the OpenID location was used'
    );
    assert.strictEqual(tokenRequests.at(-1)?.fields.assertion, token, 'the person token goes in `assertion`');
  });

  it('refuses a token for another application, and one from another tenant', async () => {
    const verifier = new AuthorizationServer(settings()).bearerAuth().verifier;
    await assert.rejects(verifier.verifyAccessToken(await sign({ aud: '00000003-0000-0000-c000-000000000000' })), /not issued for this resource/); // a Graph token
    await assert.rejects(verifier.verifyAccessToken(await sign({ iss: `${origin}/another-tenant/v2.0` })), /not valid/);
  });

  it('cannot pass without `audience`, because the audience is not the MCP server address (so it is a required setting for Entra)', async () => {
    const { audience: _audience, ...without } = settings();
    await assert.rejects(new AuthorizationServer(without).bearerAuth().verifier.verifyAccessToken(await sign({})), /not issued for this resource/);
  });
});
