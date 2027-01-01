import { AuthorizationServer } from '@mcp-z/oauth';
import { createHttpMcpRouter, type Logger } from '@mcp-z/server';
import { McpServer } from '@modelcontextprotocol/server';
import express from 'express';
import { createServer, type Server } from 'http';
import type { AddressInfo } from 'net';
import { createSignInService, registerServer } from './better-auth-service.ts';
import { Browser, walk } from './browser.ts';
import { startUpstreamStandIn, type UpstreamStandIn } from './upstream-standin.ts';

const silent: Logger = { info: () => {}, error: () => {}, warn: () => {}, debug: () => {} };
/** The address the SDK client publishes its CIMD document at. Better Auth insists on a public HTTPS host, so the service is told (below) to read it from the local test server instead. */
export const CIMD_CLIENT_ID = 'https://client.mcp-test.dev/client-metadata.json';

export async function listen(): Promise<{ origin: string; server: Server }> {
  const server = createServer();
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  return { origin: `http://127.0.0.1:${(server.address() as AddressInfo).port}`, server };
}

function closeServer(server: Server): Promise<void> {
  server.closeAllConnections?.();
  return new Promise((resolve) => server.close(() => resolve()));
}

export interface Stack {
  upstream: UpstreamStandIn;
  service: ReturnType<typeof createSignInService> & { origin: string };
  serverUrl: string;
  otherServerUrl: string;
  signIn: AuthorizationServer;
  /** The CIMD document the SDK client publishes; set `redirect_uris` before a CIMD client signs in. */
  clientDocuments: Map<string, unknown>;
  close(): Promise<void>;
}

/** Everything on loopback: oidc-provider as the upstream provider, Better Auth as the authorization server, and an MCP server using AuthorizationServer. */
export async function startStack(options: { accessTokenExpiresIn?: number; upstreamAccessTokenTtl?: number } = {}): Promise<Stack> {
  const serverShell = await listen();
  const otherShell = await listen();
  const serviceShell = await listen();
  const serverUrl = `${serverShell.origin}/mcp`;
  const otherServerUrl = `${otherShell.origin}/mcp`;
  const upstream = await startUpstreamStandIn(`${serviceShell.origin}/oauth/callback`, options.upstreamAccessTokenTtl ? { accessTokenTtl: options.upstreamAccessTokenTtl } : {});
  const clientDocuments = new Map<string, unknown>();
  const service = createSignInService({
    origin: serviceShell.origin,
    secret: 'a-test-secret-that-is-at-least-thirty-two-characters-long',
    upstream: { discoveryUrl: `${upstream.issuer}/.well-known/openid-configuration`, clientId: upstream.clientId, clientSecret: upstream.clientSecret, scopes: ['openid', 'email', 'offline_access'], redirectUri: `${serviceShell.origin}/oauth/callback` },
    resources: [serverUrl, otherServerUrl],
    fetchClientMetadataResource: async (input) => {
      const document = clientDocuments.get(String(input));
      return document === undefined ? new Response('not found', { status: 404 }) : new Response(JSON.stringify(document), { status: 200, headers: { 'content-type': 'application/json' } });
    },
    ...(options.accessTokenExpiresIn ? { accessTokenExpiresIn: options.accessTokenExpiresIn } : {}),
  });
  serviceShell.server.on('request', service.app);

  // The operator signs in to their own service, then registers our server as a confidential client that may introspect tokens issued for it.
  const operator = new Browser();
  const start = await operator.send(`${service.issuer}/sign-in/social`, { method: 'POST', headers: { 'content-type': 'application/json', origin: serviceShell.origin }, body: JSON.stringify({ provider: 'upstream', callbackURL: '/' }) });
  await walk(operator, ((await start.json()) as { url: string }).url, (u) => u.origin === serviceShell.origin && u.pathname === '/', { login: 'operator', password: 'x' });
  const operatorHeaders = new Headers({ cookie: operator.cookieHeader(new URL(serviceShell.origin)) });

  // An MCP server: registered at the service as a confidential client for its own resource, and serving a tool that asks the provider who the person is.
  const startServer = async (shell: { origin: string; server: Server }, resource: string): Promise<AuthorizationServer> => {
    const registered = await registerServer(service, operatorHeaders, resource);
    const signIn = new AuthorizationServer({ issuer: service.issuer, resource, clientId: registered.clientId, clientSecret: registered.clientSecret, tokenExchange: { endpoint: service.tokenExchangeEndpoint } });
    const app = express();
    const mcpServer = () => {
      const server = new McpServer({ name: 'authorization-server-test', version: '1.0.0' });
      server.registerTool('whoami', { description: 'Who the signed-in person is at the provider, asked with their own access.' }, async (ctx) => {
        const verified = AuthorizationServer.verifiedToken(ctx.http?.authInfo);
        if (!verified) throw new Error('Not signed in');
        const access = await signIn.providerAccess(verified);
        const res = await fetch(upstream.userInfoUrl, { headers: { Authorization: `Bearer ${access.accessToken}` } });
        if (!res.ok) throw new Error(`User information refused: ${res.status}`);
        const { email } = (await res.json()) as { email: string };
        return { content: [{ type: 'text', text: JSON.stringify({ email }) }], structuredContent: { email } };
      });
      return server;
    };
    const metadata = signIn.protectedResourceMetadata();
    for (const path of metadata.paths) app.get(path, (_req, res) => void res.json(metadata.document));
    app.use('/mcp', createHttpMcpRouter({ mcpServer, logger: silent, port: Number(new URL(resource).port), bearerAuth: signIn.bearerAuth() }));
    shell.server.on('request', app);
    return signIn;
  };
  const signIn = await startServer(serverShell, serverUrl);
  await startServer(otherShell, otherServerUrl);

  return {
    upstream,
    service: { ...service, origin: serviceShell.origin },
    serverUrl,
    otherServerUrl,
    signIn,
    clientDocuments,
    close: async () => {
      await Promise.all([closeServer(serverShell.server), closeServer(otherShell.server), closeServer(serviceShell.server), upstream.close()]);
    },
  };
}
