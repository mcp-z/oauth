import { Client, type OAuthClientInformationMixed, type OAuthClientProvider, type OAuthDiscoveryState, type OAuthTokens, StreamableHTTPClientTransport, UnauthorizedError } from '@modelcontextprotocol/client';
import { CIMD_CLIENT_ID, type Stack } from './authorization-server-stack.ts';
import { Browser, walk } from './browser.ts';

const REDIRECT = 'http://127.0.0.1:59999/cb';

/** The official SDK client's OAuth provider, in memory. It only remembers what the SDK gives it; `redirectToAuthorization` hands the address to the test's browser. */
class MemoryProvider implements OAuthClientProvider {
  authorizationUrl: URL | undefined;
  private information: OAuthClientInformationMixed | undefined;
  private saved: OAuthTokens | undefined;
  private verifier = '';
  private discovered: OAuthDiscoveryState | undefined;
  private readonly method: 'dcr' | 'cimd';
  constructor(method: 'dcr' | 'cimd') {
    this.method = method;
  }
  get redirectUrl() {
    return REDIRECT;
  }
  get clientMetadataUrl() {
    return this.method === 'cimd' ? CIMD_CLIENT_ID : undefined;
  }
  get clientMetadata() {
    return { client_name: 'sdk-client', redirect_uris: [REDIRECT], token_endpoint_auth_method: 'none', grant_types: ['authorization_code', 'refresh_token'], response_types: ['code'], application_type: 'native' as const };
  }
  clientInformation() {
    return this.information;
  }
  saveClientInformation(information: OAuthClientInformationMixed) {
    this.information = information;
  }
  tokens() {
    return this.saved;
  }
  saveTokens(tokens: OAuthTokens) {
    this.saved = tokens;
  }
  redirectToAuthorization(url: URL) {
    this.authorizationUrl = url;
  }
  saveDiscoveryState(state: OAuthDiscoveryState) {
    this.discovered = state;
  }
  discoveryState() {
    return this.discovered;
  }
  saveCodeVerifier(verifier: string) {
    this.verifier = verifier;
  }
  codeVerifier() {
    return this.verifier;
  }
}

export interface Person {
  login: string;
  /** The client id the service knows this client by: the document address for CIMD, an issued one after DCR. */
  clientId: string;
  /** What the MCP client holds: the service's access token for one MCP server. Never the provider's. */
  accessToken: string;
  browser: Browser;
  callTool(url?: string): Promise<{ isError?: boolean; structuredContent?: unknown; text: string }>;
  signOut(): Promise<void>;
}

/** The official SDK client signs in by discovery (protected resource metadata, then the service's metadata), as a CIMD client or after registering itself (DCR), and the person signs in at the provider. */
export async function signInWithSdk(stack: Stack, login: string, method: 'dcr' | 'cimd', mcpUrl = stack.serverUrl): Promise<Person> {
  if (method === 'cimd') {
    stack.clientDocuments.set(CIMD_CLIENT_ID, { client_id: CIMD_CLIENT_ID, client_name: 'sdk-client', redirect_uris: [REDIRECT], token_endpoint_auth_method: 'none', grant_types: ['authorization_code', 'refresh_token'], response_types: ['code'], application_type: 'native' });
  }
  const provider = new MemoryProvider(method);
  const connect = async (): Promise<Client> => {
    const client = new Client({ name: 'sdk-client', version: '1.0.0' });
    await client.connect(new StreamableHTTPClientTransport(new URL(mcpUrl), { authProvider: provider }));
    return client;
  };
  try {
    await connect();
    throw new Error('Connected without signing in');
  } catch (error) {
    if (!(error instanceof UnauthorizedError)) throw error;
  }
  const authorize = provider.authorizationUrl;
  if (!authorize) throw new Error('The SDK client did not ask to sign in');
  const { origin, issuer } = stack.service;
  const browser = new Browser();
  const atLogin = (await browser.follow(authorize, (u) => u.pathname === '/login')).stoppedAt as URL;
  const social = await browser.send(`${issuer}/sign-in/social`, { method: 'POST', headers: { 'content-type': 'application/json', origin }, body: JSON.stringify({ provider: 'upstream', callbackURL: '/', oauth_query: atLogin.search.slice(1) }) });
  await walk(browser, ((await social.json()) as { url: string }).url, (u) => u.origin === origin && u.pathname === '/', { login, password: 'x' });
  const atConsent = (await browser.follow(authorize, (u) => u.pathname === '/consent' || u.href.startsWith(REDIRECT))).stoppedAt as URL;
  let callback = atConsent;
  if (atConsent.pathname === '/consent') {
    const consent = await browser.send(`${issuer}/oauth2/consent`, { method: 'POST', headers: { 'content-type': 'application/json', origin }, body: JSON.stringify({ accept: true, oauth_query: atConsent.search.slice(1) }) });
    callback = new URL(((await consent.json()) as { url: string }).url);
  }
  const code = callback.searchParams.get('code');
  if (!code) throw new Error(`No authorization code at ${callback.origin}${callback.pathname}`);
  await new StreamableHTTPClientTransport(new URL(mcpUrl), { authProvider: provider }).finishAuth(code, callback.searchParams.get('iss') ?? undefined);
  const accessToken = (await provider.tokens())?.access_token;
  if (!accessToken) throw new Error('The SDK client holds no access token');
  const registered = await provider.clientInformation();
  return {
    login,
    clientId: registered?.client_id ?? '',
    accessToken,
    browser,
    async callTool(url = mcpUrl) {
      const client = new Client({ name: 'sdk-client', version: '1.0.0' });
      await client.connect(new StreamableHTTPClientTransport(new URL(url), { authProvider: provider }));
      try {
        const result = await client.callTool({ name: 'whoami', arguments: {} });
        return { isError: result.isError as boolean | undefined, structuredContent: result.structuredContent, text: JSON.stringify(result.content) };
      } finally {
        await client.close();
      }
    },
    async signOut() {
      await browser.send(`${issuer}/sign-out`, { method: 'POST', headers: { 'content-type': 'application/json', origin }, body: '{}' });
    },
  };
}
