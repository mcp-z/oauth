import { type AuthorizationServerConfig, parseAuthorizationServerConfig } from '@mcp-z/oauth';
import assert from 'assert';

const HTTP = { type: 'http' as const, port: 3000 };
const base = ['--auth=authorization-server', '--authorization-server-url=https://auth.example.com', '--authorization-server-client-id=client-1'];
const baseEnv = { AUTHORIZATION_SERVER_CLIENT_SECRET: 'the-secret-value' };
const parse = (args: string[], env: Record<string, string | undefined> = baseEnv, transport: { type: 'stdio' | 'http'; port?: number } = HTTP) => parseAuthorizationServerConfig(args, env, transport) as AuthorizationServerConfig;
const refuses = (run: () => unknown, ...mentions: RegExp[]) =>
  assert.throws(run, (error: unknown) => {
    assert.ok(error instanceof Error);
    for (const mention of mentions) assert.match(error.message, mention);
    assert.ok(!error.message.includes('the-secret-value'), 'the secret is in the message');
    return true;
  });

describe('unit/parse-authorization-server-config', () => {
  describe('what it reads', () => {
    it('reads the required settings, and the address of this server from the port when there is no base URL', () => {
      const config = parse(base);
      assert.strictEqual(config.issuer, 'https://auth.example.com');
      assert.strictEqual(config.clientId, 'client-1');
      assert.strictEqual(config.clientSecret, 'the-secret-value');
      assert.strictEqual(config.resource, 'http://localhost:3000/mcp');
      assert.strictEqual(config.audience, undefined);
      assert.strictEqual(config.tokenExchange, undefined);
    });
    it('reads them from the environment alone, with the mode from AUTH_MODE', () => {
      const config = parse([], { AUTH_MODE: 'authorization-server', AUTHORIZATION_SERVER_URL: 'https://auth.example.com', AUTHORIZATION_SERVER_CLIENT_ID: 'c', AUTHORIZATION_SERVER_CLIENT_SECRET: 's', BASE_URL: 'https://mcp.example.com/' });
      assert.strictEqual(config.resource, 'https://mcp.example.com/mcp');
    });
    it('lets an argument win over the environment, and --base-url over BASE_URL', () => {
      const config = parse([...base, '--base-url=https://a.example.com', '--authorization-server-audience=api://x'], { ...baseEnv, BASE_URL: 'https://b.example.com', AUTHORIZATION_SERVER_AUDIENCE: 'api://y', AUTHORIZATION_SERVER_URL: 'https://other.example.com' });
      assert.strictEqual(config.resource, 'https://a.example.com/mcp');
      assert.strictEqual(config.audience, 'api://x');
      assert.strictEqual(config.issuer, 'https://auth.example.com');
    });
    it('reads the token exchange settings, including the Keycloak ones', () => {
      const config = parse([...base, '--token-exchange-url=https://auth.example.com/realms/r/broker/google/token', '--token-exchange-token-field=token', '--token-exchange-params=grant_type=&subject_token_type=&requested_token_type=']);
      assert.deepStrictEqual(config.tokenExchange, { grantType: null, subjectTokenType: null, requestedTokenType: null, endpoint: 'https://auth.example.com/realms/r/broker/google/token', subjectTokenField: 'token' });
    });
    it('reads the Auth0 settings from a form-encoded string, with a space-separated argument', () => {
      const config = parse(['--token-exchange-params', 'grant_type=urn%3Aauth0%3Aparams&connection=google-oauth2', ...base]);
      assert.deepStrictEqual(config.tokenExchange, { grantType: 'urn:auth0:params', parameters: { connection: 'google-oauth2' } });
    });
    it('returns nothing for another mode and leaves other arguments alone', () => {
      for (const mode of ['loopback-oauth', 'service-account', 'device-code', undefined]) assert.strictEqual(parseAuthorizationServerConfig(mode ? [`--auth=${mode}`, '--headless', '--port=3000'] : ['--headless'], {}, HTTP), undefined);
    });
  });

  describe('it refuses to start (N1), naming the setting and what to do', () => {
    it('when a required setting is missing', () => {
      refuses(() => parse(base.filter((a) => !a.includes('-url'))), /--authorization-server-url/, /AUTHORIZATION_SERVER_URL/, /required/);
      refuses(() => parse(base.filter((a) => !a.includes('client-id'))), /--authorization-server-client-id/, /required/);
      refuses(() => parse(base, {}), /AUTHORIZATION_SERVER_CLIENT_SECRET/, /environment/);
    });
    it('when a setting is given without --auth=authorization-server, or with another --auth value, by argument or environment', () => {
      for (const [args, env] of [
        [['--authorization-server-url=https://auth.example.com'], {}],
        [['--authorization-server-audience=x'], {}],
        [['--token-exchange-url=https://auth.example.com/t'], {}],
        [['--token-exchange-params=a=b'], {}],
        [['--token-exchange-token-field=token'], {}],
        [['--auth=loopback-oauth', '--authorization-server-client-id=c'], {}],
        [['--auth=service-account'], { AUTHORIZATION_SERVER_URL: 'https://auth.example.com' }],
        [[], { AUTHORIZATION_SERVER_CLIENT_SECRET: 's', AUTH_MODE: 'device-code' }],
        [[], { TOKEN_EXCHANGE_URL: 'https://auth.example.com/t' }],
      ] as Array<[string[], Record<string, string>]>)
        refuses(() => parseAuthorizationServerConfig(args, env, HTTP), /only used with --auth=authorization-server/);
    });
    it('when the transport is not HTTP', () => {
      refuses(() => parse(base, baseEnv, { type: 'stdio' }), /HTTP transport/, /--port/);
      refuses(() => parse(base, baseEnv, { type: 'http' }), /HTTP transport/);
    });
    it('when --auth=dcr or a removed setting is used, pointing to --auth=authorization-server', () => {
      refuses(() => parse(['--auth=dcr']), /--auth=dcr/, /--auth=authorization-server/);
      for (const arg of ['--dcr-mode=self-hosted', '--dcr-store-uri=file:///x', '--dcr-verify-url=https://x.example.com']) refuses(() => parse([...base, arg]), new RegExp(arg.split('=')[0] as string), /--auth=authorization-server/);
      for (const key of ['DCR_MODE', 'DCR_STORE_URI', 'DCR_VERIFY_URL']) refuses(() => parse(base, { ...baseEnv, [key]: 'x' }), new RegExp(key), /--auth=authorization-server/);
      refuses(() => parseAuthorizationServerConfig(['--auth=loopback-oauth', '--dcr-mode=x'], {}, HTTP), /--dcr-mode/, /--auth=authorization-server/);
    });
    it('when the client secret is given as an argument, without showing it', () => {
      refuses(() => parse([...base, '--authorization-server-client-secret=the-secret-value']), /--authorization-server-client-secret/, /AUTHORIZATION_SERVER_CLIENT_SECRET/);
    });
    it('when an argument is empty or a variable is blank, including the audience', () => {
      refuses(() => parse([...base, '--authorization-server-audience=']), /--authorization-server-audience/, /empty/);
      refuses(() => parse([...base, '--token-exchange-url=']), /--token-exchange-url/, /empty/);
      refuses(() => parse(base, { ...baseEnv, AUTHORIZATION_SERVER_AUDIENCE: '  ' }), /AUTHORIZATION_SERVER_AUDIENCE/, /empty/);
      refuses(() => parse(['--auth=authorization-server', '--authorization-server-url=', '--authorization-server-client-id=c']), /--authorization-server-url/, /empty/);
      refuses(() => parse(base, { AUTHORIZATION_SERVER_CLIENT_SECRET: '' }), /AUTHORIZATION_SERVER_CLIENT_SECRET/);
    });
    it('when an argument is unknown, as a misspelling is never ignored', () => {
      refuses(() => parse([...base, '--authorization-server-audiance=x']), /Unknown setting --authorization-server-audiance/);
      refuses(() => parse([...base, '--token-exchange-field=x']), /Unknown setting --token-exchange-field/);
    });
    it('when a setting is given without a value, and never falls back to the environment for it (D2)', () => {
      const withEnv = { ...baseEnv, AUTHORIZATION_SERVER_CLIENT_ID: 'from-env', AUTHORIZATION_SERVER_AUDIENCE: 'api://from-env', TOKEN_EXCHANGE_URL: 'https://auth.example.com/t', AUTH_MODE: 'authorization-server', BASE_URL: 'https://mcp.example.com' };
      for (const name of ['authorization-server-audience', 'token-exchange-url', 'authorization-server-client-id', 'authorization-server-url', 'token-exchange-params', 'token-exchange-token-field']) {
        refuses(() => parse([...base.filter((a) => !a.includes(name)), `--${name}`], withEnv), new RegExp(`--${name} is empty or has no value`)); // last argument
        refuses(() => parse([`--${name}`, ...base.filter((a) => !a.includes(name))], withEnv), new RegExp(`--${name} is empty or has no value`)); // followed by another option
      }
      refuses(() => parse([...base.filter((a) => !a.startsWith('--auth=')), '--auth'], withEnv), /--auth is empty or has no value/);
      refuses(() => parse([...base, '--base-url'], withEnv), /--base-url is empty or has no value/);
      refuses(() => parse([...base, '--base-url='], withEnv), /--base-url is empty or has no value/);
      refuses(() => parseAuthorizationServerConfig(['--auth='], {}, HTTP), /--auth is empty or has no value/);
    });
    it('but takes an empty environment variable as not set, in every mode', () => {
      const names = ['AUTHORIZATION_SERVER_URL', 'AUTHORIZATION_SERVER_CLIENT_ID', 'AUTHORIZATION_SERVER_CLIENT_SECRET', 'AUTHORIZATION_SERVER_AUDIENCE', 'TOKEN_EXCHANGE_URL', 'TOKEN_EXCHANGE_PARAMS', 'TOKEN_EXCHANGE_TOKEN_FIELD', 'DCR_MODE', 'DCR_STORE_URI', 'DCR_VERIFY_URL', 'AUTH_MODE', 'BASE_URL'];
      const empty = Object.fromEntries(names.map((name) => [name, '']));
      assert.strictEqual(parseAuthorizationServerConfig([], empty, { type: 'stdio' }), undefined);
      assert.strictEqual(parseAuthorizationServerConfig(['--auth=loopback-oauth'], empty, HTTP), undefined);
      assert.deepStrictEqual(parse(base, { ...empty, ...baseEnv }), parse(base));
      refuses(() => parse(['--auth=authorization-server'], { ...empty, ...baseEnv }), /AUTHORIZATION_SERVER_URL.* is required/);
    });
    it("but looks only at the environment names it defines: other programs' variables do not stop any mode (D3)", () => {
      const other = { TOKEN_EXCHANGE_SECRET: 'x', AUTHORIZATION_SERVER_PORT: '1', AUTHORIZATION_SERVER_CLIENT_SECRT: 'x' };
      assert.strictEqual(parseAuthorizationServerConfig([], other, HTTP), undefined);
      assert.strictEqual(parseAuthorizationServerConfig(['--auth=loopback-oauth'], other, { type: 'stdio' }), undefined);
      assert.ok(parse(base, { ...baseEnv, ...other }));
    });
    it('when an address is not allowed, or the exchange parameters would replace client authentication', () => {
      refuses(() => parse(['--auth=authorization-server', '--authorization-server-url=http://auth.example.com', '--authorization-server-client-id=c']), /issuer must use https/);
      refuses(() => parse([...base, '--token-exchange-url=http://auth.example.com/t']), /https/);
      refuses(() => parse([...base, '--token-exchange-params=client_secret=x']), /--token-exchange-params/, /client authentication/);
      refuses(() => parse([...base, '--token-exchange-token-field=client_secret']), /subjectTokenField/);
    });
  });
});
