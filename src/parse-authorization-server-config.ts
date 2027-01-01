/**
 * The settings that turn an MCP HTTP server's sign-in over to an authorization server, read once here for every package that offers it
 * (`--auth=authorization-server`). Rules: a setting is never guessed and never ignored silently, and the client secret is never echoed.
 *
 *   --authorization-server-url / AUTHORIZATION_SERVER_URL              required; the issuer
 *   --authorization-server-client-id / AUTHORIZATION_SERVER_CLIENT_ID required
 *   AUTHORIZATION_SERVER_CLIENT_SECRET                                 required; environment only
 *   --authorization-server-audience / AUTHORIZATION_SERVER_AUDIENCE    optional; what `aud` must be when the service uses an identifier of its own
 *   --token-exchange-url / TOKEN_EXCHANGE_URL                          optional; default the token_endpoint
 *   --token-exchange-params / TOKEN_EXCHANGE_PARAMS                    optional; form-encoded `a=b&c=d`
 *   --token-exchange-token-field / TOKEN_EXCHANGE_TOKEN_FIELD          optional; default subject_token
 * This server's own address is `--base-url` / `BASE_URL` plus `/mcp`, or `http://localhost:<port>/mcp` when there is none.
 */

import { parseArgs } from 'util';
import { AuthorizationServer, type AuthorizationServerConfig } from './authorization-server.ts';
import { parseTokenExchangeParams } from './lib/authorization-server-client.ts';

const MODE = 'authorization-server';

interface Setting {
  arg: string;
  env: string;
}
const URL_SETTING: Setting = { arg: 'authorization-server-url', env: 'AUTHORIZATION_SERVER_URL' };
const CLIENT_ID: Setting = { arg: 'authorization-server-client-id', env: 'AUTHORIZATION_SERVER_CLIENT_ID' };
const AUDIENCE: Setting = { arg: 'authorization-server-audience', env: 'AUTHORIZATION_SERVER_AUDIENCE' };
const EXCHANGE_URL: Setting = { arg: 'token-exchange-url', env: 'TOKEN_EXCHANGE_URL' };
const EXCHANGE_PARAMS: Setting = { arg: 'token-exchange-params', env: 'TOKEN_EXCHANGE_PARAMS' };
const EXCHANGE_FIELD: Setting = { arg: 'token-exchange-token-field', env: 'TOKEN_EXCHANGE_TOKEN_FIELD' };
const SECRET_ENV = 'AUTHORIZATION_SERVER_CLIENT_SECRET';
const SECRET_ARG = 'authorization-server-client-secret';
const SETTINGS = [URL_SETTING, CLIENT_ID, AUDIENCE, EXCHANGE_URL, EXCHANGE_PARAMS, EXCHANGE_FIELD];

/** Settings of the removed DCR mode. */
const REMOVED_ARGS = ['dcr-mode', 'dcr-store-uri', 'dcr-verify-url'];
const REMOVED_ENV = ['DCR_MODE', 'DCR_STORE_URI', 'DCR_VERIFY_URL'];

const PREFIXES_ARG = ['--authorization-server-', '--token-exchange-'];
/** Only the environment variables we define are ours; any other name is another program's and is not looked at. */
const ENV_NAMES = [...SETTINGS.map((s) => s.env), SECRET_ENV];

const argName = (arg: string): string | undefined => (arg.startsWith('--') ? arg.slice(2).split('=')[0] : undefined);

/**
 * Reads the authorization server settings from the arguments and the environment.
 * @returns the config when `--auth=authorization-server` (or `AUTH_MODE`) is set, `undefined` for any other mode.
 * @throws an Error that names the setting and says what to do: a required setting is missing; a setting is given in another mode; the transport is not HTTP;
 *         `--auth=dcr` or a removed setting is used; a setting is empty or unknown; the secret is given as an argument; or an address is not allowed.
 */
export function parseAuthorizationServerConfig(args: string[], env: Record<string, string | undefined>, transport: { type: 'stdio' | 'http'; port?: number | undefined }): AuthorizationServerConfig | undefined {
  const { values } = parseArgs({
    args,
    options: { auth: { type: 'string' }, 'base-url': { type: 'string' }, ...Object.fromEntries([...SETTINGS.map((s) => s.arg), SECRET_ARG].map((name) => [name, { type: 'string' as const }])) },
    strict: false,
    allowPositionals: true,
  });
  const names = new Set(args.map(argName).filter((n): n is string => n !== undefined));
  // A setting given without a value is refused, never treated as not set: as the last argument, or followed by another option (which parseArgs would take as its value), or empty.
  const checked = new Set(['auth', 'base-url', ...SETTINGS.map((s) => s.arg)]);
  const noValue = (name: string): never => {
    throw new Error(`--${name} is empty or has no value: give it a value (--${name}=<value>) or remove it`);
  };
  args.forEach((arg, i) => {
    const name = argName(arg);
    if (name === undefined || !checked.has(name)) return;
    if (arg.includes('=')) {
      if (arg.slice(arg.indexOf('=') + 1).trim() === '') noValue(name);
    } else if (args[i + 1] === undefined || args[i + 1]?.startsWith('--')) noValue(name);
  });
  const mode = typeof values.auth === 'string' ? values.auth : env.AUTH_MODE;
  const usePhrase = `use --auth=${MODE}`;

  const removed = [...REMOVED_ARGS.filter((n) => names.has(n)).map((n) => `--${n}`), ...REMOVED_ENV.filter((k) => env[k] !== undefined)];
  if (mode === 'dcr' || removed.length > 0) {
    throw new Error(
      `${mode === 'dcr' ? '--auth=dcr' : removed.join(', ')} ${mode === 'dcr' && removed.length > 0 ? `and ${removed.join(', ')} are` : 'is'} no longer supported: ${usePhrase} to let an authorization server sign people in (see the README), and remove ${removed.length > 0 ? removed.join(', ') : 'the DCR settings'}`
    );
  }

  const given = [...[...names].filter((n) => PREFIXES_ARG.some((p) => `--${n}`.startsWith(p))).map((n) => `--${n}`), ...ENV_NAMES.filter((k) => env[k] !== undefined)];
  if (mode !== MODE) {
    if (given.length > 0) throw new Error(`${given.join(', ')} ${given.length > 1 ? 'are' : 'is'} only used with --auth=${MODE}${mode ? `, and --auth is "${mode}"` : ', and --auth is not set'}: ${usePhrase} or remove ${given.length > 1 ? 'them' : 'it'}`);
    return undefined;
  }

  if (transport.type !== 'http' || !transport.port) throw new Error(`--auth=${MODE} needs the HTTP transport: add --port=<port> (or PORT), or choose another --auth value`);
  if (names.has(SECRET_ARG)) throw new Error(`--${SECRET_ARG} is not accepted, as arguments show up in process lists: set ${SECRET_ENV} in the environment`);
  const known = new Set([...SETTINGS.map((s) => s.arg), SECRET_ARG]);
  for (const name of names) if (PREFIXES_ARG.some((p) => `--${name}`.startsWith(p)) && !known.has(name)) throw new Error(`Unknown setting --${name}: see the help for the --authorization-server-* and --token-exchange-* settings`);

  /** The value of a setting: the argument wins over the environment. A setting that is given but empty is refused, not treated as missing. */
  const read = (setting: Setting): string | undefined => {
    const fromArg = typeof values[setting.arg] === 'string' ? (values[setting.arg] as string) : undefined;
    const value = fromArg ?? env[setting.env];
    if (value !== undefined && value.trim() === '') throw new Error(`--${setting.arg} (${setting.env}) is empty: set a value or remove it`);
    return value;
  };
  const required = (setting: Setting, what: string): string => {
    const value = read(setting);
    if (value === undefined) throw new Error(`--${setting.arg} (or ${setting.env}) is required with --auth=${MODE}: ${what}`);
    return value;
  };
  const issuer = required(URL_SETTING, "the authorization server's issuer, for example https://auth.example.com");
  const clientId = required(CLIENT_ID, "this server's client id at the authorization server");
  const secret = env[SECRET_ENV];
  if (secret === undefined || secret.trim() === '') throw new Error(`${SECRET_ENV} is required with --auth=${MODE}: set it in the environment (it is not accepted as an argument)`);
  const audience = read(AUDIENCE);
  const exchangeUrl = read(EXCHANGE_URL);
  const params = read(EXCHANGE_PARAMS);
  const tokenField = read(EXCHANGE_FIELD);

  const baseUrl = (typeof values['base-url'] === 'string' ? values['base-url'] : env.BASE_URL)?.trim();
  const origin = baseUrl ? baseUrl.replace(/\/+$/, '') : `http://localhost:${transport.port}`;

  let tokenExchange: NonNullable<AuthorizationServerConfig['tokenExchange']> = {};
  if (params !== undefined) {
    try {
      tokenExchange = { ...parseTokenExchangeParams(params) };
    } catch (error) {
      throw new Error(`--${EXCHANGE_PARAMS.arg} (${EXCHANGE_PARAMS.env}): ${error instanceof Error ? error.message : String(error)}`);
    }
  }
  if (exchangeUrl !== undefined) tokenExchange.endpoint = exchangeUrl;
  if (tokenField !== undefined) tokenExchange.subjectTokenField = tokenField;

  const config: AuthorizationServerConfig = {
    issuer,
    resource: `${origin}/mcp`,
    clientId,
    clientSecret: secret,
    ...(audience !== undefined && { audience }),
    ...(Object.keys(tokenExchange).length > 0 && { tokenExchange }),
  };
  // The same checks the server makes at start-up (addresses, reserved fields), so a wrong setting stops it here and says which.
  try {
    new AuthorizationServer(config);
  } catch (error) {
    throw new Error(`${error instanceof Error ? error.message : String(error)} (from the --authorization-server-* and --token-exchange-* settings)`);
  }
  return config;
}
