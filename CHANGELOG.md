# Changelog

## [3.0.2] - 2026-12-31

### Changed

- `parseAuthorizationServerConfig` takes an empty environment variable as not set. Before, an empty `AUTHORIZATION_SERVER_*`, `TOKEN_EXCHANGE_*` or `DCR_*` variable stopped the server. An argument without a value is still refused.

## [3.0.1] - 2026-12-31

### Fixed

- `require('@mcp-z/oauth')` works again on Node 20.0 to 20.18 and 22.0 to 22.11. 3.0.0 failed there with `ERR_REQUIRE_ESM`: `jose` 6 is ESM only, so 5.10 is used.
- When the authorization server cannot be reached, the error names its address and the reason (`ECONNREFUSED`, a certificate code) instead of `fetch failed`.
- A signed access token without a scope, `client_id` or `at+jwt` type is accepted again when `audience` is a web address, as Auth0 issues for an API without scopes. ID tokens are still refused, and any other kind of `audience` still needs one of those signs.

## [3.0.0] - 2026-12-31

MCP servers are now OAuth 2.1 Resource Servers only: sign-in is done by an authorization server, and this package checks its tokens.

### Added

- `AuthorizationServer`, with `AuthorizationServerConfig`, `AuthorizationServerBearerAuth`, `VerifiedToken`, `ProviderAccess`, `ClientAuthMethod`, `TokenExchangeSettings` and `parseAuthorizationServerConfig` (the `--auth=authorization-server` settings, read once for the packages that offer it): for an MCP HTTP server whose sign-in is done by an authorization server, any service that publishes RFC 8414 metadata. `bearerAuth()` checks each bearer token the way that metadata allows: RFC 7662 introspection when there is an `introspection_endpoint`, otherwise a signed JWT (RFC 9068) against the `jwks_uri` (asymmetric algorithms only, issuer, required expiry, not-before, ID tokens refused; uses `jose` for the signature; the key set is kept for 10 minutes, a key the service publishes later is looked for at once but not more than every 30 seconds, and if renewing fails the old keys are used for 5 more minutes). Either way it must be issued for exactly this server's `resource` (RFC 8707; a path below it is another server), or the configured `audience`. `providerAccess()` gets the person's access at the provider with one form request whose address, grant type, token field, token types, extra fields are settings (RFC 8693 by default; the client authenticates as the service's metadata lists, post before basic; the README has settings for Better Auth, Auth0 Token Vault, Keycloak and Microsoft Entra on-behalf-of), or from the optional `getProviderAccess` function, and keeps it in memory for one sign-in until a minute before it expires. `protectedResourceMetadata()` gives the RFC 9728 document. Addresses must be `https` (or loopback `http`), redirects are refused, answers are limited to 1 MiB and 30 seconds, and tokens and the secret are never logged or put in errors.

### Removed

- `createCimdResolver`, `CimdClientMetadataDocument`, `CimdResolver`, `CimdResolverError`, `CimdResolverOptions`: Client ID Metadata Documents are read by the authorization server, not by the MCP server.
- `dcrUtils` and the embedded Authorization Server types `RegisteredClient`, `AuthorizationCode`, `AccessToken`, `DcrClientMetadata`, `DcrClientInformation`, `DcrErrorResponse`, `DcrConfig`: dynamic client registration is done by the authorization server. `ProviderTokens` remains exported.
- The `cimd` and `client-id-metadata` package keywords.
- Dead code and internal detail, used by no package: `JWTUserAuth` and `SessionUserAuth` (with `JWTUserAuthConfig`, `SessionUserAuthConfig` and `UserAuthProvider`), the `AuthEmailProvider` alias (use `AccountAuthProvider`), the error classes `AccountManagerError`, `AccountNotFoundError`, `ConfigurationError` and `RequiresAuthenticationError` (nothing created them; `AuthRequiredError` remains), the `AuthMiddlewareWrapper` type, and the `RFC8414Metadata` and `RFC9728Metadata` types.

## [2.4.0] - 2026-12-28

### Added

- `AccountAuthProvider.login()`: signs the user in and resolves to the email that signed in. Providers passed to `createLoopback` must implement it; a headless provider throws an `AuthRequiredError` whose `auth_url` descriptor carries the sign-in URL.

### Fixed

- `account-switch` can add a second account with a loopback provider. It now calls `auth.login()` instead of forcing a sign-in through `getAccessToken` with a made-up account ID, which was rejected before sign-in started. When sign-in needs a URL (headless), the error includes it.

## [2.3.1] - 2026-11-20

### Security

- `openUrl` no longer passes the URL through `cmd` on Windows or a PowerShell string in WSL. A URL containing `|`, `%NAME%`, `^` or `$(...)` could run another command or be changed before it reached the browser; it now reaches the browser unchanged.

### Fixed

- `openUrl` rejection messages no longer include the URL, and a failure to start the browser no longer carries it in the error's properties. Messages are prefixed `openUrl:`; a URL that does not parse is now `openUrl: not a valid URL`.
- `openUrl` opens the normalized form of the URL, so stray whitespace around it no longer reaches the browser.
- On macOS, Windows and WSL, `openUrl` resolves once the launcher has exited and rejects if it exits non-zero, instead of resolving as soon as the launcher started. On Linux it still resolves when `xdg-open` starts.
- On Windows, `openUrl` rejects with a plain error when PowerShell is not at its standard path, and no longer starts `cmd`.

## [2.3.0] - 2026-11-19

### Added

- `dcrUtils.redirectUriMatches(registered, requested)`: an `http` redirect URI on `localhost`, `127.0.0.1` or `[::1]` matches the registered one on any port, including when the registered URI names a different port; scheme, host, path, query and fragment must still be equal. Any other URI must match exactly.

### Fixed

- `dcrUtils.validateRedirectUri()` accepts a loopback redirect on any port, so a client registered with `http://127.0.0.1/callback` is no longer refused when it calls back on an OS-assigned port.

## [2.2.0]

### Added

- DCR storage helpers moved here from `@mcp-z/oauth-google` and `@mcp-z/oauth-microsoft`, exported as `dcrUtils` (`registerClient`, `getClient`, `validateClient`, `validateRedirectUri`, `listClients`, `deleteClient`, token and auth-code get/set/delete, `persistProviderTokenRefresh`, ...). The `AccessToken`, `AuthorizationCode` and `RegisteredClient` types are exported too.

### Changed

- The `keyv` dependency range is `^5.5.5 || ^6.1.0`: the package works with Keyv instances from either major, and uses the copy your project installs. Keys are not migrated between the two majors; a store written by keyv 5 is not read by keyv 6 under the same keys.
- `keyv-file` moved from `dependencies` to `devDependencies`. The package never imported it; install it yourself if you build a file store.

### Fixed

- `dcrUtils.listClients()` returns only `dcr:client:` entries under every keyv version; keyv 6 ignores the prefix passed to `iterator()`, so tokens would otherwise have been returned as clients.

## [2.1.4] - 2026-11-16

### Fixed

- `listAccountIds()` and the `account-me` token read no longer hide token-store errors. A store failure while listing accounts used to return a partial or empty list, and an unreadable token was reported as a working session that "never" expires; both now reject with the store's error. With default Keyv stores a corrupt stored entry is reported this way; errors raised inside a store adapter reach the caller only when the Keyv instance has `throwOnErrors: true`.

## [2.1.0] - 2026-09-07

### Added

- `createCimdResolver()` resolves Client ID Metadata Documents for authorization servers with bounded caching and SSRF protections. `RFC8414Metadata` now types the `client_id_metadata_document_supported` capability flag.

## [2.0.0] - 2026-09-06

### Changed

- Migrated from the v1 MCP SDK (`@modelcontextprotocol/sdk`) to the v2 SDK (`@modelcontextprotocol/server`). The wire protocol served is unchanged. Errors thrown by this package's tools are now the v2 SDK's `ProtocolError` / `ProtocolErrorCode` instead of the v1 `McpError` / `ErrorCode`, with identical wire codes — a consumer that catches tool errors by `instanceof` must import the v2 classes.
- `ToolConfig.inputSchema` / `.outputSchema` narrow from a union to `StandardSchemaWithJSON`, and `McpTool.config.inputSchema` / `.outputSchema` from `Record<string, unknown>` to the same. The `account-me`, `account-switch`, `account-remove`, and `account-list` tools returned by `createLoopback` and `createStateless` now carry `z.object(...)` schemas in those fields where they previously carried plain objects.
- The `TExtra` default of `ToolHandler` and `AuthMiddlewareWrapper` is now the SDK's `ServerContext` (was `RequestHandlerExtra`).
- The `zod` dependency floor is raised to `^4.2.0`, the v2 SDK's own requirement; below it npm nests a second zod copy and schema identity checks fail.

### Added

- A `support/1.x` maintenance line, published under the `support-1` dist-tag, with a publish guard that refuses a bare `npm publish` from that branch. 1.x fixes land on that branch, not in this line; its releases from 1.1.2 are recorded in that branch's `CHANGELOG.md`.

## [1.1.1] - 2026-08-31

Documentation only; the code is identical to 1.1.0.

## [1.1.0] - 2026-08-29

Test and tooling only; the public API is unchanged. The suite now verifies the package loads through the CommonJS, ESM, and `.ts` entry points.

## [1.0.5] - 2026-08-28

### Changed

- `engines.node` changed from `>=24` to `>=18`.

## [1.0.4] - 2026-08-28

### Added

- `openUrl(url)`, which launches the system browser for an OAuth flow (macOS, Windows, Linux, and WSL; `http:`/`https:` URLs only).

## [1.0.3] - 2026-08-28

### Changed

- `JWTUserAuth` verification is reimplemented on `node:crypto`; the `jose` dependency is removed. Supported algorithms expand from HS256/RS256/ES256 to HS256/384/512, RS256/384/512, PS256/384/512, and ES256/384/512, and a statically configured public key may now be RSA or EC (it was imported as RS256 before).
- A token without an `exp` claim is now rejected.

## [1.0.2] - 2026-08-23

No public API changes. The `keyv` and `keyv-file` ranges are relaxed to `^5.0.0`, and the `log` callback of `sanitizeForLoggingFormatter` gets an explicit parameter type.

## [1.0.1] - 2026-01-02

### Changed

- `AuthEmailProvider` is renamed `AccountAuthProvider` (the old name remains as an alias type), and `AccountAuthProvider` is added to the public type exports. The interface now requires `getAccessToken` and no longer has the optional `authenticateNewAccount`; the `account-switch` tool triggers a fresh OAuth flow through `getAccessToken` rather than calling `authenticateNewAccount`.

## [1.0.0] - 2025-12-28

Initial release.
