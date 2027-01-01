/**
 * @mcp-z/oauth - Multi-account OAuth orchestration and secure token storage for MCP servers
 *
 * Provides account management functions, account tools generation, and secure logging utilities.
 * Designed to work with any storage backend (file, Redis, DuckDB) via Keyv interface.
 */

// Core account management - Public API
// Internal functions - For provider implementations and testing
export { addAccount, getActiveAccount, getToken, removeAccount, setAccountInfo, setActiveAccount, setToken } from './account-utils.ts';
// Sign-in by an authorization server: token check (RFC 7662) and provider access (RFC 8693)
export { AuthorizationServer, type AuthorizationServerBearerAuth, type AuthorizationServerConfig, type ClientAuthMethod, type ProviderAccess, type TokenExchangeSettings, type VerifiedToken } from './authorization-server.ts';
export { type AccountKeyParams, type AccountKeyType, createAccountKey, createServiceKey, listAccountIds, type ServiceKeyParams, type ServiceKeyType } from './key-utils.ts';
// Account server and factory functions - Public API
export { type AccountLoopbackConfig, AccountServer, type AccountStatelessConfig, createLoopback, createStateless } from './lib/account-server/index.ts';
// Provider tokens type - Public API
export type { ProviderTokens } from './lib/dcr-types.ts';
// Browser launch
export { default as openUrl } from './lib/open-url.ts';
export { parseAuthorizationServerConfig } from './parse-authorization-server-config.ts';
export { generatePKCE, type PKCEPair } from './pkce.ts';
// Logging utilities - Public API
export { sanitizeForLogging, sanitizeForLoggingFormatter } from './sanitizer.ts';
// Schemas
export * as schemas from './schemas/index.ts';
export { getErrorTemplate, getSuccessTemplate } from './templates.ts';
// Public types - core interfaces that consumers use
export type {
  // Provider interfaces
  AccountAuthProvider,
  // Account management types
  AccountInfo,
  AuthFlowDescriptor,
  CachedToken,
  Credentials,
  // Utility types
  Logger,
  McpPrompt,
  McpTool,
  OAuth2TokenStorageProvider,
  ToolConfig,
  ToolHandler,
  ToolModule,
} from './types.ts';
// Public error classes
export { AuthRequiredError } from './types.ts';
