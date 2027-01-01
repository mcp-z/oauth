/**
 * Type definitions for multi-account management and OAuth integration
 */

import type { CallToolResult, GetPromptResult, ServerContext, StandardSchemaWithJSON, ToolAnnotations } from '@modelcontextprotocol/server';

export type Logger = Pick<Console, 'info' | 'error' | 'warn' | 'debug'>;

export interface AccountInfo {
  email: string;
  alias?: string;
  addedAt: string;
  lastUsed?: string;
  metadata?: {
    name?: string;
    picture?: string;
    [key: string]: unknown;
  };
}

/**
 * MCP tool module definition with configuration and handler function.
 *
 * Represents a registered tool in the Model Context Protocol server that can be
 * invoked by MCP clients. Tools are the primary mechanism for executing operations
 * in response to client requests.
 *
 * @property name - Unique tool identifier (e.g., "gmail-message-send", "sheets-values-get")
 * @property config - Tool configuration including description and schemas
 * @property config.description - Human-readable description shown to MCP clients
 * @property config.inputSchema - Zod schema defining tool arguments (JSON-serializable)
 * @property config.outputSchema - Zod schema defining tool response structure
 * @property handler - Async function that executes the tool operation
 *
 * @remarks
 * This is the runtime representation of an MCP tool after registration. The handler
 * receives JSON-serializable arguments validated against inputSchema and returns
 * a CallToolResult validated against outputSchema.
 *
 * Tools are typically created using tool factory functions and registered with the
 * MCP server during initialization.
 *
 * @example
 * ```typescript
 * const tool: McpTool = {
 *   name: "gmail-message-send",
 *   config: {
 *     description: "Send an email message",
 *     inputSchema: z.object({ to: z.string(), subject: z.string() }),
 *     outputSchema: z.object({ result: z.object({}) })
 *   },
 *   handler: async (args, context) => {
 *     // Implementation
 *     return { content: [{ type: "text", text: "Message sent" }] };
 *   }
 * };
 * ```
 *
 * @see {@link McpPrompt} for prompt module definition
 */
export interface McpTool {
  name: string;
  config: {
    description: string;
    inputSchema: StandardSchemaWithJSON;
    outputSchema: StandardSchemaWithJSON;
  };
  handler: (args: unknown, context?: unknown) => Promise<CallToolResult>;
}

/**
 * MCP prompt module definition with configuration and handler function.
 *
 * Represents a registered prompt template in the Model Context Protocol server that
 * can be retrieved and rendered by MCP clients. Prompts provide reusable templates
 * for common interaction patterns.
 *
 * @property name - Unique prompt identifier (e.g., "draft-email", "summarize-thread")
 * @property config - Prompt configuration (schema and metadata are prompt-specific)
 * @property handler - Async function that generates the prompt content
 *
 * @remarks
 * This is the runtime representation of an MCP prompt after registration. Unlike
 * {@link McpTool} which executes operations, prompts generate templated content
 * that clients can use to structure interactions.
 *
 * The handler receives optional arguments and returns a GetPromptResult containing
 * the rendered prompt messages.
 *
 * @example
 * ```typescript
 * const prompt: McpPrompt = {
 *   name: "draft-email",
 *   config: {
 *     description: "Generate email draft from key points",
 *     arguments: [{ name: "points", description: "Key points to include" }]
 *   },
 *   handler: async (args) => {
 *     const points = args?.points || [];
 *     return {
 *       messages: [{
 *         role: "user",
 *         content: { type: "text", text: `Draft email covering: ${points.join(", ")}` }
 *       }]
 *     };
 *   }
 * };
 * ```
 *
 * @see {@link McpTool} for tool module definition
 */
export interface McpPrompt {
  name: string;
  config: unknown;
  handler: (args: unknown) => Promise<GetPromptResult>;
}

export interface AccountAuthProvider {
  /** Sign in and resolve to the email that signed in; headless providers throw `AuthRequiredError` with an `auth_url`. */
  login(): Promise<string>;
  getAccessToken(accountId?: string): Promise<string>;
  getUserEmail(accountId?: string): Promise<string>;
}

export interface Credentials {
  accessToken: string;
  expiresAt?: number;
  refreshToken?: string;
  scope?: string;
  tokenType?: string;
  idToken?: string;
}

export type AuthFlowDescriptor =
  | { kind: 'credentials'; connection?: string; provider?: string; credentials: Credentials }
  | { kind: 'auth_url'; connection?: string; provider?: string; url: string; txn?: string; state?: string; codeVerifier?: string; poll?: { statusUrl: string; interval?: number }; hint?: string }
  | { kind: 'device_code'; connection?: string; provider?: string; txn?: string; device: { userCode: string; verificationUri: string; verificationUriComplete?: string; expiresIn: number; interval: number }; poll?: { statusUrl: string; interval?: number }; hint?: string }
  | { kind: 'error'; error: string; code?: number };

export class AuthRequiredError extends Error {
  public descriptor: AuthFlowDescriptor;

  constructor(descriptor: AuthFlowDescriptor, message?: string) {
    super(message || `Authentication required: ${descriptor.kind}`);
    this.name = 'AuthRequiredError';
    this.descriptor = descriptor;
  }
}

export interface CachedToken {
  accessToken: string;
  refreshToken?: string;
  expiresAt?: number;
  scope?: string;
}

/**
 * Tool config signature - explicit structural type mirroring SDK registerTool config
 *
 * Uses explicit structure instead of Parameters<> extraction to avoid TypeScript inference
 * collapse to 'never' when using ToolModule[] arrays. The deep conditional types from
 * Parameters<> cannot be unified across array elements.
 *
 * Not compiler-enforced - the mirror is maintained by hand against the SDK's registerTool config.
 *
 * NOTE: This type is duplicated in @mcp-z/server for architectural independence.
 * Keep these definitions synchronized manually when updating.
 */
export type ToolConfig = {
  title?: string;
  description?: string;
  inputSchema?: StandardSchemaWithJSON;
  outputSchema?: StandardSchemaWithJSON;
  annotations?: ToolAnnotations;
  _meta?: Record<string, unknown>;
};

/**
 * Tool handler signature with generic support for middleware.
 *
 * @template TArgs - Tool arguments type (default: unknown for SDK compatibility)
 * @template TExtra - Request handler context type (default: ServerContext from the SDK)
 *
 * Defaults provide SDK-extracted types for compatibility with MCP SDK.
 * Generic parameters enable type-safe middleware transformation.
 *
 * NOTE: This interface is duplicated in @mcp-z/server for architectural independence.
 * Keep these definitions synchronized manually when updating.
 */
export type ToolHandler<TArgs = unknown, TExtra = ServerContext> = (args: TArgs, extra: TExtra) => Promise<CallToolResult>;

/**
 * Tool module interface with bounded generics.
 *
 * @template TConfig - Tool config type (default: SDK ToolConfig)
 * @template THandler - Handler function type (default: SDK ToolHandler)
 *
 * Use without generics for SDK-typed tools:
 * - Business tool factories: `ToolModule`
 * - Tool registration: `ToolModule[]`
 *
 * Use with generics for middleware transformation:
 * - Auth middleware: `ToolModule<ToolConfig, ToolHandler<TArgs, EnrichedExtra>>`
 *
 * The bounds ensure compatibility with SDK registration.
 *
 * NOTE: This interface is duplicated in @mcp-z/server for architectural independence.
 * Keep these definitions synchronized manually when updating.
 *
 * @see {@link ToolHandler} for handler function signature
 */
export interface ToolModule<TConfig = ToolConfig, THandler = unknown> {
  name: string;
  config: TConfig;
  handler: THandler;
}

/**
 * Base interface for stateful OAuth adapters (LoopbackOAuthProvider pattern)
 *
 * Stateful adapters manage token storage, refresh, and multi-account state.
 * Used for local development, test setup, and CI/CD workflows.
 *
 * Key characteristics:
 * - Token storage and retrieval via tokenStore
 * - Automatic token refresh with provider
 * - Interactive OAuth flows (browser, ephemeral server)
 * - Multi-account management
 *
 * Parameter usage:
 * - accountId: Account identifier (email address for token storage)
 */
export interface OAuth2TokenStorageProvider {
  /**
   * Get access token for the specified account.
   * If token is expired, automatically refreshes it.
   * If token is missing, triggers OAuth flow (interactive) or throws AuthRequired (headless).
   *
   * @param accountId - Account identifier for multi-account support
   * @returns Access token string
   */
  getAccessToken(accountId?: string): Promise<string>;

  /**
   * Get email address for the specified account.
   * Used during account registration to verify identity with provider.
   *
   * @param accountId - Account identifier
   * @returns Email address from provider verification
   */
  getUserEmail(accountId?: string): Promise<string>;
}
