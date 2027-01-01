/**
 * Provider tokens for stateless OAuth resource servers.
 *
 * Carries provider credentials resolved for an authenticated request
 * rather than managing token storage.
 */
export interface ProviderTokens {
  /** OAuth 2.0 access token for provider API calls */
  accessToken: string;

  /** Optional refresh token for token renewal */
  refreshToken?: string;

  /** Token expiration timestamp (seconds since Unix epoch) */
  expiresAt?: number;

  /** Space-separated list of granted scopes */
  scope?: string;
}
