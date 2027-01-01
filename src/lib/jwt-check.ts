/**
 * Checking an access token that is a signed JWT (RFC 9068) against the service's published keys (`jwks_uri`, RFC 8414).
 * The signature and the time claims are checked by jose; what is ours is which tokens count and where the keys come from.
 */

import { OAuthError, OAuthErrorCode } from '@modelcontextprotocol/server';
import { createLocalJWKSet, errors, type JSONWebKeySet, type JWTHeaderParameters, type JWTPayload, jwtVerify } from 'jose5';
import { requestJson } from './service-request.ts';

/** Asymmetric algorithms only. Never `none`, never HS*: a public key must not be usable as a shared secret. */
const ALGORITHMS = ['RS256', 'RS384', 'RS512', 'PS256', 'PS384', 'PS512', 'ES256', 'ES384', 'ES512', 'EdDSA'];
/**
 * How long a downloaded key set is trusted: 10 minutes, the default `cacheMaxAge` of jose's own `createRemoteJWKSet`, so that a key the service withdraws
 * (it does that when a key leaks) stops being accepted soon after.
 */
const MAX_AGE_MS = 10 * 60 * 1000;
/** No more than one download in this time, whether the last one worked or failed: the default `cooldownDuration` of jose's `createRemoteJWKSet`. */
const COOLDOWN_MS = 30 * 1000;
/** When renewing fails (the service is down), the old keys are still used for this much longer and no more: 5 minutes. After that, tokens cannot be checked. */
const GRACE_MS = 5 * 60 * 1000;

export interface KeySetOptions {
  maxAgeMs?: number;
  cooldownMs?: number;
  graceMs?: number;
  /** How long a key download may take, body included. Settable for tests; the default is the limit of every request to the service. */
  downloadTimeoutMs?: number;
}

export class KeySet {
  private readonly jwksUri: string;
  private readonly maxAgeMs: number;
  private readonly cooldownMs: number;
  private readonly graceMs: number;
  private readonly downloadTimeoutMs: number | undefined;
  /** The checker built for the downloaded key set, built once per download and not for every token. */
  private built: { keys: JSONWebKeySet; resolver: ReturnType<typeof createLocalJWKSet> } | undefined;
  private keys: JSONWebKeySet | undefined;
  private fetchedAt = 0;
  /** When the last download was tried (monotonic clock), and what it said if it failed. */
  private triedAt: number | undefined;
  private lastFailure: unknown;
  private inflight: Promise<JSONWebKeySet> | undefined;

  constructor(jwksUri: string, options: KeySetOptions = {}) {
    this.jwksUri = jwksUri;
    this.maxAgeMs = options.maxAgeMs ?? MAX_AGE_MS;
    this.cooldownMs = options.cooldownMs ?? COOLDOWN_MS;
    this.graceMs = options.graceMs ?? GRACE_MS;
    this.downloadTimeoutMs = options.downloadTimeoutMs;
  }

  private async download(): Promise<JSONWebKeySet> {
    const answer = (await requestJson('Key download', this.jwksUri, { headers: { Accept: 'application/json' } }, this.downloadTimeoutMs === undefined ? {} : { timeoutMs: this.downloadTimeoutMs })) as { keys?: unknown };
    if (!Array.isArray(answer.keys)) throw new Error('Key download did not answer with a key set');
    return answer as unknown as JSONWebKeySet;
  }

  /** One download at a time: requests that arrive meanwhile wait for it. */
  private renew(): Promise<JSONWebKeySet> {
    this.inflight ??= (async () => {
      this.triedAt = performance.now();
      try {
        this.keys = await this.download();
        this.fetchedAt = performance.now();
        this.lastFailure = undefined;
        return this.keys;
      } catch (error) {
        this.lastFailure = error;
        throw error;
      } finally {
        this.inflight = undefined;
      }
    })();
    return this.inflight;
  }

  /**
   * The keys to check a token with. `unknownKey`: the token names a key this set does not have, so look again, but not more than once per cooldown.
   * Keys older than the maximum age are renewed; if that fails they are used for the grace period and no longer.
   */
  private async current(unknownKey: boolean): Promise<JSONWebKeySet> {
    const now = performance.now();
    const age = this.keys ? now - this.fetchedAt : Number.POSITIVE_INFINITY;
    const expired = age >= this.maxAgeMs;
    if (this.keys && !expired && !unknownKey) return this.keys;
    const usable = this.keys !== undefined && age < this.maxAgeMs + this.graceMs;
    if (this.triedAt !== undefined && now - this.triedAt < this.cooldownMs && !this.inflight) {
      // Too soon to ask again. What we have is used when it may still be; a failed last try is not hidden.
      if (this.keys && (usable || !expired)) return this.keys;
      throw this.lastFailure ?? new Error('Key download is paused');
    }
    try {
      return await this.renew();
    } catch (error) {
      if (this.keys && usable) return this.keys;
      throw error;
    }
  }

  /** Verifies signature, issuer, expiry (required) and not-before. Anything wrong with the token is an OAuthError; not getting the keys is a plain Error. */
  async verify(token: string, issuer: string): Promise<{ payload: JWTPayload; protectedHeader: JWTHeaderParameters }> {
    if (token.split('.').length !== 3) throw new OAuthError(OAuthErrorCode.InvalidToken, 'Token is not a signed JWT');
    const attempt = async (keys: JSONWebKeySet) => {
      if (this.built?.keys !== keys) this.built = { keys, resolver: createLocalJWKSet(keys) };
      const { payload, protectedHeader } = await jwtVerify(token, this.built.resolver, { issuer, algorithms: ALGORITHMS, requiredClaims: ['exp'] });
      return { payload, protectedHeader };
    };
    try {
      try {
        return await attempt(await this.current(false));
      } catch (error) {
        // A token signed with a key the service has published since: look again, but not on every bad token.
        if (!(error instanceof errors.JWKSNoMatchingKey)) throw error;
        return await attempt(await this.current(true));
      }
    } catch (error) {
      if (error instanceof errors.JOSEError) throw new OAuthError(OAuthErrorCode.InvalidToken, 'Token is not valid');
      throw error;
    }
  }
}
