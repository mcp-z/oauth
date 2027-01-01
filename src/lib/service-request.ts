/**
 * Requests to the authorization server (RFC 8414 metadata, RFC 7662 introspection, RFC 8693 token exchange).
 *
 * The service is not trusted to be well-behaved: redirects are refused, the answer is cut off at a size limit,
 * and one time limit covers the whole exchange including reading the body.
 */

/** Largest answer accepted from the service, in bytes. */
export const MAX_RESPONSE_BYTES = 1024 * 1024;
/** Longest a request to the service may take, in milliseconds. */
export const REQUEST_TIMEOUT_MS = 30000;

const LOOPBACK_HOSTS = new Set(['localhost', '127.0.0.1', '[::1]']);

/** Throws unless `raw` is an absolute `https:` URL, or `http:` on a loopback host. Returns the parsed URL. */
export function assertServiceUrl(raw: string, name: string): URL {
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw new Error(`${name} is not a valid URL`);
  }
  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && LOOPBACK_HOSTS.has(url.hostname))) throw new Error(`${name} must use https (http is allowed only for localhost, 127.0.0.1 and [::1])`);
  if (url.username || url.password) throw new Error(`${name} must not contain credentials`);
  if (url.hash) throw new Error(`${name} must not contain a fragment`);
  return url;
}

/** Thrown for a non-2xx answer. Carries the status and the RFC 6749 `error` code only, never the body, which may echo a token. */
export class ServiceError extends Error {
  readonly status: number;
  readonly code: string | undefined;
  constructor(what: string, status: number, code?: string) {
    super(`${what} failed with status ${status}${code ? ` (${code})` : ''}`);
    this.name = 'ServiceError';
    this.status = status;
    this.code = code;
  }
}

async function readLimited(response: Response, maxBytes: number): Promise<string> {
  const reader = response.body?.getReader();
  if (!reader) return '';
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maxBytes) {
      await reader.cancel();
      throw new Error(`Answer from the authorization server is larger than ${maxBytes} bytes`);
    }
    chunks.push(value);
  }
  return new TextDecoder().decode(Buffer.concat(chunks));
}

/** One request, JSON answer. `what` names the step in errors. */
export async function requestJson(what: string, url: string, init: RequestInit, options: { timeoutMs?: number; maxBytes?: number } = {}): Promise<unknown> {
  const controller = new AbortController();
  const timeoutMs = options.timeoutMs ?? REQUEST_TIMEOUT_MS;
  let timer: ReturnType<typeof setTimeout> | undefined;
  const expired = new Promise<never>((_, reject) => {
    timer = setTimeout(() => {
      controller.abort();
      reject(new Error(`${what} timed out after ${timeoutMs}ms`));
    }, timeoutMs);
  });
  const exchange = async (): Promise<unknown> => {
    const response = await fetch(url, { ...init, redirect: 'error', signal: controller.signal }).catch((error: Error & { cause?: { code?: unknown } }) => {
      // Name the address and the system's code only: fetch's own text can quote a header.
      const code = error.cause?.code;
      throw new Error(`${what} failed: the request to ${new URL(url).origin} did not get through${typeof code === 'string' ? ` (${code})` : ''}`);
    });
    // `redirect: 'error'` refuses a redirect; this also refuses one that was answered rather than followed.
    if (response.redirected || (response.status >= 300 && response.status < 400)) throw new Error(`${what} was redirected, which is not allowed`);
    const text = await readLimited(response, options.maxBytes ?? MAX_RESPONSE_BYTES);
    let body: unknown;
    try {
      body = text === '' ? undefined : JSON.parse(text);
    } catch {
      body = undefined;
    }
    if (!response.ok) {
      const raw = (body as { error?: unknown } | undefined)?.error;
      const code = typeof raw === 'string' && /^[A-Za-z0-9_.-]{1,64}$/.test(raw) ? raw : undefined;
      throw new ServiceError(what, response.status, code);
    }
    if (body === null || typeof body !== 'object' || Array.isArray(body)) throw new Error(`${what} did not answer with a JSON object`);
    return body;
  };
  const work = exchange();
  work.catch(() => {});
  try {
    return await Promise.race([work, expired]);
  } finally {
    clearTimeout(timer);
  }
}
