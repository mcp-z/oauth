export type BrowserInit = Omit<RequestInit, 'headers'> & { headers?: Record<string, string> };

/** A person's browser for the tests: keeps cookies per host and follows redirects by hand, so each test can stop at a chosen address. */
export class Browser {
  private cookies = new Map<string, Map<string, string>>();

  cookieHeader(url: URL): string {
    return [...(this.cookies.get(url.host) ?? new Map())].map(([name, value]) => `${name}=${value}`).join('; ');
  }

  private store(url: URL, res: Response): void {
    for (const line of res.headers.getSetCookie()) {
      const [pair] = line.split(';');
      const eq = (pair as string).indexOf('=');
      const jar = this.cookies.get(url.host) ?? new Map<string, string>();
      const name = (pair as string).slice(0, eq).trim();
      const value = (pair as string).slice(eq + 1).trim();
      if (/max-age=0|expires=thu, 01 jan 1970/i.test(line) || value === '') jar.delete(name);
      else jar.set(name, value);
      this.cookies.set(url.host, jar);
    }
  }

  /** One request, no redirect followed. */
  async send(input: string | URL, init: BrowserInit = {}): Promise<Response> {
    const url = new URL(input);
    const headers: Record<string, string> = { accept: 'text/html,application/xhtml+xml', 'sec-fetch-mode': 'navigate', ...(init.headers ?? {}) };
    const cookie = this.cookieHeader(url);
    if (cookie) headers.cookie = cookie;
    const res = await fetch(url, { ...init, headers, redirect: 'manual' });
    this.store(url, res);
    return res;
  }

  /** Follow redirects until `stopAt` matches the next address (it is returned, not requested) or a response is not a redirect. */
  async follow(input: string | URL, stopAt: (url: URL) => boolean, init: BrowserInit = {}): Promise<{ stoppedAt?: URL; response: Response; trail: string[] }> {
    let url = new URL(input);
    const trail: string[] = [];
    let next: BrowserInit = init;
    for (let hops = 0; hops < 30; hops++) {
      if (stopAt(url)) return { stoppedAt: url, response: new Response(null), trail };
      const res = await this.send(url, next);
      trail.push(`${res.status} ${url.origin}${url.pathname}`);
      let location = res.headers.get('location');
      // Node's fetch always sends Sec-Fetch-Mode: cors, so Better Auth answers a JSON redirect where a real navigation gets a 302; treat both as a redirect.
      if (!location && res.status === 200 && (res.headers.get('content-type') ?? '').includes('application/json')) {
        const body = (await res.clone().json()) as { redirect?: boolean; url?: string };
        if (body.redirect === true && typeof body.url === 'string') location = body.url;
      }
      if (!location || ((res.status >= 300 && res.status < 400) === false && res.status !== 200)) return { response: res, trail };
      url = new URL(location, url);
      next = {};
    }
    throw new Error(`Too many redirects: ${trail.join(' -> ')}`);
  }
}

/** Walk a sign-in: follow redirects, and when a page holds a form, fill it (hidden fields as they are, others from `answers`) and submit it, until `stopAt` matches. */
export async function walk(browser: Browser, start: string | URL, stopAt: (url: URL) => boolean, answers: Record<string, string>): Promise<URL> {
  let url = new URL(start);
  for (let pages = 0; pages < 10; pages++) {
    const step = await browser.follow(url, stopAt);
    if (step.stoppedAt) return step.stoppedAt;
    const html = await step.response.text();
    const form = /<form[^>]*action="([^"]*)"[^>]*>([\s\S]*?)<\/form>/.exec(html);
    if (!form) throw new Error(`No form and no stop address after ${step.trail.join(' -> ')}: ${html.slice(0, 200)}`);
    const fields = new URLSearchParams();
    for (const tag of (form[2] as string).matchAll(/<input[^>]*>/g)) {
      const name = /name="([^"]+)"/.exec(tag[0])?.[1];
      if (name) fields.set(name, answers[name] ?? /value="([^"]*)"/.exec(tag[0])?.[1] ?? '');
    }
    const posted = await browser.send(new URL(form[1] as string, step.response.url || url), { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: fields });
    const location = posted.headers.get('location');
    if (!location)
      throw new Error(
        `Form at ${form[1]} (fields ${[...fields.keys()].join(',')}) answered ${posted.status} with no redirect: ${(await posted.text())
          .replace(/<[^>]+>/g, ' ')
          .replace(/\s+/g, ' ')
          .slice(0, 300)}`
      );
    url = new URL(location, form[1] as string);
  }
  throw new Error('Too many pages');
}
