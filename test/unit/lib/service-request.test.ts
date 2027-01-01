import assert from 'assert';
import { createServer, type Server } from 'http';
import type { AddressInfo } from 'net';
import { requestJson, ServiceError } from '../../../src/lib/service-request.ts';

describe('unit/lib/service-request', () => {
  it('omits non-RFC error codes from ServiceError so echoed secrets cannot leak', async () => {
    const server: Server = createServer((_req, res) => {
      res.statusCode = 400;
      res.setHeader('content-type', 'application/json');
      res.end(JSON.stringify({ error: 'invalid_grant:SECRET_SENTINEL' }));
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const port = (server.address() as AddressInfo).port;
    try {
      await assert.rejects(requestJson('Token exchange', `http://127.0.0.1:${port}/token`, { method: 'POST' }), (error: unknown) => {
        assert.ok(error instanceof ServiceError);
        assert.strictEqual(error.status, 400);
        assert.strictEqual(error.code, undefined);
        assert.ok(!error.message.includes('SECRET_SENTINEL'));
        return true;
      });
    } finally {
      server.closeAllConnections();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });

  it('names the address and the reason when the service cannot be reached, and never a header', async () => {
    const server: Server = createServer();
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
    await new Promise<void>((resolve) => server.close(() => resolve()));
    await assert.rejects(requestJson('Discovery', `${origin}/x`, {}), { message: `Discovery failed: the request to ${origin} did not get through (ECONNREFUSED)` });
    await assert.rejects(requestJson('Discovery', `${origin}/x`, { headers: { authorization: 'Bearer SECRET\nSENTINEL' } }), { message: `Discovery failed: the request to ${origin} did not get through` });
  });
});
