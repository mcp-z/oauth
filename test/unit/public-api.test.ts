import * as api from '@mcp-z/oauth';
import assert from 'assert';

describe('unit/public-api', () => {
  it('keeps the exports that are not part of the removed list', () => {
    for (const name of [
      'addAccount',
      'getActiveAccount',
      'getToken',
      'removeAccount',
      'setAccountInfo',
      'setActiveAccount',
      'setToken',
      'createAccountKey',
      'createServiceKey',
      'listAccountIds',
      'AccountServer',
      'createLoopback',
      'createStateless',
      'openUrl',
      'generatePKCE',
      'sanitizeForLogging',
      'sanitizeForLoggingFormatter',
      'schemas',
      'getErrorTemplate',
      'getSuccessTemplate',
      'AuthRequiredError',
    ])
      assert.ok(name in api, `${name} is no longer exported`);
  });
  it('exports the authorization server and its settings reader, each working without the other', () => {
    assert.strictEqual(typeof api.AuthorizationServer, 'function');
    assert.strictEqual(typeof api.parseAuthorizationServerConfig, 'function');
    // A plain config object is enough: no arguments, no environment.
    const server = new api.AuthorizationServer({ issuer: 'https://auth.example.com', resource: 'https://mcp.example.com/mcp', clientId: 'c', clientSecret: 's' });
    assert.strictEqual(server.protectedResourceMetadata().document.resource, 'https://mcp.example.com/mcp');
  });
});
