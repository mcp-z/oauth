import type { AccountAuthProvider, McpTool } from '@mcp-z/oauth';
import { createLoopback, getActiveAccount, setActiveAccount } from '@mcp-z/oauth';
import assert from 'assert';
import Keyv from 'keyv';
import { getAccountInfo, getLinkedAccounts } from '../../src/account-utils.ts';
import startOidcServer, { type OidcAuth, type OidcServer } from '../lib/oidc-server.ts';

const NODE_MAJOR = Number(process.versions.node.split('.')[0]);

// Every sign-in here is a real authorization-code + PKCE flow against a real OAuth server (oidc-provider v9, requires Node 22+) running in this process.
(NODE_MAJOR >= 22 ? describe : describe.skip)('AccountServer.createLoopback', () => {
  const service = 'gmail';
  const logger = {
    debug: () => {},
    info: () => {},
    warn: () => {},
    error: () => {},
  };

  let server: OidcServer;
  let store: Keyv;
  let oidc: OidcAuth;
  let auth: AccountAuthProvider;

  before(async () => {
    server = await startOidcServer();
  });

  after(async () => {
    await server.close();
  });

  beforeEach(() => {
    store = new Keyv();
    oidc = server.createAuth(store, service);
    auth = oidc;
  });

  function tool(name: string): McpTool {
    const found = createLoopback({ service, store, logger, auth }).tools.find((t) => t.name === name);
    assert.ok(found);
    return found;
  }

  // Signs in as each account in turn, then makes the first one active again.
  async function linkAccounts(emails: string[], aliases: Record<string, string> = {}): Promise<void> {
    for (const email of emails) {
      oidc.signInAs = email;
      await tool('account-switch').handler(aliases[email] ? { alias: aliases[email] } : {});
    }
    const first = emails[0];
    assert.ok(first);
    await setActiveAccount(store, { service, accountId: first });
  }

  type SwitchData = { type: string; email: string; isNew: boolean; message: string };
  const switchResult = (result: { structuredContent?: unknown }): SwitchData => (result.structuredContent as { result: SwitchData }).result;

  describe('Tool: account-switch', () => {
    it('adds first account and sets it as active', async () => {
      oidc.signInAs = 'user1@gmail.com';
      const result = await tool('account-switch').handler({});

      assert.ok(result.structuredContent);
      const data = switchResult(result);
      assert.strictEqual(data.type, 'success');
      assert.strictEqual(data.email, 'user1@gmail.com');
      assert.strictEqual(data.isNew, true);

      // Verify active account
      const activeAccount = await getActiveAccount(store, { service });
      assert.strictEqual(activeAccount, 'user1@gmail.com');
    });

    it('adds second account without replacing first', async () => {
      // Link first account
      oidc.signInAs = 'user1@gmail.com';
      await tool('account-switch').handler({});

      // Link second account
      oidc.signInAs = 'user2@gmail.com';
      const result = await tool('account-switch').handler({});

      assert.ok(result.structuredContent);
      const data = switchResult(result);
      assert.strictEqual(data.type, 'success');
      assert.strictEqual(data.email, 'user2@gmail.com');
      assert.strictEqual(data.isNew, true);

      // Verify second account is now active
      const activeAccount = await getActiveAccount(store, { service });
      assert.strictEqual(activeAccount, 'user2@gmail.com');
      assert.deepStrictEqual(await getLinkedAccounts(store, { service }), ['user1@gmail.com', 'user2@gmail.com']);
    });

    it('re-linking existing account does not duplicate', async () => {
      oidc.signInAs = 'user1@gmail.com';

      // Switch first time
      await tool('account-switch').handler({});

      // Switch again
      const result = await tool('account-switch').handler({});

      assert.ok(result.structuredContent);
      const data = switchResult(result);
      assert.strictEqual(data.type, 'success');
      assert.strictEqual(data.email, 'user1@gmail.com');
      assert.strictEqual(data.isNew, false);
      assert.deepStrictEqual(await getLinkedAccounts(store, { service }), ['user1@gmail.com']);
    });

    it('stores account alias when provided', async () => {
      oidc.signInAs = 'user1@gmail.com';
      await tool('account-switch').handler({ alias: 'work' });

      const accountInfo = await getAccountInfo(store, { accountId: 'user1@gmail.com', service });
      assert.ok(accountInfo);
      assert.strictEqual(accountInfo.alias, 'work');
    });

    it('smart switch: switches to already-linked account by email without OAuth', async () => {
      // Setup: sign in as two accounts, user1 active
      await linkAccounts(['user2@gmail.com', 'user1@gmail.com']);
      assert.strictEqual(await getActiveAccount(store, { service }), 'user2@gmail.com');
      await setActiveAccount(store, { service, accountId: 'user1@gmail.com' });

      // Any sign-in from here on would be an OAuth flow
      const loginsBefore = oidc.logins;
      oidc.headless = true;

      // Smart switch with email parameter - should switch without OAuth
      const result = await tool('account-switch').handler({ email: 'user2@gmail.com' });

      assert.ok(result.structuredContent);
      const data = switchResult(result);
      assert.strictEqual(data.type, 'success');
      assert.strictEqual(data.email, 'user2@gmail.com');
      assert.strictEqual(data.isNew, false);
      assert.ok(data.message.includes('no OAuth needed'));

      // Verify OAuth was NOT called
      assert.strictEqual(oidc.logins - loginsBefore, 0, 'OAuth should not be triggered for already-linked account');

      // Verify active account switched
      const activeAccount = await getActiveAccount(store, { service });
      assert.strictEqual(activeAccount, 'user2@gmail.com');
    });

    it('smart switch: switches to already-linked account by alias without OAuth', async () => {
      // Setup: sign in as two accounts, second with alias, user1 active
      await linkAccounts(['user1@gmail.com', 'user2@gmail.com'], { 'user2@gmail.com': 'work' });
      assert.strictEqual(await getActiveAccount(store, { service }), 'user1@gmail.com');

      const loginsBefore = oidc.logins;
      oidc.headless = true;

      // Smart switch with alias parameter - should switch without OAuth
      const result = await tool('account-switch').handler({ email: 'work' });

      assert.ok(result.structuredContent);
      const data = switchResult(result);
      assert.strictEqual(data.type, 'success');
      assert.strictEqual(data.email, 'user2@gmail.com');
      assert.strictEqual(data.isNew, false);

      // Verify OAuth was NOT called
      assert.strictEqual(oidc.logins - loginsBefore, 0, 'OAuth should not be triggered for already-linked account');

      // Verify active account switched
      const activeAccount = await getActiveAccount(store, { service });
      assert.strictEqual(activeAccount, 'user2@gmail.com');
    });

    it('smart switch: triggers OAuth when email provided but not linked', async () => {
      // Setup: sign in as only the first account
      await linkAccounts(['user1@gmail.com']);
      const loginsBefore = oidc.logins;

      // Smart switch with email for non-linked account - should trigger OAuth
      oidc.signInAs = 'user2@gmail.com';
      const result = await tool('account-switch').handler({ email: 'user2@gmail.com' });

      assert.ok(result.structuredContent);
      const data = switchResult(result);
      assert.strictEqual(data.type, 'success');
      assert.strictEqual(data.email, 'user2@gmail.com');
      assert.strictEqual(data.isNew, true);

      // Verify OAuth WAS called
      assert.strictEqual(oidc.logins - loginsBefore, 1, 'OAuth should be triggered for non-linked account');

      // Verify new account is active
      const activeAccount = await getActiveAccount(store, { service });
      assert.strictEqual(activeAccount, 'user2@gmail.com');
    });

    it('smart switch: handles OAuth returning different email than requested', async () => {
      // Setup: sign in as only the first account
      await linkAccounts(['user1@gmail.com']);
      const loginsBefore = oidc.logins;

      // Request to switch to user2, who is not linked, but the person signs in as user3
      oidc.signInAs = 'user3@gmail.com';
      const result = await tool('account-switch').handler({ email: 'user2@gmail.com' });

      assert.ok(result.structuredContent);
      const data = switchResult(result);
      assert.strictEqual(data.type, 'success');

      // The account that signed in is added, not the one requested
      assert.strictEqual(data.email, 'user3@gmail.com', 'Should return the email that signed in');
      assert.strictEqual(data.isNew, true, 'Should recognize user3 as new account');
      assert.strictEqual(oidc.logins - loginsBefore, 1, 'OAuth should be triggered once via login');
      assert.strictEqual(await getActiveAccount(store, { service }), 'user3@gmail.com');
      assert.deepStrictEqual(await getLinkedAccounts(store, { service }), ['user1@gmail.com', 'user3@gmail.com']);
    });

    it('smart switch: updates alias when switching to already-linked account', async () => {
      // Setup: sign in as an account without alias
      await linkAccounts(['user1@gmail.com']);
      oidc.headless = true;

      // Smart switch with alias for already-linked account - should update alias
      await tool('account-switch').handler({ email: 'user1@gmail.com', alias: 'work' });

      const accountInfo = await getAccountInfo(store, { accountId: 'user1@gmail.com', service });
      assert.ok(accountInfo);
      assert.strictEqual(accountInfo.alias, 'work');
    });

    it('login() throwing an auth_url error surfaces the URL', async () => {
      oidc.headless = true;

      let message = '';
      await assert.rejects(
        () => tool('account-switch').handler({}),
        (error: Error) => {
          message = error.message;
          return message.includes(`${server.issuer}/auth?`);
        }
      );
      assert.deepStrictEqual(await getLinkedAccounts(store, { service }), []);

      // The surfaced URL is the server's real authorization endpoint
      const url = message.match(/https?:\/\/\S+/)?.[0];
      assert.ok(url);
      const res = await fetch(url, { redirect: 'manual' });
      assert.strictEqual(res.status, 303);
    });

    it('switching back to a signed-in account uses its own token without a new sign-in', async () => {
      // Two accounts signed in, B active
      await linkAccounts(['a@example.com']);
      oidc.signInAs = 'b@example.com';
      await tool('account-switch').handler({});
      assert.strictEqual(await getActiveAccount(store, { service }), 'b@example.com');

      // Each token returns its own email
      assert.strictEqual(await oidc.getUserEmail('a@example.com'), 'a@example.com');
      assert.strictEqual(await oidc.getUserEmail('b@example.com'), 'b@example.com');
      assert.strictEqual(await oidc.getUserEmail(), 'b@example.com');

      // Switch back to A: no new sign-in
      const loginsBefore = oidc.logins;
      oidc.headless = true;
      const result = await tool('account-switch').handler({ email: 'a@example.com' });

      assert.strictEqual(switchResult(result).email, 'a@example.com');
      assert.strictEqual(switchResult(result).isNew, false);
      assert.strictEqual(oidc.logins - loginsBefore, 0);
      assert.strictEqual(await getActiveAccount(store, { service }), 'a@example.com');
      assert.strictEqual(await oidc.getUserEmail(), 'a@example.com');
      assert.strictEqual(await oidc.getUserEmail('b@example.com'), 'b@example.com');
    });
  });

  describe('Tool: account-remove', () => {
    it('removes specified account', async () => {
      // Setup: sign in as two accounts
      await linkAccounts(['user1@gmail.com', 'user2@gmail.com']);

      const result = await tool('account-remove').handler({ accountId: 'user1@gmail.com' });

      assert.ok(result.structuredContent);
      const data = (result.structuredContent as { result: { type: string; removed: string } }).result;
      assert.strictEqual(data.type, 'success');
      assert.strictEqual(data.removed, 'user1@gmail.com');
    });

    it('switches to another account when removing active account', async () => {
      // Setup: sign in as two accounts, first is active
      await linkAccounts(['user1@gmail.com', 'user2@gmail.com']);

      // Remove active account
      await tool('account-remove').handler({ accountId: 'user1@gmail.com' });

      // Should switch to user2
      const activeAccount = await getActiveAccount(store, { service });
      assert.strictEqual(activeAccount, 'user2@gmail.com');
    });

    it('finds account by alias', async () => {
      // Setup: sign in as an account with alias
      await linkAccounts(['user1@gmail.com'], { 'user1@gmail.com': 'work' });

      const result = await tool('account-remove').handler({ accountId: 'work' });

      assert.ok(result.structuredContent);
      const data = (result.structuredContent as { result: { type: string; removed: string } }).result;
      assert.strictEqual(data.type, 'success');
      assert.strictEqual(data.removed, 'user1@gmail.com');
    });

    it('throws error when account not found', async () => {
      // Setup: sign in as one account so we get "Account not found" instead of "No accounts to remove"
      await linkAccounts(['user1@gmail.com']);

      await assert.rejects(async () => {
        await tool('account-remove').handler({ accountId: 'nonexistent@gmail.com' });
      }, /Account not found/);
    });
  });

  describe('Tool: account-list', () => {
    it('returns empty array when no accounts', async () => {
      const result = await tool('account-list').handler({});

      assert.ok(result.structuredContent);
      const data = (result.structuredContent as { result: { type: string; accounts: Array<unknown>; totalAccounts: number; message: string } }).result;
      assert.strictEqual(data.type, 'success');
      assert.strictEqual(data.accounts.length, 0);
      assert.strictEqual(data.totalAccounts, 0);
      assert.ok(data.message.includes('No gmail accounts linked'));
    });

    it('returns all linked accounts with active status', async () => {
      // Setup: sign in as two accounts
      await linkAccounts(['user1@gmail.com', 'user2@gmail.com']);

      const result = await tool('account-list').handler({});

      assert.ok(result.structuredContent);
      const data = (result.structuredContent as { result: { type: string; accounts: Array<{ email: string; isActive: boolean }> } }).result;
      assert.strictEqual(data.type, 'success');
      assert.strictEqual(data.accounts.length, 2);
      const account0 = data.accounts[0];
      const account1 = data.accounts[1];
      assert.ok(account0);
      assert.ok(account1);
      assert.strictEqual(account0.email, 'user1@gmail.com');
      assert.strictEqual(account0.isActive, true); // First account is active
      assert.strictEqual(account1.email, 'user2@gmail.com');
      assert.strictEqual(account1.isActive, false);
    });

    it('includes alias when present', async () => {
      // Setup: sign in as an account with alias
      await linkAccounts(['user1@gmail.com'], { 'user1@gmail.com': 'work' });

      const result = await tool('account-list').handler({});

      assert.ok(result.structuredContent);
      const data = (result.structuredContent as { result: { type: string; accounts: Array<{ email: string; alias?: string }> } }).result;
      assert.strictEqual(data.type, 'success');
      const account0 = data.accounts[0];
      assert.ok(account0);
      assert.strictEqual(account0.alias, 'work');
    });
  });

  describe('Tool count', () => {
    it('provides exactly 4 tools', () => {
      const { tools } = createLoopback({ service, store, logger, auth });

      assert.strictEqual(tools.length, 4);
      assert.ok(tools.find((t) => t.name === 'account-me'));
      assert.ok(tools.find((t) => t.name === 'account-switch'));
      assert.ok(tools.find((t) => t.name === 'account-remove'));
      assert.ok(tools.find((t) => t.name === 'account-list'));
    });
  });
});
