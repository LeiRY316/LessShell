import test from 'node:test';
import assert from 'node:assert/strict';
import { SessionClients, childEnv, publicToolName, sessionHeaderToken, sessionOf } from './core.mjs';

class FakeTransport {
  constructor(options) { this.options = options; this.closed = false; }
  async close() { this.closed = true; }
}
class FakeClient {
  constructor(info, options) { this.info = info; this.options = options; this.closed = false; }
  async connect(transport) { this.transport = transport; }
  async close() { this.closed = true; }
}

test('sessionOf only accepts the host agent session', () => {
  assert.equal(sessionOf({ agent: { session: { id: 'session-a' } } }), 'session-a');
  assert.equal(sessionOf({ agent: { session: {} } }), undefined);
  assert.equal(sessionOf({ target: 'model-controlled' }), undefined);
});

test('publicToolName is deterministic and bounded', () => {
  assert.equal(publicToolName('lesshell', 'exec'), 'mcp__lesshell__exec');
  const name = publicToolName('lesshell', 'x'.repeat(100));
  assert.ok(name.length <= 64);
  assert.equal(name, publicToolName('lesshell', 'x'.repeat(100)));
});

test('childEnv injects transport session after untrusted extras', () => {
  const env = childEnv({ PATH: '/bin' }, { LESSHELL_SESSION_ID: 'forged', X: 'y' }, 'session-real');
  assert.equal(env.LESSHELL_SESSION_ID, 'session-real');
  assert.equal(env.PATH, '/bin');
  assert.equal(env.X, 'y');
  assert.throws(() => childEnv({}, {}, ''), /missing host session/);
});

test('sessionHeaderToken is deterministic, secret-bound and session-bound', () => {
  assert.equal(sessionHeaderToken('secret-a', 'session-a'), sessionHeaderToken('secret-a', 'session-a'));
  assert.notEqual(sessionHeaderToken('secret-a', 'session-a'), sessionHeaderToken('secret-b', 'session-a'));
  assert.notEqual(sessionHeaderToken('secret-a', 'session-a'), sessionHeaderToken('secret-a', 'session-b'));
  assert.throws(() => sessionHeaderToken('', 'session-a'), /secret is required/);
  assert.throws(() => sessionHeaderToken('secret-a', ''), /session id is required/);
});

test('SessionClients keeps one connection per host session and closes all', async () => {
  const manager = new SessionClients({
    Client: FakeClient,
    Transport: FakeTransport,
    command: '/bin/true',
    args: [],
    env: { LESSHELL_SECRET: 'x' },
    baseEnv: { PATH: '/bin' },
  });
  const a = await manager.get('session-a');
  const b = await manager.get('session-b');
  assert.notEqual(a, b);
  assert.equal(a.transport.options.env.LESSHELL_SESSION_ID, 'session-a');
  assert.equal(b.transport.options.env.LESSHELL_SESSION_ID, 'session-b');
  assert.equal(await manager.get('session-a'), a);
  await manager.closeAll();
  assert.equal(a.client.closed, true);
  assert.equal(b.client.closed, true);
});
