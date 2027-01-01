import { createHash, createHmac } from 'node:crypto';

export const SESSION_ENV = 'LESSHELL_SESSION_ID';

export function sessionOf(exec) {
  const id = exec?.agent?.session?.id;
  return typeof id === 'string' && id.length > 0 ? id : undefined;
}

export function publicToolName(serverName, rawName) {
  const joined = `mcp__${serverName}__${rawName}`;
  const normalized = joined.replace(/[^A-Za-z0-9_-]/g, '_');
  if (normalized === joined && normalized.length <= 64) return normalized;
  const digest = createHash('sha256').update(`${serverName}\0${rawName}`).digest('hex').slice(0, 12);
  return `${normalized.slice(0, 51)}_${digest}`;
}

export function childEnv(baseEnv, extraEnv, sessionId) {
  if (typeof sessionId !== 'string' || sessionId.length === 0) {
    throw new Error('lesshell: missing host session identity');
  }
  return { ...baseEnv, ...extraEnv, [SESSION_ENV]: sessionId };
}

export function sessionHeaderToken(secret, sessionId) {
  if (typeof secret !== 'string' || secret.length === 0) {
    throw new Error('lesshell: session header secret is required');
  }
  if (typeof sessionId !== 'string' || sessionId.length === 0 || sessionId.length > 256) {
    throw new Error('lesshell: session header session id is required');
  }
  return createHmac('sha256', secret)
    .update('lesshell-session-header-v1\0' + sessionId)
    .digest('hex');
}

export class SessionClients {
  constructor({ Client, Transport, command, args = [], env = {}, cwd = '', baseEnv, timeoutMs = 200000 }) {
    this.Client = Client;
    this.Transport = Transport;
    this.command = command;
    this.args = args;
    this.env = env;
    this.cwd = cwd;
    this.baseEnv = baseEnv;
    this.timeoutMs = timeoutMs;
    this.clients = new Map();
  }

  async _connect(sessionId) {
    const transport = new this.Transport({
      command: this.command,
      args: this.args,
      env: childEnv(this.baseEnv, this.env, sessionId),
      cwd: this.cwd,
    });
    const client = new this.Client(
      { name: 'lesshell-dsh-session-client', version: '0.2.0' },
      { capabilities: {}, versionNegotiation: { mode: 'auto' } },
    );
    try {
      await client.connect(transport);
      return { client, transport };
    } catch (error) {
      try { await transport.close(); } catch {}
      throw error;
    }
  }

  async get(sessionId) {
    const existing = this.clients.get(sessionId);
    if (existing) return existing.ready;
    const entry = { ready: this._connect(sessionId) };
    this.clients.set(sessionId, entry);
    try {
      return await entry.ready;
    } catch (error) {
      this.clients.delete(sessionId);
      throw error;
    }
  }

  async close(sessionId) {
    const entry = this.clients.get(sessionId);
    if (!entry) return;
    this.clients.delete(sessionId);
    let connection;
    try { connection = await entry.ready; } catch { return; }
    try { await connection.client.close(); } catch {}
    try { await connection.transport.close(); } catch {}
  }

  async closeAll() {
    await Promise.all([...this.clients.keys()].map((id) => this.close(id)));
  }
}
