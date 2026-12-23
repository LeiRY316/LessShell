import { createRequire } from 'node:module';
import { realpathSync } from 'node:fs';
import { SessionClients, publicToolName, sessionHeaderToken, sessionOf } from './core.mjs';

const require = createRequire(realpathSync(process.argv[1]));
const { Client } = require('@modelcontextprotocol/client');
const { StdioClientTransport } = require('@modelcontextprotocol/client/stdio');
const { scrubbedParentEnv } = require('@deepseek-ai/dsh-subprocess');
const { createMcpToolDefinition } = require('@deepseek-ai/dsh-mcp-client');

export const inject = ['tools'];

function validateConfig(config) {
  if (typeof config?.command !== 'string' || !config.command) {
    throw new Error('lesshell-session-client: command is required');
  }
  if (config.args !== undefined && !Array.isArray(config.args)) {
    throw new Error('lesshell-session-client: args must be an array');
  }
  if (config.env !== undefined && (config.env === null || typeof config.env !== 'object')) {
    throw new Error('lesshell-session-client: env must be an object');
  }
  const serverName = config.serverName ?? 'lesshell';
  if (!/^[A-Za-z0-9_-]{1,32}$/.test(serverName)) {
    throw new Error('lesshell-session-client: invalid serverName');
  }
  return {
    serverName,
    command: config.command,
    args: config.args ?? [],
    env: config.env ?? {},
    cwd: config.cwd ?? '',
    toolCallTimeoutMs: Number(config.toolCallTimeoutMs ?? 200000),
  };
}

export async function apply(ctx, config) {
  const options = validateConfig(config);
  const manager = new SessionClients({
    Client,
    Transport: StdioClientTransport,
    command: options.command,
    args: options.args,
    env: options.env,
    cwd: options.cwd,
    baseEnv: scrubbedParentEnv(),
    timeoutMs: options.toolCallTimeoutMs,
  });
  const headerSecret = options.env.LESSHELL_SECRET;
  if (typeof headerSecret !== 'string' || !headerSecret) {
    throw new Error('lesshell-session-client: LESSHELL_SECRET is required in env');
  }
  ctx.on('llm-pi-ai/request-headers', (request, headers, next) => {
    const result = next();
    const target = result instanceof Headers ? result : headers;
    if (request.sessionId) {
      target.set('x-lesshell-dsh-session', request.sessionId);
      target.set('x-lesshell-session-token', sessionHeaderToken(headerSecret, request.sessionId));
    }
    return target;
  });

  // 用一次无会话的严格握手取得权威 schema；真正调用按宿主 session 建连。
  const probe = await manager.get('__lesshell_schema_probe__');
  let listed;
  try {
    listed = await probe.client.listTools();
  } finally {
    await manager.close('__lesshell_schema_probe__');
  }

  for (const tool of listed.tools) {
    const definition = createMcpToolDefinition(ctx, {
      name: publicToolName(options.serverName, tool.name),
      rawName: tool.name,
      description: tool.description ?? '',
      inputSchema: tool.inputSchema,
      outputSchema: tool.outputSchema,
      taskRequired: tool.execution?.taskSupport === 'required',
      call: async (args, exec) => {
        const sessionId = sessionOf(exec);
        if (!sessionId) throw new Error('lesshell: missing host session identity');
        const connection = await manager.get(sessionId);
        return connection.client.callTool(
          { name: tool.name, arguments: args },
          { signal: exec.signal, timeout: options.toolCallTimeoutMs, toolDefinition: tool },
        );
      },
    });
    ctx.tools.register(definition);
  }

  ctx.on('agent/disposed', ({ agent }) => {
    const sessionId = agent?.session?.id;
    if (sessionId) void manager.close(sessionId);
  });
  ctx.effect(() => async () => manager.closeAll(), 'lesshell-session-client.dispose');
}
