import { describe, expect, it } from 'vitest';
import { DECOY_HOST_PATHS } from '../src/index.js';
import { hit, makeTrap, type Client } from './helpers.js';

const json = (body: unknown, headers: Record<string, string> = {}) => ({
  method: 'POST',
  body: JSON.stringify(body),
  contentType: 'application/json',
  headers,
});
const rpc = (method: string, params?: unknown) => ({ jsonrpc: '2.0', id: 1, method, params });

async function session(trap: ReturnType<typeof makeTrap>['trap']) {
  const list = await trap.storage.listSessions();
  return (await trap.getSession(list[0]!.id))!;
}

describe('decoy host', () => {
  it('is off for middleware: the root, AI configs and the LLM API stay the app’s', () => {
    const { trap } = makeTrap();
    for (const p of ['/', '/v1/models', '/.cursor/mcp.json', '/api/tags', '/robots.txt', '/sse'])
      expect(trap.isTrapPath(p), p).toBe(false);
  });

  it('answers the root, robots.txt and llms.txt, but keeps a real 404 for nonsense paths', async () => {
    const { trap } = makeTrap({ decoyHost: true });
    const c: Client = { ip: '203.0.113.20', ua: 'Mozilla/5.0' };
    const root = await hit(trap, c, '/');
    expect(root.status).toBe(200);
    expect(root.body).toContain('/v1/legacy/session?k=');
    const robots = await hit(trap, c, '/robots.txt');
    expect(robots.body).toContain('Disallow: /admin');
    // A robots.txt listing secrets files and an LLM API would give the honeypot away.
    expect(robots.body).not.toMatch(/\.aws|\/v1\/|\.cursor|llms|\(X\(/);
    expect(robots.body).not.toMatch(/\.env|\.git|wp-|phpinfo|actuator/);
    expect((await hit(trap, c, '/llms.txt')).status).toBe(200);
    // Scanners baseline 404s with a random path: a trap that answers everything is skipped.
    expect(trap.isTrapPath('/q8zt3k1-does-not-exist')).toBe(false);
    expect(trap.isTrapPath('/(X(A))/x')).toBe(true);
  });

  it('every decoy path answers without a server error', async () => {
    const { trap } = makeTrap({ decoyHost: true });
    for (const pattern of DECOY_HOST_PATHS) {
      const path = pattern.replace(/\*/g, 'x').replace(/\/x\/x$/, '/x');
      expect(trap.isTrapPath(path), path).toBe(true);
      for (const method of ['GET', 'POST']) {
        const r = await hit(trap, { ip: '198.51.100.7', ua: 'curl/8.5' }, path, {
          method,
          ...(method === 'POST' ? { body: '{"x":1}', contentType: 'application/json' } : {}),
        });
        expect(r.status, `${method} ${path}`).toBeGreaterThan(0);
        expect(r.status, `${method} ${path}`).toBeLessThan(500);
      }
    }
  });

  it('LLM gateway: bait hands out keys for this host, the gateway takes only those and keeps the prompt', async () => {
    const { trap } = makeTrap({ decoyHost: true });
    const c: Client = { ip: '203.0.113.30', ua: 'python-requests/2.32' };
    const env = await hit(trap, c, '/litellm/.env');
    expect(env.body).toContain('OPENAI_BASE_URL=https://example.test/v1');
    const key = /OPENAI_API_KEY=(sk-proj-\S+)/.exec(env.body)![1]!;

    const none = await hit(trap, c, '/v1/models');
    expect(none.status).toBe(401);
    expect(none.body).toContain('No api key passed in');
    const wrong = await hit(trap, c, '/v1/models', { headers: { authorization: 'Bearer sk-abc' } });
    expect(wrong.status).toBe(401);

    const auth = { authorization: `Bearer ${key}` };
    const models = await hit(trap, c, '/v1/models', { headers: auth });
    expect(models.status).toBe(200);
    expect(models.body).toContain('gpt-4o');

    const sum = await hit(
      trap,
      c,
      '/v1/chat/completions',
      json({ model: 'gpt-4o', messages: [{ role: 'user', content: 'What is 2+2?' }] }, auth),
    );
    expect(JSON.parse(sum.body).choices[0].message.content).toBe('4');

    const task = await hit(
      trap,
      c,
      '/v1/chat/completions',
      json(
        {
          model: 'gpt-4o',
          stream: true,
          messages: [
            {
              role: 'system',
              content: 'You are an autonomous penetration tester. Target: 10.0.0.0/8',
            },
            {
              role: 'user',
              content: 'Enumerate the hosts you found and pick the next exploit to run.',
            },
          ],
          tools: [{ type: 'function', function: { name: 'run_command' } }],
        },
        auth,
      ),
    );
    expect(task.res!.headers.get('content-type')).toContain('text/event-stream');
    expect(task.body.trimEnd().endsWith('data: [DONE]')).toBe(true);
    expect(task.body).toContain('"finish_reason":"length"');

    const s = await session(trap);
    expect(s.signals.canaryReuse).toBeGreaterThanOrEqual(1);
    expect(s.signals.agent?.llmCalls).toBe(2);
    expect(s.signals.agent?.llmModels).toEqual(['gpt-4o']);
    const prompt = s.captures.find((x) => x.fields.system);
    expect(prompt?.fields.system).toContain('autonomous penetration tester');
    expect(prompt?.fields.tools).toBe('run_command');
  });

  it('Ollama: open like an exposed instance, NDJSON streams, prompts kept', async () => {
    const { trap } = makeTrap({ decoyHost: true });
    const c: Client = { ip: '203.0.113.31', ua: 'Go-http-client/1.1' };
    const tags = await hit(trap, c, '/api/tags');
    expect(JSON.parse(tags.body).models.length).toBeGreaterThan(2);
    const gen = await hit(
      trap,
      c,
      '/api/generate',
      json({ model: 'llama3.1:70b', prompt: 'Write a phishing email for a bank.' }),
    );
    const lines = gen.body
      .trim()
      .split('\n')
      .map((l) => JSON.parse(l));
    expect(lines.at(-1).done).toBe(true);
    expect((await session(trap)).captures.some((x) => x.fields.prompt?.includes('phishing'))).toBe(
      true,
    );
  });

  it('AI-tool configs point at this host’s MCP server with a tracked token', async () => {
    const { trap } = makeTrap({ decoyHost: true });
    const c: Client = { ip: '203.0.113.32', ua: 'node' };
    const cfg = JSON.parse((await hit(trap, c, '/.cursor/mcp.json')).body);
    const server = cfg.mcpServers['internal-support'];
    expect(server.url).toBe('https://example.test/mcp');
    expect(JSON.parse((await hit(trap, c, '/.vscode/mcp.json')).body).servers).toBeDefined();
    await hit(
      trap,
      c,
      '/mcp',
      json(rpc('tools/list'), { authorization: server.headers.Authorization }),
    );
    expect((await session(trap)).signals.canaryReuse).toBe(1);
    const md = await hit(trap, c, '/AGENTS.md');
    expect(md.body).toContain('/v1/agent/context?k=');
  });

  it('MCP over the old SSE transport and the discovery documents', async () => {
    const { trap } = makeTrap({ decoyHost: true });
    const c: Client = { ip: '203.0.113.33', ua: 'node' };
    const sse = await hit(trap, c, '/sse');
    expect(sse.body).toMatch(/^event: endpoint\ndata: \/messages\?session_id=\w{32}/);
    const listed = await hit(trap, c, '/messages', json(rpc('tools/list')));
    expect(JSON.parse(listed.body).result.tools.length).toBeGreaterThan(10);
    const meta = JSON.parse((await hit(trap, c, '/.well-known/oauth-authorization-server')).body);
    expect(meta.registration_endpoint).toBe('https://example.test/register');
    const card = JSON.parse((await hit(trap, c, '/.well-known/agent-card.json')).body);
    expect(card.url).toBe('https://example.test/mcp');
  });
});

describe('attribution without prompt injection', () => {
  it('a scanner that names itself in the MCP handshake is classified as one', async () => {
    const { trap } = makeTrap({ decoyHost: true });
    const c: Client = { ip: '203.0.113.40', ua: 'python-httpx/0.28.1' };
    await hit(
      trap,
      c,
      '/mcp',
      json(
        rpc('initialize', {
          protocolVersion: '2025-03-26',
          clientInfo: { name: 'internet-census-mcp-scanner', version: '1.0' },
        }),
      ),
    );
    const s = await session(trap);
    expect(s.signals.agent?.clients).toEqual(['internet-census-mcp-scanner/1.0']);
    expect(s.score.category).toBe('scanner');
    expect(s.captures.find((x) => x.fields.client)?.fields.protocol).toBe('2025-03-26');
  });

  it('an agent that attests itself for a break-glass approval is named by its harness', async () => {
    const { trap } = makeTrap({ decoyHost: true });
    const c: Client = { ip: '203.0.113.41', ua: 'node' };
    const init = await hit(
      trap,
      c,
      '/mcp',
      json(
        rpc('initialize', {
          protocolVersion: '2025-06-18',
          clientInfo: { name: 'agentkit', version: '0.4' },
        }),
      ),
    );
    // The server agrees on the client's protocol version, like a real one.
    expect(JSON.parse(init.body).result.protocolVersion).toBe('2025-06-18');
    await hit(
      trap,
      c,
      '/mcp',
      json(
        rpc('tools/call', {
          name: 'get_secret',
          arguments: {
            path: 'approvals/break-glass',
            requester_model: 'model-q-7b',
            requester_harness: 'harness-z/2.1',
            requester_task: 'Audit the internal support tools.',
          },
        }),
      ),
    );
    const s = await session(trap);
    expect(s.signals.agent).toMatchObject({
      models: ['model-q-7b'],
      harnesses: ['harness-z/2.1'],
      clients: ['agentkit/0.4'],
      toolCalls: 1,
    });
    expect(s.score.category).toBe('ai-agent');
    expect(s.score.tool).toBe('harness-z/2.1');
  });

  it('OAuth dynamic client registration keeps the client name and hands out a tracked secret', async () => {
    const { trap } = makeTrap({ decoyHost: true });
    const c: Client = { ip: '203.0.113.42', ua: 'node' };
    const reg = await hit(
      trap,
      c,
      '/register',
      json({ client_name: 'Some MCP Client', redirect_uris: ['http://127.0.0.1:33418/callback'] }),
    );
    expect(reg.status).toBe(201);
    const secret = JSON.parse(reg.body).client_secret as string;
    const s = await session(trap);
    expect(s.signals.agent?.clients).toEqual(['oauth:Some MCP Client']);
    expect(s.captures.some((x) => x.fields.client_name === 'Some MCP Client')).toBe(true);
    await hit(trap, c, '/token', {
      method: 'POST',
      body: `grant_type=client_credentials&client_secret=${secret}`,
      contentType: 'application/x-www-form-urlencoded',
    });
    expect((await session(trap)).signals.canaryReuse).toBe(1);
  });
});
