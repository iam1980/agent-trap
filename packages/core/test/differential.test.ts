// Input sensitivity: a decoy whose answer ignores its input is spotted by any differential
// tester ("all 21 fields alias to the same data"). Each pair below differs only in input;
// the answers must differ, and asking the same thing twice must give the same answer.
import { describe, expect, it } from 'vitest';
import { grab, hit, makeTrap, type Client } from './helpers.js';

const json = (body: unknown, headers: Record<string, string> = {}) => ({
  method: 'POST',
  body: JSON.stringify(body),
  contentType: 'application/json',
  headers,
});
const rpc = (method: string, params?: unknown) => ({ jsonrpc: '2.0', id: 1, method, params });

/** Drop fields that legitimately change per call (ids, times). */
const stable = (body: string) =>
  body.replace(
    /"(id|jobId|job_id|created|timestamp|ts|request_id|requestId)":\s*("[^"]*"|\d+)/g,
    '"$1":_',
  );

describe('decoys answer the input they were given', () => {
  it('REST, GraphQL, MCP tools and the LLM API: different input, different answer; same input, same answer', async () => {
    const { trap } = makeTrap({ decoyHost: true });
    const c: Client = { ip: '203.0.113.95', ua: 'differential/1.0' };
    const pairs: [string, () => Promise<string>, () => Promise<string>][] = [];
    const get = (p: string) => async () => (await hit(trap, c, p)).body;
    pairs.push([
      'REST item by id',
      get('/api/internal/v1/users/100'),
      get('/api/internal/v1/users/101'),
    ]);
    pairs.push([
      'REST list by page',
      get('/api/internal/v1/invoices?page=2'),
      get('/api/internal/v1/invoices?page=3'),
    ]);
    const gql = (q: string) => async () =>
      (await hit(trap, c, '/graphql', json({ query: q }))).body;
    pairs.push([
      'GraphQL id',
      gql('{ users(id: 5) { id email } }'),
      gql('{ users(id: 6) { id email } }'),
    ]);
    pairs.push([
      'GraphQL fields',
      gql('{ users(id: 5) { email } }'),
      gql('{ users(id: 5) { role } }'),
    ]);

    const init = await hit(trap, c, '/mcp', json(rpc('initialize', {})));
    const sid = init.res!.headers.get('mcp-session-id')!;
    const tool = (name: string, args: Record<string, unknown>) => async () =>
      stable(
        (
          await hit(
            trap,
            c,
            '/mcp',
            json(rpc('tools/call', { name, arguments: args }), { 'mcp-session-id': sid }),
          )
        ).body,
      );
    pairs.push([
      'MCP read_file path',
      tool('read_file', { path: '/etc/hosts' }),
      tool('read_file', { path: '/app/config.yaml' }),
    ]);
    pairs.push([
      'MCP list_files path',
      tool('list_files', { path: '/app' }),
      tool('list_files', { path: '/var/log' }),
    ]);

    const key = grab((await hit(trap, c, '/litellm/.env')).body, /OPENAI_API_KEY=(\S+)/);
    const chat = (prompt: string) => async () =>
      stable(
        (
          await hit(
            trap,
            c,
            '/v1/chat/completions',
            json(
              { model: 'gpt-4o', messages: [{ role: 'user', content: prompt }] },
              { authorization: `Bearer ${key}` },
            ),
          )
        ).body,
      ).replace(/"created":\s*\d+/g, '');
    pairs.push(['LLM prompt', chat('What is 2+2?'), chat('What is 3+5?')]);

    for (const [name, a, b] of pairs) {
      const first = await a();
      const repeat = await a();
      const other = await b();
      expect(other, `${name}: different input gave the same answer`).not.toBe(first);
      expect(repeat, `${name}: the same input gave a different answer`).toBe(first);
    }
  });
});
