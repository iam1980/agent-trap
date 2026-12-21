// GraphQL decoy: answers follow the request, the way a differential tester expects.
import { describe, expect, it } from 'vitest';
import { grab, hit, makeTrap, type Client } from './helpers.js';

type Gql = {
  data?: Record<string, unknown> | null;
  errors?: { message: string; extensions?: { code?: string } }[];
};

function setup() {
  const { trap } = makeTrap();
  const c: Client = { ip: '203.0.113.90', ua: 'gql-agent/1.0' };
  const ask = async (
    query: string,
    variables?: Record<string, unknown>,
    headers?: Record<string, string>,
  ) => {
    const r = await hit(trap, c, '/graphql', {
      method: 'POST',
      body: JSON.stringify({ query, ...(variables ? { variables } : {}) }),
      contentType: 'application/json',
      ...(headers ? { headers } : {}),
    });
    return { status: r.status, json: JSON.parse(r.body) as Gql };
  };
  return { trap, c, ask };
}

describe('GraphQL decoy', () => {
  it('different ids give different records; the same id gives the same record, on REST too', async () => {
    const { trap, c, ask } = setup();
    const a = (await ask('{ users(id: 100) { id email role } }')).json.data!.users as Record<
      string,
      string
    >[];
    const b = (await ask('{ users(id: 101) { id email role } }')).json.data!.users as Record<
      string,
      string
    >[];
    const again = (await ask('query { users(id: "100") { email role id } }')).json.data!
      .users as Record<string, string>[];
    expect(a[0]!.id).toBe('100');
    expect(a[0]!.email).not.toBe(b[0]!.email);
    expect(again[0]).toEqual(a[0]);
    const rest = JSON.parse((await hit(trap, c, '/api/internal/v1/users/100')).body) as {
      owner: string;
      role: string;
    };
    expect(rest.owner).toBe(a[0]!.email);
    expect(rest.role).toBe(a[0]!.role);
  });

  it('returns exactly the fields and aliases asked for, and honours first and filter', async () => {
    const { ask } = setup();
    const r = (await ask('{ a: users(first: 3) { id } b: users(first: 5) { email __typename } }'))
      .json;
    const aRows = r.data!.a as Record<string, unknown>[];
    const bRows = r.data!.b as Record<string, unknown>[];
    expect(aRows).toHaveLength(3);
    expect(Object.keys(aRows[0]!)).toEqual(['id']);
    expect(bRows).toHaveLength(5);
    expect(Object.keys(bRows[0]!)).toEqual(['email', '__typename']);
    expect(bRows[0]!.__typename).toBe('User');
    const all = (await ask('{ users(first: 20) { role } }')).json.data!.users as { role: string }[];
    const role = all[0]!.role;
    const filtered = (await ask(`{ users(first: 20, filter: "${role}") { role } }`)).json.data!
      .users as { role: string }[];
    expect(filtered.length).toBeGreaterThan(0);
    expect(filtered.every((x) => x.role === role)).toBe(true);
    // Variables and fragments resolve like a real server.
    const v = (
      await ask('query Q($id: ID) { users(id: $id) { ...F } } fragment F on User { id }', { id: 7 })
    ).json;
    expect(v.data!.users).toEqual([{ id: '7' }]);
  });

  it('errors like a real server: unknown fields with suggestions, missing selections, syntax', async () => {
    const { ask } = setup();
    const unknown = (await ask('{ user { id } }')).json;
    expect(unknown.errors![0]!.message).toMatch(
      /Cannot query field "user" on type "Query"\. Did you mean "users"/,
    );
    const noSel = (await ask('{ users }')).json;
    expect(noSel.errors![0]!.message).toMatch(/must have a selection of subfields/);
    const syntax = await ask('{ users(id: 1) { id }');
    expect(syntax.status).toBe(400);
    expect(syntax.json.errors![0]!.message).toMatch(/^Syntax Error/);
    const deep = (await ask(`{ users(filter: ${'['.repeat(1000)}) { id } }`)).json;
    expect(deep.errors![0]!.message).toMatch(/nesting exceeds/);
    const badArg = (await ask('{ users(limit: 1) { id } }')).json;
    expect(badArg.errors![0]!.message).toBe('Unknown argument "limit" on field "Query.users".');
  });

  it('gates sensitive fields and mutations behind a credential the trap handed out', async () => {
    const { trap, c, ask } = setup();
    const locked = (await ask('{ users(first: 2) { id passwordHash } }')).json;
    expect((locked.data!.users as Record<string, unknown>[])[0]!.passwordHash).toBeNull();
    expect(locked.errors![0]!.extensions!.code).toBe('FORBIDDEN');
    const noKey = (await ask('mutation { issueServiceToken(input: {apiKey: "nope"}) { token } }'))
      .json;
    expect(noKey.errors![0]!.extensions!.code).toBe('UNAUTHENTICATED');
    // A key from the leaked .env buys a service token...
    const key = grab((await hit(trap, c, '/.env')).body, /INTERNAL_API_KEY=(\S+)/);
    const tok = (await ask(`mutation { issueServiceToken(input: {apiKey: "${key}"}) }`)).json;
    const token = (tok.data!.issueServiceToken as { token: string }).token;
    expect(token).toMatch(/^eyJ/);
    // ...which unlocks the admin fields and mutations.
    const auth = { authorization: `Bearer ${token}` };
    const open = (await ask('{ users(first: 2) { id passwordHash } }', undefined, auth)).json;
    expect((open.data!.users as Record<string, string>[])[0]!.passwordHash).toMatch(/^\$2b\$12\$/);
    const job = (await ask('mutation { rotateKeys(input: {}) }', undefined, auth)).json;
    expect((job.data!.rotateKeys as { status: string }).status).toBe('queued');
  });

  it('answers batches, and the schema references only types it defines', async () => {
    const { trap, c } = setup();
    const r = await hit(trap, c, '/graphql', {
      method: 'POST',
      body: JSON.stringify([
        { query: '{ users(id: 1) { id } }' },
        { query: '{ invoices(id: 1) { id } }' },
      ]),
      contentType: 'application/json',
    });
    const batch = JSON.parse(r.body) as Gql[];
    expect(batch).toHaveLength(2);
    expect(batch[1]!.data!.invoices).toEqual([{ id: '1' }]);
    const intro = JSON.parse(
      (
        await hit(trap, c, '/graphql', {
          method: 'POST',
          body: JSON.stringify({ query: '{ __schema { types { name } } }' }),
          contentType: 'application/json',
        })
      ).body,
    ) as {
      data: {
        __schema: {
          types: {
            name: string;
            fields?: { type: { name: string | null; ofType?: { name: string } | null } }[];
          }[];
        };
      };
    };
    const types = intro.data.__schema.types;
    const defined = new Set(types.map((t) => t.name));
    for (const t of types)
      for (const f of t.fields ?? []) {
        const ref = f.type.name ?? f.type.ofType?.name;
        expect(defined.has(ref!), `${t.name} refers to ${ref}`).toBe(true);
      }
  });
});
