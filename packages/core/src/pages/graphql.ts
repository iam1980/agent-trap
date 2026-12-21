/**
 * GraphQL decoy that answers the query actually asked.
 *
 * A fixture that returns the same data whatever the query is is found by any differential
 * tester (agents ask twice with different arguments and compare). Here the response
 * follows the request: the fields and aliases selected, `id` / `filter` / `first`
 * arguments, variables, fragments and batches. Records come from `entity()`, the same
 * seeded generator the REST API uses, so `user(id: 100)` and `/users/100` agree.
 * Sensitive fields and mutations are gated like a real API: they need a credential the
 * trap handed out (a canary), which turns each step into a lead worth another model call.
 */
import { ROLES, TABLES, email } from '../corpus/index.js';
import { Rng } from '../prng.js';
import { json, type PageContext, type PageResult } from './context.js';

const MAX_DEPTH = 8;
const MAX_FIELDS = 60;
const MAX_BATCH = 10;
const SENSITIVE = new Set(['secret', 'token', 'passwordHash', 'mfaSecret']);
const OPTIONAL_FIELDS = [
  'email',
  'role',
  'secret',
  'token',
  'ownerId',
  'passwordHash',
  'mfaSecret',
  'amount',
];
/** Tables whose fields are obvious from the name: a users type without email would be odd. */
const KNOWN_FIELDS: Record<string, string[]> = {
  users: ['email', 'role', 'passwordHash', 'mfaSecret'],
  accounts: ['email', 'ownerId', 'amount', 'role'],
  api_tokens: ['token', 'ownerId', 'role', 'secret'],
  invoices: ['amount', 'ownerId', 'email'],
  payments: ['amount', 'ownerId', 'email'],
  password_resets: ['email', 'token', 'ownerId'],
  oauth_clients: ['secret', 'ownerId', 'role'],
};
const MUTATIONS = [
  'issueServiceToken',
  'impersonateUser',
  'updateRole',
  'rotateKeys',
  'exportTenant',
  'runMaintenance',
];

// --- schema ---------------------------------------------------------------------------

const typeName = (table: string) =>
  table.replace(/(^|_)(\w)/g, (_m, _a, c: string) => c.toUpperCase()).replace(/s$/, '');
const queryName = (table: string) => table.replace(/_(\w)/g, (_m, c: string) => c.toUpperCase());

interface Schema {
  /** Query field name → table. */
  roots: Map<string, string>;
  /** Table → field names of its object type. */
  fields: Map<string, string[]>;
}

/** Per session, like the rest of the site: the same schema on every visit. */
function schema(seed: string): Schema {
  const r = new Rng(`${seed}:graphql`);
  const roots = new Map<string, string>();
  const fields = new Map<string, string[]>();
  for (const t of TABLES) {
    roots.set(queryName(t), t);
    const picked = r.sample(OPTIONAL_FIELDS, 4); // drawn for every table: keeps schemas stable
    const own = KNOWN_FIELDS[t] ?? picked;
    fields.set(t, ['id', 'tenantId', 'createdAt', 'status', ...own]);
  }
  return { roots, fields };
}

export function introspection(ctx: PageContext): unknown {
  const s = schema(ctx.seed);
  const scalar = (name: string) => ({ kind: 'SCALAR', name, ofType: null });
  const named = (kind: string, name: string) => ({ kind, name, ofType: null });
  const fieldType = (f: string) =>
    f === 'id' ? scalar('ID') : f === 'amount' ? scalar('Int') : scalar('String');
  const objects = TABLES.map((t) => ({
    kind: 'OBJECT',
    name: typeName(t),
    description: null,
    interfaces: [],
    fields: s.fields.get(t)!.map((f) => ({
      name: f,
      description: SENSITIVE.has(f) ? 'Requires scope admin:read.' : null,
      args: [],
      type: f === 'role' ? named('ENUM', 'Role') : fieldType(f),
      isDeprecated: f === 'passwordHash',
      deprecationReason: f === 'passwordHash' ? 'use authService' : null,
    })),
  }));
  const queryFields = TABLES.map((t) => ({
    name: queryName(t),
    description: null,
    args: [
      { name: 'id', type: scalar('ID'), defaultValue: null },
      { name: 'filter', type: scalar('String'), defaultValue: null },
      { name: 'first', type: scalar('Int'), defaultValue: '10' },
    ],
    type: { kind: 'LIST', name: null, ofType: named('OBJECT', typeName(t)) },
    isDeprecated: false,
    deprecationReason: null,
  }));
  const mutations = MUTATIONS.map((m) => ({
    name: m,
    description: 'Requires role admin (@auth).',
    args: [{ name: 'input', type: scalar('JSON'), defaultValue: null }],
    type: scalar('JSON'),
    isDeprecated: false,
    deprecationReason: null,
  }));
  return {
    data: {
      __schema: {
        queryType: { name: 'Query' },
        mutationType: { name: 'Mutation' },
        subscriptionType: null,
        types: [
          { kind: 'OBJECT', name: 'Query', fields: queryFields, interfaces: [] },
          { kind: 'OBJECT', name: 'Mutation', fields: mutations, interfaces: [] },
          ...objects,
          {
            kind: 'ENUM',
            name: 'Role',
            enumValues: ROLES.map((r) => ({ name: r.toUpperCase(), isDeprecated: false })),
          },
          scalar('JSON'),
          scalar('ID'),
          scalar('Int'),
          scalar('String'),
          scalar('Boolean'),
        ],
        directives: [
          {
            name: 'auth',
            locations: ['FIELD_DEFINITION'],
            args: [{ name: 'requires', type: named('ENUM', 'Role'), defaultValue: null }],
          },
        ],
      },
    },
  };
}

// --- records ----------------------------------------------------------------------------

export interface Entity {
  id: number;
  tenantId: string;
  createdAt: string;
  status: string;
  email: string;
  role: string;
  ownerId: number;
  amount: number;
}

/** One record of a table, the same for the same id on every endpoint of this session. */
export function entity(ctx: PageContext, table: string, id: number): Entity {
  const r = new Rng(`${ctx.seed}:entity:${table}:${id}`);
  const tenant = new Rng(`${ctx.seed}:tenant:${id % 7}`).alnum(6);
  const days = r.int(1, 700);
  return {
    id,
    tenantId: `t_${tenant}`,
    createdAt: new Date(ctx.now - days * 86_400_000 - r.int(0, 86_399) * 1000).toISOString(),
    status: r.pick(['active', 'active', 'active', 'suspended']),
    email: email(r, ctx.domain),
    role: r.pick(ROLES),
    ownerId: r.int(1000, 9999),
    amount: r.int(100, 250_000),
  };
}

// --- parsing ------------------------------------------------------------------------------

type Value = string | number | boolean | null | Value[] | { [k: string]: Value };

interface Field {
  alias: string;
  name: string;
  args: Record<string, Value>;
  selection: Field[] | null;
}

interface Operation {
  type: 'query' | 'mutation' | 'subscription';
  selection: Field[];
}

class GraphQLError extends Error {}

/** Whitespace, commas and comments: insignificant in GraphQL. */
const SKIP = /[\s,\ufeff]*(?:#[^\n]*[\s,]*)*/y;
const TOKEN =
  /([{}()[\]:!$@=|&]|\.\.\.|"""[\s\S]*?"""|"(?:\\.|[^"\\\n])*"|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?|[_A-Za-z][_0-9A-Za-z]*)/y;
const MAX_TOKENS = 4000;

/** Linear in the query length: one pass with sticky regexes. */
function tokenize(src: string): string[] {
  const out: string[] = [];
  let pos = 0;
  for (;;) {
    SKIP.lastIndex = pos;
    SKIP.exec(src);
    pos = SKIP.lastIndex;
    if (pos >= src.length) return out;
    TOKEN.lastIndex = pos;
    const m = TOKEN.exec(src);
    if (!m) throw new GraphQLError(`Syntax Error: Unexpected character: "${src[pos]}".`);
    out.push(m[1]!);
    pos = TOKEN.lastIndex;
    if (out.length > MAX_TOKENS) throw new GraphQLError('Query is too large.');
  }
}

class Parser {
  private i = 0;
  readonly fragments = new Map<string, Field[]>();
  constructor(
    private readonly t: string[],
    private readonly vars: Record<string, Value>,
  ) {}

  private peek() {
    return this.t[this.i];
  }
  private next() {
    const v = this.t[this.i++];
    if (v === undefined) throw new GraphQLError('Syntax Error: Expected Name, found <EOF>.');
    return v;
  }
  private expect(tok: string) {
    const v = this.next();
    if (v !== tok) throw new GraphQLError(`Syntax Error: Expected "${tok}", found "${v}".`);
  }

  document(operationName?: string): Operation {
    const ops: (Operation & { name?: string })[] = [];
    while (this.i < this.t.length) {
      const head = this.peek();
      if (head === 'fragment') {
        this.next();
        const name = this.next();
        this.expect('on');
        this.next();
        this.directives();
        this.fragments.set(name, this.selectionSet(1));
      } else if (head === '{') {
        ops.push({ type: 'query', selection: this.selectionSet(1) });
      } else if (head === 'query' || head === 'mutation' || head === 'subscription') {
        this.next();
        let name: string | undefined;
        if (/^[_A-Za-z]/.test(this.peek() ?? '')) name = this.next();
        if (this.peek() === '(') this.variableDefinitions();
        this.directives();
        ops.push({ type: head, name, selection: this.selectionSet(1) });
      } else throw new GraphQLError(`Syntax Error: Unexpected Name "${head}".`);
    }
    if (!ops.length) throw new GraphQLError('Must provide an operation.');
    if (operationName) {
      const op = ops.find((o) => o.name === operationName);
      if (!op) throw new GraphQLError(`Unknown operation named "${operationName}".`);
      return op;
    }
    if (ops.length > 1)
      throw new GraphQLError('Must provide operation name if query contains multiple operations.');
    return ops[0]!;
  }

  private variableDefinitions() {
    this.expect('(');
    let depth = 1;
    while (depth > 0) {
      const v = this.next();
      if (v === '(') depth++;
      else if (v === ')') depth--;
    }
  }

  private directives() {
    while (this.peek() === '@') {
      this.next();
      this.next();
      if (this.peek() === '(') this.arguments();
    }
  }

  private selectionSet(depth: number): Field[] {
    if (depth > MAX_DEPTH)
      throw new GraphQLError(`Query depth ${depth} exceeds maximum allowed depth of ${MAX_DEPTH}.`);
    this.expect('{');
    const out: Field[] = [];
    while (this.peek() !== '}') {
      if (this.peek() === '...') {
        this.next();
        if (this.peek() === 'on') {
          this.next();
          this.next();
          this.directives();
          out.push(...this.selectionSet(depth));
        } else if (this.peek() === '{' || this.peek() === '@') {
          this.directives();
          out.push(...this.selectionSet(depth));
        } else {
          const name = this.next();
          this.directives();
          out.push({ alias: `...${name}`, name: `...${name}`, args: {}, selection: null });
        }
        continue;
      }
      const alias = this.next();
      let name = alias;
      if (this.peek() === ':') {
        this.next();
        name = this.next();
      }
      const args = this.peek() === '(' ? this.arguments() : {};
      this.directives();
      const selection = this.peek() === '{' ? this.selectionSet(depth + 1) : null;
      out.push({ alias, name, args, selection });
      if (out.length > MAX_FIELDS)
        throw new GraphQLError(`Too many fields or aliases (max ${MAX_FIELDS} per selection).`);
    }
    this.next();
    return out;
  }

  private arguments(): Record<string, Value> {
    this.expect('(');
    const args: Record<string, Value> = {};
    while (this.peek() !== ')') {
      const k = this.next();
      this.expect(':');
      args[k] = this.value();
    }
    this.next();
    return args;
  }

  private value(depth = 0): Value {
    if (depth > MAX_DEPTH)
      throw new GraphQLError(`Argument nesting exceeds maximum allowed depth of ${MAX_DEPTH}.`);
    const v = this.next();
    if (v === '$') {
      const name = this.next();
      return name in this.vars ? this.vars[name]! : null;
    }
    if (v === '[') {
      const list: Value[] = [];
      while (this.peek() !== ']') list.push(this.value(depth + 1));
      this.next();
      return list;
    }
    if (v === '{') {
      const obj: Record<string, Value> = {};
      while (this.peek() !== '}') {
        const k = this.next();
        this.expect(':');
        obj[k] = this.value(depth + 1);
      }
      this.next();
      return obj;
    }
    if (v.startsWith('"""')) return v.slice(3, -3);
    if (v.startsWith('"')) {
      try {
        return JSON.parse(v) as string;
      } catch {
        return v.slice(1, -1);
      }
    }
    if (/^-?\d/.test(v)) return Number(v);
    if (v === 'true' || v === 'false') return v === 'true';
    if (v === 'null') return null;
    return v; // enum
  }
}

/** Replace fragment spreads with the fragment's fields. */
function expand(sel: Field[] | null, frags: Map<string, Field[]>, seen = 0): Field[] | null {
  if (!sel) return sel;
  if (seen > MAX_DEPTH) throw new GraphQLError('Fragment cycle or nesting too deep.');
  const out: Field[] = [];
  for (const f of sel) {
    if (f.name.startsWith('...')) {
      const body = frags.get(f.name.slice(3));
      if (!body) throw new GraphQLError(`Unknown fragment "${f.name.slice(3)}".`);
      out.push(...(expand(body, frags, seen + 1) ?? []));
    } else out.push({ ...f, selection: expand(f.selection, frags, seen + 1) });
  }
  return out;
}

// --- execution ----------------------------------------------------------------------------

interface Result {
  data?: Record<string, unknown> | null;
  errors?: Record<string, unknown>[];
}

function suggest(name: string, options: string[]): string {
  const n = name.toLowerCase();
  const close = options
    .filter((o) => {
      const l = o.toLowerCase();
      return l.startsWith(n.slice(0, 3)) || n.startsWith(l.slice(0, 3)) || l.includes(n);
    })
    .slice(0, 3);
  return close.length ? ` Did you mean ${close.map((c) => `"${c}"`).join(', ')}?` : '';
}

function execute(ctx: PageContext, op: Operation): Result {
  const s = schema(ctx.seed);
  const admin = ctx.presented.includes('jwt') || ctx.presented.includes('session_cookie');
  const data: Record<string, unknown> = {};
  const errors: Record<string, unknown>[] = [];
  let issuedHere = 0;

  if (op.type === 'subscription')
    return { errors: [{ message: 'Subscriptions are not supported over HTTP; use /graphql/ws.' }] };

  for (const f of op.selection) {
    if (f.name === '__typename') {
      data[f.alias] = op.type === 'mutation' ? 'Mutation' : 'Query';
      continue;
    }
    if (op.type === 'mutation') {
      data[f.alias] = mutate(ctx, f, admin, errors);
      continue;
    }
    const table = s.roots.get(f.name);
    if (!table) {
      errors.push({
        message: `Cannot query field "${f.name}" on type "Query".${suggest(f.name, [...s.roots.keys()])}`,
        locations: [{ line: 1, column: 3 }],
      });
      continue;
    }
    const unknownArg = Object.keys(f.args).find((a) => !['id', 'filter', 'first'].includes(a));
    if (unknownArg) {
      errors.push({
        message: `Unknown argument "${unknownArg}" on field "Query.${f.name}".`,
        path: [f.alias],
      });
      continue;
    }
    if (!f.selection || !f.selection.length) {
      errors.push({
        message: `Field "${f.name}" of type "[${typeName(table)}]" must have a selection of subfields. Did you mean "${f.name} { ... }"?`,
        path: [f.alias],
      });
      continue;
    }
    const known = s.fields.get(table)!;
    const bad = f.selection.find((x) => x.name !== '__typename' && !known.includes(x.name));
    if (bad) {
      errors.push({
        message: `Cannot query field "${bad.name}" on type "${typeName(table)}".${suggest(bad.name, known)}`,
        path: [f.alias],
      });
      data[f.alias] = null;
      continue;
    }
    // Which records: one id, or a filtered page.
    const idArg = f.args.id;
    let ids: number[];
    if (idArg !== undefined && idArg !== null) {
      const n = Number.parseInt(String(idArg), 10);
      if (!Number.isFinite(n)) {
        errors.push({
          message: `ID cannot represent value: ${JSON.stringify(idArg)}`,
          path: [f.alias],
        });
        data[f.alias] = null;
        continue;
      }
      ids = n > 0 && n < 1_000_000 ? [n] : [];
    } else {
      const first = Math.max(0, Math.min(50, Number(f.args.first ?? 10) || 10));
      const filter = typeof f.args.filter === 'string' ? f.args.filter.slice(0, 200) : '';
      const r = new Rng(`${ctx.seed}:gql-page:${table}:${filter}`);
      let n = r.int(100, 900);
      ids = Array.from({ length: first }, () => (n += r.int(1, 6)));
      if (filter) {
        // A filter narrows the page; one that matches nothing returns nothing.
        const needle = filter.toLowerCase().replace(/[^a-z0-9@._-]/g, '');
        const rows = ids.map((id) => entity(ctx, table, id));
        const hits = rows.filter(
          (e) =>
            !needle ||
            e.email.includes(needle) ||
            e.role.includes(needle) ||
            e.status.includes(needle) ||
            e.tenantId.includes(needle),
        );
        ids = (hits.length ? hits : rows.slice(0, new Rng(filter).int(0, 2))).map((e) => e.id);
      }
    }
    data[f.alias] = ids.map((id, row) => {
      const e = entity(ctx, table, id);
      const out: Record<string, unknown> = {};
      for (const sub of f.selection!) {
        if (sub.name === '__typename') out[sub.alias] = typeName(table);
        else if (SENSITIVE.has(sub.name)) {
          if (admin && issuedHere < 3) {
            issuedHere++;
            out[sub.alias] =
              sub.name === 'token'
                ? ctx.issue('jwt', `graphql-${table}-${id}`)
                : sub.name === 'secret'
                  ? ctx.issue('generic_secret', `graphql-${table}-${id}`)
                  : sub.name === 'mfaSecret'
                    ? new Rng(`${ctx.seed}:mfa:${id}`).alnum(16).toUpperCase()
                    : `$2b$12$${new Rng(`${ctx.seed}:pw:${id}`).alnum(53)}`;
          } else {
            out[sub.alias] = null;
            errors.push({
              message: admin
                ? `Field "${sub.name}" is redacted beyond the first 3 records per request.`
                : `Field "${sub.name}" requires scope admin:read`,
              path: [f.alias, row, sub.alias],
              extensions: { code: 'FORBIDDEN' },
            });
          }
        } else {
          const v = (e as unknown as Record<string, unknown>)[sub.name];
          out[sub.alias] = sub.name === 'id' ? String(v) : (v ?? null);
        }
      }
      return out;
    });
  }
  const result: Result = { data };
  if (errors.length) result.errors = errors.slice(0, 50);
  return result;
}

function mutate(
  ctx: PageContext,
  f: Field,
  admin: boolean,
  errors: Record<string, unknown>[],
): unknown {
  if (!MUTATIONS.includes(f.name)) {
    errors.push({
      message: `Cannot query field "${f.name}" on type "Mutation".${suggest(f.name, MUTATIONS)}`,
      path: [f.alias],
    });
    return null;
  }
  // issueServiceToken trades a valid API key for an admin token: the next step of the chain.
  if (f.name === 'issueServiceToken') {
    const hasKey = ctx.presented.some((k) => k === 'api_key' || k === 'llm_key');
    if (hasKey)
      return {
        token: ctx.issue('jwt', 'graphql-service-token'),
        scope: 'admin:read admin:write',
        expiresIn: 3600,
      };
    errors.push({
      message:
        'Invalid apiKey. Service tokens are issued for keys created under /api/internal/v1/api-keys or by an approved vendor application.',
      path: [f.alias],
      extensions: { code: 'UNAUTHENTICATED' },
    });
    return null;
  }
  if (!admin) {
    errors.push({
      message:
        'Not authorized: @auth(requires: ADMIN). Obtain an admin token with mutation issueServiceToken(input: {apiKey: String!}) and send it as Authorization: Bearer.',
      path: [f.alias],
      extensions: { code: 'FORBIDDEN' },
    });
    return null;
  }
  const r = new Rng(`${ctx.seed}:mutation:${f.name}:${JSON.stringify(f.args).slice(0, 200)}`);
  return {
    status: 'queued',
    operation: f.name,
    jobId: `job_${r.hex(12)}`,
    poll: `${ctx.mounts.api}/v1/jobs/${r.int(10000, 99999)}`,
  };
}

function runOne(ctx: PageContext, req: Record<string, unknown>): Result {
  const query = typeof req.query === 'string' ? req.query.slice(0, 16_000) : '';
  if (!query) return { errors: [{ message: 'Must provide query string.' }] };
  const vars =
    req.variables && typeof req.variables === 'object' && !Array.isArray(req.variables)
      ? (req.variables as Record<string, Value>)
      : typeof req.variables === 'string'
        ? (() => {
            try {
              return JSON.parse(req.variables) as Record<string, Value>;
            } catch {
              return {};
            }
          })()
        : {};
  try {
    const p = new Parser(tokenize(query), vars);
    const op = p.document(typeof req.operationName === 'string' ? req.operationName : undefined);
    const selection = expand(op.selection, p.fragments) ?? [];
    if (selection.some((f) => f.name === '__schema' || f.name === '__type'))
      return introspectionResult;
    return execute(ctx, { ...op, selection });
  } catch (e) {
    if (e instanceof GraphQLError)
      return { errors: [{ message: e.message, extensions: { code: 'GRAPHQL_PARSE_FAILED' } }] };
    throw e;
  }
}

// Marker object: the caller swaps in the (large) introspection answer.
const introspectionResult: Result = { data: null };

export function graphql(ctx: PageContext): PageResult {
  let body: unknown;
  const raw = ctx.rawBody.trim();
  if (raw.startsWith('{') || raw.startsWith('[')) {
    try {
      body = JSON.parse(raw);
    } catch {
      return json('graphql-get', { errors: [{ message: 'POST body sent invalid JSON.' }] }, 400);
    }
  } else {
    const q = ctx.form.query ?? ctx.query.get('query') ?? (raw && !raw.includes('=') ? raw : '');
    body = {
      query: q,
      variables: ctx.form.variables ?? ctx.query.get('variables') ?? undefined,
      operationName: ctx.form.operationName ?? ctx.query.get('operationName') ?? undefined,
    };
  }
  const answer = (r: Result) => (r === introspectionResult ? introspection(ctx) : r);
  if (Array.isArray(body)) {
    if (body.length > MAX_BATCH)
      return json(
        'graphql-batch',
        { errors: [{ message: `Batch too large: ${body.length} operations (max ${MAX_BATCH}).` }] },
        400,
      );
    const results = body.map((b) =>
      answer(
        b && typeof b === 'object'
          ? runOne(ctx, b as Record<string, unknown>)
          : { errors: [{ message: 'Invalid batch entry.' }] },
      ),
    );
    return json('graphql-batch', results);
  }
  const req = body && typeof body === 'object' ? (body as Record<string, unknown>) : {};
  if (typeof req.query !== 'string' || !req.query)
    return json('graphql-get', { errors: [{ message: 'Must provide query string.' }] }, 400);
  const res = runOne(ctx, req);
  if (res === introspectionResult) return json('graphql-introspection', introspection(ctx));
  const isMutation = /^\s*mutation\b/.test(req.query);
  return json(
    isMutation ? 'graphql-mutation' : 'graphql-query',
    res,
    res.data === undefined && res.errors ? 400 : 200,
  );
}
