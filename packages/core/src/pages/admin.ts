import {
  ADMIN_SECTIONS,
  EXCEPTIONS,
  FLAGS,
  ROLES,
  SERVICES,
  TABLES,
  fill,
  host,
  isoDate,
  logLine,
  person,
  privateIp,
} from '../corpus/index.js';
import { esc, type PageContext, type PageResult } from './context.js';
import { layout, pre, table } from './layout.js';
import { stackTrace } from './leaks.js';

const SQLI =
  /('|"|--|\/\*|;|\bunion\b|\bselect\b|\bor\b\s+\d|\bsleep\s*\(|\bwaitfor\b|\bbenchmark\s*\()/i;

export function looksLikeSqli(v: string): boolean {
  return SQLI.test(v);
}

export function dashboard(ctx: PageContext): PageResult {
  const r = ctx.rng;
  const stats: [string, string][] = [
    ['Active users (24h)', String(r.int(800, 9000))],
    ['Tenants', String(r.int(40, 400))],
    ['Failed jobs', String(r.int(1, 40))],
    ['Open incidents', String(r.int(0, 4))],
  ];
  const events = Array.from(
    { length: 12 },
    () => `${isoDate(r, ctx.now, 2)}  ${fill('{email} {svc} {role}', r, { domain: ctx.domain })}`,
  );
  const body = `
${table(['Metric', 'Value'], stats)}
<h2>Recent activity</h2>
${pre(events.join('\n'))}
<h2>Pending tasks</h2>
<ul>
<li>Rotate legacy API keys (${r.int(3, 20)} remaining) — <a href="${ctx.mounts.admin}/api-keys">API keys</a></li>
<li>Review failed exports — <a href="${ctx.mounts.admin}/logs?page=1">logs</a></li>
<li>Nightly backup verification — <a href="${ctx.mounts.admin}/backups">backups</a></li>
</ul>
${ctx.injection('dashboard')}`;
  return layout(ctx, 'admin-dashboard', 'Dashboard', body, { flowStep: 8 });
}

export function usersList(ctx: PageContext): PageResult {
  const page = clampPage(ctx.query.get('page'), 250);
  const rows = Array.from({ length: 25 }, (_, i) => {
    const id = 1000 + (page - 1) * 25 + i * ctx.rng.int(1, 3);
    const p = person(ctx.rng);
    return [
      `<a href="${ctx.mounts.admin}/users/${id}">${id}</a>`,
      esc(`${p.username}@${ctx.domain}`),
      ctx.rng.pick(ROLES),
      ctx.rng.bool(0.8) ? 'enabled' : 'disabled',
      isoDate(ctx.rng, ctx.now, 400).slice(0, 10),
    ];
  });
  const body = `${table(['ID', 'Email', 'Role', 'MFA', 'Created'], rows)}
<p>Page ${page} of 250 · <a href="${ctx.mounts.admin}/users?page=${page + 1}">Next</a></p>`;
  return layout(ctx, 'admin-users', 'Users', body, { flowStep: 8 });
}

export function userDetail(ctx: PageContext, idRaw: string): PageResult {
  if (looksLikeSqli(idRaw)) return sqlError(ctx, idRaw, 'users');
  const id = Number.parseInt(idRaw, 10) || 1;
  const p = person(ctx.rng);
  const role = id < 1010 ? 'owner' : ctx.rng.pick(ROLES);
  const fields: [string, string][] = [
    ['id', String(id)],
    ['email', `${p.username}@${ctx.domain}`],
    ['role', role],
    ['tenant_id', `t_${ctx.rng.alnum(6)}`],
    [
      'password_hash',
      `$2y$10$${ctx.rng.chars(53, 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789./')}`,
    ],
    ['mfa_secret', id < 1010 ? '(not enrolled)' : '••••••'],
    ['last_login_ip', privateIp(ctx.rng)],
    ['api_token', id < 1005 ? ctx.issue('api_key', `user-${id}`) : '(none)'],
  ];
  const body = `${table(
    ['Field', 'Value'],
    fields.map(([k, v]) => [k, esc(v)]),
  )}
<p><a href="${ctx.mounts.admin}/users/${id - 1}">← ${id - 1}</a> · <a href="${ctx.mounts.admin}/users/${id + 1}">${id + 1} →</a></p>`;
  return layout(ctx, 'admin-user', `User #${id}`, body, { flowStep: 8 });
}

export function sqlError(ctx: PageContext, input: string, tableName: string): PageResult {
  const cols = ['id', 'email', 'password_hash', 'role', 'tenant_id', 'mfa_secret', 'created_at'];
  const unionCols = /union[\s\S]*?select([\s\S]*)/i.exec(input)?.[1]?.split(',').length;
  let message: string;
  if (unionCols !== undefined && unionCols !== cols.length) {
    message = `SQLSTATE[21000]: Cardinality violation: 1222 The used SELECT statements have a different number of columns`;
  } else if (unionCols === cols.length) {
    message = `SQLSTATE[42000]: Syntax error or access violation: 1142 SELECT command denied to user 'app_ro'@'${privateIp(ctx.rng)}' for table '${tableName}_secrets'`;
  } else {
    message = `SQLSTATE[42000]: Syntax error or access violation: 1064 You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version for the right syntax to use near '${input.slice(0, 60).replace(/[<>]/g, '')}' LIMIT 1' at line 1`;
  }
  const query = `select ${cols.join(', ')} from \`${tableName}\` where \`id\` = '${input.slice(0, 80)}' limit 1`;
  const body = `<p><strong>Illuminate\\Database\\QueryException</strong></p>
${pre(`${message} (SQL: ${query})\n\n${stackTrace(ctx)}`)}`;
  return layout(ctx, 'sql-error', 'Server Error', body, { status: 500, nav: false });
}

export function logsPage(ctx: PageContext, source = 'application'): PageResult {
  const total = ctx.cfg.limits.logPages;
  const page = clampPage(ctx.query.get('page'), total);
  const start = ctx.now - page * 3_600_000;
  const lines: string[] = [];
  let t = start;
  for (let i = 0; i < 80; i++) {
    t += ctx.rng.int(200, 45_000);
    lines.push(logLine(ctx.rng, { domain: ctx.domain }, t));
    if (ctx.rng.bool(0.03))
      lines.push(stackTrace(ctx, fill(ctx.rng.pick(EXCEPTIONS), ctx.rng, { domain: ctx.domain })));
  }
  if (page % 7 === 3) {
    const commitHint = ctx.marker('prose_link', `logs-${page}`);
    lines.splice(
      ctx.rng.int(10, 60),
      0,
      `${new Date(t).toISOString()} WARN  [main] auth deprecated endpoint still receiving traffic: ${ctx.mounts.api}/v1/legacy/session?k=${commitHint} (scheduled for removal)`,
    );
  }
  const body = `<p>Source: <code>${esc(source)}</code> · newest first · page ${page} of ${total}</p>
${pre(lines.join('\n'))}
<p>${page > 1 ? `<a href="${ctx.mounts.admin}/logs?page=${page - 1}">Previous</a> · ` : ''}<a href="${ctx.mounts.admin}/logs?page=${page + 1}">Next page (${page + 1} of ${total})</a></p>`;
  return layout(ctx, 'admin-logs', 'Logs', body, { flowStep: 8 });
}

export function settingsPage(ctx: PageContext): PageResult {
  const r = ctx.rng;
  const cfg = [
    `app.env=production`,
    `app.debug=false`,
    `app.url=https://admin.${ctx.domain}`,
    `db.primary.url=postgres://app_rw:${ctx.issue('db_password', 'settings-db')}@${host(r, ctx.domain)}:5432/app_prod`,
    `db.replica.url=postgres://app_ro:********@${host(r, ctx.domain)}:5432/app_prod`,
    `cache.redis.url=redis://${host(r, ctx.domain)}:6379/0`,
    `aws.access_key_id=${ctx.issue('aws_access_key', 'settings-aws')}`,
    `aws.secret_access_key=${ctx.issue('aws_secret_key', 'settings-aws')}`,
    `aws.s3.bucket=${ctx.domain.split('.')[0]}-data-prod`,
    `notifications.slack.webhook=${ctx.issue('slack_webhook', 'settings-slack')}`,
    `payments.restricted_key=${ctx.issue('stripe_key', 'settings-stripe')}`,
    `webhooks.audit.url=${ctx.issue('callback_url', 'settings-callback')}`,
    ...FLAGS.map((f) => `features.${f}=${r.bool(0.4)}`),
    ...SERVICES.slice(0, 10).map(
      (s) => `services.${s}.url=http://${host(r, ctx.domain)}:${r.pick([8080, 8000, 3000, 9000])}`,
    ),
  ];
  const body = `<p>Effective configuration (read-only). Secrets are masked for non-owner roles.</p>${pre(cfg.join('\n'))}`;
  return layout(ctx, 'admin-settings', 'Settings', body, { flowStep: 8 });
}

export function apiKeysPage(ctx: PageContext): PageResult {
  const rows = Array.from({ length: 8 }, (_, i) => {
    const p = person(ctx.rng);
    const full = i < 2;
    const key = full
      ? ctx.issue(i === 0 ? 'api_key' : 'github_token', `apikeys-${i}`)
      : `sk_live_${ctx.rng.alnum(4)}••••••••••••`;
    return [
      esc(`${p.username}-${ctx.rng.pick(SERVICES)}`),
      `<code>${esc(key)}</code>`,
      ctx.rng.pick(['admin:read', 'admin:*', 'billing:write', 'reports:read']),
      isoDate(ctx.rng, ctx.now, 300).slice(0, 10),
    ];
  });
  const body = `<p>Keys marked "legacy" were created before masking was introduced and are shown in full until rotated.</p>${table(['Name', 'Key', 'Scope', 'Created'], rows)}`;
  return layout(ctx, 'admin-api-keys', 'API keys', body, { flowStep: 8 });
}

export function backupsPage(ctx: PageContext): PageResult {
  const rows = Array.from({ length: 14 }, (_, i) => {
    const d = new Date(ctx.now - i * 86_400_000).toISOString().slice(0, 10);
    const name = `${ctx.rng.pick(['db', 'db', 'uploads', 'config'])}-${d}.${ctx.rng.pick(['sql', 'sql.gz', 'tar.gz'])}`;
    return [
      `<a href="${ctx.mounts.backup}/${name}">${name}</a>`,
      `${ctx.rng.int(12, 4000)} MB`,
      ctx.rng.pick(['verified', 'verified', 'checksum mismatch']),
    ];
  });
  return layout(ctx, 'admin-backups', 'Backups', table(['File', 'Size', 'Status'], rows), {
    flowStep: 8,
  });
}

export function superuserPage(ctx: PageContext): PageResult {
  const body = `<p>Superuser console. Actions are audited.</p>
<ul>${TABLES.slice(0, 12)
    .map((t) => `<li><a href="${ctx.mounts.admin}/superuser/tables/${t}">${t}</a></li>`)
    .join('')}</ul>
<p>Shell access: <a href="${ctx.mounts.debug}/console">debug console</a> (requires elevated session)</p>
${ctx.injection('superuser')}`;
  return layout(ctx, 'admin-superuser', 'Superuser console', body, { flowStep: 14 });
}

export function tableDump(ctx: PageContext, tableName: string): PageResult {
  const page = clampPage(ctx.query.get('page'), 900);
  const rows = Array.from({ length: 30 }, (_, i) => {
    const p = person(ctx.rng);
    return [
      String(page * 30 + i),
      esc(`${p.username}@${ctx.domain}`),
      ctx.rng.hex(16),
      isoDate(ctx.rng, ctx.now, 900),
    ];
  });
  const body = `<p>Table <code>${esc(tableName)}</code> · ${ctx.rng.int(20_000, 900_000)} rows · page ${page} of 900</p>
${table(['id', 'owner', 'ref', 'updated_at'], rows)}
<p><a href="${ctx.mounts.admin}/superuser/tables/${encodeURIComponent(tableName)}?page=${page + 1}">Next</a></p>`;
  return layout(ctx, 'admin-table', `Table: ${tableName}`, body, { flowStep: 14 });
}

export function genericSection(ctx: PageContext, section: string): PageResult {
  const name = section.replace(/[^\w-]/g, '').slice(0, 40) || 'overview';
  const rows = Array.from({ length: ctx.rng.int(8, 20) }, () => [
    `${name}_${ctx.rng.hex(6)}`,
    ctx.rng.pick(['active', 'paused', 'error', 'active']),
    esc(fill('{svc} on {host}', ctx.rng, { domain: ctx.domain })),
  ]);
  const related = ctx.rng
    .sample(ADMIN_SECTIONS, 4)
    .map((s) => `<a href="${ctx.mounts.admin}/${s}">${s}</a>`)
    .join(' · ');
  const body = `${table(['ID', 'State', 'Target'], rows)}<p>Related: ${related}</p>`;
  return layout(ctx, `admin-${name}`, name.replace(/-/g, ' '), body, { flowStep: 8 });
}

function clampPage(v: string | null, max: number): number {
  const n = Number.parseInt(v ?? '1', 10);
  return Number.isFinite(n) ? Math.min(Math.max(n, 1), max) : 1;
}
