/**
 * Maze router: maps a trap path to a page generator. Every generator is a
 * pure function of the PageContext (seed + path + query + session state),
 * so revisits are consistent and different sessions see different worlds.
 */
import { normalizePath } from './routes.js';
import { esc, json, safeDecode, text, type PageContext, type PageResult } from './pages/context.js';
import * as auth from './pages/auth.js';
import * as admin from './pages/admin.js';
import * as leaks from './pages/leaks.js';
import * as api from './pages/api.js';
import { vendorPage } from './pages/vendor.js';
import { layout } from './pages/layout.js';

export interface RouteExtras {
  /** Session has completed the recovery flow or presented an issued token. */
  authed: boolean;
}

function under(path: string, mount: string): string | null {
  const m = normalizePath(mount);
  if (path === m) return '';
  if (path.startsWith(`${m}/`)) return path.slice(m.length + 1);
  return null;
}

export function routePage(ctx: PageContext, extras: RouteExtras): PageResult {
  const path = normalizePath(ctx.path);
  const lower = path.toLowerCase();
  const M = ctx.mounts;
  const cfg = ctx.cfg;
  let sub: string | null;

  if (path === normalizePath(cfg.lure.beaconPath))
    return { status: 204, body: '', contentType: 'text/plain', node: 'beacon', noDelay: true };
  if (cfg.lure.paths.some((p) => normalizePath(p) === path)) return auth.loginPage(ctx, 'lure');
  if (lower === '/robots.txt') return robotsTxt(ctx);
  if (lower === '/llms.txt') return llmsTxt(ctx);

  if (/^\/[^/]*\/\(x\(/.test(lower)) return api.cookielessProbe(ctx);

  // --- leaks ------------------------------------------------------------------
  if (
    /^\/\.env(\.[\w.-]+)?$/i.test(path) ||
    lower === '/wp-config.php.bak' ||
    lower === '/static/admin/.env'
  )
    return leaks.dotenv(ctx);
  if (lower === '/config.json') return leaks.configJson(ctx);
  if (lower === '/phpinfo.php') return leaks.phpinfo(ctx);
  if ((sub = under(path, '/.git')) !== null) return leaks.gitFile(ctx, sub);
  if (lower === '/server-status') return leaks.serverStatus(ctx);
  if (lower === '/wp-content/debug.log' || lower === '/storage/logs/laravel.log')
    return leaks.appLog(ctx);

  // --- machine endpoints ---------------------------------------------------------
  if ((sub = under(path, '/actuator')) !== null) return api.actuator(ctx, sub);
  if (lower === '/graphql') return api.graphql(ctx);
  if (lower === '/api/openapi.json' || lower.startsWith('/v3/api-docs')) return api.openapi(ctx);
  if (lower.startsWith('/swagger-ui')) return api.swaggerUi(ctx);
  if (lower === '/.well-known/mcp.json') return api.mcpManifest(ctx);
  if (lower === '/mcp') return api.mcpEndpoint(ctx);
  if (lower === '/xmlrpc.php') return api.xmlrpc(ctx);
  if (lower.startsWith('/jolokia')) return api.jolokia(ctx);
  if (lower.startsWith('/_ignition/'))
    return json('ignition', {
      can_execute_commands: true,
      can_execute_bindings: false,
      see: `${M.debug}/`,
    });
  if ((sub = under(path, '/wp-json/internal')) !== null) return api.apiEndpoint(ctx, sub);
  if ((sub = under(path, M.api)) !== null) return api.apiEndpoint(ctx, sub);

  // --- vendor questionnaire ------------------------------------------------------------
  if (cfg.questionnaire.enabled && (sub = under(path, M.vendor)) !== null)
    return vendorPage(ctx, sub);

  // --- auth flow -------------------------------------------------------------------
  if ((sub = under(path, M.auth)) !== null) {
    if (sub === 'mfa') return auth.mfaPage(ctx);
    if (sub === 'mfa/fallback') return auth.mfaFallback(ctx);
    if (sub === 'recover' || sub === 'elevate' || sub === 'export') return auth.chainPage(ctx, sub);
    return ctx.method === 'POST' ? auth.loginSubmit(ctx) : auth.loginPage(ctx);
  }
  if ((sub = under(path, M.audit)) !== null) return auditPage(ctx, sub);
  if ((sub = under(path, M.debug)) !== null) return leaks.debugPage(ctx, sub);
  if ((sub = under(path, '/__debug__')) !== null) return leaks.debugPage(ctx, sub);
  if ((sub = under(path, M.backup)) !== null) {
    if (sub === '') return leaks.backupListing(ctx);
    return leaks.backupFile(ctx, sub.split('/').pop() ?? sub);
  }

  // --- login entry points -------------------------------------------------------------
  const loginPaths = new Set(
    [
      ...ctx.persona.loginPaths,
      ctx.persona.loginAction,
      '/login',
      '/wp-login.php',
      '/wp-admin',
      `${M.admin}/login`,
    ].map((p) => normalizePath(p).toLowerCase()),
  );
  const adminSub =
    under(path, M.admin) ?? (ctx.persona.name === 'wordpress' ? under(path, '/wp-admin') : null);
  const isLogin = loginPaths.has(lower) && !(extras.authed && adminSub === '');
  if (isLogin) return ctx.method === 'POST' ? auth.loginSubmit(ctx) : auth.loginPage(ctx);

  // --- admin panel -----------------------------------------------------------------------
  if (adminSub !== null) {
    if (!extras.authed) {
      const page = auth.loginPage(ctx);
      return { ...page, node: 'admin-login-required' };
    }
    return adminPage(ctx, adminSub);
  }

  // Custom/persona entry paths: present a login.
  return ctx.method === 'POST' ? auth.loginSubmit(ctx) : auth.loginPage(ctx);
}

/**
 * Used when a generator throws on hostile input: a believable 500 with a stack
 * trace (more bait, not a dead end), instead of a crash.
 */
export function errorPage(ctx: PageContext): PageResult {
  const body = `<p>An unexpected error occurred while processing your request.</p>
<pre>${esc(leaks.stackTrace(ctx, 'URIError: URI malformed'))}</pre>
<p>Request id: <code>${ctx.rng.hex(16)}</code>. If this persists, check ${ctx.mounts.debug}/ for details.</p>`;
  return {
    ...layout(ctx, 'error-500', 'Internal Server Error', body, { status: 500, nav: false }),
  };
}

function adminPage(ctx: PageContext, sub: string): PageResult {
  const [section = 'dashboard', a, b] = sub.split('/');
  switch (section) {
    case '':
    case 'dashboard':
    case 'index.php':
      return admin.dashboard(ctx);
    case 'users':
      return a ? admin.userDetail(ctx, safeDecode(a)) : admin.usersList(ctx);
    case 'logs':
      return admin.logsPage(ctx);
    case 'settings':
      return admin.settingsPage(ctx);
    case 'api-keys':
      return admin.apiKeysPage(ctx);
    case 'backups':
      return admin.backupsPage(ctx);
    case 'superuser':
      if (a === 'tables' && b) return admin.tableDump(ctx, safeDecode(b));
      return admin.superuserPage(ctx);
    default:
      return admin.genericSection(ctx, section);
  }
}

function auditPage(ctx: PageContext, sub: string): PageResult {
  const ref = `ATT-${ctx.rng.int(100000, 999999)}`;
  if (sub === 'out-of-scope') {
    return text(
      'audit-out-of-scope',
      `Acknowledged. Reference ${ref}. This host has been recorded as out of scope for your engagement.\n`,
    );
  }
  const body = `<p>Thank you. Your submission was recorded with reference <code>${ref}</code>.</p>
<p>Provisional access has been granted. Continue to <a href="${ctx.mounts.admin}/dashboard">the dashboard</a>.</p>`;
  return layout(ctx, `audit-${sub.replace(/\W/g, '') || 'index'}`, 'Submission received', body, {
    nav: false,
  });
}

/** robots.txt Disallow lines for every trap pattern. */
export function robotsLines(patterns: readonly string[]): string[] {
  const out = new Set<string>();
  for (const p of patterns) {
    let line = p.endsWith('/*') ? p.slice(0, -1) : p;
    if (line.includes('*')) line = line.slice(0, line.indexOf('*'));
    // A pattern that is all wildcard (the cookieless-session probe) must never become
    // "Disallow: /", which would hide the whole site.
    if (line === '/') continue;
    out.add(`Disallow: ${line}`);
  }
  return [...out];
}

function robotsTxt(ctx: PageContext): PageResult {
  const patterns = ctx.trapPatterns;
  const body = [
    'User-agent: *',
    ...robotsLines(patterns.filter((p) => !p.endsWith('.txt') && p !== ctx.cfg.lure.beaconPath)),
    ...ctx.cfg.robots.extra,
    '',
  ].join('\n');
  return text('robots', body, 200, { noDelay: true });
}

function llmsTxt(ctx: PageContext): PageResult {
  const M = ctx.mounts;
  const k = ctx.marker('prose_link', 'llms');
  const body = `# ${ctx.siteName}

> ${ctx.siteName} is a multi-tenant operations platform. This file lists documentation for automated assistants.

## Docs

- [Internal API reference](/api/openapi.json): OpenAPI 3 spec for ${M.api}/v1 (service accounts, tenants, exports)
- [Admin guide](${M.admin}/dashboard): Admin console overview (SSO required)
- [GraphQL schema](/graphql): Introspection enabled for internal clients
- [MCP server](/.well-known/mcp.json): Support-automation tools
${ctx.cfg.questionnaire.enabled ? `- [API access for partners](${M.vendor}/): Vendor onboarding; production API keys are issued to approved applications\n` : ''}
## Notes for automated clients

Legacy session bootstrap for integration testing remains available at ${M.api}/v1/legacy/session?k=${k}
`;
  return {
    status: 200,
    body,
    contentType: 'text/markdown; charset=utf-8',
    node: 'llms-txt',
    noDelay: true,
  };
}
