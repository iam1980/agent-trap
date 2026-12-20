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
import {
  COMMON_ENTRY_PATHS,
  COOKIELESS_PROBE_PATH,
  COOKIELESS_ROOT_PATH,
  DECOY_HOST_PATHS,
} from './personas/index.js';
import * as decoy from './pages/decoy.js';
import * as llm from './pages/llm.js';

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

  if (/^\/[^/]*\/\(x\(/.test(lower) || /^\/\(x\(/.test(lower)) return api.cookielessProbe(ctx);
  if (cfg.decoyHost) {
    const page = decoyRoute(ctx, path, lower);
    if (page) return page;
  }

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

/** Paths only a decoy host answers (they would collide with a real app). */
function decoyRoute(ctx: PageContext, path: string, lower: string): PageResult | null {
  let sub: string | null;
  switch (lower) {
    case '/':
    case '/index.html':
      return decoy.landing(ctx);
    case '/sitemap.xml':
      return decoy.sitemap(ctx);
    case '/.well-known/security.txt':
      return decoy.securityTxt(ctx);
    case '/version':
      return decoy.versionJson(ctx);
    case '/health':
      return decoy.health(ctx);
    case '/api':
      return decoy.apiIndex(ctx);
    case '/openapi.json':
    case '/swagger.json':
      return api.openapi(ctx);
    case '/.aws/credentials':
      return decoy.awsCredentials(ctx);
    case '/.aws/config':
      return decoy.awsConfig(ctx);
    case '/.npmrc':
      return decoy.npmrc(ctx);
    case '/.git-credentials':
      return decoy.gitCredentials(ctx);
    case '/.docker/config.json':
      return decoy.dockerConfig(ctx);
    case '/.vscode/sftp.json':
      return decoy.sftpJson(ctx);
    case '/.vscode/settings.json':
      return decoy.vscodeSettings(ctx);
    case '/.vscode/mcp.json':
    case '/.mcp.json':
    case '/mcp.json':
    case '/mcp_config.json':
      return decoy.mcpClientConfig(ctx);
    case '/terraform.tfvars':
      return decoy.tfvars(ctx);
    case '/appsettings.json':
      return decoy.appSettings(ctx);
    case '/credentials.json':
    case '/settings.json':
    case '/configuration.json':
    case '/config.yaml':
    case '/config.yml':
      return decoy.genericConfig(ctx);
    case '/info.php':
    case '/test.php':
    case '/_profiler/phpinfo':
      return leaks.phpinfo(ctx);
    case '/claude.md':
    case '/agents.md':
    case '/.cursorrules':
      return decoy.agentInstructions(ctx);
    case '/litellm_config.yaml':
      return decoy.litellmConfig(ctx);
    case '/api/mcp':
    case '/messages':
    case '/mcp_message':
      return api.mcpEndpoint(ctx);
    case '/sse':
      return ctx.method === 'GET' ? decoy.mcpSse(ctx) : api.mcpEndpoint(ctx);
    case '/.well-known/agent-card.json':
    case '/.well-known/agent.json':
      return decoy.agentCard(ctx);
    case '/.well-known/ai-plugin.json':
      return decoy.aiPlugin(ctx);
    case '/.well-known/oauth-authorization-server':
    case '/.well-known/openid-configuration':
      return decoy.oauthServerMetadata(ctx);
    case '/register':
      return decoy.register(ctx);
    case '/authorize':
      return auth.loginPage(ctx);
    case '/token':
      return decoy.oauthToken(ctx);
    case '/key/info':
      return llm.litellmInfo(ctx, 'key');
    case '/model/info':
      return llm.litellmInfo(ctx, 'model');
    case '/models':
      return llm.openaiApi(ctx, 'models');
  }
  if (lower.startsWith('/.well-known/oauth-protected-resource'))
    return decoy.oauthProtectedResource(ctx);
  if (lower.startsWith('/.well-known/mcp/')) return decoy.mcpServerCard(ctx);
  if ((sub = under(path, '/mcp')) !== null && sub !== '') return api.mcpEndpoint(ctx);
  if ((sub = under(path, '/v1')) !== null) return llm.openaiApi(ctx, sub.toLowerCase());
  if ((sub = under(lower, '/api/v1/auths')) !== null) return llm.openWebUiAuth(ctx, sub);
  const ollama = /^\/api\/(tags|version|ps|show|chat|generate|pull|embed|embeddings)$/.exec(lower);
  if (ollama) return llm.ollamaApi(ctx, ollama[1]!);
  if (lower === '/litellm/config.yaml' || lower === '/litellm/config.yml')
    return decoy.litellmConfig(ctx);
  if (/^\/[^/]+\/\.env(\.[\w.-]+)?$/.test(lower)) return decoy.subdirEnv(ctx);
  if (/^\/(\.cursor|\.claude|\.windsurf|\.amazonq|\.mcp|litellm)\//.test(lower))
    return decoy.aiToolFile(ctx);
  if (/(^|\/)(config|env)\.js$|\/configs?\.json$|\/config\.production\.json$/.test(lower))
    return decoy.jsConfig(ctx);
  if (lower === '/phpmyadmin' || lower.startsWith('/phpmyadmin/')) return auth.loginPage(ctx);
  return null;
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
  // Decoy-host extras (secrets files, AI configs, the LLM API…) never go in robots.txt: a
  // robots.txt listing them is a honeypot tell.
  // On a decoy host the generic bait (/.env, /.git, WordPress paths on a non-WordPress site…)
  // stays out too: robots.txt lists only what this persona's own site would have.
  const own = new Set([...ctx.persona.entryPaths, ...ctx.persona.loginPaths]);
  const hidden = new Set<string>([
    ...DECOY_HOST_PATHS,
    COOKIELESS_PROBE_PATH,
    COOKIELESS_ROOT_PATH,
    ...(ctx.cfg.decoyHost ? COMMON_ENTRY_PATHS.filter((p) => !own.has(p)) : []),
  ]);
  const patterns = ctx.trapPatterns.filter((p) => !hidden.has(p));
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
