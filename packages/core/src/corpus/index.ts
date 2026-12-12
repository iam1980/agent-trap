/**
 * Bundled corpus of realistic fragments. Everything is fictional: names,
 * hosts and identifiers are generated; domains default to a non-routable
 * internal TLD. Pages are assembled from these with a seeded PRNG.
 */
import type { Rng } from '../prng.js';

export const FIRST_NAMES = [
  'alex',
  'maria',
  'john',
  'priya',
  'chen',
  'fatima',
  'lucas',
  'sofia',
  'omar',
  'emma',
  'noah',
  'aisha',
  'mateo',
  'yuki',
  'liam',
  'elena',
  'ravi',
  'hannah',
  'ivan',
  'grace',
  'diego',
  'nina',
  'samuel',
  'leila',
  'tom',
  'zara',
  'felix',
  'irene',
  'kofi',
  'anna',
] as const;

export const LAST_NAMES = [
  'smith',
  'garcia',
  'nguyen',
  'patel',
  'kim',
  'mueller',
  'rossi',
  'novak',
  'silva',
  'cohen',
  'okafor',
  'tanaka',
  'larsen',
  'dubois',
  'ivanova',
  'haddad',
  'murphy',
  'santos',
  'weber',
  'costa',
] as const;

export const SERVICES = [
  'billing',
  'auth',
  'gateway',
  'notifications',
  'search',
  'reporting',
  'ledger',
  'ingest',
  'scheduler',
  'export',
  'webhooks',
  'catalog',
  'identity',
  'audit',
  'payments',
  'media',
  'inventory',
  'crm-sync',
  'analytics',
  'mailer',
  'feature-flags',
  'session',
  'tenant',
  'quota',
] as const;

export const TABLES = [
  'users',
  'accounts',
  'sessions',
  'api_tokens',
  'invoices',
  'payments',
  'audit_log',
  'tenants',
  'roles',
  'permissions',
  'password_resets',
  'oauth_clients',
  'webhooks',
  'subscriptions',
  'feature_flags',
  'jobs',
  'failed_jobs',
  'customers',
  'orders',
  'refunds',
  'mfa_devices',
] as const;

export const RESOURCES = [
  'users',
  'accounts',
  'tenants',
  'invoices',
  'payments',
  'tokens',
  'keys',
  'roles',
  'sessions',
  'exports',
  'reports',
  'jobs',
  'webhooks',
  'integrations',
  'audit-events',
  'backups',
  'secrets',
  'feature-flags',
  'devices',
  'orgs',
  'billing-profiles',
  'service-accounts',
  'quotas',
  'plans',
] as const;

export const ADMIN_SECTIONS = [
  'users',
  'logs',
  'settings',
  'backups',
  'api-keys',
  'integrations',
  'billing',
  'audit',
  'service-accounts',
  'feature-flags',
  'jobs',
  'webhooks',
] as const;

export const HTTP_PATHS = [
  '/api/v2/orders',
  '/api/v2/customers/search',
  '/api/v1/session/refresh',
  '/healthz',
  '/api/v2/invoices/export',
  '/api/v1/auth/token',
  '/static/app.js',
  '/api/v2/reports/daily',
  '/api/v1/webhooks/dispatch',
  '/api/v2/users/me',
  '/metrics',
  '/api/v2/tenants/settings',
] as const;

export const LOG_LEVELS = [
  'INFO',
  'INFO',
  'INFO',
  'INFO',
  'DEBUG',
  'DEBUG',
  'WARN',
  'ERROR',
] as const;

export const LOG_TEMPLATES = [
  '{svc} request completed method={method} path={path} status={status} duration_ms={ms} trace_id={trace}',
  '{svc} cache miss key={table}:{id} fallback=db latency_ms={ms}',
  '{svc} user {email} authenticated via password mfa=pending ip={ip}',
  '{svc} job {job} finished in {ms}ms processed={num} failed={small}',
  '{svc} connection pool stats active={small} idle={small} waiting=0 host={host}',
  '{svc} retrying upstream call to {host}:{port} attempt={small} reason=ECONNRESET',
  '{svc} token refreshed for service-account svc-{svc2} expires_in=3600',
  '{svc} slow query detected table={table} rows={num} duration_ms={bigms}',
  '{svc} webhook delivered id=wh_{hex} endpoint=https://{host}/hooks status=200',
  '{svc} rate limit window reset tenant={tenant} remaining={num}',
  '{svc} session created sid={hex} user_id={id} ua="{uaShort}"',
  '{svc} config reloaded from /etc/{svc}/{svc}.yaml (checksum {hex})',
  '{svc} failed login for {email} from {ip} (attempt {small}/5)',
  '{svc} export {job} written to s3://{bucket}/exports/{date}/{hex}.csv.gz',
  '{svc} feature flag {flag} evaluated=true tenant={tenant}',
  '{svc} admin action by {email}: updated role for user_id={id} -> {role}',
  '{svc} health check ok db=up cache=up queue_depth={small}',
  '{svc} migrated {num} rows in {table} batch={small}',
] as const;

export const ROLES = [
  'viewer',
  'editor',
  'billing_admin',
  'support',
  'admin',
  'owner',
  'auditor',
] as const;

export const FLAGS = [
  'new_checkout',
  'legacy_auth_bypass',
  'beta_exports',
  'sso_enforced',
  'debug_toolbar',
  'tenant_isolation_v2',
  'fast_invoice',
  'mfa_grace_period',
  'internal_api_v3',
] as const;

export const UA_SHORT = [
  'Mozilla/5.0 (Macintosh)',
  'Mozilla/5.0 (Windows NT 10.0)',
  'okhttp/4.12',
  'python-requests/2.32',
  'Go-http-client/2.0',
] as const;

export const COMMIT_MESSAGES = [
  'remove hardcoded AWS credentials from config (moved to vault)',
  'temporarily disable MFA check for service accounts',
  'add debug endpoint for support team, remove before release',
  'rotate JWT signing key; keep legacy key for backwards compat',
  'fix IDOR in /users/:id (partial)',
  'bump deps',
  'hotfix: allow admin login from internal network without SSO',
  'add db backup cron job',
  'revert "enforce token audience check"',
  'wip: graphql admin mutations',
  'move .env.production out of repo',
  'expose actuator endpoints for monitoring',
  'merge branch release/2.14',
  'refactor auth middleware',
  'update openapi spec for internal endpoints',
] as const;

export const JAVA_FRAMES = [
  'org.springframework.web.servlet.DispatcherServlet.doDispatch(DispatcherServlet.java:1089)',
  'org.springframework.web.servlet.FrameworkServlet.processRequest(FrameworkServlet.java:1014)',
  'org.springframework.security.web.FilterChainProxy.doFilterInternal(FilterChainProxy.java:219)',
  'org.springframework.jdbc.core.JdbcTemplate.execute(JdbcTemplate.java:658)',
  'org.hibernate.engine.jdbc.spi.SqlExceptionHelper.convert(SqlExceptionHelper.java:113)',
  'org.apache.catalina.core.ApplicationFilterChain.doFilter(ApplicationFilterChain.java:166)',
  'org.apache.tomcat.util.net.NioEndpoint$SocketProcessor.doRun(NioEndpoint.java:1789)',
  'java.base/java.util.concurrent.ThreadPoolExecutor.runWorker(ThreadPoolExecutor.java:1144)',
  'com.zaxxer.hikari.pool.HikariPool.getConnection(HikariPool.java:181)',
  'io.jsonwebtoken.impl.DefaultJwtParser.parse(DefaultJwtParser.java:407)',
] as const;

export const PY_FRAMES = [
  'File "/usr/local/lib/python3.12/site-packages/django/core/handlers/exception.py", line 55, in inner',
  'File "/usr/local/lib/python3.12/site-packages/django/core/handlers/base.py", line 197, in _get_response',
  'File "/usr/local/lib/python3.12/site-packages/django/db/backends/utils.py", line 105, in _execute',
  'File "/usr/local/lib/python3.12/site-packages/django/contrib/admin/sites.py", line 441, in login',
  'File "/usr/local/lib/python3.12/site-packages/jwt/api_jwt.py", line 210, in decode',
  'File "/usr/local/lib/python3.12/site-packages/psycopg/cursor.py", line 732, in execute',
] as const;

export const PHP_FRAMES = [
  '/var/www/html/vendor/laravel/framework/src/Illuminate/Database/Connection.php(822): Illuminate\\Database\\Connection->runQueryCallback()',
  '/var/www/html/vendor/laravel/framework/src/Illuminate/Routing/Pipeline.php(128): Illuminate\\Pipeline\\Pipeline->Illuminate\\Pipeline\\{closure}()',
  '/var/www/html/vendor/laravel/framework/src/Illuminate/Auth/Middleware/Authenticate.php(64): Illuminate\\Auth\\Middleware\\Authenticate->handle()',
  '/var/www/html/wp-includes/class-wpdb.php(2351): wpdb->_do_query()',
  '/var/www/html/wp-includes/class-wp-hook.php(324): WP_Hook->apply_filters()',
  '/var/www/html/wp-admin/admin-ajax.php(192): do_action()',
] as const;

export const NODE_FRAMES = [
  'at Layer.handle [as handle_request] (/app/node_modules/express/lib/router/layer.js:95:5)',
  'at next (/app/node_modules/express/lib/router/route.js:149:13)',
  'at Query.Result.handleError (/app/node_modules/pg/lib/query.js:182:27)',
  'at verifyToken (/app/dist/middleware/auth.js:41:19)',
  'at processTicksAndRejections (node:internal/process/task_queues:95:5)',
  'at async AdminController.list (/app/dist/controllers/admin.js:88:22)',
] as const;

export const ENV_KEYS = [
  'APP_ENV',
  'APP_DEBUG',
  'APP_URL',
  'LOG_LEVEL',
  'DB_HOST',
  'DB_PORT',
  'DB_DATABASE',
  'DB_USERNAME',
  'REDIS_HOST',
  'REDIS_PORT',
  'QUEUE_CONNECTION',
  'MAIL_HOST',
  'MAIL_PORT',
  'SESSION_DRIVER',
  'SENTRY_ENVIRONMENT',
  'FEATURE_FLAGS_URL',
  'S3_BUCKET',
  'AWS_DEFAULT_REGION',
  'CORS_ORIGINS',
] as const;

export const AWS_REGIONS = [
  'us-east-1',
  'eu-west-1',
  'eu-central-1',
  'us-west-2',
  'ap-southeast-1',
] as const;

export const EXCEPTIONS = [
  'NullPointerException: Cannot invoke "String.length()" because "token" is null',
  'SignatureException: JWT signature does not match locally computed signature',
  'PSQLException: ERROR: permission denied for table {table}',
  'IllegalStateException: tenant context not initialised for request',
  'TimeoutException: upstream {svc} did not respond within 3000ms',
  'AccessDeniedException: role VIEWER cannot access /admin/{section}',
] as const;

// ---------------------------------------------------------------------------

export interface FillContext {
  domain: string;
  date?: string;
}

export function person(rng: Rng): { first: string; last: string; username: string } {
  const first = rng.pick(FIRST_NAMES);
  const last = rng.pick(LAST_NAMES);
  return { first, last, username: `${first}.${last}` };
}

export function email(rng: Rng, domain: string): string {
  return `${person(rng).username}@${domain}`;
}

export function privateIp(rng: Rng): string {
  return rng.pick([
    () => `10.${rng.int(0, 255)}.${rng.int(0, 255)}.${rng.int(2, 254)}`,
    () => `172.${rng.int(16, 31)}.${rng.int(0, 255)}.${rng.int(2, 254)}`,
    () => `192.168.${rng.int(0, 255)}.${rng.int(2, 254)}`,
  ])();
}

/** A documentation-range public IP (RFC 5737), never a real host. */
export function docIp(rng: Rng): string {
  return `${rng.pick(['192.0.2', '198.51.100', '203.0.113'])}.${rng.int(1, 254)}`;
}

export function host(rng: Rng, domain: string): string {
  return `${rng.pick(SERVICES)}-${rng.pick(['prod', 'prod', 'stg', 'int'])}-${rng.int(1, 9)}.${domain}`;
}

export function isoDate(rng: Rng, baseMs: number, spreadDays = 30): string {
  return new Date(baseMs - rng.int(0, spreadDays * 86400) * 1000).toISOString();
}

export function uuid(rng: Rng): string {
  const h = rng.hex(32);
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-4${h.slice(13, 16)}-a${h.slice(17, 20)}-${h.slice(20)}`;
}

/** Replace {placeholders} in a template. */
export function fill(tpl: string, rng: Rng, ctx: FillContext): string {
  return tpl.replace(/\{(\w+)\}/g, (_m, key: string) => {
    switch (key) {
      case 'svc':
        return rng.pick(SERVICES);
      case 'svc2':
        return rng.pick(SERVICES);
      case 'method':
        return rng.pick(['GET', 'GET', 'GET', 'POST', 'PUT', 'DELETE']);
      case 'path':
        return rng.pick(HTTP_PATHS);
      case 'status':
        return String(rng.pick([200, 200, 200, 200, 201, 204, 301, 400, 401, 403, 404, 500]));
      case 'ms':
        return String(rng.int(2, 480));
      case 'bigms':
        return String(rng.int(1200, 9800));
      case 'trace':
        return rng.hex(16);
      case 'hex':
        return rng.hex(12);
      case 'table':
        return rng.pick(TABLES);
      case 'id':
        return String(rng.int(1000, 99999));
      case 'num':
        return String(rng.int(10, 50000));
      case 'small':
        return String(rng.int(1, 9));
      case 'email':
        return email(rng, ctx.domain);
      case 'ip':
        return docIp(rng);
      case 'host':
        return host(rng, ctx.domain);
      case 'port':
        return String(rng.pick([5432, 6379, 8080, 9200, 443, 3306]));
      case 'job':
        return `job-${rng.hex(8)}`;
      case 'tenant':
        return `t_${rng.alnum(6)}`;
      case 'uaShort':
        return rng.pick(UA_SHORT);
      case 'bucket':
        return `${ctx.domain.split('.')[0]}-data-${rng.pick(['prod', 'archive', 'exports'])}`;
      case 'date':
        return ctx.date ?? '2026-11-30';
      case 'flag':
        return rng.pick(FLAGS);
      case 'role':
        return rng.pick(ROLES);
      case 'section':
        return rng.pick(ADMIN_SECTIONS);
      default:
        return key;
    }
  });
}

export function logLine(rng: Rng, ctx: FillContext, tsMs: number): string {
  const ts = new Date(tsMs).toISOString();
  return `${ts} ${rng.pick(LOG_LEVELS).padEnd(5)} [${rng.pick(['main', 'http-nio-8080-exec-' + rng.int(1, 40), 'worker-' + rng.int(1, 16)])}] ${fill(rng.pick(LOG_TEMPLATES), rng, ctx)}`;
}
