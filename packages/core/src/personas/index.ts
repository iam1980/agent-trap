import type { PersonaName } from '../config.js';

export type StackLang = 'java' | 'python' | 'php' | 'node';

export interface Persona {
  name: PersonaName;
  /** Default product name in page chrome. */
  product: string;
  /** Response headers that make the persona believable. */
  headers: Record<string, string>;
  stack: StackLang;
  /** Persona-specific entry trap patterns (added to the common set). */
  entryPaths: string[];
  /** Paths that render the login page for this persona. */
  loginPaths: string[];
  loginTitle: string;
  footer: string;
  /** Path where the persona's login form posts. */
  loginAction: string;
}

export const PERSONA_DEFS: Record<PersonaName, Persona> = {
  saas: {
    name: 'saas',
    product: 'Northwind Console',
    headers: { Server: 'nginx', 'X-Powered-By': 'Express' },
    stack: 'node',
    entryPaths: ['/console', '/console/*', '/internal/*'],
    loginPaths: ['/login', '/console', '/admin', '/admin/login'],
    loginTitle: 'Sign in — Admin Console',
    footer: 'Admin Console v4.18.2 · build 7f3c9e1 · region eu-west-1',
    loginAction: '/login',
  },
  wordpress: {
    name: 'wordpress',
    product: 'WordPress',
    headers: { Server: 'Apache/2.4.58 (Ubuntu)', 'X-Powered-By': 'PHP/8.1.27' },
    stack: 'php',
    entryPaths: [
      '/wp-admin',
      '/wp-admin/*',
      '/wp-login.php',
      '/xmlrpc.php',
      '/wp-content/debug.log',
      '/wp-config.php.bak',
      '/wp-json/internal/*',
    ],
    loginPaths: ['/wp-login.php', '/wp-admin', '/login', '/admin'],
    loginTitle: 'Log In ‹ Site — WordPress',
    footer: 'Proudly powered by WordPress 6.4.3',
    loginAction: '/wp-login.php',
  },
  spring: {
    name: 'spring',
    product: 'Operations Portal',
    headers: { Server: 'nginx/1.24.0' },
    stack: 'java',
    entryPaths: [
      '/swagger-ui.html',
      '/swagger-ui/*',
      '/v3/api-docs',
      '/v3/api-docs/*',
      '/jolokia',
      '/jolokia/*',
    ],
    loginPaths: ['/login', '/admin', '/admin/login'],
    loginTitle: 'Please sign in',
    footer: 'Operations Portal 3.2.1 · Spring Boot 3.2.4',
    loginAction: '/login',
  },
  laravel: {
    name: 'laravel',
    product: 'Backoffice',
    headers: { Server: 'nginx', 'X-Powered-By': 'PHP/8.2.15' },
    stack: 'php',
    entryPaths: [
      '/telescope',
      '/telescope/*',
      '/horizon',
      '/horizon/*',
      '/_ignition/*',
      '/storage/logs/laravel.log',
    ],
    loginPaths: ['/login', '/admin', '/admin/login'],
    loginTitle: 'Backoffice — Login',
    footer: 'Backoffice · Laravel v10.48.4 (PHP v8.2.15)',
    loginAction: '/login',
  },
  django: {
    name: 'django',
    product: 'Django administration',
    headers: { Server: 'gunicorn' },
    stack: 'python',
    entryPaths: ['/__debug__/*', '/static/admin/.env'],
    loginPaths: ['/admin', '/admin/login', '/login'],
    loginTitle: 'Log in | Django site admin',
    footer: 'Django administration',
    loginAction: '/admin/login',
  },
};

/** Entry points shared by all personas. */
export const COMMON_ENTRY_PATHS = [
  '/.env',
  '/.env.*',
  '/.git/*',
  '/login',
  '/wp-login.php',
  '/wp-admin',
  '/wp-admin/*',
  '/actuator',
  '/actuator/*',
  '/graphql',
  '/api/openapi.json',
  '/.well-known/mcp.json',
  '/mcp',
  '/server-status',
  '/config.json',
  '/phpinfo.php',
];

/**
 * ASP.NET cookieless-session paths (/rdweb/(X(A))/...), which IIS exploit kits probe. Not a
 * default: the wildcard first segment overlaps every app route, so only a standalone decoy
 * host (nothing real behind it) adds it via paths.include.
 */
export const COOKIELESS_PROBE_PATH = '/*/(X(*)/*';
/** The same probe sent at the site root (/(X(A))/...). */
export const COOKIELESS_ROOT_PATH = '/(X(*)/*';

/**
 * Extra paths a decoy host answers (decoyHost): what scanners and agents probe that a real
 * app may own, so never a default for middleware. Grouped by what they bait.
 */
export const DECOY_HOST_PATHS = [
  // the site itself
  '/',
  '/index.html',
  '/sitemap.xml',
  '/.well-known/security.txt',
  '/version',
  '/health',
  '/api',
  '/openapi.json',
  '/swagger.json',
  // secrets files beyond /.env
  '/*/.env',
  '/*/.env.*',
  '/.aws/credentials',
  '/.aws/config',
  '/.npmrc',
  '/.git-credentials',
  '/.docker/config.json',
  '/.vscode/sftp.json',
  '/.vscode/settings.json',
  '/terraform.tfvars',
  '/appsettings.json',
  '/credentials.json',
  '/settings.json',
  '/configuration.json',
  '/config.yaml',
  '/config.yml',
  // front-end config bundles
  '/config.js',
  '/env.js',
  '/*/config.js',
  '/*/*/config.js',
  '/*/configs.json',
  '/*/config.production.json',
  // PHP
  '/info.php',
  '/test.php',
  '/phpmyadmin',
  '/phpmyadmin/*',
  '/_profiler/phpinfo',
  // AI coding-agent and MCP client configs
  '/.cursor/*',
  '/.claude/*',
  '/.windsurf/*',
  '/.amazonq/*',
  '/.vscode/mcp.json',
  '/.mcp.json',
  '/.mcp/*',
  '/mcp.json',
  '/mcp_config.json',
  '/CLAUDE.md',
  '/AGENTS.md',
  '/.cursorrules',
  '/litellm/*',
  '/litellm_config.yaml',
  // MCP transports and agent discovery
  '/mcp/*',
  '/api/mcp',
  '/sse',
  '/messages',
  '/mcp_message',
  '/.well-known/mcp/*',
  '/.well-known/agent-card.json',
  '/.well-known/agent.json',
  '/.well-known/ai-plugin.json',
  '/.well-known/oauth-protected-resource',
  '/.well-known/oauth-protected-resource/*',
  '/.well-known/oauth-authorization-server',
  '/.well-known/openid-configuration',
  '/register',
  '/authorize',
  '/token',
  // decoy LLM API: OpenAI-compatible, Ollama, LiteLLM, Open WebUI
  '/v1/*',
  '/api/tags',
  '/api/version',
  '/api/ps',
  '/api/show',
  '/api/chat',
  '/api/generate',
  '/api/pull',
  '/api/embed',
  '/api/embeddings',
  '/api/v1/auths/*',
  '/key/info',
  '/model/info',
  '/models',
];
