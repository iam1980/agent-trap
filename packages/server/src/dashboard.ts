import { ASSETS } from './dashboard/assets.generated.js';

export const DASHBOARD_TYPES: Record<string, string> = {
  'index.html': 'text/html; charset=utf-8',
  'dashboard.js': 'text/javascript; charset=utf-8',
  'dashboard.css': 'text/css; charset=utf-8',
};

export function dashboardAsset(name: string): { body: string; type: string } | undefined {
  const body = ASSETS[name];
  const type = DASHBOARD_TYPES[name];
  return body !== undefined && type ? { body, type } : undefined;
}

/** Strict CSP: only same-origin script/style/fetch; nothing inline, no framing. */
export const DASHBOARD_HEADERS: Record<string, string> = {
  'content-security-policy':
    "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
  'x-content-type-options': 'nosniff',
  'x-frame-options': 'DENY',
  'referrer-policy': 'no-referrer',
  'cache-control': 'no-store',
};
