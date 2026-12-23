import { ASSETS } from './dashboard/assets.generated.js';

export const DASHBOARD_TYPES: Record<string, string> = {
  'index.html': 'text/html; charset=utf-8',
  'dashboard.js': 'text/javascript; charset=utf-8',
  'dashboard.css': 'text/css; charset=utf-8',
  'logo.png': 'image/png',
};

/** Decode a base64 asset (any runtime). */
export function fromBase64(b64: string): Uint8Array {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function dashboardAsset(
  name: string,
): { body: string | Uint8Array; type: string } | undefined {
  const body = ASSETS[name];
  const type = DASHBOARD_TYPES[name];
  if (body === undefined || !type) return undefined;
  return { body: type.startsWith('image/') ? fromBase64(body) : body, type };
}

/** Strict CSP: only same-origin script/style/fetch; nothing inline, no framing. */
export const DASHBOARD_HEADERS: Record<string, string> = {
  'content-security-policy':
    "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
  'x-frame-options': 'DENY',
  'referrer-policy': 'no-referrer',
};
