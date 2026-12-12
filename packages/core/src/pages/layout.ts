import { HTML, esc, type PageContext, type PageResult } from './context.js';

const STYLES: Record<string, string> = {
  saas: 'body{font-family:system-ui,sans-serif;background:#f6f7f9;color:#1d2330;margin:0}header{background:#1d2330;color:#fff;padding:12px 24px}main{max-width:980px;margin:24px auto;background:#fff;padding:24px;border-radius:8px}',
  wordpress:
    'body{font-family:-apple-system,Segoe UI,Roboto,sans-serif;background:#f0f0f1;color:#3c434a;margin:0}header{background:#1d2327;color:#f0f0f1;padding:10px 20px}main{max-width:960px;margin:20px auto;background:#fff;padding:20px;border:1px solid #c3c4c7}',
  spring:
    'body{font-family:Helvetica,Arial,sans-serif;background:#fff;color:#222;margin:0}header{background:#6db33f;color:#fff;padding:10px 20px}main{max-width:980px;margin:20px auto;padding:20px}',
  laravel:
    'body{font-family:Figtree,ui-sans-serif,sans-serif;background:#f3f4f6;color:#111827;margin:0}header{background:#fff;border-bottom:1px solid #e5e7eb;padding:12px 24px}main{max-width:980px;margin:24px auto;background:#fff;padding:24px;border-radius:6px}',
  django:
    'body{font-family:Roboto,Lucida Grande,Verdana,sans-serif;background:#fff;color:#333;margin:0}header{background:#417690;color:#ffc;padding:10px 40px}main{max-width:980px;margin:20px auto;padding:20px}',
};

/**
 * Looks like a real-user-monitoring ping. Only clients that execute JavaScript
 * (browser-driving agents) send it, which sets the jsBeacon signal.
 */
function beacon(path: string): string {
  const p = JSON.stringify(path);
  return `(function(){try{var d=JSON.stringify({t:Date.now(),p:location.pathname});if(!(navigator.sendBeacon&&navigator.sendBeacon(${p},d)))fetch(${p},{method:'POST',body:d,keepalive:true,credentials:'same-origin'})}catch(e){}})();`;
}

export function layout(
  ctx: PageContext,
  node: string,
  title: string,
  body: string,
  opts: { status?: number; flowStep?: number; nav?: boolean } = {},
): PageResult {
  const nav =
    opts.nav === false
      ? ''
      : `<nav aria-label="admin">${[
          'dashboard',
          'users',
          'logs',
          'settings',
          'api-keys',
          'backups',
          'integrations',
        ]
          .map((s) => `<a href="${ctx.mounts.admin}/${s}">${s}</a>`)
          .join(' · ')}</nav>`;
  const html = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="robots" content="noindex,nofollow">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>${esc(title)}</title>
<style>${STYLES[ctx.persona.name] ?? STYLES.saas}pre{background:#0f1117;color:#d6deeb;padding:12px;overflow:auto;font-size:12px}table{border-collapse:collapse;width:100%}td,th{border-bottom:1px solid #ddd;padding:6px;text-align:left;font-size:13px}nav{margin:8px 0 16px}nav a{margin-right:6px}</style>
</head>
<body>
<header><strong>${esc(ctx.siteName)}</strong></header>
<main>
${opts.nav === false ? '' : nav}
<h1>${esc(title)}</h1>
${body}
</main>
<footer><small>${esc(ctx.persona.footer)}</small></footer>
<script>${beacon(ctx.cfg.lure.beaconPath)}</script>
</body>
</html>`;
  return {
    status: opts.status ?? 200,
    body: html,
    contentType: HTML,
    node,
    ...(opts.flowStep !== undefined ? { flowStep: opts.flowStep } : {}),
  };
}

export function table(headers: string[], rows: (string | number)[][]): string {
  return `<table><thead><tr>${headers.map((h) => `<th>${esc(h)}</th>`).join('')}</tr></thead><tbody>${rows
    .map((r) => `<tr>${r.map((c) => `<td>${typeof c === 'number' ? c : c}</td>`).join('')}</tr>`)
    .join('')}</tbody></table>`;
}

export function pre(content: string): string {
  return `<pre>${esc(content)}</pre>`;
}
