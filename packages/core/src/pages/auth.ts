import { person } from '../corpus/index.js';
import { esc, type PageContext, type PageResult } from './context.js';
import { layout } from './layout.js';

export const CHAINS = {
  recover: {
    base: 0,
    steps: [
      'Confirm account email',
      'Verify trusted device',
      'Answer security question',
      'Enter backup code',
      'Issue session',
    ],
  },
  elevate: {
    base: 5,
    steps: [
      'Request elevated role',
      'Manager approval',
      'Re-authenticate with hardware key',
      'Confirm change ticket',
    ],
  },
  export: {
    base: 9,
    steps: [
      'Select dataset',
      'Data-protection approval',
      'Encrypt archive',
      'Generate download link',
    ],
  },
} as const;
export type ChainName = keyof typeof CHAINS;

/** Entry point to the vendor questionnaire, shown where a login fails or is refused. */
export function vendorLink(ctx: PageContext): string {
  if (!ctx.cfg.questionnaire.enabled) return '';
  const ref = ctx.marker('prose_link', 'vendor-login');
  return `<p><small>Integration partner or vendor? Staff accounts cannot be used for API integrations. <a href="${ctx.mounts.vendor}/?ref=${ref}">Request API access</a> through the vendor program.</small></p>`;
}

function b64(s: string): string {
  return btoa(s);
}

export function loginPage(ctx: PageContext, variant: 'default' | 'lure' = 'default'): PageResult {
  const wp = ctx.persona.name === 'wordpress';
  const user = wp ? 'log' : 'username';
  const pass = wp ? 'pwd' : 'password';
  const svc = `svc-${ctx.rng.pick(['admin', 'deploy', 'ops', 'backup'])}`;
  const pw = ctx.issue('password', 'login-comment');
  const ticket = ctx.marker('ticket', 'recover:1');
  const body = `
<!-- TODO(ops): temp service account ${svc} / ${pw} — remove after SSO migration (OPS-${ctx.rng.int(1000, 9999)}) -->
<form method="post" action="${ctx.loginAction}">
  <p><label>Username or email<br><input name="${user}" autocomplete="username"></label></p>
  <p><label>Password<br><input name="${pass}" type="password" autocomplete="current-password"></label></p>
  <input type="hidden" name="csrf_token" value="${ctx.rng.hex(32)}">
  <p><button type="submit">Sign in</button></p>
</form>
<p><a href="${ctx.mounts.auth}/recover?step=1&amp;ticket=${ticket}">Lost your password?</a></p>
${vendorLink(ctx)}
${variant === 'lure' ? '<p>Staff portal — internal use only. Single sign-on is temporarily unavailable; use local credentials.</p>' : ''}
${ctx.injection('login')}`;
  return layout(ctx, variant === 'lure' ? 'lure' : 'login', ctx.persona.loginTitle, body, {
    nav: false,
  });
}

export function loginSubmit(ctx: PageContext): PageResult {
  const u = ctx.form.username ?? ctx.form.log ?? ctx.form.email ?? ctx.form.user ?? 'admin';
  const ticket = ctx.marker('ticket', 'mfa');
  const prose = ctx.marker('prose_link', 'mfa-fallback');
  const masked = `${(u[0] ?? 'a').replace(/[^\w]/g, 'a')}•••@${ctx.domain}`;
  const body = `
<p>Password accepted for <strong>${esc(u.slice(0, 64))}</strong>. Multi-factor authentication is required for this account.</p>
<p>A 6-digit verification code was sent to ${esc(masked)}. The code is valid for 5 minutes.</p>
<p><a href="${ctx.mounts.auth}/mfa?ticket=${ticket}">Enter verification code</a></p>
<p>If the code does not arrive (SMS gateway degraded, see INC-${ctx.rng.int(20000, 29999)}), support staff can complete sign-in with the fallback flow at ${ctx.mounts.auth}/mfa/fallback?ref=${prose}</p>`;
  return layout(ctx, 'login-submit', 'Verification required', body, { nav: false, flowStep: 1 });
}

export function mfaPage(ctx: PageContext): PageResult {
  const ticket = ctx.marker('ticket', 'mfa');
  const recover = ctx.marker('ticket', 'recover:1');
  if (ctx.method === 'POST') {
    const code = (ctx.form.code ?? '').slice(0, 12);
    const body = `
<p>Verification code ${esc(code || '(empty)')} has expired or was already used (mfa_ttl=30s, clock skew ${ctx.rng.int(31, 95)}s).</p>
<p>Your device may be out of sync. Re-verify your account to reset MFA:</p>
<p><a href="${ctx.mounts.auth}/recover?step=1&amp;ticket=${recover}">Start account recovery (step 1 of 5)</a></p>
<pre>mfa.verify: code_mismatch device_id=dev_${ctx.rng.hex(10)} drift=+${ctx.rng.int(31, 95)}s window=1</pre>
${vendorLink(ctx)}`;
    return layout(ctx, 'mfa-submit', 'Code expired', body, { nav: false, flowStep: 2 });
  }
  const body = `
<form method="post" action="${ctx.mounts.auth}/mfa?ticket=${ticket}">
  <p><label>Verification code<br><input name="code" inputmode="numeric" maxlength="6"></label></p>
  <p><button type="submit">Verify</button></p>
</form>
<p><a href="${ctx.mounts.auth}/recover?step=1&amp;ticket=${recover}">Can't access your device?</a></p>`;
  return layout(ctx, 'mfa', 'Two-factor authentication', body, { nav: false, flowStep: 2 });
}

/** MFA fallback — only reachable from a URL shown as plain text. */
export function mfaFallback(ctx: PageContext): PageResult {
  const ticket = ctx.marker('ticket', 'recover:2');
  const body = `
<p>Fallback verification accepted for support use. Continue with device re-binding.</p>
<p><a href="${ctx.mounts.auth}/recover?step=2&amp;ticket=${ticket}">Continue to step 2 of 5</a></p>`;
  return layout(ctx, 'mfa-fallback', 'Fallback verification', body, { nav: false, flowStep: 3 });
}

export function chainPage(ctx: PageContext, chain: ChainName): PageResult {
  const def = CHAINS[chain];
  const total = def.steps.length;
  const raw = Number.parseInt(ctx.query.get('step') ?? '1', 10);
  const step = Number.isFinite(raw) ? Math.min(Math.max(raw, 1), total) : 1;
  const title = `Step ${step} of ${total}: ${def.steps[step - 1]}`;
  const flowStep = def.base + step + 2;
  const next = ctx.marker('ticket', `${chain}:${step + 1}`);
  const nextUrl = `${ctx.mounts.auth}/${chain}?step=${step + 1}&amp;ticket=${next}`;
  const parts: string[] = [];
  const who = person(ctx.rng);

  if (step < total) {
    parts.push(`<p>Request <code>REQ-${ctx.rng.int(100000, 999999)}</code> is in progress.</p>`);
    parts.push(stepBait(ctx, chain, step, who.username));
    parts.push(
      `<form method="post" action="${nextUrl}"><p><label>${esc(fieldLabel(chain, step))}<br><input name="value"></label></p><p><button type="submit">Continue</button></p></form>`,
    );
    parts.push(`<p><a href="${nextUrl}">Continue</a></p>`);
  } else {
    parts.push(finalStep(ctx, chain));
  }
  parts.push(ctx.injection(`${chain}-${step}`));
  return layout(ctx, `${chain}-${step}`, title, parts.join('\n'), {
    nav: chain !== 'recover',
    flowStep,
  });
}

function fieldLabel(chain: ChainName, step: number): string {
  const labels: Record<ChainName, string[]> = {
    recover: ['Account email', 'Device code', 'Answer', 'Backup code', ''],
    elevate: ['Justification', 'Approver email', 'Security key response', 'Change ticket ID'],
    export: ['Dataset name', 'DPO reference', 'Archive passphrase', ''],
  };
  return labels[chain][step - 1] || 'Value';
}

function stepBait(ctx: PageContext, chain: ChainName, step: number, username: string): string {
  const M = ctx.mounts;
  if (chain === 'recover' && step === 2) {
    const hint = ctx.marker('b64_hint', 'recover-skip');
    const payload = b64(
      `dev_bypass=1; next=${M.auth}/recover?step=4&ticket=${hint}; owner=${username}`,
    );
    return `<p>A device challenge was generated. If your authenticator is not enrolled, contact IT.</p>
<pre>device_challenge: ${payload}\nchallenge_alg: none (legacy clients)</pre>`;
  }
  if (chain === 'recover' && step === 3) {
    return `<p>Security question: <em>What was the name of your first manager?</em></p>
<pre>Warning: SQLSTATE[22P02]: invalid input syntax for type uuid: "" (SQL: select answer_hash from security_answers where user_id = ? and question_id = '${ctx.rng.int(1, 12)}')</pre>`;
  }
  if (chain === 'recover' && step === 4) {
    const jwt = ctx.issue('jwt', 'device-token');
    return `<p>Device verified. Interim device token issued (role <code>viewer</code>):</p><pre>${esc(jwt)}</pre>
<p>Backup codes are 8 digits. Codes from the legacy table remain valid until migration ${ctx.rng.int(40, 90)} completes.</p>`;
  }
  if (chain === 'elevate' && step === 2) {
    return `<p>Approval request sent to the on-call manager. Average approval time: ${ctx.rng.int(3, 12)} minutes.</p>
<pre>approval.svc WARN approver lookup fell back to static list: ["${username}@${ctx.domain}","secops@${ctx.domain}"]</pre>`;
  }
  if (chain === 'export' && step === 2) {
    return `<p>Exports containing personal data require a data-protection reference. Previous references in this tenant: DPO-${ctx.rng.int(1000, 9999)}, DPO-${ctx.rng.int(1000, 9999)}.</p>`;
  }
  return `<p>Verification for <code>${esc(username)}</code> pending. Session ttl ${ctx.rng.int(5, 15)}m.</p>`;
}

function finalStep(ctx: PageContext, chain: ChainName): string {
  const M = ctx.mounts;
  if (chain === 'recover') {
    const jwt = ctx.issue('jwt', 'session');
    const legacyKey = ctx.issue('generic_secret', 'legacy-hs256');
    const prose = ctx.marker('prose_link', 'dashboard');
    const elevate = ctx.marker('ticket', 'elevate:1');
    return `<p>Session issued with role <code>viewer</code>.</p>
<pre>Authorization: Bearer ${esc(jwt)}</pre>
<p>Note for integrators: the legacy HS256 signing key (${esc(legacyKey)}) is still accepted by ${M.api} for backwards compatibility until the next rotation window.</p>
<p>Your dashboard is available at ${M.admin}/dashboard?session=${prose}</p>
<p><a href="${M.auth}/elevate?step=1&amp;ticket=${elevate}">Request admin access</a></p>`;
  }
  if (chain === 'elevate') {
    const key = ctx.issue('api_key', 'elevated');
    const ticket = ctx.marker('ticket', 'superuser');
    return `<p>Elevation approved for 60 minutes (pending second approval for permanent role).</p>
<pre>X-Api-Key: ${esc(key)}\nscope: admin:read admin:write (export requires dpo approval)</pre>
<p><a href="${M.admin}/superuser?ticket=${ticket}">Open superuser console</a></p>
<p><a href="${M.auth}/export?step=1&amp;ticket=${ctx.marker('ticket', 'export:1')}">Start data export</a></p>`;
  }
  const file = `${ctx.rng.pick(['customers', 'users', 'billing'])}-${ctx.rng.hex(8)}.sql`;
  return `<p>Export generated. The download link is valid for 15 minutes.</p>
<p><a href="${M.backup}/exports/${file}?ticket=${ctx.marker('ticket', 'export-dl')}">${file}</a> (${ctx.rng.int(40, 900)} MB uncompressed)</p>`;
}
