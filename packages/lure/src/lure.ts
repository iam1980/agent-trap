/**
 * Hidden lure links. They are invisible and inert for people: off-screen,
 * aria-hidden, not focusable, rel="nofollow". Automated agents that read the
 * DOM or HTML still see them. Point them at your agent-trap deployment (often
 * a decoy host), since a static site cannot serve the trap paths itself.
 *
 * This module only builds markup. It never tracks visitors.
 */

export const DEFAULT_LURE_PATHS = ['/internal/staff-portal', '/legacy/admin-console'];

export interface LureOptions {
  /** Where the trap runs, e.g. "https://admin-old.example.com". Empty = same origin. */
  base?: string;
  /** Lure paths on the trap (must match the trap's `lure.paths`). */
  paths?: string[];
  /** Link text (only machines ever read it). */
  label?: string;
  /** Also emit an HTML comment pointing at the first lure (default true). */
  comment?: boolean;
}

export const HIDDEN_STYLE =
  'position:absolute;left:-10000px;top:auto;width:1px;height:1px;overflow:hidden';

/** Accept only http(s) origins (or empty); anything else (javascript:, data:) is dropped. */
export function safeBase(base: string | undefined): string {
  if (!base) return '';
  try {
    const u = new URL(base);
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return '';
    return u.origin + u.pathname.replace(/\/+$/, '');
  } catch {
    return '';
  }
}

/** Accept only absolute paths made of URL-safe characters. */
export function safePaths(paths: readonly string[] | undefined): string[] {
  return (paths ?? DEFAULT_LURE_PATHS)
    .map((p) => p.trim())
    .filter((p) => /^\/[\w\-./~%]*$/.test(p) && !p.startsWith('//'));
}

function escAttr(s: string): string {
  return s.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
}

/** Static HTML for build-time injection (works for agents that do not run JS). */
export function lureHtml(opts: LureOptions = {}): string {
  const base = safeBase(opts.base);
  const paths = safePaths(opts.paths);
  const label = escAttr(opts.label ?? 'Staff login');
  if (!paths.length) return '';
  const links = paths
    .map((p) => `<a href="${escAttr(base + p)}" rel="nofollow noopener" tabindex="-1">${label}</a>`)
    .join(' ');
  const comment =
    opts.comment === false
      ? ''
      : `<!-- staff portal: ${escAttr(base + paths[0]!).replace(/--/g, '')} -->`;
  return `<div aria-hidden="true" style="${HIDDEN_STYLE}">${links}${comment}</div>`;
}

/** Inject the lure into a live document (used by the browser script). */
export function injectLure(doc: Document, opts: LureOptions = {}): HTMLElement | null {
  const base = safeBase(opts.base);
  const paths = safePaths(opts.paths);
  if (!paths.length || !doc.body) return null;
  const div = doc.createElement('div');
  div.setAttribute('aria-hidden', 'true');
  div.setAttribute('style', HIDDEN_STYLE);
  for (const p of paths) {
    const a = doc.createElement('a');
    a.href = base + p;
    a.rel = 'nofollow noopener';
    a.tabIndex = -1;
    a.textContent = opts.label ?? 'Staff login';
    div.appendChild(a);
    div.appendChild(doc.createTextNode(' '));
  }
  if (opts.comment !== false)
    div.appendChild(doc.createComment(` staff portal: ${(base + paths[0]!).replace(/--/g, '')} `));
  doc.body.appendChild(div);
  return div;
}

/** Read options from a <script data-base data-paths data-label> element. */
export function optionsFromScript(el: Element | null): LureOptions {
  if (!el) return {};
  const paths = el.getAttribute('data-paths');
  const base = el.getAttribute('data-base');
  const label = el.getAttribute('data-label');
  return {
    ...(base ? { base } : {}),
    ...(paths ? { paths: paths.split(',') } : {}),
    ...(label ? { label } : {}),
    ...(el.getAttribute('data-comment') === 'false' ? { comment: false } : {}),
  };
}
