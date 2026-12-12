import { describe, expect, it } from 'vitest';
import { injectLure, lureHtml, optionsFromScript, safeBase, safePaths } from '../src/index.js';

describe('lureHtml', () => {
  it('renders hidden, non-focusable, nofollow links to the trap', () => {
    const html = lureHtml({ base: 'https://decoy.example.com/' });
    expect(html).toContain('aria-hidden="true"');
    expect(html).toContain('left:-10000px');
    expect(html).toContain(
      'href="https://decoy.example.com/internal/staff-portal" rel="nofollow noopener" tabindex="-1"',
    );
    expect(html).toContain(
      '<!-- staff portal: https://decoy.example.com/internal/staff-portal -->',
    );
  });

  it('escapes and filters unsafe input', () => {
    expect(safeBase('javascript:alert(1)')).toBe('');
    expect(safeBase('data:text/html,x')).toBe('');
    expect(safeBase('https://x.test/sub/')).toBe('https://x.test/sub');
    expect(safePaths(['/ok', 'relative', '//evil.test/x', '/a"b', ' /trim '])).toEqual([
      '/ok',
      '/trim',
    ]);
    expect(lureHtml({ label: '<img src=x>' })).not.toContain('<img');
    expect(lureHtml({ paths: ['javascript:x'] })).toBe('');
  });
});

describe('browser injection', () => {
  it('injects into the DOM and stays invisible to assistive tech', () => {
    document.body.innerHTML = '<main>site</main>';
    const div = injectLure(document, {
      base: 'https://decoy.example.com',
      paths: ['/legacy/admin-console'],
    })!;
    const a = div.querySelector('a')!;
    expect(div.getAttribute('aria-hidden')).toBe('true');
    expect(a.getAttribute('href')).toBe('https://decoy.example.com/legacy/admin-console');
    expect(a.tabIndex).toBe(-1);
    expect(a.rel).toBe('nofollow noopener');
    expect(document.body.lastElementChild).toBe(div);
  });

  it('reads options from the script tag data attributes', () => {
    const s = document.createElement('script');
    s.setAttribute('data-base', 'https://decoy.example.com');
    s.setAttribute('data-paths', '/a,/b');
    s.setAttribute('data-comment', 'false');
    expect(optionsFromScript(s)).toEqual({
      base: 'https://decoy.example.com',
      paths: ['/a', '/b'],
      comment: false,
    });
  });

  it('the built script runs standalone and injects on DOMContentLoaded', async () => {
    // esbuild's JS API conflicts with happy-dom's TextEncoder, so use the CLI (same as `pnpm build`).
    const { execFileSync } = await import('node:child_process');
    const entry = (await import('node:path')).resolve(process.cwd(), 'src/browser.ts');
    const code = execFileSync(
      'npx',
      ['esbuild', entry, '--bundle', '--minify', '--format=iife', '--target=es2017'],
      { encoding: 'utf8' },
    );
    expect(code.length).toBeLessThan(2048);
    document.body.innerHTML = '';
    new Function(code)();
    expect(document.querySelectorAll('a[href="/internal/staff-portal"]').length).toBe(1);
  });
});
