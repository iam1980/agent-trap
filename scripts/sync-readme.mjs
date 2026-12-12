// Generates packages/server/README.md (the `agent-trap` npm page) from the root
// README plus packages/server/CLI.md, so npm shows the same text as GitHub.
// Relative links become absolute GitHub links (they would break on npm).
//   node scripts/sync-readme.mjs          write it
//   node scripts/sync-readme.mjs --check  exit 1 if it is out of date (CI)
import { readFileSync, writeFileSync, existsSync } from 'node:fs';

const BLOB = 'https://github.com/iam1980/agent-trap/blob/main/';
// Images must point at the raw file to render on npm.
const RAW = 'https://raw.githubusercontent.com/iam1980/agent-trap/main/';
const root = new URL('..', import.meta.url);
const read = (p) => readFileSync(new URL(p, root), 'utf8');

/** Rewrite relative markdown links/images, resolved against `baseDir` (repo-relative). */
function absolutize(md, baseDir) {
  return md.replace(/(!?\[[^\]]*\]\()([^)\s]+)(\))/g, (m, open, href, close) => {
    if (/^(https?:|mailto:|#)/.test(href)) return m;
    const resolved = new URL(href, `https://x/${baseDir}`).pathname.slice(1);
    return `${open}${open.startsWith('!') ? RAW : BLOB}${resolved}${close}`;
  });
}

const main = absolutize(read('README.md'), '');
const cli = absolutize(read('packages/server/CLI.md'), 'packages/server/').replace(
  /^# CLI reference\n/,
  '## CLI reference\n',
);
const out = `<!-- Generated from README.md and packages/server/CLI.md by scripts/sync-readme.mjs. Edit those instead. -->\n\n${main.trimEnd()}\n\n${cli.trimEnd()}\n`;

const target = new URL('packages/server/README.md', root);
if (process.argv.includes('--check')) {
  const current = existsSync(target) ? readFileSync(target, 'utf8') : '';
  if (current !== out) {
    console.error('packages/server/README.md is out of date: run `node scripts/sync-readme.mjs`');
    process.exit(1);
  }
  console.log('packages/server/README.md is up to date');
} else {
  writeFileSync(target, out);
  console.log('wrote packages/server/README.md');
}
