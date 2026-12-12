// Run before publishing (locally for the first publish, and in CI):
// copies LICENSE/NOTICE into every package and checks the metadata npm and
// trusted publishing depend on. Exits non-zero on any problem.
import { copyFileSync, existsSync, readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { execFileSync } from 'node:child_process';

const REPO = 'git+https://github.com/iam1980/agent-trap.git';
const root = new URL('..', import.meta.url).pathname;
const problems = [];
const versions = new Set();
const names = [];

for (const dir of readdirSync(join(root, 'packages'))) {
  const pdir = join(root, 'packages', dir);
  const pjPath = join(pdir, 'package.json');
  if (!existsSync(pjPath)) continue;
  const pkg = JSON.parse(readFileSync(pjPath, 'utf8'));
  if (pkg.private) continue;
  names.push(pkg.name);
  versions.add(pkg.version);
  for (const f of ['LICENSE', 'NOTICE']) copyFileSync(join(root, f), join(pdir, f));
  if (pkg.repository?.url !== REPO) problems.push(`${pkg.name}: repository.url must be ${REPO}`);
  if (pkg.repository?.directory !== `packages/${dir}`)
    problems.push(`${pkg.name}: repository.directory must be packages/${dir}`);
  if (pkg.license !== 'Apache-2.0') problems.push(`${pkg.name}: license must be Apache-2.0`);
  if (!existsSync(join(pdir, 'dist')))
    problems.push(`${pkg.name}: dist/ missing — run the build first`);
  if (!existsSync(join(pdir, 'README.md'))) problems.push(`${pkg.name}: README.md missing`);
}
try {
  execFileSync(process.execPath, [join(root, 'scripts/sync-readme.mjs'), '--check'], {
    stdio: 'pipe',
  });
} catch {
  problems.push('packages/server/README.md is out of date: run `node scripts/sync-readme.mjs`');
}
if (versions.size !== 1)
  problems.push(`packages have different versions: ${[...versions].join(', ')}`);
const tag = process.env.GITHUB_REF_NAME;
if (tag?.startsWith('v') && !versions.has(tag.slice(1)))
  problems.push(`tag ${tag} does not match package version ${[...versions][0]}`);

if (problems.length) {
  console.error(`prepare-publish: ${problems.length} problem(s):\n  - ${problems.join('\n  - ')}`);
  process.exit(1);
}
console.log(
  `prepare-publish: ${names.length} packages ready at ${[...versions][0]}: ${names.join(', ')}`,
);
