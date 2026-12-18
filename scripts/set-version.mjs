// Usage: node scripts/set-version.mjs 0.2.0
// Sets the same version on every publishable package and the Helm chart appVersion.
import { readdirSync, readFileSync, writeFileSync, existsSync } from 'node:fs';
import { join } from 'node:path';

const v = process.argv[2];
if (!/^\d+\.\d+\.\d+(-[\w.]+)?$/.test(v ?? '')) {
  console.error('usage: node scripts/set-version.mjs <semver>');
  process.exit(2);
}
const root = new URL('..', import.meta.url).pathname;
for (const dir of readdirSync(join(root, 'packages'))) {
  const p = join(root, 'packages', dir, 'package.json');
  if (!existsSync(p)) continue;
  const pkg = JSON.parse(readFileSync(p, 'utf8'));
  if (pkg.private) continue;
  pkg.version = v;
  writeFileSync(p, `${JSON.stringify(pkg, null, 2)}\n`);
}
writeFileSync(
  join(root, 'packages/core/src/version.ts'),
  `// Written by scripts/set-version.mjs: do not edit.\nexport const VERSION = '${v}';\n`,
);
const chart = join(root, 'deploy/helm/agent-trap/Chart.yaml');
writeFileSync(
  chart,
  readFileSync(chart, 'utf8')
    .replace(/^appVersion: .*$/m, `appVersion: "${v}"`)
    .replace(/^version: .*$/m, `version: ${v}`),
);
console.log(`set version ${v}. Next: commit, then  git tag v${v} && git push --tags`);
