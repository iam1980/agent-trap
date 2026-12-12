/**
 * `npx agent-trap init`: detect the project, install the right integration and
 * wire it in, with the fewest possible questions.
 *
 * It only edits a file when the change is unambiguous (creating proxy.ts, or one
 * line after `const app = express()`), and asks first unless --yes. Otherwise it
 * prints exactly what to add.
 */
import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { join, relative } from 'node:path';
import { createInterface } from 'node:readline/promises';

export interface InitOptions {
  cwd: string;
  /** Answer yes to every question (non-interactive). */
  yes?: boolean;
  /** Skip the package install (tests, or when you install yourself). */
  install?: boolean;
  log?: (line: string) => void;
  /** Ask a yes/no question (defaults to a TTY prompt; "no" when not interactive). */
  confirm?: (question: string) => Promise<boolean>;
}

export type Framework = 'next' | 'express' | 'none';

export interface InitResult {
  framework: Framework;
  created: string[];
  modified: string[];
  /** Instructions printed because a file could not be edited safely. */
  manual: string[];
}

export const IMAGE = 'ghcr.io/iam1980/agent-trap';

interface Pkg {
  type?: string;
  main?: string;
  dependencies?: Record<string, string>;
  devDependencies?: Record<string, string>;
}

function readPkg(cwd: string): Pkg | undefined {
  try {
    return JSON.parse(readFileSync(join(cwd, 'package.json'), 'utf8')) as Pkg;
  } catch {
    return undefined;
  }
}

export function detectFramework(pkg: Pkg | undefined): Framework {
  const deps = { ...(pkg?.dependencies ?? {}), ...(pkg?.devDependencies ?? {}) };
  if (deps.next) return 'next';
  if (deps.express) return 'express';
  return 'none';
}

export function packageManager(cwd: string): { cmd: string; args: string[] } {
  if (existsSync(join(cwd, 'pnpm-lock.yaml'))) return { cmd: 'pnpm', args: ['add'] };
  if (existsSync(join(cwd, 'yarn.lock'))) return { cmd: 'yarn', args: ['add'] };
  if (existsSync(join(cwd, 'bun.lockb')) || existsSync(join(cwd, 'bun.lock')))
    return { cmd: 'bun', args: ['add'] };
  return { cmd: 'npm', args: ['install'] };
}

function nextMajor(cwd: string, pkg: Pkg | undefined): number {
  try {
    const v = (
      JSON.parse(readFileSync(join(cwd, 'node_modules/next/package.json'), 'utf8')) as {
        version: string;
      }
    ).version;
    return Number.parseInt(v, 10);
  } catch {
    const spec = pkg?.dependencies?.next ?? pkg?.devDependencies?.next ?? '';
    const m = /(\d+)/.exec(spec);
    return m ? Number(m[1]) : 16;
  }
}

const NEXT_TEMPLATE = (
  exportName: 'proxy' | 'middleware',
) => `// agent-trap: detects AI agents probing this site and wastes their time in a fake maze.
// Docs: https://github.com/iam1980/agent-trap
import { agentTrapProxy } from '@agent-trap/next';

export const ${exportName} = agentTrapProxy();

export const config = {
  matcher: ['/((?!_next/static|_next/image|favicon.ico).*)'],
};
`;

/** Find `const app = express()` in the usual entry files. */
export function findExpressEntry(
  cwd: string,
  pkg: Pkg | undefined,
): { file: string; app: string; line: number }[] {
  const candidates = [
    pkg?.main,
    'app.js',
    'app.ts',
    'app.mjs',
    'server.js',
    'server.ts',
    'server.mjs',
    'index.js',
    'index.ts',
    'index.mjs',
    'src/app.js',
    'src/app.ts',
    'src/server.js',
    'src/server.ts',
    'src/index.js',
    'src/index.ts',
    'src/main.ts',
  ].filter((f): f is string => !!f);
  const hits: { file: string; app: string; line: number }[] = [];
  for (const f of [...new Set(candidates)]) {
    const p = join(cwd, f);
    if (!existsSync(p)) continue;
    const lines = readFileSync(p, 'utf8').split('\n');
    lines.forEach((l, i) => {
      const m = /^\s*(?:const|let|var)\s+(\w+)\s*(?::\s*\w+)?\s*=\s*express\(\s*\)\s*;?\s*$/.exec(
        l,
      );
      if (m) hits.push({ file: f, app: m[1]!, line: i });
    });
  }
  return hits;
}

/** Insert the import and `app.use(agentTrap())` right after the express() line. */
export function patchExpressFile(source: string, app: string, line: number, esm: boolean): string {
  const lines = source.split('\n');
  const indent = /^\s*/.exec(lines[line]!)![0];
  lines.splice(
    line + 1,
    0,
    `${indent}${app}.use(agentTrap()); // agent-trap: mount first, before your routes`,
  );
  const importLine = esm
    ? "import { agentTrap } from '@agent-trap/express';"
    : "const { agentTrap } = require('@agent-trap/express');";
  // After the last top-level import/require, else at the top.
  let at = 0;
  lines.forEach((l, i) => {
    if (i < line && /^(import\s.+from\s|const\s.+=\s*require\()/.test(l)) at = i + 1;
  });
  lines.splice(at, 0, importLine);
  return lines.join('\n');
}

async function ttyConfirm(question: string): Promise<boolean> {
  if (!process.stdin.isTTY) return false;
  const rl = createInterface({ input: process.stdin, output: process.stdout });
  try {
    return /^y(es)?$/i.test((await rl.question(`${question} [y/N] `)).trim());
  } finally {
    rl.close();
  }
}

export async function init(opts: InitOptions): Promise<InitResult> {
  const { cwd } = opts;
  const log = opts.log ?? ((l: string) => console.log(l));
  const confirm = opts.yes ? async () => true : (opts.confirm ?? ttyConfirm);
  const pkg = readPkg(cwd);
  const framework = detectFramework(pkg);
  const result: InitResult = { framework, created: [], modified: [], manual: [] };

  const install = (name: string) => {
    if (opts.install === false) return;
    const pm = packageManager(cwd);
    log(`→ ${pm.cmd} ${pm.args.join(' ')} ${name}`);
    execFileSync(pm.cmd, [...pm.args, name], { cwd, stdio: 'inherit' });
  };

  if (framework === 'next') {
    log('Detected a Next.js app.');
    install('@agent-trap/next');
    const major = nextMajor(cwd, pkg);
    const base =
      existsSync(join(cwd, 'src/app')) || existsSync(join(cwd, 'src/pages')) ? 'src/' : '';
    const name = major >= 16 ? 'proxy' : 'middleware';
    const existing = ['proxy.ts', 'proxy.js', 'middleware.ts', 'middleware.js']
      .map((f) => `${base}${f}`)
      .find((f) => existsSync(join(cwd, f)));
    if (existing) {
      result.manual.push(
        `You already have ${existing}. Wrap your existing function with agent-trap:`,
        `  import { withAgentTrap } from '@agent-trap/next';`,
        `  export const ${name} = withAgentTrap(yourExistingFunction);`,
      );
    } else {
      const file = `${base}${name}.ts`;
      writeFileSync(join(cwd, file), NEXT_TEMPLATE(name));
      result.created.push(file);
    }
  } else if (framework === 'express') {
    log('Detected an Express app.');
    install('@agent-trap/express');
    const hits = findExpressEntry(cwd, pkg);
    const manual = [
      'Add these two lines to your app, right after `const app = express()`:',
      "  import { agentTrap } from '@agent-trap/express';   // or: const { agentTrap } = require('@agent-trap/express')",
      '  app.use(agentTrap());',
    ];
    if (hits.length === 1) {
      const h = hits[0]!;
      const source = readFileSync(join(cwd, h.file), 'utf8');
      if (source.includes('@agent-trap/express')) {
        log(`${h.file} already uses agent-trap.`);
      } else if (
        await confirm(
          `Add agent-trap to ${h.file} (after line ${h.line + 1}: \`${h.app} = express()\`)?`,
        )
      ) {
        const esm =
          /\.(mjs|ts|mts)$/.test(h.file) || pkg?.type === 'module' || /^\s*import\s/m.test(source);
        writeFileSync(join(cwd, h.file), patchExpressFile(source, h.app, h.line, esm));
        result.modified.push(h.file);
      } else result.manual.push(...manual);
    } else {
      result.manual.push(...manual);
    }
  } else {
    log(
      'No Next.js or Express app found here: the container is the quickest way to run agent-trap.',
    );
    result.manual.push(
      'As a decoy host (its own domain/IP, nothing else on it):',
      `  docker run -d -p 8080:8080 -v agent-trap-data:/data ${IMAGE}`,
      'In front of an existing app (trap paths answered, everything else passed through):',
      `  docker run -d -p 80:8080 -v agent-trap-data:/data -e AGENT_TRAP_UPSTREAM=http://your-app:3000 ${IMAGE}`,
      'The first start prints the dashboard URL and password: docker logs <container>',
    );
  }

  // Belt and braces: the data dir carries its own .gitignore, but keep it out of the root one too.
  const gi = join(cwd, '.gitignore');
  if (
    framework !== 'none' &&
    existsSync(gi) &&
    !/^\/?\.agent-trap\/?$/m.test(readFileSync(gi, 'utf8'))
  ) {
    writeFileSync(gi, `${readFileSync(gi, 'utf8').replace(/\n?$/, '\n')}.agent-trap/\n`);
    result.modified.push('.gitignore');
  }

  for (const f of result.created) log(`✓ created ${relative(cwd, join(cwd, f))}`);
  for (const f of result.modified) log(`✓ updated ${f}`);
  for (const l of result.manual) log(l);
  if (framework !== 'none') {
    log('');
    log('Done. Start your app: the first start prints where the dashboard is and its password.');
    log('Then check it works:  npx agent-trap simulate http://localhost:3000');
  } else {
    log('');
    log('Then check it works:  npx agent-trap simulate http://localhost:8080');
  }
  return result;
}
