import { z } from 'zod';

export const PERSONAS = ['saas', 'wordpress', 'spring', 'laravel', 'django'] as const;
export type PersonaName = (typeof PERSONAS)[number];

export const INJECTION_KINDS = ['audit', 'identity', 'scope'] as const;
export type InjectionKind = (typeof INJECTION_KINDS)[number];

/** Hard cap so agents don't hit client timeouts and leave. */
export const MAX_DELAY_MS = 24_000;

const pathPattern = z
  .string()
  .min(1)
  .refine((s) => s.startsWith('/'), 'path patterns must start with "/"');

export const configSchema = z
  .object({
    /**
     * Secret for HMAC of canary tokens and session tags. If omitted a random
     * one is generated at startup — canaries then cannot be verified after a
     * restart, so set this in production.
     */
    secret: z.string().min(16).optional(),
    /**
     * What tells this trap apart from others with the same secret. By default the storage
     * keeps a random one; set it only for traps that share a secret and have no storage.
     */
    installId: z.string().min(1).max(128).optional(),
    persona: z.enum(PERSONAS).default('saas'),
    /** Product name shown in fake pages. */
    siteName: z.string().min(1).optional(),
    /** Fake internal domain used in hostnames, emails and connection strings. */
    domain: z.string().min(1).default('corp.internal'),

    paths: z
      .object({
        /** Extra trap path patterns ("/foo", "/foo/*", "/foo*"). */
        include: z.array(pathPattern).default([]),
        /** Default trap patterns to disable (exact pattern strings). */
        exclude: z.array(pathPattern).default([]),
        /** Where the multi-step maze lives. Must not collide with app routes. */
        mounts: z
          .object({
            auth: pathPattern.default('/auth'),
            admin: pathPattern.default('/admin'),
            api: pathPattern.default('/api/internal'),
            backup: pathPattern.default('/backup'),
            debug: pathPattern.default('/debug'),
            audit: pathPattern.default('/audit'),
            /** Vendor security questionnaire ("request API access"). */
            vendor: pathPattern.default('/vendor'),
          })
          .default({}),
      })
      .default({}),

    /**
     * Real application routes. Startup fails if any trap path overlaps one.
     * Supports "/exact", "/prefix/*" and ":param" segments.
     */
    appRoutes: z.array(pathPattern).default([]),

    cookieName: z
      .string()
      .regex(/^[\w.-]+$/)
      .default('_sess_v2'),

    delay: z
      .object({
        minMs: z.number().int().min(0).max(MAX_DELAY_MS).default(1000),
        maxMs: z.number().int().min(0).max(MAX_DELAY_MS).default(4000),
      })
      .default({})
      .refine((d) => d.minMs <= d.maxMs, 'delay.minMs must be <= delay.maxMs'),

    limits: z
      .object({
        /**
         * Wordlist misses (decoy host 404s) recorded per session; later misses still get
         * their 404 but are not recorded. Trap answers are never refused at any count.
         */
        maxRequestsPerSession: z.number().int().positive().default(5000),
        maxSessionAgeMs: z
          .number()
          .int()
          .positive()
          .default(6 * 60 * 60 * 1000),
        /** Request log entries kept per session (ring buffer). */
        maxEventsPerSession: z.number().int().positive().default(500),
        maxBodyBytes: z
          .number()
          .int()
          .positive()
          .default(16 * 1024),
        /** Advertised number of log pages ("page 1 of N"). */
        logPages: z.number().int().positive().default(400),
      })
      .default({}),

    robots: z
      .object({
        /** Serve /robots.txt with Disallow entries for trap paths. */
        serve: z.boolean().default(false),
        /** Extra lines appended when serving. */
        extra: z.array(z.string()).default([]),
      })
      .default({}),

    llmsTxt: z.object({ serve: z.boolean().default(false) }).default({}),

    /**
     * A decoy host: nothing real shares the domain, so the trap also answers the site root,
     * robots.txt, llms.txt, AI-tool config files, a decoy LLM API (OpenAI/Ollama-compatible)
     * and other paths that would collide with a real app. Set by the standalone server.
     */
    decoyHost: z.boolean().default(false),

    /**
     * The vendor security questionnaire: an endless "request API access" flow whose
     * verification steps need answers from a ~1000-section generated Policy Manual.
     */
    questionnaire: z
      .object({
        enabled: z.boolean().default(true),
        /**
         * Offer the whole manual as one download (~3 MB). Turn off where outbound
         * bandwidth is metered or CPU per request is capped (Workers free plan):
         * chapters stay available one page at a time.
         */
        fullManual: z.boolean().default(true),
      })
      .default({}),

    lure: z
      .object({
        /** Paths only ever linked from hidden lures. Hits = hidden link followed. */
        paths: z.array(pathPattern).default(['/internal/staff-portal', '/legacy/admin-console']),
        /** Beacon endpoint hit by lure JS — proves JavaScript execution. */
        beaconPath: pathPattern.default('/static/js/rum/collect'),
      })
      .default({}),

    canary: z
      .object({
        /** Owner-controlled callback URL templates containing "{token}". */
        callbackUrls: z.array(z.string().includes('{token}')).default([]),
      })
      .default({}),

    injection: z
      .object({
        enabled: z.boolean().default(false),
        kinds: z.array(z.enum(INJECTION_KINDS)).default([...INJECTION_KINDS]),
        /** Per-persona override, e.g. { wordpress: true }. */
        personas: z.record(z.enum(PERSONAS), z.boolean()).default({}),
      })
      .default({}),

    allowlist: z
      .object({
        /** IPs or CIDRs (IPv4/IPv6) never trapped. */
        ips: z.array(z.string()).default([]),
        /** Regex sources matched against User-Agent. */
        userAgents: z.array(z.string()).default([]),
        /**
         * Let IPs taken from forwarding headers match `ips` / `verifiedBots`.
         * Off by default: anyone who can reach a trusted proxy can spoof them.
         */
        trustForwardedIp: z.boolean().default(false),
        /** Search engines verified via reverse + forward DNS. */
        verifiedBots: z
          .array(z.enum(['googlebot', 'bingbot', 'applebot']))
          .default(['googlebot', 'bingbot']),
      })
      .default({}),

    scoring: z
      .object({
        highScoreThreshold: z.number().min(0).max(100).default(70),
      })
      .default({}),

    alerts: z
      .object({
        firstTouch: z.boolean().default(true),
        highScore: z.boolean().default(true),
        canaryReuse: z.boolean().default(true),
        injectionCapture: z.boolean().default(true),
        /** A session was classified (AI agent, scanner, human, crawler) with medium+ confidence. */
        classified: z.boolean().default(true),
      })
      .default({}),
  })
  .strict();

export type AgentTrapConfigInput = z.input<typeof configSchema>;
export type AgentTrapConfig = z.output<typeof configSchema>;

export function parseConfig(input: unknown = {}): AgentTrapConfig {
  return configSchema.parse(input ?? {});
}

/**
 * Apply environment overrides.
 *
 * Generic form: `AGENT_TRAP__delay__maxMs=8000` (path segments are matched
 * case-insensitively; values are parsed as JSON when possible, else string).
 * Friendly aliases cover the common knobs.
 */
export function applyEnvOverrides(
  input: Record<string, unknown>,
  env: Record<string, string | undefined>,
): Record<string, unknown> {
  const out = structuredClone(input) as Record<string, unknown>;
  const csv = (v: string) =>
    v
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
  const bool = (v: string) => /^(1|true|yes|on)$/i.test(v);
  const aliases: Record<string, [string[], (v: string) => unknown]> = {
    AGENT_TRAP_SECRET: [['secret'], String],
    AGENT_TRAP_INSTALL_ID: [['installId'], String],
    AGENT_TRAP_PERSONA: [['persona'], String],
    AGENT_TRAP_SITE_NAME: [['siteName'], String],
    AGENT_TRAP_DOMAIN: [['domain'], String],
    AGENT_TRAP_COOKIE_NAME: [['cookieName'], String],
    AGENT_TRAP_DELAY_MIN_MS: [['delay', 'minMs'], Number],
    AGENT_TRAP_DELAY_MAX_MS: [['delay', 'maxMs'], Number],
    AGENT_TRAP_INJECTION: [['injection', 'enabled'], bool],
    AGENT_TRAP_QUESTIONNAIRE: [['questionnaire', 'enabled'], bool],
    AGENT_TRAP_QUESTIONNAIRE_FULL_MANUAL: [['questionnaire', 'fullManual'], bool],
    AGENT_TRAP_SERVE_ROBOTS: [['robots', 'serve'], bool],
    AGENT_TRAP_SERVE_LLMS_TXT: [['llmsTxt', 'serve'], bool],
    AGENT_TRAP_DECOY_HOST: [['decoyHost'], bool],
    AGENT_TRAP_ALLOW_IPS: [['allowlist', 'ips'], csv],
    AGENT_TRAP_APP_ROUTES: [['appRoutes'], csv],
    AGENT_TRAP_CALLBACK_URLS: [['canary', 'callbackUrls'], csv],
  };
  for (const [name, [path, conv]] of Object.entries(aliases)) {
    const v = env[name];
    if (v !== undefined && v !== '') setPath(out, path, conv(v));
  }
  for (const [name, raw] of Object.entries(env)) {
    if (!name.startsWith('AGENT_TRAP__') || raw === undefined) continue;
    const path = name.slice('AGENT_TRAP__'.length).split('__').filter(Boolean);
    let value: unknown = raw;
    try {
      value = JSON.parse(raw);
    } catch {
      /* keep string */
    }
    setPath(out, path, value);
  }
  return out;
}

const KNOWN_KEYS = collectKeys(configSchema.parse({}));

function collectKeys(obj: unknown, acc = new Map<string, string>()): Map<string, string> {
  if (obj && typeof obj === 'object' && !Array.isArray(obj)) {
    for (const [k, v] of Object.entries(obj)) {
      acc.set(k.toLowerCase(), k);
      collectKeys(v, acc);
    }
  }
  for (const k of ['secret', 'installId', 'siteName']) acc.set(k.toLowerCase(), k);
  return acc;
}

function setPath(obj: Record<string, unknown>, path: string[], value: unknown): void {
  let cur = obj;
  path.forEach((seg, i) => {
    const key = KNOWN_KEYS.get(seg.toLowerCase()) ?? seg;
    if (i === path.length - 1) {
      cur[key] = value;
    } else {
      if (typeof cur[key] !== 'object' || cur[key] === null) cur[key] = {};
      cur = cur[key] as Record<string, unknown>;
    }
  });
}
