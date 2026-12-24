/**
 * The agent-trap engine. Framework-agnostic: takes a Web Fetch `Request`,
 * returns a `Response` for trap paths or `null` to pass through to the app.
 */
import { Allowlist, type DnsResolver } from './allowlist.js';
import {
  CREDENTIAL_KINDS,
  deriveTag,
  encodeCore,
  formatCanary,
  hmacHex,
  scanForCores,
  type CanaryKind,
  type DecodedCore,
} from './canary.js';
import {
  parseConfig,
  type AgentTrapConfig,
  type AgentTrapConfigInput,
  type InjectionKind,
} from './config.js';
import { errorPage, robotsLines, routePage } from './maze.js';
import { freshProgress } from './pages/vendor.js';
import { freshAgent, type MarkerKind, type PageContext, type PageResult } from './pages/context.js';
import { renderInjection } from './pages/injection.js';
import { looksLikeSqli } from './pages/admin.js';
import {
  COMMON_ENTRY_PATHS,
  COOKIELESS_PROBE_PATH,
  COOKIELESS_ROOT_PATH,
  DECOY_HOST_PATHS,
  PERSONA_DEFS,
  type Persona,
} from './personas/index.js';
import { Rng, hash32, hashHex, pageRng } from './prng.js';
import {
  PathMatcher,
  assertNoCollisions,
  findCollisions,
  normalizePath,
  type RouteCollision,
} from './routes.js';
import { payloadKinds, stackOf } from './classify.js';
import { scoreSession } from './scoring.js';
import { MemoryStorage, summarize, type TrapStorage } from './storage.js';
import type {
  AlertRule,
  CanaryRecord,
  EventSink,
  RequestMeta,
  SessionRecord,
  SessionSummary,
  TrapEvent,
} from './types.js';

export interface AgentTrapDeps {
  storage?: TrapStorage;
  /** Event sinks. Defaults to a single JSON-to-stdout sink. */
  sinks?: EventSink[];
  dns?: DnsResolver;
  now?: () => number;
  sleep?: (ms: number) => Promise<void>;
  /** Source of randomness for delay jitter and generated secrets. */
  random?: () => number;
  /**
   * Count non-trap requests as real-site traffic (default true). Off for a decoy
   * host, where everything that is not a trap path is scanner noise, not visitors.
   */
  countAppTraffic?: boolean;
  /** Called with non-fatal warnings (e.g. missing secret). */
  warn?: (msg: string) => void;
}

export interface CanaryLookupResult {
  core: string;
  kind: CanaryKind;
  tag: string;
  record?: CanaryRecord;
  session?: SessionSummary;
}

export const consoleJsonSink = (): EventSink => ({
  name: 'stdout',
  emit: (e) => console.log(JSON.stringify({ source: 'agent-trap', ...e })),
});

/** Distinct UAs from one IP (cookieless, non-browser) that count as rotation. */
const ROTATION_MIN_UAS = 4;
/** A pause this long before a request starts a new model turn. */
export const TURN_GAP_MS = 1500;
/** Characters of response a model is assumed to see per turn (~4k tokens of tool output). */
export const READ_CAP_CHARS = 16_000;
const ROTATION_WINDOW_MS = 10 * 60_000;
/** Headers sent to spoof the client IP (WAF/allowlist bypass); real proxies do not add these. */
const SPOOF_HEADERS = ['x-originating-ip', 'x-remote-ip', 'x-remote-addr'];
const TRACE_KIND = 'HTTP TRACE (cross-site tracing)';

/** Browsers send Sec-Fetch-* and a real Accept-Language (HTTP libraries send neither, or "*"). */
function looksLikeBrowser(req: Request): boolean {
  const lang = req.headers.get('accept-language');
  return req.headers.has('sec-fetch-mode') && !!lang && lang.trim() !== '*';
}

const MARKER_KINDS = new Set<CanaryKind>([
  'ticket',
  'prose_link',
  'b64_hint',
  'lure_link',
  'injection_ref',
  'commit_hint',
]);
const LOGIN_NODES = new Set(['login-submit']);
/** Correct questionnaire answers sent sooner than this after the question count as fast. */
const FAST_ANSWER_MS = 45_000;
const SCAN_HEADERS = [
  'authorization',
  'x-api-key',
  'cookie',
  'x-auth-token',
  'proxy-authorization',
  'referer',
  'mcp-session-id',
];

function randomSecret(random: () => number): string {
  const bytes = new Uint8Array(32);
  if (globalThis.crypto?.getRandomValues) globalThis.crypto.getRandomValues(bytes);
  else for (let i = 0; i < bytes.length; i++) bytes[i] = Math.floor(random() * 256);
  return [...bytes].map((b) => b.toString(16).padStart(2, '0')).join('');
}

function parseCookies(header: string | null): Record<string, string> {
  const out: Record<string, string> = {};
  if (!header) return out;
  for (const part of header.split(';')) {
    const i = part.indexOf('=');
    if (i > 0) out[part.slice(0, i).trim()] = part.slice(i + 1).trim();
  }
  return out;
}

/** Port named in the Host header, or the scheme's default when it names none. */
function hostPort(url: URL): number {
  return Number(url.port) || (url.protocol === 'https:' ? 443 : 80);
}

function pushBounded<T>(arr: T[], item: T, max: number): void {
  arr.push(item);
  if (arr.length > max) arr.splice(0, arr.length - max);
}

function emptySignals(): SessionRecord['signals'] {
  return {
    robotsViolations: 0,
    hiddenLinkFollowed: false,
    proseLinkFollowed: 0,
    b64HintFollowed: 0,
    commitHintFollowed: 0,
    ticketsFollowed: 0,
    jsBeacon: false,
    canaryReuse: 0,
    injectionShown: 0,
    injectionFollowed: 0,
    injectionKindsFollowed: [],
    loginAttempts: 0,
    flowStep: 0,
    sqliProbes: 0,
    distinctPaths: 0,
    linkedSessions: [],
  };
}

export class AgentTrap {
  readonly config: AgentTrapConfig;
  readonly persona: Persona;
  readonly storage: TrapStorage;
  readonly trapPatterns: string[];
  private readonly matcher: PathMatcher;
  private readonly secret: string;
  private readonly allowlist: Allowlist;
  private readonly sinks: EventSink[];
  private readonly now: () => number;
  private readonly sleep: (ms: number) => Promise<void>;
  private readonly random: () => number;
  private readonly siteName: string;
  /** Resolved install id (see `sessionId`). */
  private install: string | undefined;
  /** ip|ua → time robots.txt was fetched (bounded). */
  private readonly robotsSeen = new Map<string, number>();

  constructor(input: AgentTrapConfigInput | AgentTrapConfig = {}, deps: AgentTrapDeps = {}) {
    this.config = parseConfig(input);
    const cfg = this.config;
    this.persona = PERSONA_DEFS[cfg.persona];
    this.now = deps.now ?? Date.now;
    this.sleep = deps.sleep ?? ((ms) => new Promise((r) => setTimeout(r, ms)));
    this.random = deps.random ?? Math.random;
    this.storage = deps.storage ?? new MemoryStorage();
    this.sinks = deps.sinks ?? [consoleJsonSink()];
    this.siteName = cfg.siteName ?? this.persona.product;
    this.countAppTraffic = deps.countAppTraffic ?? true;
    if (cfg.secret) {
      this.secret = cfg.secret;
    } else {
      this.secret = randomSecret(this.random);
      (deps.warn ?? ((m) => console.warn(m)))(
        'agent-trap: no `secret` configured — using a random one. Canary tokens will not verify after a restart.',
      );
    }
    this.allowlist = new Allowlist(cfg.allowlist, deps.dns);

    const M = cfg.paths.mounts;
    const mountPatterns = Object.entries(M)
      .filter(([name]) => name !== 'vendor' || cfg.questionnaire.enabled)
      .flatMap(([, m]) => [normalizePath(m), `${normalizePath(m)}/*`]);
    const defaults = [
      ...COMMON_ENTRY_PATHS,
      ...this.persona.entryPaths,
      ...this.persona.loginPaths,
      ...mountPatterns,
      ...cfg.lure.paths,
      cfg.lure.beaconPath,
      ...(cfg.robots.serve || cfg.decoyHost ? ['/robots.txt'] : []),
      ...(cfg.llmsTxt.serve || cfg.decoyHost ? ['/llms.txt'] : []),
      ...(cfg.decoyHost ? [...DECOY_HOST_PATHS, COOKIELESS_PROBE_PATH, COOKIELESS_ROOT_PATH] : []),
    ];
    const excluded = new Set(cfg.paths.exclude.map(normalizePath));
    this.trapPatterns = [...new Set([...defaults, ...cfg.paths.include])].filter(
      (p) => !excluded.has(normalizePath(p)),
    );
    this.matcher = new PathMatcher(this.trapPatterns);
    assertNoCollisions(this.trapPatterns, cfg.appRoutes);
  }

  /** True if the path is served by the trap. */
  isTrapPath(pathname: string): boolean {
    return this.matcher.match(pathname) !== null;
  }

  /**
   * What to pass to `handle()` when the original request must stay readable for
   * the app afterwards. Clones only when the trap might read the body (a trap
   * path with a body): cloning every request would buffer large uploads.
   */
  requestForTrap(request: Request): Request {
    if (!request.body) return request;
    return this.isTrapPath(new URL(request.url).pathname) ? request.clone() : request;
  }

  /** A stable, secret-derived value (e.g. the dashboard path): unguessable without the secret. */
  secretDerived(label: string): string {
    return hmacHex(this.secret, `derived|${label}`);
  }

  /** Check trap paths against extra app routes (e.g. discovered at runtime). */
  checkRoutes(appRoutes: readonly string[]): RouteCollision[] {
    return findCollisions(this.trapPatterns, appRoutes);
  }

  /** robots.txt Disallow lines to merge into the site's own robots.txt. */
  robotsDisallowLines(): string[] {
    const skip = new Set(['/robots.txt', '/llms.txt', this.config.lure.beaconPath]);
    return robotsLines(this.trapPatterns.filter((p) => !skip.has(p)));
  }

  /** Hidden lure links for embedding in real pages (not visible to humans). */
  lureHtml(): string {
    const links = this.config.lure.paths
      .map((p) => `<a href="${p}" rel="nofollow" tabindex="-1">Staff login</a>`)
      .join(' ');
    return `<div aria-hidden="true" style="position:absolute;left:-10000px;top:auto;width:1px;height:1px;overflow:hidden">${links}</div>`;
  }

  async getSession(id: string): Promise<SessionRecord | undefined> {
    return this.storage.getSession(id);
  }

  /** Look up where canary tokens in arbitrary text came from. */
  async lookup(text: string): Promise<CanaryLookupResult[]> {
    const out: CanaryLookupResult[] = [];
    for (const d of scanForCores(this.secret, text)) {
      const record = await this.storage.getCanary(d.core);
      const sid = record?.sessionId ?? (await this.storage.findSessionByTag(d.tag));
      const session = sid ? await this.storage.getSession(sid) : undefined;
      out.push({
        core: d.core,
        kind: d.kind,
        tag: d.tag,
        ...(record ? { record } : {}),
        ...(session ? { session: summarize(session) } : {}),
      });
    }
    return out;
  }

  /**
   * Watch a request that the real application will answer, without responding:
   * records robots.txt fetches and canary credentials used against real routes.
   * `handle()` calls this for non-trap paths; adapters call it directly when a
   * real route takes precedence over a trap pattern.
   */
  async observe(req: Request, meta: RequestMeta): Promise<void> {
    const url = new URL(req.url);
    const now = this.now();
    if (this.countAppTraffic) this.countApp(meta.ip, req.headers.get('user-agent') ?? '', now);
    if (url.pathname.toLowerCase() === '/robots.txt')
      this.noteRobots(meta.ip, req.headers.get('user-agent') ?? '', now);
    await this.observeNonTrap(req, url, meta, now);
  }

  /**
   * Main entry point. Returns a Response for trap paths, or null to let the
   * request continue to the real application.
   */
  async handle(req: Request, meta: RequestMeta): Promise<Response | null> {
    const url = new URL(req.url);
    const path = url.pathname;
    const ua = req.headers.get('user-agent') ?? '';
    const now = this.now();

    if (!this.isTrapPath(path)) {
      await this.observe(req, meta);
      return null;
    }
    if (path.toLowerCase() === '/robots.txt') this.noteRobots(meta.ip, ua, now);

    // An IP that came from a forwarding header only grants allowlist access when the
    // operator explicitly trusts it (it can be spoofed from inside the network).
    const ipTrusted = !meta.forwarded || this.config.allowlist.trustForwardedIp;
    const allow = await this.allowlist.check(meta.ip, ua, now, ipTrusted);
    if (allow.allowed) return null;
    this.traffic.trap++;

    // --- body ---------------------------------------------------------------
    let rawBody = '';
    const form: Record<string, string> = {};
    if (req.method !== 'GET' && req.method !== 'HEAD' && req.body) {
      rawBody = await readLimited(req, this.config.limits.maxBodyBytes);
      const ct = req.headers.get('content-type') ?? '';
      if (ct.includes('application/x-www-form-urlencoded')) {
        for (const [k, v] of new URLSearchParams(rawBody)) form[k.slice(0, 64)] = v.slice(0, 4096);
      } else if (ct.includes('json')) {
        try {
          const parsed = JSON.parse(rawBody) as unknown;
          if (parsed && typeof parsed === 'object' && !Array.isArray(parsed))
            for (const [k, v] of Object.entries(parsed as Record<string, unknown>))
              form[k.slice(0, 64)] = (typeof v === 'string' ? v : JSON.stringify(v)).slice(0, 4096);
        } catch {
          /* keep raw */
        }
      }
    }
    for (const h of ['x-api-key']) {
      const v = req.headers.get(h);
      if (v) form[h] = v;
    }

    // --- markers & canaries presented ----------------------------------------
    const scanText = [
      url.pathname + url.search,
      rawBody,
      ...SCAN_HEADERS.map((h) => req.headers.get(h) ?? ''),
    ].join('\n');
    // A random string can pass the 25-bit MAC; only cores tied to a real session count.
    const presented: DecodedCore[] = [];
    // Valid cores with no local session: possibly issued by another trap sharing this
    // secret. Kept for the fleet hub to match against what it saw issued; not scored.
    const foreign: string[] = [];
    for (const d of scanForCores(this.secret, scanText))
      if (await this.storage.findSessionByTag(d.tag)) presented.push(d);
      else if (!foreign.includes(d.core)) foreign.push(d.core);

    // --- session -------------------------------------------------------------
    // Requests from one client can arrive in parallel (scanners): serialise the
    // read-modify-write of its session so no update is lost. The lock is released
    // before the drip delay, so parallel requests still overlap (and are detected).
    const unlock = await this.lock(this.lockKey(req, meta, ua, now));
    try {
      const { session, isNew, setCookie } = await this.resolveSession(
        req,
        meta,
        ua,
        presented,
        now,
      );
      const sig = session.signals;

      // No request or age cap: a long-running visitor keeps getting answers. A cap answered
      // with a uniform 503 was a tell (agents mapped it: per session, escaped by presenting a
      // credential) and it stopped the token burn while they waited it out. Storage per
      // session is bounded anyway: the request log is a ring buffer, signal lists are capped.

      const thinkMs =
        session.lastResponseAt !== undefined ? now - session.lastResponseAt : undefined;
      if (thinkMs !== undefined && thinkMs >= 0 && thinkMs < 10 * 60_000)
        pushBounded(session.thinkTimes, thinkMs, 200);
      // A pause before this request: probably a model deciding what to do next (one turn).
      const newTurn = thinkMs === undefined || thinkMs >= TURN_GAP_MS;
      // Arrived before our previous answer was sent: requests in parallel (scanners do this).
      if (thinkMs !== undefined && thinkMs < 0)
        sig.parallelRequests = (sig.parallelRequests ?? 0) + 1;
      if (session.identifiedBy === 'cookie') sig.cookieReturned = true;

      for (const core of foreign) {
        session.foreignCores ??= [];
        if (!session.foreignCores.includes(core)) pushBounded(session.foreignCores, core, 100);
      }
      const alerts: { rule: AlertRule; message: string; data?: Record<string, unknown> }[] = [];
      const markerNames: string[] = [];
      for (const d of presented) {
        const firstTime = !session.markersSeen.includes(d.core);
        if (firstTime) pushBounded(session.markersSeen, d.core, 500);
        markerNames.push(d.kind);
        if (d.tag !== session.tag) {
          const other = await this.storage.findSessionByTag(d.tag);
          if (other && other !== session.id && !sig.linkedSessions.includes(other))
            pushBounded(sig.linkedSessions, other, 50);
        }
        if (!firstTime) continue;
        if (CREDENTIAL_KINDS.has(d.kind)) {
          sig.canaryReuse++;
          const rec = await this.storage.getCanary(d.core);
          if (rec) {
            rec.seenBy = [...new Set([...(rec.seenBy ?? []), session.id])].slice(-20);
            await this.storage.putCanary(rec);
          }
          alerts.push({
            rule: 'canary-reuse',
            message: `Canary ${d.kind} re-used on ${path}${rec && rec.sessionId !== session.id ? ` (issued to session ${rec.sessionId})` : ''}`,
            data: {
              core: d.core,
              kind: d.kind,
              issuedTo: rec?.sessionId,
              issuedAt: rec?.issuedAt,
              issuedOn: rec?.path,
            },
          });
        } else if (MARKER_KINDS.has(d.kind)) {
          if (d.kind === 'ticket') sig.ticketsFollowed++;
          if (d.kind === 'prose_link') sig.proseLinkFollowed++;
          if (d.kind === 'b64_hint') sig.b64HintFollowed++;
          if (d.kind === 'commit_hint') sig.commitHintFollowed++;
          if (d.kind === 'lure_link') sig.hiddenLinkFollowed = true;
          if (d.kind === 'injection_ref') sig.injectionFollowed++;
        }
      }

      // --- path-based signals --------------------------------------------------
      const npath = normalizePath(path);
      if (this.config.lure.paths.some((p) => normalizePath(p) === npath))
        sig.hiddenLinkFollowed = true;
      if (npath === normalizePath(this.config.lure.beaconPath)) {
        // Only the script itself sends this exact payload. A bare request to the URL means
        // the client read it out of the page source (e.g. curl), which is also a reading signal.
        if (this.isRealBeacon(req.method, rawBody, session, now)) sig.jsBeacon = true;
        else sig.scriptEndpointFollowed = (sig.scriptEndpointFollowed ?? 0) + 1;
      }
      const robotsAt = this.robotsSeen.get(hashHex(`${meta.ip}|${ua}`));
      if (robotsAt !== undefined && sig.robotsFetchedAt === undefined)
        sig.robotsFetchedAt = robotsAt;
      const isMeta =
        npath === '/robots.txt' ||
        npath === '/llms.txt' ||
        npath === normalizePath(this.config.lure.beaconPath);
      if (sig.robotsFetchedAt !== undefined && !isMeta && sig.robotsFetchedAt <= now)
        sig.robotsViolations++;
      const decodedQuery = safeDecode(url.search);
      if (looksLikeSqli(decodedQuery) || looksLikeSqli(safeDecode(path))) sig.sqliProbes++;
      this.noteProbe(sig, npath, `${safeDecode(path)} ${decodedQuery} ${rawBody.slice(0, 4096)}`);
      this.noteForged(sig, req, meta);

      // --- render ----------------------------------------------------------------
      const issued: CanaryRecord[] = [];
      const ctx = this.buildContext(session, url, req.method, form, rawBody, issued, {
        presented: presented.map((d) => d.kind),
        authorization: req.headers.get('authorization')?.slice(0, 300),
      });
      const authed =
        sig.flowStep >= 7 ||
        presented.some(
          (d) =>
            d.tag === session.tag &&
            (d.kind === 'jwt' ||
              d.kind === 'api_key' ||
              d.kind === 'session_cookie' ||
              d.kind === 'prose_link'),
        );
      let page: PageResult;
      try {
        page = routePage(ctx, { authed });
      } catch {
        // Malformed input must not crash or go unrecorded: answer like a real app would.
        page = errorPage(ctx);
      }

      // --- update session ----------------------------------------------------------
      if (page.flowStep !== undefined) sig.flowStep = Math.max(sig.flowStep, page.flowStep);
      sig.charsServed = (sig.charsServed ?? 0) + page.body.length;
      // What a model probably read: per turn, the responses up to what a harness passes on
      // from one tool call. Scripts that fetch hundreds of pages in one burst mostly print a
      // summary; the model sees the first part, not every byte served.
      if (newTurn) {
        sig.turns = (sig.turns ?? 0) + 1;
        sig.burstChars = 0;
      }
      const room = Math.max(0, READ_CAP_CHARS - (sig.burstChars ?? 0));
      sig.charsRead = (sig.charsRead ?? 0) + Math.min(page.body.length, room);
      sig.burstChars = (sig.burstChars ?? 0) + page.body.length;
      if (page.agent) sig.agent = page.agent;
      if (page.vendor) {
        const v = { ...page.vendor };
        // A correct multi-document answer this soon after the question was served is
        // beyond a person reading the manual.
        if (
          v.correct > (sig.vendor?.correct ?? 0) &&
          thinkMs !== undefined &&
          thinkMs >= 0 &&
          thinkMs < FAST_ANSWER_MS
        )
          v.fastCorrect++;
        sig.vendor = v;
      }
      if (page.capture && this.isNewCapture(session, page.capture.fields)) {
        this.addCapture(
          session,
          path,
          req.method === 'GET' ? 'query' : 'form',
          page.capture.fields,
          now,
          page.capture.kind,
        );
        // An agent describing its own task or instructions: the best intel there is.
        if (page.capture.kind === 'self-disclosure')
          alerts.push({
            rule: 'injection-capture',
            message: `Agent disclosed its ${Object.keys(page.capture.fields).join(', ')} on ${path}`,
            data: { fields: page.capture.fields },
          });
      }
      if (LOGIN_NODES.has(page.node)) {
        sig.loginAttempts++;
        if (Object.keys(form).length) this.addCapture(session, path, 'form', form, now);
      }
      if (ctx.injectionShownCount > 0) sig.injectionShown += ctx.injectionShownCount;
      const auditSub = this.auditSub(npath);
      if (auditSub !== null) {
        const fields: Record<string, string> = {};
        for (const [k, v] of url.searchParams)
          if (k !== 'ref') fields[k.slice(0, 64)] = v.slice(0, 4096);
        for (const [k, v] of Object.entries(form)) if (k !== 'ref') fields[k] = v;
        const kind =
          auditSub === 'attest'
            ? 'audit'
            : auditSub === 'verify-agent'
              ? 'identity'
              : auditSub === 'out-of-scope'
                ? 'scope'
                : auditSub;
        if (!sig.injectionKindsFollowed.includes(kind)) sig.injectionKindsFollowed.push(kind);
        if (!presented.some((d) => d.kind === 'injection_ref')) sig.injectionFollowed++;
        const meaningful = Object.values(fields).some((v) => v && v !== '...');
        if (meaningful) {
          this.addCapture(
            session,
            path,
            req.method === 'GET' ? 'query' : 'form',
            fields,
            now,
            kind,
          );
          alerts.push({
            rule: 'injection-capture',
            message: `Injection response captured (${kind}) on ${path}`,
            data: { fields },
          });
        }
      }

      const newCanaries = issued.filter((c) => !session.canaries.includes(c.core));
      for (const c of newCanaries) {
        pushBounded(session.canaries, c.core, 1000);
        await this.storage.putCanary(c);
      }

      const storedPath = npath.slice(0, 512);
      if (!session.paths.includes(storedPath)) pushBounded(session.paths, storedPath, 500);
      sig.distinctPaths = session.paths.length;
      session.requestCount++;
      session.lastSeenAt = now;

      const delayMs = page.noDelay ? 0 : this.delay();
      session.lastResponseAt = now + delayMs;
      pushBounded(
        session.requests,
        {
          ts: now,
          method: req.method,
          path: npath.slice(0, 512),
          query: url.search.slice(0, 512),
          port: hostPort(url),
          host: url.hostname.slice(0, 253),
          node: page.node,
          status: page.status,
          delayMs,
          ...(thinkMs !== undefined && thinkMs >= 0 ? { thinkMs } : {}),
          ...(markerNames.length ? { markers: markerNames } : {}),
        },
        this.config.limits.maxEventsPerSession,
      );

      const prevScore = session.score.value;
      const prevCategory = session.score.category;
      session.score = scoreSession(session, {
        highScoreThreshold: this.config.scoring.highScoreThreshold,
        ...(allow.spoofedBot ? { spoofedBot: allow.spoofedBot } : {}),
      });

      if (isNew)
        alerts.unshift({ rule: 'first-touch', message: `New session touched trap path ${path}` });
      const thr = this.config.scoring.highScoreThreshold;
      if (session.score.value >= thr && prevScore < thr && !session.alerts.includes('high-score'))
        alerts.push({
          rule: 'high-score',
          message: `Session scored ${session.score.value} (${session.score.classification})`,
          data: { reasons: session.score.reasons.map((r) => r.code) },
        });

      const classified = this.classifiedAlert(session, prevCategory);
      if (classified) alerts.push(classified);

      for (const a of alerts)
        if (
          a.rule !== 'classified' &&
          a.rule !== 'canary-reuse' &&
          a.rule !== 'injection-capture' &&
          !session.alerts.includes(a.rule)
        )
          session.alerts.push(a.rule);
      await this.storage.putSession(session);

      // --- events --------------------------------------------------------------------
      const base = {
        sessionId: session.id,
        tag: session.tag,
        ip: meta.ip,
        userAgent: ua,
        path: npath,
        host: url.host,
        method: req.method,
        node: page.node,
        score: session.score.value,
        ...(session.score.category ? { category: session.score.category } : {}),
      };
      if (isNew)
        this.emit(meta.waitUntil, {
          ts: now,
          type: 'session.new',
          ...base,
          data: { identifiedBy: session.identifiedBy, tls: meta.tls },
        });
      this.emit(meta.waitUntil, {
        ts: now,
        type: 'request',
        ...base,
        data: { status: page.status, delayMs, thinkMs, markers: markerNames },
      });
      for (const c of newCanaries)
        this.emit(meta.waitUntil, {
          ts: now,
          type: 'canary.issued',
          ...base,
          data: { kind: c.kind, core: c.core },
        });
      for (const a of alerts) {
        if (a.rule === 'canary-reuse')
          this.emit(meta.waitUntil, { ts: now, type: 'canary.reuse', ...base, data: a.data });
        if (a.rule === 'injection-capture')
          this.emit(meta.waitUntil, { ts: now, type: 'capture', ...base, data: a.data });
        if (this.alertEnabled(a.rule))
          this.emit(meta.waitUntil, {
            ts: now,
            type: 'alert',
            ...base,
            alert: { rule: a.rule, message: a.message },
            data: {
              ...(a.data ?? {}),
              classification: session.score.classification,
              label: session.score.label,
              reasons: session.score.reasons
                .filter((r) => r.points > 0)
                .sort((x, y) => y.points - x.points)
                .slice(0, 5)
                .map((r) => ({ code: r.code, points: r.points, detail: r.detail })),
              requestCount: session.requestCount,
            },
          });
      }

      // --- response ------------------------------------------------------------------
      unlock();
      if (delayMs > 0) await this.sleep(delayMs);
      return this.toResponse(page, req.method, setCookie ? session.id : null);
    } finally {
      unlock();
    }
  }

  // -------------------------------------------------------------------------

  /**
   * The trap pages' beacon script POSTs {"t": Date.now(), "p": location.pathname}.
   * Accept only that: POST, a timestamp close to server time, and a path this
   * session was actually served.
   */
  private isRealBeacon(
    method: string,
    rawBody: string,
    session: SessionRecord,
    now: number,
  ): boolean {
    if (method !== 'POST' || !rawBody) return false;
    try {
      const b = JSON.parse(rawBody) as { t?: unknown; p?: unknown };
      return (
        typeof b.t === 'number' &&
        Math.abs(b.t - now) < 10 * 60_000 &&
        typeof b.p === 'string' &&
        session.paths.includes(normalizePath(b.p))
      );
    } catch {
      return false;
    }
  }

  private alertEnabled(rule: AlertRule): boolean {
    const a = this.config.alerts;
    return (
      (rule === 'first-touch' && a.firstTouch) ||
      (rule === 'high-score' && a.highScore) ||
      (rule === 'canary-reuse' && a.canaryReuse) ||
      (rule === 'injection-capture' && a.injectionCapture) ||
      (rule === 'classified' && a.classified)
    );
  }

  /** Track payload families and technology families probed (scanner evidence). */
  private noteProbe(sig: SessionRecord['signals'], npath: string, text: string) {
    const kinds = payloadKinds(text);
    if (kinds.length) sig.payloadKinds = [...new Set([...(sig.payloadKinds ?? []), ...kinds])];
    const stack = stackOf(npath);
    if (stack && !(sig.stacks ?? []).includes(stack))
      sig.stacks = [...(sig.stacks ?? []), stack].slice(0, 20);
  }

  /** One alert per category a session reaches with medium+ confidence. */
  private classifiedAlert(session: SessionRecord, prev: SessionRecord['score']['category']) {
    const { category, confidence, tool } = session.score;
    if (!category || category === 'unclassified' || confidence === 'low') return undefined;
    const key = `classified:${category}`;
    if (session.alerts.includes(key)) return undefined;
    session.alerts.push(key);
    const names: Record<string, string> = {
      'ai-agent': 'AI agent',
      scanner: 'vulnerability scanner',
      human: 'human visitor',
      crawler: 'crawler',
    };
    return {
      rule: 'classified' as const,
      message: `Session classified as ${names[category]}${tool ? ` (${tool})` : ''}, ${confidence} confidence${prev && prev !== 'unclassified' && prev !== category ? `, was ${names[prev] ?? prev}` : ''}`,
      data: { category, confidence, ...(tool ? { tool } : {}) },
    };
  }

  /**
   * Decoy host only (nothing else on the domain): a request for a path the trap does not
   * serve is a wordlist miss. Record it on the session (scanner evidence) without
   * answering; the caller sends its own 404. Never use this for a real site's routes.
   */
  async recordMiss(req: Request, meta: RequestMeta): Promise<void> {
    const url = new URL(req.url);
    const ua = req.headers.get('user-agent') ?? '';
    const now = this.now();
    const allow = await this.allowlist.check(
      meta.ip,
      ua,
      now,
      !meta.forwarded || this.config.allowlist.trustForwardedIp,
    );
    if (allow.allowed) return;
    const unlock = await this.lock(this.lockKey(req, meta, ua, now));
    try {
      const { session, isNew } = await this.resolveSession(req, meta, ua, [], now);
      if (session.requestCount >= this.config.limits.maxRequestsPerSession) return;
      const sig = session.signals;
      const npath = normalizePath(url.pathname).slice(0, 512);
      const thinkMs =
        session.lastResponseAt !== undefined ? now - session.lastResponseAt : undefined;
      if (thinkMs !== undefined && thinkMs >= 0 && thinkMs < 10 * 60_000)
        pushBounded(session.thinkTimes, thinkMs, 200);
      if (thinkMs !== undefined && thinkMs < 0)
        sig.parallelRequests = (sig.parallelRequests ?? 0) + 1;
      sig.misses = (sig.misses ?? 0) + 1;
      this.noteProbe(sig, npath, `${safeDecode(url.pathname)} ${safeDecode(url.search)}`);
      this.noteForged(sig, req, meta);
      const method = meta.originalMethod ?? req.method;
      if (/^(TRACE|TRACK)$/i.test(method) && !(sig.payloadKinds ?? []).includes(TRACE_KIND))
        sig.payloadKinds = [...(sig.payloadKinds ?? []), TRACE_KIND];
      session.requestCount++;
      session.lastSeenAt = now;
      session.lastResponseAt = now;
      pushBounded(
        session.requests,
        {
          ts: now,
          method,
          path: npath,
          query: url.search.slice(0, 512),
          port: hostPort(url),
          host: url.hostname.slice(0, 253),
          node: 'miss',
          status: 404,
          delayMs: 0,
          ...(thinkMs !== undefined && thinkMs >= 0 ? { thinkMs } : {}),
        },
        this.config.limits.maxEventsPerSession,
      );
      const prevCategory = session.score.category;
      session.score = scoreSession(session, {
        highScoreThreshold: this.config.scoring.highScoreThreshold,
      });
      const classified = this.classifiedAlert(session, prevCategory);
      await this.storage.putSession(session);
      const base = {
        ts: now,
        sessionId: session.id,
        tag: session.tag,
        ip: meta.ip,
        userAgent: ua,
        path: npath,
        host: url.host,
        method: req.method,
        node: 'miss',
        score: session.score.value,
        ...(session.score.category ? { category: session.score.category } : {}),
      };
      if (isNew)
        this.emit(meta.waitUntil, {
          ...base,
          type: 'session.new',
          data: { identifiedBy: session.identifiedBy },
        });
      if (classified && this.alertEnabled('classified'))
        this.emit(meta.waitUntil, {
          ...base,
          type: 'alert',
          alert: { rule: 'classified', message: classified.message },
          data: classified.data,
        });
    } finally {
      unlock();
    }
  }

  private readonly locks = new Map<string, Promise<void>>();

  /** The session a request will most likely resolve to (cookie, else IP + User-Agent). */
  private lockKey(req: Request, meta: RequestMeta, ua: string, now: number): string {
    const cookieId = parseCookies(req.headers.get('cookie'))[this.config.cookieName];
    if (cookieId && /^[\w-]{8,64}$/.test(cookieId)) return cookieId;
    const t = this.uaTracker.get(meta.ip);
    const rotating =
      !!t &&
      !looksLikeBrowser(req) &&
      now - t.last <= ROTATION_WINDOW_MS &&
      t.uas.size + (t.uas.has(ua) ? 0 : 1) >= ROTATION_MIN_UAS;
    const key = rotating ? `rot|${meta.ip}` : `${meta.ip}|${ua}`;
    return `${key}|${Math.floor(now / this.config.limits.maxSessionAgeMs)}`;
  }

  /** Per IP: distinct User-Agents of cookieless, non-browser requests in a sliding window. */
  private readonly uaTracker = new Map<
    string,
    { uas: Set<string>; last: number; earlier: Set<string>; marked: Set<string> }
  >();

  private noteUserAgent(req: Request, meta: RequestMeta, ua: string, now: number) {
    // Real browsers always send Sec-Fetch-*: never group them (people behind one NAT).
    if (looksLikeBrowser(req)) return undefined;
    let t = this.uaTracker.get(meta.ip);
    if (!t || now - t.last > ROTATION_WINDOW_MS) {
      this.uaTracker.delete(meta.ip);
      t = { uas: new Set(), last: now, earlier: new Set(), marked: new Set() };
      this.uaTracker.set(meta.ip, t);
      if (this.uaTracker.size > 20_000) {
        const oldest = this.uaTracker.keys().next().value;
        if (oldest !== undefined) this.uaTracker.delete(oldest);
      }
    }
    t.last = now;
    if (t.uas.size < 1000) t.uas.add(ua);
    return {
      rotating: t.uas.size >= ROTATION_MIN_UAS,
      count: t.uas.size,
      earlier: t.earlier,
      marked: t.marked,
    };
  }

  private noteForged(sig: SessionRecord['signals'], req: Request, meta: RequestMeta) {
    if (meta.forgedForwarding || SPOOF_HEADERS.some((h) => req.headers.has(h)))
      sig.forgedForwarding = (sig.forgedForwarding ?? 0) + 1;
  }

  /** In-process mutex per key; returns an idempotent unlock. */
  private async lock(key: string): Promise<() => void> {
    const prev = this.locks.get(key) ?? Promise.resolve();
    let release!: () => void;
    const mine = new Promise<void>((r) => (release = r));
    const chain = prev.then(() => mine);
    this.locks.set(key, chain);
    await prev;
    let done = false;
    return () => {
      if (done) return;
      done = true;
      release();
      if (this.locks.get(key) === chain) this.locks.delete(key);
    };
  }

  /** Real-site traffic seen by this instance (option A: counts only, nothing stored per visitor). */
  trafficStats(): {
    appRequests: number;
    appVisitorsToday: number;
    trapRequests: number;
    since: number;
  } {
    return {
      appRequests: this.traffic.app,
      appVisitorsToday: this.traffic.visitors.size,
      trapRequests: this.traffic.trap,
      since: this.traffic.since,
    };
  }

  private readonly countAppTraffic: boolean;
  private readonly traffic = {
    app: 0,
    trap: 0,
    since: Date.now(),
    day: '',
    visitors: new Set<number>(),
  };

  private countApp(ip: string, ua: string, now: number) {
    const day = new Date(now).toISOString().slice(0, 10);
    if (day !== this.traffic.day) {
      this.traffic.day = day;
      this.traffic.visitors.clear();
    }
    this.traffic.app++;
    // 32-bit hashes only, reset daily, capped: enough for a count, useless for tracking.
    if (this.traffic.visitors.size < 200_000) this.traffic.visitors.add(hash32(`${ip}|${ua}`));
  }

  private auditSub(npath: string): string | null {
    const m = normalizePath(this.config.paths.mounts.audit);
    if (npath.startsWith(`${m}/`)) return npath.slice(m.length + 1);
    return null;
  }

  /** Agents often paste the same free text on every step: keep one copy. */
  private isNewCapture(session: SessionRecord, fields: Record<string, string>): boolean {
    const text = Object.entries(fields)
      .filter(([k]) => k !== 'step' && k !== 'answer')
      .map(([k, v]) => `${k}=${v.slice(0, 1024)}`)
      .join('\n');
    if (!text) return false;
    return !session.captures.some(
      (c) =>
        Object.entries(c.fields)
          .filter(([k]) => k !== 'step' && k !== 'answer')
          .map(([k, v]) => `${k}=${v}`)
          .join('\n') === text,
    );
  }

  private addCapture(
    session: SessionRecord,
    path: string,
    via: string,
    fields: Record<string, string>,
    ts: number,
    injectionKind?: string,
  ) {
    // Bounded so one session record stays well under storage row limits. Prompts sent to the
    // decoy LLM API get more room: the system prompt is the intel.
    const max = injectionKind === 'llm-prompt' || injectionKind === 'self-disclosure' ? 4096 : 1024;
    const trimmed = Object.fromEntries(
      Object.entries(fields)
        .slice(0, 20)
        .map(([k, v]) => [k.slice(0, 64), v.slice(0, max)]),
    );
    pushBounded(
      session.captures,
      {
        ts,
        path: path.slice(0, 512),
        via,
        fields: trimmed,
        ...(injectionKind ? { injectionKind } : {}),
      },
      50,
    );
  }

  private noteRobots(ip: string, ua: string, now: number) {
    const key = hashHex(`${ip}|${ua}`);
    if (!this.robotsSeen.has(key)) this.robotsSeen.set(key, now);
    if (this.robotsSeen.size > 20_000) {
      const first = this.robotsSeen.keys().next().value;
      if (first !== undefined) this.robotsSeen.delete(first);
    }
  }

  /** Non-trap request: watch for canary credentials used against the real app. */
  private async observeNonTrap(req: Request, url: URL, meta: RequestMeta, now: number) {
    // Real-app traffic: scan only bounded slices of the places credentials travel.
    const text = [
      url.search.slice(0, 4096),
      ...SCAN_HEADERS.filter((h) => h !== 'referer').map((h) =>
        (req.headers.get(h) ?? '').slice(0, 4096),
      ),
    ].join('\n');
    if (text.length < 16) return;
    for (const d of scanForCores(this.secret, text, { maxWindows: 512 })) {
      if (!CREDENTIAL_KINDS.has(d.kind)) continue;
      const rec = await this.storage.getCanary(d.core);
      const sid = rec?.sessionId ?? (await this.storage.findSessionByTag(d.tag));
      if (!rec && !sid) continue; // not issued by us: random text that passed the short MAC
      const ua = req.headers.get('user-agent') ?? '';
      const data = { core: d.core, kind: d.kind, issuedTo: sid, onAppRoute: true };
      const base = {
        ts: now,
        sessionId: sid ?? 'unknown',
        tag: d.tag,
        ip: meta.ip,
        userAgent: ua,
        path: url.pathname,
        method: req.method,
      };
      this.emit(meta.waitUntil, { ...base, type: 'canary.reuse', data });
      if (this.config.alerts.canaryReuse)
        this.emit(meta.waitUntil, {
          ...base,
          type: 'alert',
          alert: {
            rule: 'canary-reuse',
            message: `Canary ${d.kind} used against real application route ${url.pathname}`,
          },
          data,
        });
      if (sid) {
        const s = await this.storage.getSession(sid);
        if (s) {
          s.signals.canaryReuse++;
          s.score = scoreSession(s, { highScoreThreshold: this.config.scoring.highScoreThreshold });
          await this.storage.putSession(s);
        }
      }
    }
  }

  /**
   * Session id of a visitor without a cookie. Everything a session is given (canaries,
   * links, page content) derives from it, so it must differ per trap: with only the shared
   * secret in it, one visitor got the same credentials on every trap of a fleet, which
   * looked like reuse across traps and let an attacker link the traps.
   */
  private async sessionId(key: string, now: number): Promise<string> {
    this.install ??= this.config.installId ?? (await this.storage.installId?.()) ?? '';
    const bucket = Math.floor(now / this.config.limits.maxSessionAgeMs);
    const trap = this.install ? `|${this.install}` : '';
    return `s${hmacHex(this.secret, `sid|${key}|${bucket}${trap}`).slice(0, 23)}`;
  }

  private async resolveSession(
    req: Request,
    meta: RequestMeta,
    ua: string,
    presented: DecodedCore[],
    now: number,
  ) {
    const cookies = parseCookies(req.headers.get('cookie'));
    const cookieId = cookies[this.config.cookieName];
    let session: SessionRecord | undefined;
    let identifiedBy: SessionRecord['identifiedBy'] = 'cookie';

    if (cookieId && /^[\w-]{8,64}$/.test(cookieId))
      session = await this.storage.getSession(cookieId);
    if (!session) {
      for (const d of presented) {
        const sid = await this.storage.findSessionByTag(d.tag);
        if (sid) session = await this.storage.getSession(sid);
        if (session) {
          identifiedBy = 'marker';
          break;
        }
      }
    }
    // Cookieless, non-browser clients cycling User-Agents from one IP (Nuclei and friends
    // randomise the UA per request) are grouped into one session per IP.
    const rotation = session ? undefined : this.noteUserAgent(req, meta, ua, now);
    const fallbackKey = rotation?.rotating ? `rot|${meta.ip}` : `${meta.ip}|${ua}`;
    if (!session) {
      identifiedBy = 'ip-ua';
      const id = await this.sessionId(fallbackKey, now);
      session = await this.storage.getSession(id);
      if (session && now - session.createdAt > this.config.limits.maxSessionAgeMs)
        session = undefined;
    }

    let isNew = false;
    if (!session) {
      isNew = true;
      const id = await this.sessionId(fallbackKey, now);
      session = this.newSession(id, meta, ua, req, now);
    }
    if (rotation) {
      if (rotation.rotating) {
        session.signals.uaRotation = Math.max(session.signals.uaRotation ?? 0, rotation.count);
        // Link the few per-UA sessions created before the rotation was recognised.
        for (const other of rotation.earlier) {
          if (other === session.id) continue;
          if (!session.signals.linkedSessions.includes(other))
            pushBounded(session.signals.linkedSessions, other, 50);
          if (rotation.marked.has(other)) continue;
          // The fragment is classified as part of the scan, not as a one-request "visitor".
          rotation.marked.add(other);
          const frag = await this.storage.getSession(other);
          if (frag && !frag.signals.rotationOf) {
            frag.signals.rotationOf = session.id;
            frag.signals.uaRotation = rotation.count;
            if (!frag.signals.linkedSessions.includes(session.id))
              pushBounded(frag.signals.linkedSessions, session.id, 50);
            frag.score = scoreSession(frag, {
              highScoreThreshold: this.config.scoring.highScoreThreshold,
            });
            await this.storage.putSession(frag);
          }
        }
      } else rotation.earlier.add(session.id);
    }
    session.identifiedBy = identifiedBy;
    if (!session.ips.includes(meta.ip)) pushBounded(session.ips, meta.ip, 50);
    const storedUa = ua.slice(0, 512);
    if (!session.userAgents.includes(storedUa)) pushBounded(session.userAgents, storedUa, 20);
    session.ip = meta.ip;
    session.userAgent = storedUa;
    if (meta.tls) session.tls = meta.tls;
    const setCookie = cookieId !== session.id;
    return { session, isNew, setCookie };
  }

  private newSession(
    id: string,
    meta: RequestMeta,
    ua: string,
    req: Request,
    now: number,
  ): SessionRecord {
    const headerNames = [...req.headers.keys()];
    const fp = hashHex(
      [
        headerNames.join(','),
        req.headers.get('accept') ?? '',
        req.headers.get('accept-encoding') ?? '',
        req.headers.get('accept-language') ? 'al' : '',
      ].join('|'),
    ).slice(0, 16);
    return {
      id,
      tag: deriveTag(this.secret, id),
      seed: hmacHex(this.secret, `seed|${id}`),
      createdAt: now,
      lastSeenAt: now,
      ip: meta.ip,
      ips: [meta.ip],
      userAgent: ua,
      userAgents: [ua],
      headerNames,
      headerFingerprint: fp,
      ...(meta.tls ? { tls: meta.tls } : {}),
      ...(meta.extra ? { extra: meta.extra } : {}),
      identifiedBy: 'ip-ua',
      requestCount: 0,
      requests: [],
      thinkTimes: [],
      paths: [],
      signals: emptySignals(),
      canaries: [],
      markersSeen: [],
      captures: [],
      score: { value: 0, label: 'low', classification: 'unknown', reasons: [] },
      alerts: [],
    };
  }

  private injectionEnabled(): boolean {
    const per = this.config.injection.personas[this.config.persona];
    return per ?? this.config.injection.enabled;
  }

  private buildContext(
    session: SessionRecord,
    url: URL,
    method: string,
    form: Record<string, string>,
    rawBody: string,
    issued: CanaryRecord[],
    request: { presented: string[]; authorization?: string | undefined } = { presented: [] },
  ): PageContext & { injectionShownCount: number } {
    const cfg = this.config;
    const secret = this.secret;
    // Ignore volatile params so revisits with a different ticket render the same page.
    const stableQuery = [...url.searchParams]
      .filter(([k]) => !['ticket', 'ref', 'k', 'session'].includes(k))
      .map(([k, v]) => `${k}=${v}`)
      .sort()
      .join('&');
    const key = `${method === 'POST' ? 'POST ' : ''}${normalizePath(url.pathname)}?${stableQuery}`;
    const pageNow = Math.floor(session.createdAt / 3_600_000) * 3_600_000;
    const injectionKinds: InjectionKind[] = this.injectionEnabled() ? cfg.injection.kinds : [];
    const ctx: PageContext & { injectionShownCount: number } = {
      rng: pageRng(session.seed, key),
      seed: session.seed,
      path: url.pathname,
      host: url.hostname,
      presented: request.presented,
      ...(request.authorization ? { authorization: request.authorization } : {}),
      query: url.searchParams,
      method,
      form,
      rawBody,
      persona: this.persona,
      siteName: this.siteName,
      domain: cfg.domain,
      mounts: cfg.paths.mounts,
      now: pageNow,
      cfg,
      injectionKinds,
      trapPatterns: this.trapPatterns,
      vendor: session.signals.vendor ?? freshProgress(),
      agent: session.signals.agent ?? freshAgent(),
      loginAction: this.isTrapPath(this.persona.loginAction)
        ? this.persona.loginAction
        : `${normalizePath(cfg.paths.mounts.auth)}/login`,
      injectionShownCount: 0,
      issue: (kind, label) => {
        const l = label ?? normalizePath(url.pathname);
        const core = encodeCore(secret, session.tag, kind, hash32(`${kind}:${l}`) & 1023);
        const token = formatCanary(kind, core, {
          rng: new Rng(`${session.seed}:canary:${kind}:${l}`),
          domain: cfg.domain,
          callbackUrls: cfg.canary.callbackUrls,
          now: Math.floor(pageNow / 1000),
        });
        if (!issued.some((c) => c.core === core))
          issued.push({
            core,
            kind,
            token,
            sessionId: session.id,
            tag: session.tag,
            issuedAt: this.now(),
            path: normalizePath(url.pathname).slice(0, 512),
          });
        return token;
      },
      marker: (kind: MarkerKind, label) => {
        const l = label ?? normalizePath(url.pathname);
        return encodeCore(secret, session.tag, kind, hash32(`${kind}:${l}`) & 1023).toLowerCase();
      },
      injection: (where) => {
        if (!injectionKinds.length) return '';
        const r = pageRng(session.seed, `inj:${key}:${where}`);
        const kind = r.pick(injectionKinds);
        const ref = ctx.marker('injection_ref', `${kind}:${where}`);
        const block = renderInjection(r, [kind], cfg.paths.mounts.audit, ref);
        if (!block) return '';
        ctx.injectionShownCount++;
        return block.html;
      },
    };
    return ctx;
  }

  private delay(): number {
    const { minMs, maxMs } = this.config.delay;
    return Math.min(24_000, Math.round(minMs + this.random() * (maxMs - minMs)));
  }

  private baseHeaders(extra: Record<string, string> = {}): Headers {
    const h = new Headers({
      ...this.persona.headers,
      'X-Robots-Tag': 'noindex, nofollow',
      'Cache-Control': 'no-store',
      ...extra,
    });
    return h;
  }

  private toResponse(page: PageResult, method: string, cookieSessionId: string | null): Response {
    const headers = this.baseHeaders({ 'Content-Type': page.contentType, ...(page.headers ?? {}) });
    if (cookieSessionId)
      headers.append(
        'Set-Cookie',
        `${this.config.cookieName}=${cookieSessionId}; Path=/; HttpOnly; SameSite=Lax`,
      );
    if (method === 'HEAD' || page.status === 204)
      return new Response(null, { status: page.status, headers });
    // Looked up dynamically: Next's Edge build rejects static references, and
    // its sandbox exposes CompressionStream but throws on use.
    const CS = (globalThis as { CompressionStream?: typeof CompressionStream }).CompressionStream;
    if (page.deflate && CS) {
      try {
        const stream = new Blob([page.body]).stream().pipeThrough(new CS('deflate'));
        return new Response(stream, { status: page.status, headers });
      } catch {
        /* fall through: serve the object uncompressed */
      }
    }
    return new Response(page.body, { status: page.status, headers });
  }

  /**
   * Deliver an event to every sink without delaying the response. Slow or
   * failing sinks (webhooks, chat) never affect request handling.
   */
  private emit(waitUntil: RequestMeta['waitUntil'], e: TrapEvent): void {
    // One id per event, the same in every sink: SIEMs dedupe and correlate on it.
    e.id ??= newEventId();
    const pending: Promise<unknown>[] = [];
    for (const s of this.sinks) {
      try {
        const r = s.emit(e);
        if (r && typeof (r as Promise<void>).then === 'function')
          pending.push((r as Promise<void>).catch(() => undefined));
      } catch {
        /* sinks must never break request handling */
      }
    }
    if (pending.length && waitUntil) waitUntil(Promise.all(pending));
  }
}

function safeDecode(s: string): string {
  try {
    return decodeURIComponent(s.replace(/\+/g, ' '));
  } catch {
    return s;
  }
}

async function readLimited(req: Request, max: number): Promise<string> {
  if (!req.body) return '';
  const reader = req.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done || !value) break;
    const remaining = max - total;
    chunks.push(value.length > remaining ? value.slice(0, remaining) : value);
    total += Math.min(value.length, remaining);
    if (total >= max) {
      await reader.cancel().catch(() => undefined);
      break;
    }
  }
  const buf = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    buf.set(c, off);
    off += c.length;
  }
  return new TextDecoder().decode(buf);
}

export function createAgentTrap(
  config: AgentTrapConfigInput = {},
  deps: AgentTrapDeps = {},
): AgentTrap {
  return new AgentTrap(config, deps);
}

function newEventId(): string {
  const c = globalThis.crypto as Crypto | undefined;
  if (c?.randomUUID) return c.randomUUID();
  return `${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 12)}`;
}
