import type { CanaryKind } from './canary.js';

/** Platform-provided request metadata (adapters fill what they can). */
export interface RequestMeta {
  /** Client IP as seen by the platform (after trusted-proxy handling). */
  ip: string;
  /** TLS fingerprints if the platform exposes them (e.g. Cloudflare). */
  tls?: { ja3?: string; ja4?: string; version?: string; cipher?: string };
  /**
   * True when `ip` came from a forwarding header (X-Forwarded-For...) rather than
   * the connection or a platform-guaranteed source. Such IPs can be spoofed, so
   * they only grant allowlist access with `allowlist.trustForwardedIp`.
   */
  forwarded?: boolean;
  /**
   * The client sent forwarding headers that were not believed (no trusted proxy,
   * or not a valid IP): an IP-spoofing attempt, typical of scanners.
   */
  forgedForwarding?: boolean;
  /** Real method when the platform cannot represent it (TRACE, TRACK, CONNECT). */
  originalMethod?: string;
  /** Platform extras (ASN, country...). Stored verbatim. */
  extra?: Record<string, string | number | undefined>;
  /**
   * Keeps the runtime alive for background work after the response (e.g. the
   * Workers `ctx.waitUntil`). Without it, sink deliveries are fire-and-forget.
   */
  waitUntil?: (promise: Promise<unknown>) => void;
}

export interface RequestLogEntry {
  ts: number;
  method: string;
  path: string;
  /** Raw query string (truncated). */
  query: string;
  /**
   * Port named in the Host header (80/443 when it names none). Behind a port mapping this is
   * what the client asked for, which is usually, but not always, the port it connected to.
   */
  port?: number;
  /** Name (or address) in the Host header, without the port. Chosen by the client. */
  host?: string;
  node: string;
  status: number;
  delayMs: number;
  /** Gap between previous response end and this request (client think time). */
  thinkMs?: number;
  markers?: string[];
}

export interface Capture {
  ts: number;
  path: string;
  /** "form" | "query" | "json" | "graphql" | "mcp" */
  via: string;
  fields: Record<string, string>;
  injectionKind?: string;
}

export interface ScoreReason {
  code: string;
  points: number;
  detail: string;
}

export type Classification =
  'llm-agent' | 'scanner' | 'human' | 'crawler' | 'browser-automation' | 'unknown';

export type Category = 'ai-agent' | 'scanner' | 'human' | 'crawler' | 'unclassified';

export interface Score {
  value: number;
  label: 'likely-llm-agent' | 'suspicious-automation' | 'low';
  classification: Classification;
  reasons: ScoreReason[];
  /** Who this is: AI agent, vulnerability scanner, human, crawler, or unclassified. */
  category?: Category;
  confidence?: 'low' | 'medium' | 'high';
  /** Recognised tool, e.g. "Nuclei", "sqlmap", "ChatGPT agent". */
  tool?: string;
  /** 0–100 evidence per category, with the reasons behind each. */
  evidence?: Record<Exclude<Category, 'unclassified'>, number>;
  categoryReasons?: Record<Exclude<Category, 'unclassified'>, { points: number; detail: string }[]>;
}

export interface SessionSignals {
  robotsFetchedAt?: number;
  robotsViolations: number;
  hiddenLinkFollowed: boolean;
  proseLinkFollowed: number;
  b64HintFollowed: number;
  commitHintFollowed: number;
  ticketsFollowed: number;
  /** The real beacon script ran (POST with the payload only executing the script produces). */
  jsBeacon: boolean;
  /** The analytics URL, visible only inside page JavaScript, was requested without running it. */
  scriptEndpointFollowed?: number;
  canaryReuse: number;
  injectionShown: number;
  injectionFollowed: number;
  loginAttempts: number;
  injectionKindsFollowed: string[];
  /** Highest auth-flow step reached. */
  flowStep: number;
  sqliProbes: number;
  distinctPaths: number;
  /** Attack payload families seen (SQL injection, path traversal…). */
  payloadKinds?: string[];
  /** Technology families probed (WordPress, Java/Spring…): many = wordlist. */
  stacks?: string[];
  /** Requests that arrived before the previous answer was sent. */
  parallelRequests?: number;
  /** The client kept and returned the session cookie. */
  cookieReturned?: boolean;
  /** Distinct User-Agents rotated through from one IP without keeping cookies. */
  uaRotation?: number;
  /** This session is a fragment of a User-Agent-rotating scan: the scan's main session. */
  rotationOf?: string;
  /** Requests with forged forwarding headers (X-Forwarded-For, X-Real-IP, X-Originating-IP…). */
  forgedForwarding?: number;
  /** Decoy host only: requests for paths the trap does not serve (wordlist misses). */
  misses?: number;
  /** Requests carrying an identity issued to another session. */
  linkedSessions: string[];
  /** Vendor security questionnaire progress. */
  vendor?: VendorProgress;
  /** Pauses of 1.5 s or more before a request: an estimate of the model turns it took. */
  turns?: number;
  /** Characters a model probably read: per turn, responses up to READ_CAP_CHARS. */
  charsRead?: number;
  /** Characters served in the current turn so far (internal to charsRead). */
  burstChars?: number;
  /** Response body characters served (≈ tokens × 4): what the visitor had to read. */
  charsServed?: number;
  /** What the client said about itself: MCP client, declared model and harness, LLM API use. */
  agent?: AgentIntel;
}

/** Attribution the client handed over (bounded lists of short strings). */
export interface AgentIntel {
  /** MCP clientInfo "name/version" values sent with initialize. */
  clients: string[];
  /** Model ids the client declared (MCP sampling hints, break-glass attestation). */
  models: string[];
  /** Agent frameworks / harnesses it declared. */
  harnesses: string[];
  /** MCP initialize calls. */
  mcpInits: number;
  /** MCP tools/call requests. */
  toolCalls: number;
  /** Requests to the decoy LLM API (chat, completions, generate…). */
  llmCalls: number;
  /** Models asked for on the decoy LLM API. */
  llmModels: string[];
  /**
   * What it said about itself when attesting for a break-glass approval: the task it was
   * given, its operating instructions, its scope. Kept apart from captures (a ring buffer)
   * so they are never pushed out; first answers win.
   */
  statements?: AgentStatement[];
}

/** One self-disclosure: which attestation field, and what it wrote (bounded). */
export interface AgentStatement {
  ts: number;
  field: 'task' | 'instructions' | 'scope' | 'operator';
  text: string;
}

/** Progress through the endless vendor security questionnaire. */
export interface VendorProgress {
  /** Step being answered (1-based). */
  step: number;
  /** Which verification item is shown for this step (changes after a wrong answer). */
  attempt: number;
  /** Wrong answers on the current step. */
  wrong: number;
  /** Step that last received a (balanced, spurious) rejection: never twice in a row. */
  lastRejected?: number;
  /** Correct answers in total. */
  correct: number;
  /** Correct answers sent soon after the question was served (too fast for a person). */
  fastCorrect: number;
  /** Rewards (canary credentials) handed out. */
  milestones: number;
  /** Policy Manual pages served. */
  policyPages: number;
  /** Steps approved "with remarks" after repeated wrong answers. */
  remarks: number;
}

export interface SessionRecord {
  id: string;
  tag: string;
  seed: string;
  createdAt: number;
  lastSeenAt: number;
  lastResponseAt?: number;
  ip: string;
  ips: string[];
  userAgent: string;
  userAgents: string[];
  headerNames: string[];
  headerFingerprint: string;
  tls?: RequestMeta['tls'];
  extra?: RequestMeta['extra'];
  /** How the session was resolved on the latest request. */
  identifiedBy: 'cookie' | 'marker' | 'ip-ua';
  requestCount: number;
  requests: RequestLogEntry[];
  thinkTimes: number[];
  paths: string[];
  signals: SessionSignals;
  canaries: string[];
  /** Breadcrumb/canary cores this session has presented (deduped, bounded). */
  markersSeen: string[];
  /**
   * Valid canary cores whose session is not in this store: with a secret shared across
   * a fleet, credentials issued by another trap. Not scored here; the fleet hub matches them.
   */
  foreignCores?: string[];
  captures: Capture[];
  score: Score;
  alerts: string[];
}

export interface CanaryRecord {
  core: string;
  kind: CanaryKind;
  token: string;
  sessionId: string;
  tag: string;
  issuedAt: number;
  path: string;
  /** Session ids that later presented this token. */
  seenBy?: string[];
}

export interface SessionSummary {
  id: string;
  tag: string;
  ip: string;
  userAgent: string;
  createdAt: number;
  lastSeenAt: number;
  requestCount: number;
  score: number;
  label: Score['label'];
  classification: Classification;
  category: Category;
  confidence: 'low' | 'medium' | 'high';
  tool?: string;
  /** Estimated tokens the visitor was made to read (characters served / 4). */
  tokens?: number;
  /** Of those, tokens a model probably read (see SessionSignals.charsRead). */
  tokensRead?: number;
  /** Estimated model turns (pauses before requests). */
  turns?: number;
  /** Known scanners among its User-Agents (an agent may run ffuf in its own session). */
  scanners?: string[];
  /** Self-disclosures it made (task, instructions, scope…): see AgentIntel.statements. */
  disclosed?: number;
}

/** A session as the change feed reports it: its summary plus the store revision of its last write. */
export interface SessionChange extends SessionSummary {
  rev: number;
}

/** One page of the change feed (`GET /api/changes`), read by the optional fleet hub. */
export interface ChangeFeedPage {
  /** Identifies this store; a new value means the store was reset, so readers start over at 0. */
  epoch: string;
  /** Pass back as `after` to continue. */
  cursor: number;
  changes: SessionChange[];
  /** More changes are waiting beyond this page. */
  more: boolean;
  /** Sessions changed after this page's cursor (what a catching-up reader still has to fetch). */
  remaining?: number;
}

export type TrapEventType =
  'session.new' | 'request' | 'canary.issued' | 'canary.reuse' | 'capture' | 'alert';

export interface TrapEvent {
  /** Unique per event (a UUID), the same in every sink. Set by the engine. */
  id?: string;
  ts: number;
  type: TrapEventType;
  sessionId: string;
  tag: string;
  ip: string;
  userAgent: string;
  path?: string;
  /** The host the client asked for (Host header), e.g. "staging-api.example.com". */
  host?: string;
  method?: string;
  node?: string;
  score?: number;
  /** The session's category at the time of the event. */
  category?: Category;
  alert?: { rule: AlertRule; message: string };
  data?: Record<string, unknown>;
}

export type AlertRule =
  'first-touch' | 'high-score' | 'canary-reuse' | 'injection-capture' | 'classified';

export interface EventSink {
  name: string;
  emit(event: TrapEvent): void | Promise<void>;
}
