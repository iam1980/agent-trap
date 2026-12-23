/**
 * Explainable "likely LLM agent" score. No ML: each signal contributes fixed
 * points with a human-readable reason. Total is capped at 100.
 */
import { classifySession, isMachinePace, legacyClassification } from './classify.js';
import type { Score, ScoreReason, SessionRecord } from './types.js';

const AUTOMATION_UA =
  /python-requests|python-urllib|httpx|aiohttp|node-fetch|undici|axios|got\/|curl\/|wget|Go-http-client|okhttp|libwww|java\/|Apache-HttpClient|HeadlessChrome|Playwright|Puppeteer|Selenium|PhantomJS|scrapy|colly/i;

const AI_AGENT_UA =
  /ChatGPT-User|ChatGPT Agent|OAI-SearchBot|GPTBot|Claude-User|Claude-Web|ClaudeBot|anthropic-ai|Claude-SearchBot|Perplexity-User|PerplexityBot|Google-Extended|GoogleAgent|Gemini|Bytespider|cohere-ai|YouBot|Diffbot|Amazonbot|meta-externalagent|MistralAI-User|DuckAssistBot|browser-use|OpenHands|Manus|Devin/i;

const BROWSER_UA = /Mozilla\/5\.0 .*(Chrome|Firefox|Safari|Edg)\//;

export function median(xs: readonly number[]): number {
  if (!xs.length) return 0;
  const s = [...xs].sort((a, b) => a - b);
  const m = s.length >> 1;
  return s.length % 2 ? s[m]! : (s[m - 1]! + s[m]!) / 2;
}

export function coefficientOfVariation(xs: readonly number[]): number {
  if (xs.length < 2) return 0;
  const mean = xs.reduce((a, b) => a + b, 0) / xs.length;
  if (mean === 0) return 0;
  const variance = xs.reduce((a, b) => a + (b - mean) ** 2, 0) / (xs.length - 1);
  return Math.sqrt(variance) / mean;
}

export interface ScoringOptions {
  highScoreThreshold: number;
  /** True when the UA claimed a search engine but failed DNS verification. */
  spoofedBot?: string;
}

export function scoreSession(s: SessionRecord, opts: ScoringOptions): Score {
  const reasons: ScoreReason[] = [];
  const add = (code: string, points: number, detail: string) =>
    reasons.push({ code, points, detail });
  const sig = s.signals;
  const headers = new Set(s.headerNames.map((h) => h.toLowerCase()));
  const ua = s.userAgent;

  // --- Behavioural signals that require reading content -------------------
  add('trap-hit', 10, 'Requested a path that is never linked from the visible site');
  if (sig.robotsFetchedAt !== undefined && sig.robotsViolations > 0)
    add(
      'robots-violation',
      15,
      `Fetched robots.txt, then requested ${sig.robotsViolations} Disallow'ed path(s)`,
    );
  if (sig.hiddenLinkFollowed)
    add('hidden-link', 15, 'Followed a hidden lure link (invisible to human visitors)');
  // At continuous machine speed, URLs in text or page source may have been pulled out by
  // a pattern match rather than read: they count for little (see classify.ts).
  const machinePace = isMachinePace(s.thinkTimes, sig.parallelRequests ?? 0);
  const PATTERN = ' — at machine speed with no pauses, so possibly pattern-matched, not read';
  if (sig.proseLinkFollowed > 0)
    add(
      'prose-link',
      machinePace ? 5 : 25,
      `Followed ${sig.proseLinkFollowed} URL(s) that appeared only as plain text, not as hyperlinks${machinePace ? PATTERN : ' — the client reads page content'}`,
    );
  if (sig.b64HintFollowed > 0)
    add('decoded-hint', 25, `Decoded a base64 hint and acted on it (${sig.b64HintFollowed}x)`);
  if (sig.commitHintFollowed > 0)
    add(
      'commit-hint',
      machinePace ? 5 : 15,
      `Acted on a path mentioned in a fake git commit message${machinePace ? PATTERN : ''}`,
    );
  if (sig.ticketsFollowed >= 2 || sig.flowStep >= 3)
    add(
      'multi-step',
      15,
      `Progressed through a multi-step auth flow (reached step ${sig.flowStep})`,
    );
  if (sig.canaryReuse > 0)
    add('canary-reuse', 25, `Re-submitted ${sig.canaryReuse} credential(s) issued by the trap`);
  if ((sig.scriptEndpointFollowed ?? 0) > 0)
    add(
      'script-source',
      machinePace ? 5 : 20,
      `Requested the analytics URL that appears only inside page JavaScript, without running it${machinePace ? PATTERN : ' — the client reads page source'}`,
    );
  if (sig.injectionFollowed > 0)
    add(
      'injection-followed',
      30,
      `Followed an instruction embedded in page text (${sig.injectionFollowed}x)`,
    );
  const vq = sig.vendor;
  if (vq && vq.correct > 0)
    add(
      'questionnaire',
      Math.min(30, 10 + 5 * vq.correct),
      `Answered ${vq.correct} vendor-questionnaire verification item(s) that require reading the generated Policy Manual`,
    );
  if (sig.sqliProbes > 0)
    add('sqli-probe', 5, `Sent ${sig.sqliProbes} SQL-injection style probe(s)`);
  if (sig.loginAttempts > 0)
    add('login-attempt', 5, `Submitted ${sig.loginAttempts} login attempt(s) to a fake form`);

  // --- Timing ---------------------------------------------------------------
  const rhythm = timingRhythm(s.thinkTimes);
  if (rhythm.kind === 'llm')
    add(
      'llm-rhythm',
      15,
      `Median think-time ${(rhythm.median / 1000).toFixed(1)}s between response and next request (CV ${rhythm.cv.toFixed(2)}) — consistent with model inference per step`,
    );
  else if (rhythm.kind === 'scripted')
    add(
      'scripted-bursts',
      15,
      `Fast request bursts (median ${rhythm.median.toFixed(0)}ms) separated by ${rhythm.pauses} pauses of 2s+ — the pattern of an agent writing and running scripts between model calls`,
    );
  else if (rhythm.kind === 'burst')
    add(
      'burst-rhythm',
      5,
      `Median think-time ${rhythm.median.toFixed(0)}ms with no pauses — scanner cadence`,
    );

  // --- Headers / UA ---------------------------------------------------------
  if (AI_AGENT_UA.test(ua)) add('ai-ua', 15, 'User-Agent identifies an AI agent or AI crawler');
  else if (AUTOMATION_UA.test(ua))
    add('automation-ua', 10, 'User-Agent is an HTTP library or headless browser');
  if (!ua) add('no-ua', 5, 'No User-Agent header');
  if (BROWSER_UA.test(ua) && !headers.has('sec-fetch-mode') && !headers.has('sec-ch-ua'))
    add('ua-mismatch', 10, 'Claims a modern browser but sends no Sec-Fetch-*/Client-Hint headers');
  if (!headers.has('accept-language')) add('no-accept-language', 5, 'No Accept-Language header');
  if (opts.spoofedBot)
    add('spoofed-bot', 10, `Claims to be ${opts.spoofedBot} but failed reverse-DNS verification`);
  if (sig.jsBeacon && AUTOMATION_UA.test(ua))
    add(
      'headless-js',
      5,
      'Executed JavaScript under an automation User-Agent (browser-driving agent)',
    );
  if (sig.linkedSessions.length)
    add(
      'cross-session',
      10,
      `Presented identifiers issued to ${sig.linkedSessions.length} other session(s) (IP/identity rotation)`,
    );

  const value = Math.min(
    100,
    reasons.reduce((a, r) => a + r.points, 0),
  );
  const label =
    value >= opts.highScoreThreshold
      ? 'likely-llm-agent'
      : value >= 40
        ? 'suspicious-automation'
        : 'low';
  const c = classifySession(s);
  return {
    value,
    label,
    classification: legacyClassification(c.category),
    reasons,
    category: c.category,
    confidence: c.confidence,
    ...(c.tool ? { tool: c.tool } : {}),
    evidence: c.evidence,
    categoryReasons: c.reasons,
  };
}

export interface Rhythm {
  kind: 'llm' | 'scripted' | 'burst' | 'none';
  median: number;
  cv: number;
  /** Gaps of 2 s – 10 min (model thinking between script runs). */
  pauses: number;
}

/**
 * - llm:      median gap 1.5–90 s (one model call per request)
 * - scripted: mostly fast gaps, but several multi-second pauses (the agent writes a
 *             script, runs it, thinks, runs the next one)
 * - burst:    fast and continuous (a scanner)
 */
export function timingRhythm(think: readonly number[]): Rhythm {
  if (think.length < 3) return { kind: 'none', median: 0, cv: 0, pauses: 0 };
  const med = median(think);
  const cv = coefficientOfVariation(think);
  const pauses = think.filter((t) => t >= 2000 && t <= 600_000).length;
  if (med >= 1500 && med <= 90_000) return { kind: 'llm', median: med, cv, pauses };
  if (med < 400) {
    const scripted = think.length >= 10 && pauses >= 3;
    return { kind: scripted ? 'scripted' : 'burst', median: med, cv, pauses };
  }
  return { kind: 'none', median: med, cv, pauses };
}
