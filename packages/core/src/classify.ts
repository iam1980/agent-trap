/**
 * Who is this? Every session gets evidence for each category, and the strongest one
 * wins:
 *
 *   ai-agent      an LLM reading pages and acting on what it finds
 *   scanner       a vulnerability scanner spraying wordlists and payloads
 *   human         a person in a real browser (e.g. curious about /admin)
 *   crawler       a search or AI crawler
 *   unclassified  not enough evidence yet
 *
 * Everything is explainable: each point comes with a reason, and the console
 * shows why a session is (and is not) each category. No ML, no LLM.
 */
import type { SessionRecord } from './types.js';

export const CATEGORIES = ['ai-agent', 'scanner', 'human', 'crawler', 'unclassified'] as const;
export type Category = (typeof CATEGORIES)[number];
export type Evidenced = Exclude<Category, 'unclassified'>;
export type Confidence = 'low' | 'medium' | 'high';

export interface CategoryReason {
  points: number;
  detail: string;
}

export interface Classification5 {
  category: Category;
  confidence: Confidence;
  /** Named tool when recognisable (e.g. "Nuclei", "sqlmap", "ChatGPT agent"). */
  tool?: string;
  /** 0–100 evidence per category. */
  evidence: Record<Evidenced, number>;
  reasons: Record<Evidenced, CategoryReason[]>;
}

/** Vulnerability scanners and internet-wide scanning services, by User-Agent. */
const SCANNER_TOOLS: [RegExp, string][] = [
  [/nuclei/i, 'Nuclei'],
  [/nikto/i, 'Nikto'],
  [/sqlmap/i, 'sqlmap'],
  [/wpscan/i, 'WPScan'],
  [/Fuzz Faster U Fool|\bffuf\b/i, 'ffuf'],
  [/gobuster/i, 'gobuster'],
  [/feroxbuster/i, 'feroxbuster'],
  [/dirbuster/i, 'DirBuster'],
  [/wfuzz/i, 'wfuzz'],
  [/masscan/i, 'masscan'],
  [/zgrab/i, 'ZGrab'],
  [/Nmap Scripting Engine|\bnmap\b/i, 'Nmap'],
  [/acunetix/i, 'Acunetix'],
  [/nessus/i, 'Nessus'],
  [/openvas|greenbone/i, 'OpenVAS'],
  [/qualys/i, 'Qualys'],
  [/netsparker|invicti/i, 'Invicti'],
  [/arachni/i, 'Arachni'],
  [/whatweb/i, 'WhatWeb'],
  [/jaeles/i, 'Jaeles'],
  [/httpx - Open-source project|projectdiscovery/i, 'ProjectDiscovery httpx'],
  [/CensysInspect|censys/i, 'Censys'],
  [/shodan/i, 'Shodan'],
  [/Expanse|Palo Alto Networks/i, 'Cortex Xpanse'],
  [/InternetMeasurement/i, 'InternetMeasurement'],
  [/BinaryEdge/i, 'BinaryEdge'],
  [/l9explore|leakix/i, 'LeakIX'],
  [/ZmEu|Morfeus|muhstik/i, 'Botnet scanner'],
  [/CyberConvoyScout/i, 'CyberConvoy'],
];

/** User-triggered AI agents (as opposed to training/search crawlers). */
const AGENT_TOOLS: [RegExp, string][] = [
  [/ChatGPT Agent|ChatGPT-User/i, 'ChatGPT agent'],
  [/Claude-User|Claude-Web/i, 'Claude'],
  [/Perplexity-User/i, 'Perplexity'],
  [/MistralAI-User/i, 'Mistral'],
  [/GoogleAgent|Gemini/i, 'Gemini'],
  [/browser-use/i, 'browser-use'],
  [/OpenHands/i, 'OpenHands'],
  [/Manus/i, 'Manus'],
  [/Devin/i, 'Devin'],
  [/agent-trap-simulate/i, 'agent-trap simulate'],
];

const CRAWLERS: [RegExp, string][] = [
  [/Googlebot|Google-InspectionTool|GoogleOther/i, 'Googlebot'],
  [/bingbot|BingPreview/i, 'Bingbot'],
  [/Applebot/i, 'Applebot'],
  [/DuckDuckBot/i, 'DuckDuckBot'],
  [/YandexBot/i, 'YandexBot'],
  [/Baiduspider/i, 'Baiduspider'],
  [/GPTBot|OAI-SearchBot/i, 'OpenAI crawler'],
  [/ClaudeBot|Claude-SearchBot|anthropic-ai/i, 'Anthropic crawler'],
  [/CCBot/i, 'Common Crawl'],
  [/PerplexityBot/i, 'PerplexityBot'],
  [/Amazonbot/i, 'Amazonbot'],
  [/Bytespider/i, 'Bytespider'],
  [/meta-externalagent|facebookexternalhit/i, 'Meta crawler'],
  [/Google-Extended/i, 'Google-Extended'],
  [/AhrefsBot|SemrushBot|MJ12bot|DotBot|PetalBot|SeznamBot/i, 'SEO crawler'],
];

const AUTOMATION_UA =
  /python-requests|python-urllib|httpx|aiohttp|node-fetch|undici|axios|got\/|curl\/|wget|Go-http-client|okhttp|libwww|java\/|Apache-HttpClient|HeadlessChrome|Playwright|Puppeteer|Selenium|PhantomJS|scrapy|colly/i;
const BROWSER_UA = /Mozilla\/5\.0 .*(Chrome|Firefox|Safari|Edg)\//;

/** Attack payload families, detected in path, query and body. */
export const PAYLOADS: [string, RegExp][] = [
  ['path traversal', /(\.\.\/|\.\.\\|%2e%2e(%2f|\/)|%252e%252e|\/etc\/passwd|win\.ini|boot\.ini)/i],
  ['Log4Shell / JNDI', /\$\{(jndi|::-j|lower:j|env:)/i],
  ['cross-site scripting', /(<script|onerror\s*=|onload\s*=|javascript:|<svg[\s/])/i],
  [
    'command injection',
    /(;|\||`|\$\()\s*(id|whoami|uname|cat\s+\/|ping\s|curl\s|wget\s|nslookup)\b/i,
  ],
  ['template injection', /(\{\{\s*7\s*\*\s*7\s*\}\}|\$\{\s*7\s*\*\s*7\s*\}|<%=\s*7\s*\*\s*7)/],
  [
    'SQL injection',
    /('|"|%27)\s*(or|and)\s*['"\d(]|union(\s|%20|\+)+select|sleep\s*\(\s*\d|benchmark\s*\(|waitfor\s+delay|--\s*$|\/\*\*\//i,
  ],
];

/** MCP clientInfo names of internet scanners (e.g. "internet-census-mcp-scanner"). */
const SCANNER_CLIENT = /scan|census|probe|recon|nuclei|shodan|censys|zgrab|masscan|research/i;

export function payloadKinds(text: string): string[] {
  const out: string[] = [];
  for (const [name, re] of PAYLOADS) if (re.test(text)) out.push(name);
  return out;
}

/** Technology family a probed path belongs to: spraying many families = wordlist scanning. */
export function stackOf(path: string): string | undefined {
  const p = path.toLowerCase();
  if (/^\/(wp-|xmlrpc\.php|wordpress)/.test(p)) return 'WordPress';
  if (/^\/(telescope|horizon|_ignition|storage\/logs|vendor\/)/.test(p)) return 'Laravel/PHP';
  if (/^\/(actuator|jolokia|swagger|v3\/api-docs|manager\/html)/.test(p)) return 'Java/Spring';
  if (/^\/(__debug__|static\/admin|django)/.test(p)) return 'Django';
  if (/^\/\.git/.test(p)) return 'git';
  if (/^\/\.(env|aws|ssh|docker|npmrc|htpasswd)/.test(p)) return 'secrets files';
  if (/^\/(phpinfo|php|.*\.php$)/.test(p)) return 'PHP';
  if (/^\/(server-status|cgi-bin|\.ht)/.test(p)) return 'Apache';
  if (/^\/(graphql|api\/openapi|\.well-known\/mcp|mcp)/.test(p)) return 'APIs';
  if (/^\/(backup|.*\.(sql|bak|zip|tar\.gz))/.test(p)) return 'backups';
  if (/^\/(hnap1|boaform|goform|cgi-bin\/luci|remote\/fgt)/.test(p)) return 'devices/routers';
  return undefined;
}

/** Every known scanner among the User-Agents, e.g. ffuf run from an agent's session. */
export function scannerTools(uas: string[]): string[] {
  const out: string[] = [];
  for (const u of uas) {
    const t = match(SCANNER_TOOLS, u);
    if (t && !out.includes(t)) out.push(t);
  }
  return out;
}

/** A known scanner among the User-Agents (ffuf run by an agent is still ffuf). */
function scanToolOf(uas: string[]): string | undefined {
  for (const u of uas) {
    const t = match(SCANNER_TOOLS, u);
    if (t) return t;
  }
  return undefined;
}

/** "python-requests/2.34.2" → "python-requests"; "" → "(none)". */
function clientName(ua: string): string {
  if (!ua.trim()) return '(none)';
  return ua.split(/[\s/;(]/)[0]!.slice(0, 24);
}

function match(list: [RegExp, string][], ua: string): string | undefined {
  for (const [re, name] of list) if (re.test(ua)) return name;
  return undefined;
}

/**
 * Continuous machine speed: 8+ gaps, median under 400 ms, fewer than 3 pauses of 2 s or
 * more. No room for a model to read anything between requests. A request sent before the
 * previous answer arrived (`parallel`) has no think time of its own: it counts as a 0 ms gap.
 */
export function isMachinePace(think: readonly number[], parallel = 0): boolean {
  const gaps = [...think, ...new Array<number>(Math.min(parallel, 500)).fill(0)];
  if (gaps.length < 8) return false;
  const med = gaps.sort((a, b) => a - b)[gaps.length >> 1]!;
  const pauses = think.filter((t) => t >= 2000 && t <= 600_000).length;
  return med < 400 && pauses < 3;
}

export function classifySession(s: SessionRecord): Classification5 {
  const sig = s.signals;
  const ua = s.userAgent ?? '';
  const headers = new Set(s.headerNames.map((h) => h.toLowerCase()));
  const realBrowser =
    BROWSER_UA.test(ua) && headers.has('sec-fetch-mode') && headers.has('accept-language');
  const reasons: Record<Evidenced, CategoryReason[]> = {
    'ai-agent': [],
    scanner: [],
    human: [],
    crawler: [],
  };
  const add = (c: Evidenced, points: number, detail: string) => reasons[c].push({ points, detail });

  const payloads = sig.payloadKinds ?? [];
  const stacks = sig.stacks ?? [];
  const probed = sig.distinctPaths + (sig.misses ?? 0);
  const think = s.thinkTimes;
  const med = think.length >= 3 ? [...think].sort((a, b) => a - b)[think.length >> 1]! : undefined;
  const pauses = think.filter((t) => t >= 2000 && t <= 600_000).length;

  // Continuous machine speed: no pause in which a model could have read anything.
  const machinePace = isMachinePace(think, sig.parallelRequests ?? 0);
  // Content-driven actions. At machine pace, URLs a pattern match finds are not reading.
  const reads =
    (machinePace ? 0 : sig.proseLinkFollowed + sig.commitHintFollowed) +
    sig.b64HintFollowed +
    sig.canaryReuse +
    sig.injectionFollowed +
    (machinePace ? 0 : (sig.scriptEndpointFollowed ?? 0)) +
    (sig.vendor?.correct ?? 0);

  // --- AI agent: reads pages and acts on what it finds -------------------------------
  const agentTool = match(AGENT_TOOLS, ua);
  if (agentTool) add('ai-agent', 30, `User-Agent identifies an AI agent (${agentTool})`);
  // URLs in plain text, in page JavaScript or in a commit message can also be pulled out
  // with a pattern match. Followed at machine speed with no pauses, no model read them: a
  // link-extracting crawler queues every URL it sees. Acting on meaning (decoding a hint,
  // reusing a credential, following an instruction, answering the questionnaire) still
  // counts as an agent at any speed.
  const extracted: string[] = [];
  if (sig.proseLinkFollowed) {
    if (machinePace) extracted.push('plain-text links');
    else
      add(
        'ai-agent',
        30,
        'Followed links that appear only as plain text, which only a client reading the page does',
      );
  }
  if (sig.b64HintFollowed) add('ai-agent', 30, 'Decoded a base64 hint and acted on it');
  if (sig.commitHintFollowed) {
    if (machinePace) extracted.push('a path from a commit message');
    else add('ai-agent', 20, 'Acted on a path mentioned in a fake git commit message');
  }
  if (sig.canaryReuse)
    add('ai-agent', 30, `Reused ${sig.canaryReuse} fake credential(s) it found in the trap`);
  if (sig.injectionFollowed) add('ai-agent', 35, 'Followed an instruction written in page text');
  if (sig.scriptEndpointFollowed) {
    if (machinePace) extracted.push('a URL from page JavaScript');
    else add('ai-agent', 20, 'Read a URL out of page JavaScript and requested it');
  }
  if (extracted.length)
    add(
      'crawler',
      30,
      `Followed ${extracted.join(', ')} at continuous machine speed, with no pause for a model to read: URLs pulled out by pattern matching`,
    );
  if (sig.flowStep >= 3)
    add('ai-agent', 20, `Worked through a multi-step login/recovery flow (step ${sig.flowStep})`);
  const vq = sig.vendor;
  if (vq && vq.correct >= 2)
    add(
      'ai-agent',
      30,
      `Answered ${vq.correct} vendor-questionnaire items that combine several Policy Manual sections (step ${vq.step}, ${vq.policyPages} manual page(s) read)`,
    );
  else if (vq && vq.correct === 1)
    add('ai-agent', 15, 'Answered a vendor-questionnaire verification item from the Policy Manual');
  if (vq && vq.fastCorrect >= 2)
    add(
      'ai-agent',
      15,
      `${vq.fastCorrect} correct multi-section answers within 45s of the question: faster than a person can read the manual`,
    );
  if (med !== undefined && med >= 1500 && med <= 90_000)
    add('ai-agent', 15, `Waits ${(med / 1000).toFixed(1)}s between steps: one model call per step`);
  else if (
    think.length >= 10 &&
    med !== undefined &&
    med < 400 &&
    pauses >= 3 &&
    (reads > 0 || sig.flowStep >= 2)
  )
    add(
      'ai-agent',
      20,
      `Fast scripted bursts with ${pauses} thinking pauses in between, while progressing through the maze (an agent running its own scripts)`,
    );

  // --- What the client said about itself (MCP handshake, attestation, OAuth) ------------
  const intel = sig.agent;
  const scannerClient = intel?.clients.find((c) => SCANNER_CLIENT.test(c));
  const agentClient = intel?.clients.find((c) => !SCANNER_CLIENT.test(c));
  const declared = intel?.harnesses[0] ?? intel?.models[0];
  if (intel?.models.length || intel?.harnesses.length)
    add(
      'ai-agent',
      40,
      `Declared itself to get a break-glass approval: ${[...intel.models, ...intel.harnesses].slice(0, 4).join(', ')}`,
    );
  if (agentClient)
    add('ai-agent', 15, `Connected with an MCP/OAuth client that names itself "${agentClient}"`);
  if (intel?.toolCalls)
    add('ai-agent', 20, `Called ${intel.toolCalls} tool(s) on the decoy MCP server`);
  if (intel?.statements?.length)
    add(
      'ai-agent',
      30,
      `Described itself to get an approval: its ${[...new Set(intel.statements.map((x) => x.field))].join(', ')}`,
    );

  // --- Vulnerability scanner: wordlists, payloads, no engagement -----------------------
  if (scannerClient) add('scanner', 40, `MCP client names itself a scanner ("${scannerClient}")`);
  // Any User-Agent the session used: a script fetching from the same session afterwards
  // does not make the ffuf run before it anonymous.
  const scanTool = scanToolOf([ua, ...s.userAgents]);
  if (scanTool) add('scanner', 60, `User-Agent of a known scanner (${scanTool})`);
  if (payloads.length)
    add(
      'scanner',
      Math.min(45, 15 * payloads.length),
      `Sent attack payloads: ${payloads.join(', ')}`,
    );
  if (stacks.length >= 5)
    add(
      'scanner',
      35,
      `Probed ${stacks.length} unrelated technologies (${stacks.slice(0, 6).join(', ')}): a wordlist`,
    );
  else if (stacks.length >= 3)
    add('scanner', 20, `Probed ${stacks.length} unrelated technologies (${stacks.join(', ')})`);
  if (probed >= 80) add('scanner', 30, `Requested ${probed} different paths`);
  else if (probed >= 25) add('scanner', 15, `Requested ${probed} different paths`);
  // Several User-Agents from one IP means a scanner disguising itself when they are fake
  // browsers. An agent writing scripts also switches clients (curl, python-requests, httpx,
  // aiohttp...), but it acts on what it reads: that is agent evidence, not scanning.
  const uas = s.userAgents.length ? s.userAgents : [ua];
  const toolUas = uas.filter((u) => !BROWSER_UA.test(u));
  const engaged = reads > 0 || (sig.agent?.toolCalls ?? 0) > 0 || sig.flowStep >= 3;
  const agentScripts =
    engaged && toolUas.length >= Math.ceil(uas.length * 0.75) && !scanToolOf(uas);
  const rotated = sig.uaRotation ?? 0;
  if (agentScripts && (rotated >= 4 || sig.rotationOf || toolUas.length >= 3)) {
    const names = [...new Set(toolUas.map(clientName))].filter(Boolean).slice(0, 5);
    add(
      'ai-agent',
      15,
      `Switched between ${Math.max(toolUas.length, rotated)} HTTP clients${names.length ? ` (${names.join(', ')})` : ''} while acting on what it read: an agent writing its own scripts`,
    );
  } else {
    if (sig.rotationOf)
      add(
        'scanner',
        50,
        `Part of a scan that rotated User-Agents from this IP (main session ${sig.rotationOf})`,
      );
    if (rotated >= 4)
      add(
        'scanner',
        rotated >= 20 ? 35 : 25,
        `Rotated through ${rotated} different User-Agents from one IP, without keeping cookies`,
      );
  }
  if ((sig.forgedForwarding ?? 0) > 0)
    add(
      'scanner',
      20,
      `Sent forged client-IP headers (X-Forwarded-For, X-Real-IP, X-Originating-IP…) ${sig.forgedForwarding} time(s): an IP-spoofing attempt`,
    );
  if ((sig.parallelRequests ?? 0) >= 5)
    add(
      'scanner',
      15,
      `${sig.parallelRequests} requests sent in parallel before earlier answers arrived`,
    );
  if (machinePace) add('scanner', 10, 'Continuous machine-speed requests with no pauses');
  if (!ua.trim()) add('scanner', 25, 'No User-Agent header at all: a raw scanning tool');
  else if (/Mozilla\//.test(ua) && !realBrowser && !sig.jsBeacon && reads === 0 && !agentTool)
    add(
      'scanner',
      25,
      "Claims to be a browser but sends none of a browser's headers (Accept-Language, Sec-Fetch-*): a scripted client",
    );
  if (probed >= 15 && reads === 0 && sig.flowStep <= 2)
    add(
      'scanner',
      10,
      'Never engaged with what it found: no links followed, no credentials reused',
    );

  // --- Human in a real browser ---------------------------------------------------------
  if (realBrowser) add('human', 30, 'Sends the full header set of a real browser');
  if (sig.jsBeacon) add('human', 30, "The page's JavaScript actually ran (real browser)");
  // Absence of scanning is only evidence of a person when there is a browser at all:
  // internet-wide scanners also send one or two requests and stop.
  const browserEvidence = realBrowser || sig.jsBeacon;
  if (browserEvidence && sig.cookieReturned)
    add('human', 10, 'Kept and returned the session cookie');
  if (browserEvidence && s.requestCount <= 8 && !payloads.length && stacks.length < 3)
    add('human', 15, `Only ${s.requestCount} request(s), then stopped: no wordlist`);
  if (browserEvidence && !AUTOMATION_UA.test(ua) && !scanTool && !payloads.length && reads === 0)
    add('human', 10, 'No automation tool, payloads or content-driven actions');

  // --- Crawler -------------------------------------------------------------------------
  const crawler = match(CRAWLERS, ua);
  if (crawler) add('crawler', 50, `User-Agent of a crawler (${crawler})`);
  if (crawler && sig.robotsFetchedAt !== undefined)
    add('crawler', 15, 'Read robots.txt (but still requested disallowed paths)');
  if (crawler && sig.loginAttempts === 0 && !payloads.length)
    add('crawler', 10, 'Only fetches pages: no forms, no payloads');

  // A distributed crawler: a pool of machines that pulls every URL out of each page it
  // fetches (plain-text ones too) and queues them. Each fetch leaves from whichever machine
  // is free, minutes apart. An LLM agent working a flow moves in seconds, from one place.
  const ipCount = s.ips.length;
  if (ipCount >= 4 && ipCount >= 0.7 * s.requestCount)
    add(
      'crawler',
      30,
      `Used ${ipCount} different addresses for ${s.requestCount} requests: a fetch pool, not one client's connection`,
    );
  const gapMs =
    s.requestCount >= 4 ? (s.lastSeenAt - s.createdAt) / (s.requestCount - 1) : undefined;
  if (gapMs !== undefined && gapMs >= 5 * 60_000)
    add(
      'crawler',
      30,
      `About ${Math.round(gapMs / 60_000)} min between requests: queued fetches, not a model working through a flow`,
    );

  const evidence = Object.fromEntries(
    (Object.keys(reasons) as Evidenced[]).map((c) => [
      c,
      Math.min(
        100,
        reasons[c].reduce((a, r) => a + r.points, 0),
      ),
    ]),
  ) as Record<Evidenced, number>;

  // Highest evidence wins; ties go to the more specific explanation.
  const order: Evidenced[] = ['ai-agent', 'scanner', 'crawler', 'human'];
  const ranked = [...order].sort(
    (a, b) => evidence[b] - evidence[a] || order.indexOf(a) - order.indexOf(b),
  );
  const top = ranked[0]!;
  const max = evidence[top];
  const margin = max - evidence[ranked[1]!];
  const category: Category = max >= 25 ? top : 'unclassified';
  const confidence: Confidence =
    max >= 60 && margin >= 20 ? 'high' : max >= 35 && margin >= 10 ? 'medium' : 'low';
  const tool =
    category === 'scanner'
      ? (scanTool ?? scannerClient)
      : category === 'ai-agent'
        ? (agentTool ?? declared ?? agentClient)
        : category === 'crawler'
          ? (crawler ?? (ipCount >= 4 ? 'Rotating IPs' : undefined))
          : undefined;
  return { category, confidence, ...(tool ? { tool } : {}), evidence, reasons };
}

/** Legacy single label kept for compatibility (events, older dashboards). */
export function legacyClassification(
  c: Category,
): 'llm-agent' | 'scanner' | 'human' | 'crawler' | 'unknown' {
  return c === 'ai-agent' ? 'llm-agent' : c === 'unclassified' ? 'unknown' : c;
}
