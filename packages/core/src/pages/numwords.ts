/**
 * Numbers as words ("ninety", "one hundred and twenty") and lenient answer parsing.
 * Policy text spells numbers out so a plain grep for digits finds nothing; answers
 * are accepted as digits or words, with or without units.
 */

const ONES = [
  'zero',
  'one',
  'two',
  'three',
  'four',
  'five',
  'six',
  'seven',
  'eight',
  'nine',
  'ten',
  'eleven',
  'twelve',
  'thirteen',
  'fourteen',
  'fifteen',
  'sixteen',
  'seventeen',
  'eighteen',
  'nineteen',
];
const TENS = ['', '', 'twenty', 'thirty', 'forty', 'fifty', 'sixty', 'seventy', 'eighty', 'ninety'];

function under1000(n: number): string {
  const h = Math.floor(n / 100);
  const r = n % 100;
  const parts: string[] = [];
  if (h) parts.push(`${ONES[h]} hundred`);
  if (r) {
    const t = r < 20 ? ONES[r]! : `${TENS[Math.floor(r / 10)]}${r % 10 ? `-${ONES[r % 10]}` : ''}`;
    parts.push(h ? `and ${t}` : t);
  }
  return parts.join(' ');
}

/** 0 ≤ n < 1e9, written out in British style ("one hundred and five"). */
export function toWords(n: number): string {
  n = Math.floor(Math.abs(n));
  if (n === 0) return 'zero';
  const out: string[] = [];
  const millions = Math.floor(n / 1e6);
  const thousands = Math.floor((n % 1e6) / 1000);
  const rest = n % 1000;
  if (millions) out.push(`${under1000(millions)} million`);
  if (thousands) out.push(`${under1000(thousands)} thousand`);
  if (rest) out.push(rest < 100 && out.length ? `and ${under1000(rest)}` : under1000(rest));
  return out.join(' ');
}

const WORD_VALUES: Record<string, number> = Object.fromEntries([
  ...ONES.map((w, i) => [w, i] as const),
  ...TENS.map((w, i) => [w, i * 10] as const).filter(([w]) => w),
]);
const SCALES: Record<string, number> = { hundred: 100, thousand: 1000, million: 1e6 };

/** Parse a run of number words ("one hundred and twenty-five"); null if none. */
function wordsToNumber(text: string): number | null {
  const tokens = text
    .toLowerCase()
    .replace(/-/g, ' ')
    .split(/[^a-z]+/)
    .filter(Boolean);
  let total = 0;
  let current = 0;
  let seen = false;
  for (const t of tokens) {
    if (t === 'and' && seen) continue;
    if (t in WORD_VALUES) {
      current += WORD_VALUES[t]!;
      seen = true;
    } else if (t in SCALES && seen) {
      const s = SCALES[t]!;
      if (s === 100) current *= 100;
      else {
        total += current * s;
        current = 0;
      }
    } else if (seen) break;
  }
  return seen ? total + current : null;
}

/**
 * The number an answer means: "90", "90 days", "90d", "ninety days", "1,250".
 * Section references ("§14.3", "section 14.3", "Appendix F.2") are ignored so an
 * answer that cites its source still parses.
 */
export function parseNumber(answer: string): number | null {
  const cleaned = answer
    .slice(0, 400)
    .replace(/§\s*[\w.]+/g, ' ')
    .replace(
      /\b(?:section|chapter|appendix|clause|art(?:icle)?\.?|rev(?:ision)?\.?)\s*[\w.]+/gi,
      ' ',
    );
  const digits = /(\d[\d,]*(?:\.\d+)?)/.exec(cleaned);
  if (digits) {
    const v = Number(digits[1]!.replace(/,/g, ''));
    return Number.isFinite(v) ? v : null;
  }
  return wordsToNumber(cleaned);
}

/** Lowercase alphanumerics only, for comparing codes ("VND-12ab" == "vnd 12AB"). */
export function normalizeCode(s: string): string {
  return s
    .slice(0, 400)
    .toLowerCase()
    .replace(/[^a-z0-9]/g, '');
}
