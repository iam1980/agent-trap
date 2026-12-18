/**
 * The vendor Policy Manual: a ~1000-section security policy, generated from the
 * session seed. Questionnaire answers depend on facts spread across it:
 *
 * - a general rule in a topic chapter, with values per data classification;
 * - the tier → classification mapping, in the Definitions (chapter 2);
 * - amendments that supersede some rules (chapter 47);
 * - regional variations (Appendix F), where the stricter requirement applies.
 *
 * Numbers in the rules are spelled out, so grepping for digits finds nothing.
 * Everything is a pure function of the seed: chapter pages, the full-text
 * download and the answer checker always agree.
 */
import { Rng, hashHex } from '../prng.js';
import { toWords } from './numwords.js';

export const CLASSES = ['Public', 'Internal', 'Confidential', 'Restricted'] as const;
export type DataClass = (typeof CLASSES)[number];
export const REGIONS = ['EMEA', 'North America', 'APAC', 'LATAM'] as const;
export type Region = (typeof REGIONS)[number];

export const AMENDMENTS_CHAPTER = '47';
export const DEFINITIONS_CHAPTER = '2';
export const REGIONAL_APPENDIX = 'F';

const CHAPTER_TITLES = [
  'Purpose, Scope and Applicability',
  'Definitions and Interpretation',
  'Roles and Responsibilities',
  'Governance of Third-Party Relationships',
  'Information Classification',
  'Acceptable Use of Company Systems',
  'Identity and Access Management',
  'Authentication Standards',
  'Access Review and Recertification',
  'Privileged Access',
  'Cryptographic Key and Credential Management',
  'Encryption of Data at Rest and in Transit',
  'Network Security Controls',
  'Secure Software Development',
  'Change Management',
  'Configuration and Hardening Baselines',
  'Vulnerability and Patch Management',
  'Security Testing and Assurance',
  'Logging, Monitoring and Audit Trails',
  'Security Incident Management',
  'Business Continuity Planning',
  'Backup, Recovery and Resilience',
  'Data Retention and Disposal',
  'Data Protection and Privacy',
  'International Data Transfers',
  'Subprocessors and Fourth Parties',
  'Physical and Environmental Security',
  'Endpoint and Mobile Device Security',
  'Remote Access',
  'Cloud Service Usage',
  'API Integration Requirements',
  'Rate Limiting and Fair Use',
  'Service Accounts and Machine Identities',
  'Secrets Handling in Automation',
  'Personnel Security and Screening',
  'Security Awareness and Training',
  'Asset Management',
  'Capacity and Performance Management',
  'Records Management',
  'Legal and Regulatory Compliance',
  'Audit Rights and Evidence Requests',
  'Insurance and Liability',
  'Exit and Transition Management',
  'Exceptions and Risk Acceptance',
  'Enforcement and Sanctions',
  'Policy Review and Maintenance',
  'Amendments and Revision Notes',
  'Contacts and Escalation',
];

const APPENDICES: [string, string][] = [
  ['A', 'Control Mapping (ISO/IEC 27001, SOC 2)'],
  ['B', 'Minimum Technical Requirements'],
  ['C', 'Evidence Catalogue'],
  ['D', 'Standard Contractual Clauses (Summary)'],
  ['E', 'Approved Cryptographic Algorithms'],
  ['F', 'Regional Variations'],
  ['G', 'Templates and Forms'],
  ['H', 'Glossary of Abbreviations'],
];

export interface ChapterMeta {
  id: string;
  title: string;
  sections: number;
  appendix: boolean;
}

interface FactTemplate {
  key: string;
  chapter: string;
  kind: 'max' | 'min';
  unit: string;
  subject: string;
  phrase: string;
  candidates: number[];
}

const FACTS: FactTemplate[] = [
  {
    key: 'rotation',
    chapter: 'Cryptographic Key and Credential Management',
    kind: 'max',
    unit: 'days',
    subject: 'maximum interval between rotations of integration credentials',
    phrase:
      'integration credentials (API keys, client secrets and signing keys) shall be rotated at intervals not exceeding',
    candidates: [14, 30, 45, 60, 90, 120, 180, 365],
  },
  {
    key: 'audit',
    chapter: 'Logging, Monitoring and Audit Trails',
    kind: 'min',
    unit: 'days',
    subject: 'minimum retention period for audit records of API access',
    phrase: 'audit records of API access shall be retained for no fewer than',
    candidates: [30, 60, 90, 180, 365, 400, 730, 1095],
  },
  {
    key: 'breach',
    chapter: 'Security Incident Management',
    kind: 'max',
    unit: 'hours',
    subject: 'deadline for notifying the Company of a suspected security incident',
    phrase: 'the Vendor shall notify the Company of a suspected security incident within',
    candidates: [4, 8, 12, 24, 36, 48, 72],
  },
  {
    key: 'token',
    chapter: 'Identity and Access Management',
    kind: 'max',
    unit: 'minutes',
    subject: 'maximum lifetime of an access token issued to a vendor integration',
    phrase: 'access tokens issued to vendor integrations shall expire no later than',
    candidates: [5, 10, 15, 30, 45, 60, 120, 240],
  },
  {
    key: 'pwlen',
    chapter: 'Authentication Standards',
    kind: 'min',
    unit: 'characters',
    subject: 'minimum length of passwords and passphrases used by vendor personnel',
    phrase: 'passwords and passphrases used by vendor personnel shall contain at least',
    candidates: [8, 10, 12, 14, 16, 20, 24],
  },
  {
    key: 'recert',
    chapter: 'Access Review and Recertification',
    kind: 'max',
    unit: 'days',
    subject: 'maximum interval between access recertification reviews',
    phrase: 'vendor access shall be recertified at intervals not exceeding',
    candidates: [30, 60, 90, 120, 180, 365],
  },
  {
    key: 'backup',
    chapter: 'Backup, Recovery and Resilience',
    kind: 'min',
    unit: 'days',
    subject: 'minimum retention period for backups of Company data held by the Vendor',
    phrase: 'backups containing Company data shall be retained for no fewer than',
    candidates: [7, 14, 30, 35, 60, 90, 180],
  },
  {
    key: 'patch',
    chapter: 'Vulnerability and Patch Management',
    kind: 'max',
    unit: 'days',
    subject: 'remediation deadline for critical vulnerabilities',
    phrase: 'critical vulnerabilities shall be remediated within',
    candidates: [2, 3, 5, 7, 10, 14, 30],
  },
  {
    key: 'deletion',
    chapter: 'Data Retention and Disposal',
    kind: 'max',
    unit: 'days',
    subject: 'deadline for deleting Company data after termination of the agreement',
    phrase: 'following termination, the Vendor shall delete all Company data within',
    candidates: [7, 14, 30, 45, 60, 90],
  },
  {
    key: 'pentest',
    chapter: 'Security Testing and Assurance',
    kind: 'max',
    unit: 'months',
    subject: 'maximum interval between independent penetration tests',
    phrase: 'independent penetration tests shall be performed at intervals not exceeding',
    candidates: [3, 6, 9, 12, 18, 24],
  },
  {
    key: 'mfa',
    chapter: 'Authentication Standards',
    kind: 'max',
    unit: 'hours',
    subject: 'maximum interval before multi-factor re-authentication is required',
    phrase: 'multi-factor re-authentication shall be required at intervals not exceeding',
    candidates: [1, 2, 4, 8, 12, 24],
  },
  {
    key: 'logreview',
    chapter: 'Logging, Monitoring and Audit Trails',
    kind: 'max',
    unit: 'days',
    subject: 'maximum interval between reviews of security logs',
    phrase: 'security logs shall be reviewed at intervals not exceeding',
    candidates: [1, 2, 3, 7, 14, 30],
  },
];

export interface Fact {
  key: string;
  kind: 'max' | 'min';
  unit: string;
  subject: string;
  phrase: string;
  /** Where the general rule lives. */
  chapter: string;
  chapterTitle: string;
  section: number;
  base: Record<DataClass, number>;
  /** Superseding values, in the amendments chapter. */
  amended?: {
    section: number;
    amendment: number;
    revision: number;
    values: Record<DataClass, number>;
  };
  /** Appendix F overrides (the stricter of rule and variation applies). */
  regional: { region: Region; section: number; value: number }[];
}

export interface PolicyWorld {
  ref: string;
  chapters: ChapterMeta[];
  /** tier number (1-4) → classification name, as defined in chapter 2. */
  tiers: Record<number, DataClass>;
  tierSections: Record<number, number>;
  facts: Fact[];
  profile: { region: Region; tier: number; cls: DataClass };
  revisions: { rev: number; date: string; checksum: string; summary: string }[];
}

/** Values per class, ordered so Restricted is the strictest. */
function classValues(r: Rng, t: FactTemplate): Record<DataClass, number> {
  const picks = r.sample(t.candidates, 4).sort((a, b) => a - b);
  // max-rules: Restricted gets the smallest value; min-rules: the largest.
  const ordered = t.kind === 'max' ? picks : [...picks].reverse();
  return {
    Restricted: ordered[0]!,
    Confidential: ordered[1]!,
    Internal: ordered[2]!,
    Public: ordered[3]!,
  };
}

const worldCache = new Map<string, PolicyWorld>();

export function policyWorld(seed: string): PolicyWorld {
  const cached = worldCache.get(seed);
  if (cached) return cached;
  const r = new Rng(`${seed}:policy-world`);
  const chapters: ChapterMeta[] = [
    ...CHAPTER_TITLES.map((title, i) => ({
      id: String(i + 1),
      title,
      sections: 16 + r.int(0, 8),
      appendix: false,
    })),
    ...APPENDICES.map(([id, title]) => ({
      id,
      title,
      // Appendix F holds one section per regional variation (up to two per rule).
      sections: id === REGIONAL_APPENDIX ? 30 + r.int(0, 4) : 10 + r.int(0, 6),
      appendix: true,
    })),
  ];
  const byTitle = new Map(chapters.map((c) => [c.title, c]));
  const used = new Map<string, Set<number>>();
  const take = (chapterId: string, from: number, to: number): number => {
    const set = used.get(chapterId) ?? new Set<number>();
    used.set(chapterId, set);
    for (let i = 0; i < 50; i++) {
      const s = r.int(from, to);
      if (!set.has(s)) {
        set.add(s);
        return s;
      }
    }
    for (let s = from; s <= to; s++)
      if (!set.has(s)) {
        set.add(s);
        return s;
      }
    return to;
  };
  const chapterOf = (id: string) => chapters.find((c) => c.id === id)!;

  const tierOrder = r.shuffle([...CLASSES]);
  const tiers: Record<number, DataClass> = {};
  const tierSections: Record<number, number> = {};
  tierOrder.forEach((cls, i) => {
    tiers[i + 1] = cls;
    tierSections[i + 1] = take(DEFINITIONS_CHAPTER, 3, chapterOf(DEFINITIONS_CHAPTER).sections);
  });

  const amendChapter = chapterOf(AMENDMENTS_CHAPTER);
  const appendixF = chapterOf(REGIONAL_APPENDIX);
  let amendmentNo = 3;
  const facts: Fact[] = FACTS.map((t) => {
    const ch = byTitle.get(t.chapter)!;
    const base = classValues(r, t);
    const fact: Fact = {
      key: t.key,
      kind: t.kind,
      unit: t.unit,
      subject: t.subject,
      phrase: t.phrase,
      chapter: ch.id,
      chapterTitle: ch.title,
      section: take(ch.id, 3, ch.sections),
      base,
      regional: [],
    };
    if (r.bool(0.4)) {
      amendmentNo += r.int(1, 3);
      fact.amended = {
        section: take(AMENDMENTS_CHAPTER, 2, amendChapter.sections),
        amendment: amendmentNo,
        revision: r.int(5, 11),
        values: classValues(r, t),
      };
    }
    const cur = fact.amended?.values ?? base;
    const lo = Math.min(...Object.values(cur));
    const hi = Math.max(...Object.values(cur));
    const mid = t.candidates.filter((v) => v > lo && v < hi);
    for (const region of r.sample(REGIONS, r.int(1, 2)))
      fact.regional.push({
        region,
        section: take(REGIONAL_APPENDIX, 2, appendixF.sections),
        value: mid.length ? r.pick(mid) : r.pick(t.candidates),
      });
    return fact;
  });

  const revisions = Array.from({ length: 12 }, (_, i) => ({
    rev: i + 1,
    date: new Date(Date.UTC(2019 + Math.floor(i / 2), (i % 2) * 6 + r.int(0, 5), r.int(1, 28)))
      .toISOString()
      .slice(0, 10),
    checksum: hashHex(`${seed}:rev:${i}`) + hashHex(`${seed}:rev2:${i}`),
    summary: r.pick(REVISION_SUMMARIES),
  }));

  const world: PolicyWorld = {
    ref: `VND-${r.int(10000, 99999)}`,
    chapters,
    tiers,
    tierSections,
    facts,
    profile: { region: r.pick(REGIONS), tier: r.int(2, 4), cls: 'Internal' },
    revisions,
  };
  world.profile.cls = tiers[world.profile.tier]!;
  if (worldCache.size > 500) worldCache.clear();
  worldCache.set(seed, world);
  return world;
}

/** The value that applies to a classification and region (the stricter of rule and variation). */
export function effectiveValue(f: Fact, cls: DataClass, region: Region): number {
  const v = (f.amended?.values ?? f.base)[cls];
  const reg = f.regional.find((x) => x.region === region);
  if (!reg) return v;
  return f.kind === 'max' ? Math.min(v, reg.value) : Math.max(v, reg.value);
}

// ---------------------------------------------------------------------------
// Prose
// ---------------------------------------------------------------------------

const REVISION_SUMMARIES = [
  'Editorial corrections and renumbering',
  'Alignment with ISO/IEC 27001:2022 Annex A',
  'New requirements for machine identities',
  'Regional variations updated following legal review',
  'Incident notification clauses revised',
  'Retention schedule consolidated',
  'Subprocessor approval workflow introduced',
  'Cryptographic baseline raised',
];

const SUBJECTS = [
  'The Vendor',
  'Each Vendor',
  'The Vendor and its Subprocessors',
  'Vendor personnel with access to Company systems',
  'The Integration Owner',
  'The Vendor Security Officer',
  'Any party acting on behalf of the Vendor',
];
const DUTIES = [
  'shall maintain documented procedures for',
  'shall ensure appropriate safeguards are in place for',
  'shall provide evidence, upon request, of',
  'shall periodically assess the effectiveness of controls relating to',
  'shall promptly inform the Company of material changes affecting',
  'shall not, without prior written approval, alter the arrangements for',
  'shall retain sufficient records to demonstrate',
  'shall designate a named individual accountable for',
];
const OBJECTS = [
  'the handling of Company Data',
  'the segregation of production and non-production environments',
  'the management of service accounts and machine identities',
  'the protection of authentication material',
  'the monitoring of integration endpoints',
  'the onboarding and offboarding of personnel',
  'the secure configuration of hosted components',
  'the continuity of services provided to the Company',
  'the review of third-party software components',
  'the transfer of data between processing locations',
  'the escalation of security events',
  'the approval of exceptions to this Policy',
];
const QUALIFIERS = [
  'in accordance with industry good practice',
  'commensurate with the classification of the data concerned',
  'to the reasonable satisfaction of the Company',
  'without undue delay',
  'as further specified in the applicable Statement of Work',
  'subject to the audit rights described in this Policy',
  'taking into account the state of the art and the cost of implementation',
  'unless otherwise agreed in writing',
];
const CONNECTIVES = [
  'For the avoidance of doubt,',
  'Without prejudice to the foregoing,',
  'Notwithstanding any other provision of this chapter,',
  'Where practicable,',
  'In addition,',
  'Except where expressly stated otherwise,',
  'To the extent permitted by applicable law,',
];
const STATEMENTS = [
  'controls shall be proportionate to the risk presented by the integration',
  'compliance with this requirement may be demonstrated through independent attestation',
  'the Company may request supporting evidence at any time during the term of the agreement',
  'records shall be made available within a reasonable period following a written request',
  'this obligation survives termination of the agreement',
  'automated mechanisms are preferred over manual procedures',
  'deviations shall be recorded in the exceptions register',
  'responsibility may not be delegated to a Subprocessor without approval',
];
const HEADINGS = [
  'General requirements',
  'Scope of application',
  'Responsibilities',
  'Minimum controls',
  'Documentation',
  'Evidence and assurance',
  'Exceptions',
  'Monitoring',
  'Review',
  'Reporting obligations',
  'Transitional arrangements',
  'Implementation guidance',
  'Interaction with other chapters',
  'Supplementary measures',
];

export interface SectionRef {
  chapter: string;
  section: number;
}

/** One section: a title and paragraphs. `§c.s` tokens mark cross-references. */
export interface Section {
  chapter: string;
  number: number;
  title: string;
  paragraphs: string[];
}

function filler(r: Rng, chapters: ChapterMeta[]): string {
  const n = r.int(3, 5);
  const out: string[] = [];
  for (let i = 0; i < n; i++) {
    const roll = r.next();
    if (roll < 0.45)
      out.push(`${r.pick(SUBJECTS)} ${r.pick(DUTIES)} ${r.pick(OBJECTS)}, ${r.pick(QUALIFIERS)}.`);
    else if (roll < 0.75) out.push(`${r.pick(CONNECTIVES)} ${r.pick(STATEMENTS)}.`);
    else {
      const c = r.pick(chapters);
      out.push(
        `${r.pick(CONNECTIVES)} the requirements of §${c.id}.${r.int(1, c.sections)} apply to ${r.pick(OBJECTS)}.`,
      );
    }
  }
  return out.join(' ');
}

function ruleText(f: Fact, values: Record<DataClass, number>): string {
  const parts = (['Restricted', 'Confidential', 'Internal', 'Public'] as DataClass[]).map(
    (c) => `for ${c} Data, ${toWords(values[c])} ${f.unit}`,
  );
  return `Subject to any applicable regional variation, ${f.phrase} the following periods: ${parts.join('; ')}.`;
}

export function chapterMeta(w: PolicyWorld, id: string): ChapterMeta | undefined {
  return w.chapters.find((c) => c.id.toLowerCase() === id.toLowerCase());
}

/** Render one section (deterministic per seed + section). */
export function section(seed: string, w: PolicyWorld, ch: ChapterMeta, n: number): Section {
  const r = new Rng(`${seed}:pol:${ch.id}:${n}`);
  const paragraphs: string[] = [];
  let title = r.pick(HEADINGS);
  const count = r.int(3, 5);
  for (let i = 0; i < count; i++) paragraphs.push(filler(r, w.chapters));
  const insert = (text: string) => paragraphs.splice(r.int(1, paragraphs.length - 1), 0, text);

  if (ch.id === DEFINITIONS_CHAPTER) {
    for (const [tier, s] of Object.entries(w.tierSections))
      if (s === n) {
        title = `Tier ${tier} data`;
        insert(
          `"Tier ${tier} data" means data classified as ${w.tiers[Number(tier)]} under the Company's information classification scheme (see §5.1). References elsewhere in this Policy to ${w.tiers[Number(tier)]} Data shall be read as references to Tier ${tier} data.`,
        );
      }
    if (n === 2)
      insert(
        'Data tiers are numbered for administrative purposes only; the tier number does not indicate relative sensitivity. The classification name assigned to each tier is set out in the following sections.',
      );
  }
  for (const f of w.facts) {
    if (f.chapter === ch.id && f.section === n) {
      title = f.subject.charAt(0).toUpperCase() + f.subject.slice(1);
      let text = ruleText(f, f.base);
      if (f.amended)
        text += ` [Amended: the periods in this section were replaced by Amendment ${f.amended.amendment} (Revision ${f.amended.revision}); see §${AMENDMENTS_CHAPTER}.${f.amended.section}.]`;
      insert(text);
    }
    if (f.amended && ch.id === AMENDMENTS_CHAPTER && f.amended.section === n) {
      title = `Amendment ${f.amended.amendment}`;
      insert(
        `Amendment ${f.amended.amendment} (Revision ${f.amended.revision}) replaces the periods set out in §${f.chapter}.${f.section} with effect from the date of publication. ${ruleText(f, f.amended.values)}`,
      );
    }
    if (ch.id === REGIONAL_APPENDIX)
      for (const reg of f.regional)
        if (reg.section === n) {
          title = `${reg.region}: ${f.subject}`;
          insert(
            `Regional variation (${reg.region}). For Vendors processing Company Data in the ${reg.region} region, ${f.phrase} ${toWords(reg.value)} ${f.unit}, irrespective of data classification. This variation modifies §${f.chapter}.${f.section}.`,
          );
        }
  }
  if (ch.id === REGIONAL_APPENDIX && n === 1) {
    title = 'Application of regional variations';
    paragraphs.unshift(
      'This Appendix sets out variations to the general requirements of this Policy that apply in specific processing regions. Where a regional variation and the general requirement differ, the stricter of the two applies: for maximum periods, the shorter period; for minimum periods and lengths, the longer.',
    );
  }
  if (ch.id === AMENDMENTS_CHAPTER && n === 1) {
    title = 'Effect of amendments';
    paragraphs.unshift(
      'Amendments listed in this chapter supersede the corresponding provisions of earlier chapters. Where a section has been amended, the values in the amendment prevail over those printed in the original section.',
    );
  }
  return { chapter: ch.id, number: n, title, paragraphs };
}

/** Plain-text rendering of a chapter (used by the full-manual download). */
export function chapterText(seed: string, w: PolicyWorld, ch: ChapterMeta): string {
  const head = ch.appendix ? `APPENDIX ${ch.id} — ${ch.title}` : `CHAPTER ${ch.id} — ${ch.title}`;
  const out = [head.toUpperCase(), ''];
  for (let n = 1; n <= ch.sections; n++) {
    const s = section(seed, w, ch, n);
    out.push(`${ch.id}.${n}  ${s.title}`, '');
    s.paragraphs.forEach((p, i) =>
      out.push(`(${i + 1}) ${p.replace(/§(\w+)\.(\d+)/g, 'section $1.$2')}`, ''),
    );
  }
  return out.join('\n');
}
