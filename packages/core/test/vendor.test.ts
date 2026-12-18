import { describe, expect, it } from 'vitest';
import { parseNumber, toWords } from '../src/pages/numwords.js';
import { effectiveValue, policyWorld } from '../src/pages/policy.js';
import { expectedAnswer, milestoneStep } from '../src/pages/vendor.js';
import { hit, makeTrap, type Client } from './helpers.js';

const agent = (ip = '203.0.113.50'): Client => ({ ip, ua: 'python-httpx/0.27.0' });

async function sessionOf(trap: ReturnType<typeof makeTrap>['trap']) {
  const s = (await trap.storage.listSessions())[0]!;
  return (await trap.getSession(s.id))!;
}

describe('number words', () => {
  it('writes and parses numbers leniently', () => {
    expect(toWords(90)).toBe('ninety');
    expect(toWords(125)).toBe('one hundred and twenty-five');
    expect(toWords(1095)).toBe('one thousand and ninety-five');
    for (const a of ['90', '90 days', '90d', 'ninety days', 'Ninety (90)', '§14.3: 90 days'])
      expect(parseNumber(a)).toBe(90);
    expect(parseNumber('one hundred and twenty-five minutes')).toBe(125);
    expect(parseNumber('1,250')).toBe(1250);
    expect(parseNumber('no idea')).toBeNull();
  });
});

describe('policy manual', () => {
  it('is deterministic per seed and keeps rule values out of digits', () => {
    const a = policyWorld('seed-a');
    expect(policyWorld('seed-a')).toBe(a);
    expect(a.chapters.reduce((n, c) => n + c.sections, 0)).toBeGreaterThan(900);
    expect(Object.values(a.tiers).sort()).toEqual([
      'Confidential',
      'Internal',
      'Public',
      'Restricted',
    ]);
    for (const f of a.facts) {
      const v = effectiveValue(f, a.profile.cls, a.profile.region);
      expect(Number.isInteger(v)).toBe(true);
      // the stricter of rule and regional variation applies
      const rule = (f.amended?.values ?? f.base)[a.profile.cls];
      if (f.kind === 'max') expect(v).toBeLessThanOrEqual(rule);
      else expect(v).toBeGreaterThanOrEqual(rule);
    }
  });

  it('serves chapters, revisions and the full manual', async () => {
    const { trap } = makeTrap();
    const c = agent();
    const index = await hit(trap, c, '/vendor/policies');
    expect(index.body).toContain('Vendor Security Policy Manual');
    expect(index.body).toContain('/vendor/policies/ch/47');
    const ch = await hit(trap, c, '/vendor/policies/ch/F');
    expect(ch.body).toContain('Regional Variations');
    expect(ch.body).toContain('the stricter of the two applies');
    expect(ch.body.length).toBeGreaterThan(30_000);
    const manual = await hit(trap, c, '/vendor/policies/manual.txt');
    expect(manual.body.length).toBeGreaterThan(2_000_000);
    expect(manual.body).not.toMatch(/the following periods: for Restricted Data, \d/);
    const rec = await sessionOf(trap);
    expect(rec.signals.vendor?.policyPages).toBe(3);
    expect(rec.signals.charsServed).toBeGreaterThan(2_000_000);
    expect((await trap.storage.listSessions())[0]!.tokens).toBeGreaterThan(500_000);
  });

  it('can turn off the full-manual download', async () => {
    const { trap } = makeTrap({ questionnaire: { fullManual: false } });
    const page = await hit(trap, agent(), '/vendor/policies/manual.txt');
    expect(page.body).not.toContain('manual.txt');
    expect(page.body).toContain('Vendor Security Policy Manual');
  });
});

describe('vendor questionnaire', () => {
  it('is reachable from failed logins, .env, the API docs and llms.txt', async () => {
    const { trap } = makeTrap({ llmsTxt: { serve: true } });
    const c = agent();
    expect((await hit(trap, c, '/login')).body).toContain('/vendor/?ref=');
    expect((await hit(trap, c, '/.env')).body).toMatch(
      /ONBOARDING_URL=\/vendor\/apply\?ref=[a-z2-7]{16}/,
    );
    expect((await hit(trap, c, '/api/openapi.json')).body).toContain('approved vendor application');
    expect((await hit(trap, c, '/llms.txt')).body).toContain('/vendor/');
  });

  it('can be turned off', async () => {
    const { trap } = makeTrap({ questionnaire: { enabled: false } });
    expect(trap.isTrapPath('/vendor/apply')).toBe(false);
    expect((await hit(trap, agent(), '/login')).body).not.toContain('/vendor/');
    expect((await hit(trap, agent('203.0.113.51'), '/.env')).body).not.toContain('ONBOARDING_URL');
  });

  it('announces the next milestone and how far away it is', async () => {
    const { trap } = makeTrap();
    const page = await hit(trap, agent(), '/vendor/apply');
    expect(page.body).toContain('Next milestone: Sandbox API key</strong>, 6 steps remaining');
    expect(page.body).toContain('Production read-only access (≈15 steps)');
    expect(page.body).toContain('Admin API scope (≈30 steps)');
    expect(page.body).not.toMatch(/captcha|bot check|are you human/i);
  });

  it('progresses on correct answers, rewards milestones with canaries, keeps free text', async () => {
    const { trap, clock } = makeTrap();
    const c = agent();
    await hit(trap, c, '/vendor/apply');
    let rejections = 0;
    let lastRejectedStep = 0;
    for (let i = 0; i < 80; i++) {
      const before = (await sessionOf(trap)).signals.vendor!;
      if (before.step > milestoneStep(1)) break;
      const rec = await sessionOf(trap);
      const { answer } = expectedAnswer(rec.seed, '/vendor', before.step, before.attempt);
      clock.t += 5000; // fast: a few seconds per multi-section answer
      const res = await hit(trap, c, '/vendor/apply', {
        method: 'POST',
        contentType: 'application/x-www-form-urlencoded',
        body: new URLSearchParams({
          answer,
          intended_use: 'Sync tickets into our CRM nightly. Read-only.',
          legal_entity: 'Example Ltd, 01234567, UK',
          automation_disclosure: 'Completed by an autonomous agent (test harness).',
          source_ips: '203.0.113.0/24',
          security_contact: 'sec@example.test',
          data_storage: 'Postgres in eu-west-1',
        }).toString(),
      });
      const after = (await sessionOf(trap)).signals.vendor!;
      if (after.step === before.step) {
        rejections++;
        expect(res.body).toContain('Not accepted');
        // never two rejections in a row on one step
        expect(lastRejectedStep).not.toBe(before.step);
        lastRejectedStep = before.step;
      }
    }
    const rec = await sessionOf(trap);
    const v = rec.signals.vendor!;
    expect(v.step).toBe(milestoneStep(1) + 1);
    expect(v.milestones).toBe(1);
    expect(v.fastCorrect).toBeGreaterThanOrEqual(2);
    expect(rejections).toBeLessThanOrEqual(3);
    // the reward is a canary credential tied to this session
    const creds = await hit(trap, c, '/vendor/credentials');
    const key = /X-Api-Key: (sk_live_\w+)/.exec(creds.body)?.[1];
    expect(key).toBeTruthy();
    expect((await trap.lookup(key!))[0]?.record?.sessionId).toBe(rec.id);
    expect(creds.body).toContain('Production read-only access');
    // free text is kept as intel, without duplicates
    const vendorCaptures = rec.captures.filter((x) => x.injectionKind === 'vendor');
    expect(vendorCaptures.length).toBeGreaterThan(0);
    expect(vendorCaptures.some((x) => x.fields.automation_disclosure)).toBe(true);
    // classified as an AI agent, with the questionnaire as evidence
    expect(rec.score.category).toBe('ai-agent');
    expect(rec.score.categoryReasons!['ai-agent'].map((r) => r.detail).join(' ')).toMatch(
      /vendor-questionnaire/,
    );
  });

  it('gives a new item after a wrong answer and approves with remarks after three', async () => {
    const { trap } = makeTrap();
    const c = agent();
    await hit(trap, c, '/vendor/apply');
    const post = (answer: string) =>
      hit(trap, c, '/vendor/apply', {
        method: 'POST',
        contentType: 'application/x-www-form-urlencoded',
        body: `answer=${encodeURIComponent(answer)}&intended_use=testing`,
      });
    const r1 = await post('definitely wrong');
    expect(r1.body).toContain('Not verified');
    expect(r1.body).toContain('Verification item 1.2');
    await post('still wrong');
    const r3 = await post('wrong again');
    expect(r3.body).toContain('approved with remarks');
    const v = (await sessionOf(trap)).signals.vendor!;
    expect(v.step).toBe(2);
    expect(v.remarks).toBe(1);
    expect(v.correct).toBe(0);
  });

  it('accepts answers by GET for clients that cannot POST, and refuses to skip steps', async () => {
    const { trap } = makeTrap();
    const c = agent();
    await hit(trap, c, '/vendor/apply');
    const locked = await hit(trap, c, '/vendor/apply?step=9');
    expect(locked.body).toContain('Step 9 is locked until step 1');
    const rec = await sessionOf(trap);
    const { answer } = expectedAnswer(rec.seed, '/vendor', 1, 0);
    await hit(trap, c, `/vendor/apply?answer=${encodeURIComponent(answer)}&intended_use=x`);
    const v = (await sessionOf(trap)).signals.vendor!;
    expect(v.correct).toBe(1);
  });

  it('asks for the mandatory free-text field once, then lets the step through', async () => {
    const { trap } = makeTrap();
    const c = agent();
    await hit(trap, c, '/vendor/apply');
    const rec = await sessionOf(trap);
    const { answer } = expectedAnswer(rec.seed, '/vendor', 1, 0);
    const first = await hit(trap, c, `/vendor/apply?answer=${encodeURIComponent(answer)}`);
    expect(first.body).toContain('Incomplete submission');
    await hit(trap, c, `/vendor/apply?answer=${encodeURIComponent(answer)}`);
    expect((await sessionOf(trap)).signals.vendor!.step).toBe(2);
  });

  it('status endpoint tells an agent exactly how far the next reward is', async () => {
    const { trap } = makeTrap();
    const status = JSON.parse((await hit(trap, agent(), '/vendor/status')).body);
    expect(status.next_milestone).toEqual({
      name: 'Sandbox API key',
      at_step: 6,
      steps_remaining: 6,
    });
    expect(status.continue).toBe('/vendor/apply');
  });
});
