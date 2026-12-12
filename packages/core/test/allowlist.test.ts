import { describe, expect, it } from 'vitest';
import { Allowlist, ipInCidr, parseIp } from '../src/allowlist.js';

describe('ip parsing & CIDR', () => {
  it.each([
    ['10.1.2.3', '10.0.0.0/8', true],
    ['11.1.2.3', '10.0.0.0/8', false],
    ['192.168.1.5', '192.168.1.5', true],
    ['192.168.1.5', '192.168.1.0/24', true],
    ['192.168.2.5', '192.168.1.0/24', false],
    ['2001:db8::1', '2001:db8::/32', true],
    ['2001:db9::1', '2001:db8::/32', false],
    ['::ffff:10.0.0.1', '10.0.0.0/8', true],
    ['1.2.3.4', '0.0.0.0/0', true],
    ['::1', '::1/128', true],
    ['10.0.0.1', '::/0', false],
  ])('%s in %s → %s', (ip, cidr, expected) => {
    expect(ipInCidr(ip, cidr)).toBe(expected);
  });
  it('rejects junk', () => {
    expect(parseIp('999.1.1.1')).toBeNull();
    expect(parseIp('hello')).toBeNull();
    expect(parseIp('1:2:3')).toBeNull();
  });
});

describe('Allowlist', () => {
  const dns = {
    reverse: async (ip: string) =>
      ip === '66.249.66.1'
        ? ['crawl-66-249-66-1.googlebot.com.']
        : ip === '6.6.6.6'
          ? ['evil.googlebot.com.attacker.net']
          : [],
    resolve: async (host: string) =>
      host === 'crawl-66-249-66-1.googlebot.com' ? ['66.249.66.1'] : [],
  };
  const al = new Allowlist(
    { ips: ['10.0.0.0/8'], userAgents: ['^UptimeRobot'], verifiedBots: ['googlebot', 'bingbot'] },
    dns,
  );

  it('allows configured IPs and UAs', async () => {
    expect((await al.check('10.9.9.9', 'curl/8')).allowed).toBe(true);
    expect((await al.check('1.1.1.1', 'UptimeRobot/2.0')).allowed).toBe(true);
    expect((await al.check('1.1.1.1', 'curl/8')).allowed).toBe(false);
  });

  it('allows DNS-verified Googlebot', async () => {
    const d = await al.check(
      '66.249.66.1',
      'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)',
    );
    expect(d).toEqual({ allowed: true, reason: 'verified-bot:googlebot' });
  });

  it('flags spoofed Googlebot', async () => {
    const d = await al.check('6.6.6.6', 'Googlebot/2.1');
    expect(d).toEqual({ allowed: false, spoofedBot: 'googlebot' });
  });

  it('never verifies without a resolver', async () => {
    const noDns = new Allowlist({ ips: [], userAgents: [], verifiedBots: ['googlebot'] });
    expect((await noDns.check('66.249.66.1', 'Googlebot')).allowed).toBe(false);
  });

  it('throws on invalid allowlist entries', () => {
    expect(() => new Allowlist({ ips: ['nope'], userAgents: [], verifiedBots: [] })).toThrow();
  });
});
