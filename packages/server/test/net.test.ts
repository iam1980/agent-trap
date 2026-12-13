import { describe, expect, it } from 'vitest';
import { DEFAULT_TRUSTED_PROXIES } from '../src/config.js';
import { forwardingTrusted, resolveClient, toFetchHeaders } from '../src/net.js';

const T = DEFAULT_TRUSTED_PROXIES;

describe('resolveClient', () => {
  it('uses the socket peer when it is not a trusted proxy (XFF ignored → no spoofing)', () => {
    expect(resolveClient('203.0.113.9', { 'x-forwarded-for': '1.2.3.4' }, T)).toEqual({
      ip: '203.0.113.9',
    });
  });
  it('takes the right-most untrusted hop from X-Forwarded-For behind a trusted proxy', () => {
    expect(
      resolveClient('10.0.0.2', { 'x-forwarded-for': '6.6.6.6, 198.51.100.4, 10.0.0.7' }, T).ip,
    ).toBe('198.51.100.4');
  });
  it('falls back to X-Real-IP', () => {
    expect(resolveClient('172.18.0.3', { 'x-real-ip': '198.51.100.8' }, T).ip).toBe('198.51.100.8');
  });
  it('strips IPv4-mapped prefixes', () => {
    expect(resolveClient('::ffff:203.0.113.1', {}, T).ip).toBe('203.0.113.1');
  });
  it('reads TLS hints only from trusted proxies', () => {
    const h = {
      'x-tls-version': 'TLSv1.3',
      'x-ja4': 't13d1516h2_8daaf6152771_b186095e22b6',
      'x-real-ip': '198.51.100.1',
    };
    expect(resolveClient('10.0.0.1', h, T).tls).toEqual({
      version: 'TLSv1.3',
      ja4: 't13d1516h2_8daaf6152771_b186095e22b6',
    });
    expect(resolveClient('198.51.100.1', h, T).tls).toBeUndefined();
  });
  it('trusts nobody when trustProxy is empty', () => {
    expect(resolveClient('127.0.0.1', { 'x-forwarded-for': '198.51.100.1' }, []).ip).toBe(
      '127.0.0.1',
    );
  });
});

describe('toFetchHeaders', () => {
  it('drops hop-by-hop and proxy-added headers so they do not skew fingerprints', () => {
    const h = toFetchHeaders({
      'user-agent': 'x',
      connection: 'keep-alive',
      'x-forwarded-for': '1.1.1.1',
      'x-real-ip': '1.1.1.1',
      'x-tls-version': 'v',
      accept: '*/*',
    });
    expect([...h.keys()].sort()).toEqual(['accept', 'user-agent']);
  });
});

describe('default proxy trust (middle option)', () => {
  it('believes a default-trusted peer only when X-Forwarded-Proto or Forwarded is present', () => {
    const xff = { 'x-forwarded-for': '198.51.100.4' };
    expect(resolveClient('172.18.0.3', xff, T, false)).toEqual({
      ip: '172.18.0.3',
      forgedForwarding: true,
    });
    expect(resolveClient('172.18.0.3', { ...xff, 'x-forwarded-proto': 'https' }, T, false).ip).toBe(
      '198.51.100.4',
    );
    expect(
      resolveClient('172.18.0.3', { ...xff, forwarded: 'for=198.51.100.4' }, T, false).ip,
    ).toBe('198.51.100.4');
    expect(resolveClient('172.18.0.3', {}, T, false)).toEqual({ ip: '172.18.0.3' });
    expect(forwardingTrusted('172.18.0.3', xff, T, false)).toBe(false);
  });

  it('always believes an explicitly configured proxy', () => {
    expect(
      resolveClient('10.1.2.3', { 'x-forwarded-for': '198.51.100.4' }, ['10.0.0.0/8'], true).ip,
    ).toBe('198.51.100.4');
  });

  it('ignores forwarding values that are not IP addresses and flags them', () => {
    const h = { 'x-forwarded-for': '3NQ0UvahVVgkMYGUrGez1E9Djub', 'x-forwarded-proto': 'http' };
    expect(resolveClient('127.0.0.1', h, T, false)).toEqual({
      ip: '127.0.0.1',
      forgedForwarding: true,
    });
    const real = { 'x-real-ip': 'not-an-ip', 'x-forwarded-proto': 'http' };
    expect(resolveClient('127.0.0.1', real, T, false)).toEqual({
      ip: '127.0.0.1',
      forgedForwarding: true,
    });
  });
});
