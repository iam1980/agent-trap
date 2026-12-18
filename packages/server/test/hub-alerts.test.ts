import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  campaignText,
  compareVersions,
  evaluate,
  findCampaigns,
  newestVersion,
  type CampaignInput,
} from '../src/hub/alerts.js';
import { fitDiskTrend, HubStore } from '../src/hub/store.js';

const MIN = 60_000;
const HOUR = 3_600_000;
const SEQ = ['/.env', '/.git/config', '/wp-login.php', '/phpinfo.php', '/server-status'];
const s = (sensor: string, ip: string, start: number, paths: string[] = []): CampaignInput => ({
  sensor,
  id: `${sensor}-${ip}-${start}`,
  ip,
  start,
  paths,
});

describe('scanner campaigns across sensors', () => {
  it('finds one path sequence on 3 sensors within an hour', () => {
    const c = findCampaigns([
      s('a', '198.51.100.1', 0, SEQ),
      s('b', '203.0.113.9', 10 * MIN, [...SEQ, '/x']),
      s('c', '192.0.2.7', 40 * MIN, SEQ),
    ]);
    expect(c).toHaveLength(1);
    expect(c[0]).toMatchObject({ kind: 'paths', sensors: ['a', 'b', 'c'], addresses: 3 });
    expect(campaignText(c[0]!).title).toBe('One scanner campaign, 3 sensors');
  });

  it('finds one /16 on 3 sensors and names it', () => {
    const c = findCampaigns([
      s('a', '203.0.113.1', 0),
      s('b', '203.0.7.2', 5 * MIN),
      s('c', '203.0.200.3', 9 * MIN),
    ]);
    expect(c).toEqual([expect.objectContaining({ kind: 'net16', net16: '203.0.0.0/16' })]);
    expect(campaignText(c[0]!).body).toContain('3 addresses in 203.0.0.0/16');
  });

  it('needs 3 sensors, the same hour, 5 paths in order and 3 distinct ones', () => {
    // Two sensors only.
    expect(findCampaigns([s('a', '1.1.1.1', 0, SEQ), s('b', '9.9.9.9', 0, SEQ)])).toEqual([]);
    // Same sequence, but spread over more than an hour.
    expect(
      findCampaigns([
        s('a', '1.1.1.1', 0, SEQ),
        s('b', '9.9.9.9', 40 * MIN, SEQ),
        s('c', '8.8.8.8', 90 * MIN, SEQ),
      ]),
    ).toEqual([]);
    // Different order.
    expect(
      findCampaigns([
        s('a', '1.1.1.1', 0, SEQ),
        s('b', '9.9.9.9', 0, [...SEQ].reverse()),
        s('c', '8.8.8.8', 0, SEQ),
      ]),
    ).toEqual([]);
    // Too short, or the same path over and over.
    expect(
      findCampaigns([
        s('a', '1.1.1.1', 0, SEQ.slice(0, 4)),
        s('b', '9.9.9.9', 0, SEQ.slice(0, 4)),
        s('c', '8.8.8.8', 0, SEQ.slice(0, 4)),
      ]),
    ).toEqual([]);
    const same = ['/', '/', '/', '/', '/'];
    expect(
      findCampaigns([
        s('a', '1.1.1.1', 0, same),
        s('b', '9.9.9.9', 0, same),
        s('c', '8.8.8.8', 0, same),
      ]),
    ).toEqual([]);
    // IPv6 has no /16 grouping.
    expect(
      findCampaigns([s('a', '2001:db8::1', 0), s('b', '2001:db8::2', 0), s('c', '2001:db8::3', 0)]),
    ).toEqual([]);
  });

  it('names a single address', () => {
    const c = findCampaigns([
      s('a', '192.0.2.5', 0),
      s('b', '192.0.2.5', MIN),
      s('c', '192.0.2.5', 2 * MIN),
    ]);
    expect(campaignText(c[0]!)).toEqual({
      title: 'One address, 3 sensors',
      body: '192.0.2.5 hit a, b, c within 2 min.',
    });
  });

  it('reports a path campaign from one /16 once, not twice', () => {
    const c = findCampaigns([
      s('a', '203.0.113.1', 0, SEQ),
      s('b', '203.0.113.2', MIN, SEQ),
      s('c', '203.0.113.3', 2 * MIN, SEQ),
    ]);
    expect(c.map((x) => x.kind)).toEqual(['paths']);
    expect(campaignText(c[0]!).body).toContain('in 203.0.0.0/16');
  });
});

describe('disk trend', () => {
  it('needs about 6 hours of samples', () => {
    expect(fitDiskTrend([])).toBeUndefined();
    const short = [0, 1, 2, 3].map((i) => ({ ts: i * HOUR, free: 100e9 }));
    expect(fitDiskTrend(short)).toBeUndefined();
  });

  it('projects days left from a linear fit, and none when not filling up', () => {
    // Losing 1 GB a day, 10 GB left at the end.
    const filling = Array.from({ length: 13 }, (_, i) => ({
      ts: i * HOUR,
      free: 10e9 + ((12 - i) / 24) * 1e9,
    }));
    const t = fitDiskTrend(filling)!;
    expect(t.bytesPerDay).toBeCloseTo(-1e9, -6);
    expect(t.daysLeft).toBeCloseTo(10, 1);
    const flat = Array.from({ length: 13 }, (_, i) => ({ ts: i * HOUR, free: 5e9 }));
    expect(fitDiskTrend(flat)!.daysLeft).toBeNull();
  });

  it('keeps at most one sample every 10 minutes', () => {
    const store = new HubStore(join(mkdtempSync(join(tmpdir(), 'hub-')), 'hub.db'));
    for (let i = 0; i < 100; i++) store.addDiskSample('a', i * MIN, 1e9 - i, 2e9);
    const n = store.db.prepare('SELECT COUNT(*) AS n FROM health_samples').get() as { n: number };
    expect(n.n).toBe(10);
    store.close();
  });
});

describe('needs your eyes', () => {
  it('versions compare numerically', () => {
    expect(compareVersions('0.4.0', '0.4.1')).toBeLessThan(0);
    expect(compareVersions('0.10.0', '0.9.9')).toBeGreaterThan(0);
    expect(newestVersion(['0.4.0', undefined, '0.10.1', '0.9.0', 'junk'])).toBe('0.10.1');
  });

  it('raises silent, low disk and old version, and keeps the history after they clear', () => {
    const store = new HubStore(join(mkdtempSync(join(tmpdir(), 'hub-')), 'hub.db'));
    const now = Date.UTC(2026, 11, 18, 12);
    const sensors = [
      { name: 'zrh', url: 'http://localhost:9091' },
      { name: 'nyc', url: 'http://localhost:9093' },
    ];
    store.setHealth(
      'zrh',
      { version: '0.4.1', disk: { freePct: 80, freeBytes: 8e9, totalBytes: 1e10 } },
      now,
    );
    store.touch('zrh', now);
    store.setHealth(
      'nyc',
      { version: '0.4.0', disk: { freePct: 12, freeBytes: 1.2e9, totalBytes: 1e10 } },
      now - 3 * HOUR,
    );
    store.touch('nyc', now - 3 * HOUR);
    const list = evaluate(store, sensors, now);
    expect(list.map((c) => c.type)).toEqual(['silent', 'disk', 'version']);
    expect(list[0]!.body).toMatch(
      /^No reply for 3 h\. .*will sync when it is back\. It also runs 0\.4\.0\./,
    );
    expect(list[1]!.title).toBe('nyc is low on disk');

    store.syncAlerts(list, now);
    store.touch('nyc', now + MIN);
    store.setHealth(
      'nyc',
      { version: '0.4.1', disk: { freePct: 50, freeBytes: 5e9, totalBytes: 1e10 } },
      now + MIN,
    );
    const later = evaluate(store, sensors, now + MIN);
    expect(later).toEqual([]);
    store.syncAlerts(later, now + MIN);
    const history = store.alerts();
    expect(history).toHaveLength(3);
    expect(history.every((a) => a.clearedAt === now + MIN)).toBe(true);
    store.close();
  });
});
