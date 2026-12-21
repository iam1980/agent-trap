/** Actors: sessions joined by canary links (or links the trap handed out), possibly across sensors. */
import type { Link, SessionRef } from './store.js';

export function refKey(r: SessionRef): string {
  return `${r.sensor}\u0000${r.id}`;
}

/** Group sessions joined by canary links (union-find). */
export function actorGroups(links: Link[]): { members: SessionRef[]; links: Link[] }[] {
  const parent = new Map<string, string>();
  const refs = new Map<string, SessionRef>();
  const find = (k: string): string => {
    let r = k;
    while (parent.get(r) !== r) r = parent.get(r)!;
    parent.set(k, r);
    return r;
  };
  const add = (r: SessionRef) => {
    const k = refKey(r);
    if (!parent.has(k)) {
      parent.set(k, k);
      refs.set(k, r);
    }
    return k;
  };
  for (const l of links) {
    const a = find(add(l.issuedOn));
    const b = find(add(l.seenOn));
    if (a !== b) parent.set(a, b);
  }
  const groups = new Map<string, { members: SessionRef[]; links: Link[] }>();
  for (const k of parent.keys()) {
    const root = find(k);
    if (!groups.has(root)) groups.set(root, { members: [], links: [] });
    groups.get(root)!.members.push(refs.get(k)!);
  }
  for (const l of links) groups.get(find(refKey(l.issuedOn)))!.links.push(l);
  return [...groups.values()];
}

/** Stable, short id for a group: from its smallest session id. */
export function actorId(members: SessionRef[]): string {
  const ids = members.map((m) => m.id).sort();
  return ids.length ? `A-${ids[0]!.slice(1, 7)}` : 'A-?';
}

/** The actor id of the group that contains `ref`, if any. */
export function actorOf(links: Link[], ref: SessionRef): string | undefined {
  const g = actorGroups(links).find((x) => x.members.some((m) => refKey(m) === refKey(ref)));
  return g ? actorId(g.members) : undefined;
}

/**
 * What an actor is: an AI agent if any of its sessions is one (the others are tools it ran,
 * such as ffuf); otherwise the category of its strongest session. `using` names the
 * scanners among its sessions.
 */
export function actorLead(members: { category: string; summary: Record<string, unknown> }[]): {
  lead: string;
  using: string[];
} {
  const score = (m: { summary: Record<string, unknown> }) => Number(m.summary.score ?? 0);
  const lead = members.some((m) => m.category === 'ai-agent')
    ? 'ai-agent'
    : ([...members].sort((a, b) => score(b) - score(a))[0]?.category ?? 'unclassified');
  // Scanner sessions, and scanners run inside its other sessions (ffuf sharing the agent's
  // cookie shows up as a User-Agent of the agent's session).
  const names: string[] = [];
  for (const m of members) {
    if (m.category === 'scanner' && lead !== 'scanner')
      names.push((typeof m.summary.tool === 'string' && m.summary.tool) || 'scanner');
    if (lead !== 'scanner' && Array.isArray(m.summary.scanners))
      for (const t of m.summary.scanners) if (typeof t === 'string') names.push(t);
  }
  // A named tool makes the generic "scanner" redundant.
  const named = [...new Set(names)];
  const using = (named.length > 1 ? named.filter((n) => n !== 'scanner') : named).slice(0, 6);
  return { lead, using };
}
