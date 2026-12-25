// Replays a recorded lab session as if it were happening now, so the dashboard
// can run without the pipeline (the public demo). Responses match the real API.
import session from "@/demo/session.json";

type Rec = typeof session;
type Event = [number, string, string, string, string, boolean];

const GAP = 30;
const PERIOD = session.duration + GAP;
const EPOCH = Date.UTC(2026, 11, 25) / 1000;
const RANK: Record<string, number> = { ignore: 0, log: 1, escalate: 2, block: 3 };

export const DEMO_RECORDED = session.recorded;
export const DEMO_PERIOD_S = PERIOD;

const iso = (t: number) => new Date(t * 1000).toISOString();

type Loop = { n: number; start: number; upto: number };

function loops(now: number, back: number): Loop[] {
  const cur = Math.floor((now - EPOCH) / PERIOD);
  const out: Loop[] = [];
  for (let n = cur; n >= 0 && EPOCH + (n + 1) * PERIOD > now - back; n--) {
    const start = EPOCH + n * PERIOD;
    out.push({ n, start, upto: Math.min(now - start, session.duration) });
  }
  return out;
}

const caseId = (loop: number, base: number) => loop * 10 + base;

function caseState(l: Loop, base: number) {
  const c = session.cases.find((x) => x.id === base)!;
  const dets = session.detections.filter((d) => d.case_id === base && d.last <= l.upto);
  const decs = session.decisions.filter((d) => d.case_id === base && d.at <= l.upto);
  const acts = session.actions.filter((a) => a.case_id === base && a.at <= l.upto);
  if (!dets.length && !decs.length) return null;
  const top = decs.reduce<(typeof decs)[number] | null>(
    (best, d) => (!best || [RANK[d.verdict], d.score] > [RANK[best.verdict], best.score] ? d : best), null);
  const firstEvent = Math.min(...dets.map((d) => d.first));
  const lastSeen = Math.max(...dets.map((d) => d.last));
  const ban = acts.find((a) => a.type === "block_ip" && a.result === "applied");
  const id = caseId(l.n, base);
  return {
    raw: { c, dets, decs, acts, ban, top },
    out: {
      id,
      key_field: c.key_field,
      key_value: c.key_value,
      status: "open",
      verdict: top?.verdict ?? "log",
      score: top?.score ?? 0,
      label: null,
      rules: [...new Set(dets.map((d) => d.rule_id))].sort(),
      country: c.country,
      network: c.network,
      asn: c.asn,
      first_event_at: iso(l.start + firstEvent),
      last_seen: iso(l.start + lastSeen),
      blocked_at: ban ? iso(l.start + ban.at) : null,
      closed_at: null,
      ...(ban ? { ttb_s: Math.round((ban.at - firstEvent) * 100) / 100 } : {}),
    },
  };
}

function allCases(now: number, back = 3600) {
  return loops(now, back).flatMap((l) =>
    session.cases.map((c) => caseState(l, c.id)).filter((x) => x !== null).map((x) => ({ ...x!, loop: l })),
  );
}

function visibleEvents(now: number, back: number) {
  return loops(now, back).flatMap((l) =>
    (session.events as Event[])
      .filter((e) => e[0] <= l.upto && l.start + e[0] >= now - back)
      .map((e, i) => ({ t: l.start + e[0], e, id: `${l.n}-${i}` })),
  );
}

function median(xs: number[]) {
  if (!xs.length) return null;
  const s = [...xs].sort((a, b) => a - b);
  const m = Math.floor(s.length / 2);
  return Math.round((s.length % 2 ? s[m] : (s[m - 1] + s[m]) / 2) * 100) / 100;
}

function overview(now: number) {
  const cases = allCases(now).sort((a, b) => b.out.last_seen.localeCompare(a.out.last_seen));
  const ttb = cases.filter((c) => c.out.ttb_s != null).map((c) => c.out.ttb_s as number);
  const sources: Record<string, number> = {};
  for (const c of cases) if (c.out.country) sources[c.out.country] = (sources[c.out.country] ?? 0) + 1;
  const rules: Record<string, number> = {};
  for (const c of cases) for (const d of c.raw.dets) rules[d.rule_id] = (rules[d.rule_id] ?? 0) + 1;
  return {
    mode: "enforce",
    target: session.target,
    kpis: {
      blocked: cases.filter((c) => c.out.verdict === "block").length,
      review: cases.filter((c) => c.out.verdict === "escalate").length,
      median_ttb_s: median(ttb),
      attempts_per_min: visibleEvents(now, 60).length,
    },
    arcs: cases.slice(0, 40).map((c) => ({
      case_id: c.out.id, key_field: c.out.key_field, key_value: c.out.key_value, verdict: c.out.verdict,
      score: c.out.score, country: c.out.country, network: c.out.network, banned: c.out.blocked_at != null,
    })),
    top_sources: Object.entries(sources).map(([country, n]) => ({ country, cases: n }))
      .sort((a, b) => b.cases - a.cases).slice(0, 6),
    rules: Object.entries(rules).map(([rule_id, n]) => ({ rule_id, n })).sort((a, b) => a.rule_id.localeCompare(b.rule_id)),
  };
}

function tape(now: number, windowS: number, rows: number) {
  const start = now - windowS;
  const by: Record<string, [number, string, string][]> = {};
  for (const { t, e } of visibleEvents(now, windowS)) {
    (by[e[2]] ??= []).push([Math.round((t - start) * 100) / 100, e[4], e[1]]);
  }
  const cases = allCases(now, windowS + 600);
  const busiest = Object.keys(by).sort((a, b) => by[b].length - by[a].length || a.localeCompare(b)).slice(0, rows);
  return {
    window_s: windowS,
    now: iso(now),
    sources: busiest.map((ip) => {
      const c = cases.filter((x) => x.out.key_value === ip).sort((a, b) => b.loop.n - a.loop.n)[0];
      const bannedAt = c?.raw.ban ? c.loop.start + c.raw.ban.at - start : null;
      return {
        ip, events: by[ip].sort((a, b) => a[0] - b[0]),
        case_id: c?.out.id ?? null, verdict: c?.out.verdict ?? null, score: c?.out.score ?? null,
        rules: c?.out.rules ?? [], country: c?.out.country ?? null, network: c?.out.network ?? null,
        banned_at: bannedAt != null ? Math.round(bannedAt * 100) / 100 : null,
      };
    }),
  };
}

function decisions(now: number, limit: number) {
  return allCases(now).flatMap((c) => c.raw.decs.map((d) => ({
    id: `${d.id}-${c.loop.n}`, case_id: c.out.id, rule_id: d.rule_id, score: d.score, verdict: d.verdict,
    summary: d.summary, created_at: iso(c.loop.start + d.at), key_field: c.out.key_field, key_value: c.out.key_value,
  }))).sort((a, b) => b.created_at.localeCompare(a.created_at)).slice(0, limit);
}

function events(now: number, limit: number) {
  return visibleEvents(now, 600).sort((a, b) => b.t - a.t).slice(0, limit).map(({ t, e, id }) => ({
    event_id: id, ts: iso(t), surface: e[1], src_ip: e[2], username: e[3], outcome: e[4], user_exists: e[5],
  }));
}

function timeline(c: ReturnType<typeof allCases>[number]) {
  const s = c.loop.start;
  const first = Math.min(...c.raw.dets.map((d) => d.first));
  const steps: { at: number; title: string; detail: string }[] = [{ at: first, title: "First attempt", detail: c.out.key_value }];
  for (const d of c.raw.dets) steps.push({ at: d.last, title: `${d.rule_id} fired`, detail: d.summary });
  for (const d of c.raw.decs) steps.push({ at: d.at, title: `Scored ${d.score}`, detail: `verdict: ${d.verdict}` });
  for (const a of c.raw.acts) {
    if (a.result === "applied" || a.result === "dry_run") steps.push({ at: a.at, title: a.type.replace("_", " "), detail: a.detail || a.target });
  }
  return steps.sort((a, b) => a.at - b.at).map((x) => ({ ...x, at: iso(s + x.at), offset_s: Math.round((x.at - first) * 100) / 100 }));
}

function caseDetail(now: number, id: number) {
  const loop = Math.floor(id / 10);
  const base = id % 10;
  const start = EPOCH + loop * PERIOD;
  if (start > now || !session.cases.some((c) => c.id === base)) return null;
  const l = { n: loop, start, upto: Math.min(now - start, session.duration) };
  const st = caseState(l, base);
  if (!st) return null;
  const c = { ...st, loop: l };
  const ban = c.raw.ban;
  const top = (ban && c.raw.decs.find((d) => d.id === ban.decision_id)) || c.raw.top;
  return {
    case: c.out,
    intel: (session.intel as Record<string, unknown>)[c.out.key_value] ?? null,
    detections: c.raw.dets.map((d) => ({
      id: d.id, rule_id: d.rule_id, rule_name: d.rule_name, base_score: d.base_score,
      first_seen: iso(start + d.first), last_seen: iso(start + d.last), summary: d.summary,
      matched: d.matched, usernames: d.usernames, surfaces: d.surfaces,
    })),
    decisions: c.raw.decs.map((d) => ({
      id: d.id, rule_id: d.rule_id, score: d.score, verdict: d.verdict, reasons: d.reasons,
      actions: d.actions, summary: d.summary, created_at: iso(start + d.at),
    })),
    top_decision: top?.id ?? null,
    actions: c.raw.acts.map((a) => ({ ...a, at: iso(start + a.at) })),
    timeline: timeline(c),
  };
}

function bans(now: number) {
  const cases = allCases(now);
  const active = cases.filter((c) => c.raw.ban).map((c) => {
    const expires = c.loop.start + c.raw.ban!.at + (c.raw.ban!.ttl_s ?? 3600);
    return { ip: c.out.key_value, expires: iso(expires), expires_in_s: Math.round(expires - now), ban_number: 1, case: c.out };
  }).filter((b) => b.expires_in_s > 0);
  const latest = new Map<string, (typeof active)[number]>();
  for (const b of active) if (!latest.has(b.ip) || latest.get(b.ip)!.expires_in_s < b.expires_in_s) latest.set(b.ip, b);
  const locks = cases.flatMap((c) => c.raw.acts.filter((a) => a.type === "lock_account" && a.result === "applied")
    .map((a) => ({ username: a.target, at: iso(c.loop.start + a.at), case_id: c.out.id })));
  return {
    mode: "enforce",
    bans: [...latest.values()].sort((a, b) => b.expires_in_s - a.expires_in_s),
    locked_accounts: locks.slice(0, 1),
    allowlist: ["172.31.0.0/24", "172.32.0.0/24"],
    breaker: { limit: 30, bans_last_minute: cases.filter((c) => c.raw.ban && c.loop.start + c.raw.ban.at > now - 60).length },
  };
}

function metrics(now: number) {
  const cases = allCases(now, 6 * 3600);
  const ttb = cases.filter((c) => c.out.ttb_s != null).map((c) => c.out.ttb_s as number).sort((a, b) => a - b);
  const byVerdict: Record<string, number> = {};
  for (const c of cases) byVerdict[c.out.verdict] = (byVerdict[c.out.verdict] ?? 0) + 1;
  const rules: Record<string, number> = {};
  const acts: Record<string, number> = {};
  for (const c of cases) {
    for (const d of c.raw.dets) rules[d.rule_id] = (rules[d.rule_id] ?? 0) + 1;
    for (const a of c.raw.acts) acts[`${a.type}|${a.result}`] = (acts[`${a.type}|${a.result}`] ?? 0) + 1;
  }
  return {
    cases: cases.length,
    by_verdict: byVerdict,
    false_positives: 0,
    ttb: {
      median_s: median(ttb),
      p95_s: ttb.length ? ttb[Math.floor(0.95 * (ttb.length - 1))] : null,
      max_s: ttb.length ? ttb[ttb.length - 1] : null,
    },
    recent_blocks: cases.filter((c) => c.out.ttb_s != null)
      .sort((a, b) => b.out.first_event_at.localeCompare(a.out.first_event_at)).slice(0, 10)
      .map((c) => ({ case_id: c.out.id, key_value: c.out.key_value, rules: c.out.rules, ttb_s: c.out.ttb_s as number })),
    rules: Object.entries(rules).map(([rule_id, n]) => ({ rule_id, n })).sort((a, b) => a.rule_id.localeCompare(b.rule_id)),
    actions: Object.entries(acts).map(([k, n]) => ({ type: k.split("|")[0], result: k.split("|")[1], n }))
      .sort((a, b) => a.type.localeCompare(b.type) || a.result.localeCompare(b.result)),
  };
}

export function demoApi(path: string, search = ""): unknown {
  const now = Date.now() / 1000;
  const q = new URLSearchParams(search);
  const num = (k: string, d: number) => Number(q.get(k) ?? d) || d;
  const [, , what, id] = path.split("?")[0].split("/");
  switch (what) {
    case "overview": return overview(now);
    case "tape": return tape(now, Math.max(30, Math.min(num("window_s", 300), 3600)), Math.min(num("rows", 8), 20));
    case "decisions": return decisions(now, num("limit", 20));
    case "events": return events(now, num("limit", 30));
    case "cases": {
      if (id) return caseDetail(now, Number(id));
      const v = q.get("verdict");
      return allCases(now).map((c) => c.out).filter((c) => !v || c.verdict === v)
        .sort((a, b) => b.last_seen.localeCompare(a.last_seen)).slice(0, num("limit", 100));
    }
    case "bans": return bans(now);
    case "metrics": return metrics(now);
    case "audit": return [];
  }
  return undefined;
}

export type DemoSession = Rec;
