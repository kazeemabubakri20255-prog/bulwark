"use client";

import Link from "next/link";
import { OriginList } from "@/components/origin-list";
import { Tape, TapeLegend } from "@/components/tape";
import { usePoll } from "@/components/use-poll";
import type { AuthEvent, Case, DecisionRow, Overview, Tape as TapeData } from "@/lib/api";
import { clock, verdictLabel } from "@/lib/format";

const OUTCOME: Record<string, string> = { success: "ok", failure: "fail", invalid_user: "no user" };

export function Live() {
  const tape = usePoll<TapeData>("/api/tape?window_s=300&rows=8", 2000);
  const overview = usePoll<Overview>("/api/overview", 2000);
  const decisions = usePoll<DecisionRow[]>("/api/decisions?limit=7", 3000);
  const events = usePoll<AuthEvent[]>("/api/events?limit=12", 2000);
  const blocks = usePoll<Case[]>("/api/cases?verdict=block&limit=20", 3000);
  const o = overview.data;
  const last = blocks.data?.find((c) => c.blocked_at);
  const updated = tape.data ? clock(tape.data.now) : "–";

  return (
    <main className="page">
      <div className="band">
      <div className="slate">
        <span className="cap">Live</span>
        <span className="cap">Target <b>{o?.target.name ?? "–"}</b></span>
        <span className="cap">Window <b>5 min</b></span>
        <span className="cap">Updated <b>{updated}</b></span>
        {overview.error && <span className="err">{overview.error}</span>}
      </div>

      <section className="hero" aria-label="Summary">
        <div>
          <p className="display hero-num">
            {last?.ttb_s != null ? last.ttb_s.toFixed(2) : "—"}<small>s</small>
          </p>
          <div className="hero-cap">
            <span className="cap" style={{ color: "var(--cream)" }}>Latest ban, from first attempt to firewall rule</span>
            {last && (
              <Link href={`/cases/${last.id}`} className="cap">
                <span className="mono">{last.key_value}</span> · {last.rules[0]} · score {last.score} →
              </Link>
            )}
          </div>
        </div>
        <div className="counters">
          <div className="counter hot"><span className="cap">Blocked in the last hour</span><span className="display">{o?.kpis.blocked ?? "–"}</span></div>
          <div className="counter review"><span className="cap">Needs a human</span><span className="display">{o?.kpis.review ?? "–"}</span></div>
          <div className="counter"><span className="cap">Logins per minute</span><span className="display">{o?.kpis.attempts_per_min ?? "–"}</span></div>
          <div className="counter"><span className="cap">Median time to ban</span><span className="display">{o?.kpis.median_ttb_s != null ? <>{o.kpis.median_ttb_s.toFixed(1)}<span className="unit">s</span></> : "–"}</span></div>
        </div>
      </section>
      </div>

      <section className="sec" aria-labelledby="tape-h">
        <div className="sec-head">
          <h2 id="tape-h">The tape <span className="cap">one row per source, one tick per login, last 5 minutes</span></h2>
          <TapeLegend />
        </div>
        <Tape data={tape.data} />
      </section>

      <div className="cols cols-3">
        <section className="sec" aria-labelledby="dec-h">
          <div className="sec-head"><h2 id="dec-h">Decisions</h2><Link href="/cases" className="cap">All cases →</Link></div>
          <div className="log">
            {decisions.data?.map((d) => (
              <Link key={d.id} href={`/cases/${d.case_id}`} className="log-row">
                <span className="mono dimmer">{clock(d.created_at, true)}</span>
                <span><span className={`tag ${d.verdict}`}>{verdictLabel[d.verdict]}</span></span>
                <span className="mono">{d.key_value}</span>
                <span className="mono" style={{ textAlign: "right" }}>{d.score}</span>
                <span className="why">{d.rule_id} · {d.summary.split(": ").slice(1).join(": ") || d.summary}</span>
              </Link>
            ))}
            {decisions.data?.length === 0 && <p className="cap" style={{ padding: "12px 0" }}>No decisions yet.</p>}
          </div>
        </section>

        <section className="sec" aria-labelledby="feed-h">
          <div className="sec-head"><h2 id="feed-h">Raw logins</h2><span className="cap">SSH, web and API</span></div>
          <div className="scroll-x">
            <table className="feed">
              <tbody>
                {events.data?.map((e) => (
                  <tr key={e.event_id}>
                    <td className="dimmer">{clock(e.ts, true)}</td>
                    <td>{e.surface}</td>
                    <td style={{ color: "var(--ink)", fontWeight: 700 }}>{e.src_ip}</td>
                    <td>{e.username}</td>
                    <td className={e.outcome === "success" ? "ok" : e.outcome === "invalid_user" ? "dimmer" : ""}>{OUTCOME[e.outcome] ?? e.outcome}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>

        <section className="sec" aria-labelledby="org-h">
          <div className="sec-head"><h2 id="org-h">Where it came from</h2><span className="cap">last hour</span></div>
          <OriginList data={o} />
        </section>
      </div>
    </main>
  );
}
