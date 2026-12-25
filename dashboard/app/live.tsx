"use client";

import Link from "next/link";
import { AttackMap } from "@/components/attack-map";
import { ScoreRing } from "@/components/score-ring";
import { usePoll } from "@/components/use-poll";
import type { AuthEvent, DecisionRow, Overview } from "@/lib/api";
import { clock, verdictLabel } from "@/lib/format";

const OUTCOME_CLASS: Record<string, string> = { success: "ok", invalid_user: "bad" };

export function Live() {
  const overview = usePoll<Overview>("/api/overview", 2000);
  const decisions = usePoll<DecisionRow[]>("/api/decisions?limit=6", 2000);
  const events = usePoll<AuthEvent[]>("/api/events?limit=8", 2000);
  const o = overview.data;
  const maxSource = Math.max(1, ...(o?.top_sources ?? []).map((s) => s.cases));

  return (
    <>
      {overview.error && <p className="error" role="status">{overview.error}</p>}
      <AttackMap data={o} />
      <div className="grid-3">
        <section className="panel" aria-labelledby="dec">
          <h2 id="dec" className="h">Decisions</h2>
          {decisions.data?.length === 0 && <p className="note">Nothing yet.</p>}
          {decisions.data?.map((d) => (
            <Link key={d.id} href={`/cases/${d.case_id}`} className={`card ${d.verdict}`}>
              <ScoreRing score={d.score} verdict={d.verdict} />
              <span className="meta">
                <span className="row">
                  <span className={`tag ${d.verdict}`}>{verdictLabel[d.verdict]}</span>
                  <span className="mono" style={{ fontSize: 14 }}>{d.key_value}</span>
                </span>
                <span className="why">{d.summary}</span>
              </span>
            </Link>
          ))}
        </section>

        <section className="panel" aria-labelledby="evt" style={{ paddingInline: 6 }}>
          <h2 id="evt" className="h" style={{ marginInline: 10 }}>Login attempts</h2>
          <div className="scroll-x">
            <table className="t" style={{ fontSize: 12.5 }}>
              <thead><tr><th scope="col">Time</th><th scope="col">Via</th><th scope="col">Source</th><th scope="col">User</th><th scope="col">Result</th></tr></thead>
              <tbody>
                {events.data?.map((e) => (
                  <tr key={e.event_id}>
                    <td className="mono">{clock(e.ts, true)}</td>
                    <td>{e.surface}</td>
                    <td className="mono">{e.src_ip}</td>
                    <td className="mono">{e.username}</td>
                    <td className={OUTCOME_CLASS[e.outcome]} style={{ whiteSpace: "nowrap" }}>
                      {e.outcome === "invalid_user" ? "unknown user" : e.outcome}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>

        <section className="panel" aria-labelledby="src">
          <h2 id="src" className="h">Top sources</h2>
          <div className="bars">
            {o?.top_sources.map((s) => (
              <SourceRow key={s.country} label={s.country} value={s.cases} width={(s.cases / maxSource) * 100} />
            ))}
          </div>
          {o && o.top_sources.length === 0 && <p className="note">No located sources in the last hour.</p>}
          <h2 className="h" style={{ marginTop: 6 }}>Rules fired</h2>
          <div className="row">
            {o?.rules.map((r) => (
              <span key={r.rule_id} className={`chip ${["R1", "R3", "R5", "R6"].includes(r.rule_id) ? "hot" : ""}`}>
                {r.rule_id} ×{r.n}
              </span>
            ))}
          </div>
        </section>
      </div>
    </>
  );
}

function SourceRow({ label, value, width }: { label: string; value: number; width: number }) {
  return (
    <>
      <span className="mono" style={{ color: "var(--muted)" }}>{label}</span>
      <div className="bar"><div style={{ width: `${width}%`, background: "#FF5A36" }} /></div>
      <span className="mono" style={{ textAlign: "right" }}>{value}</span>
    </>
  );
}
