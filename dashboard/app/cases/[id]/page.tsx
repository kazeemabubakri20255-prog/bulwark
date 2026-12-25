import Link from "next/link";
import { notFound } from "next/navigation";
import { ControlButton } from "@/components/control";
import { api, type CaseDetail } from "@/lib/api";
import { clock, seconds, verdictLabel } from "@/lib/format";

export const dynamic = "force-dynamic";

const RESULT_CLASS: Record<string, string> = { skipped: "skip", refused: "bad", failed: "bad" };
const FORCEFUL = new Set(["block_ip", "lock_account"]);

export default async function CasePage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  if (!/^\d+$/.test(id)) notFound();
  let data: CaseDetail;
  try {
    data = await api<CaseDetail>(`/api/cases/${id}`);
  } catch {
    notFound();
  }
  const { case: c, intel } = data;
  const top = data.decisions.find((d) => d.id === data.top_decision);
  const banned = data.actions.some((a) => a.type === "block_ip" && a.result === "applied");
  const lastBan = [...data.actions].reverse().find((a) => a.type === "block_ip" && a.result === "applied");
  const locked = new Set<string>();
  for (const a of data.actions) {
    if (a.result !== "applied") continue;
    if (a.type === "lock_account") locked.add(a.target);
    if (a.type === "unlock_account") locked.delete(a.target);
  }
  const intelRows: [string, unknown][] = intel
    ? [["Network", intel.as_org], ["ASN", intel.asn], ["Country", intel.country],
       ["Abuse confidence", intel.abuse_confidence != null ? `${intel.abuse_confidence}%` : null],
       ["Tor exit", intel.is_tor ? "Yes" : "No"], ["Sources", (intel.sources as string[] | undefined)?.join(", ")]]
    : [];

  return (
    <main style={{ display: "flex", flexDirection: "column", gap: 16 }}>
      <Link href="/cases" className="note">← Cases</Link>
      <header className="row" style={{ justifyContent: "space-between", alignItems: "flex-end", gap: 16 }}>
        <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
          <div className="row" style={{ gap: 12 }}>
            <span className={`badge ${c.verdict}`}>{verdictLabel[c.verdict]}</span>
            <h1 className="mono" style={{ margin: 0, fontSize: 28, fontWeight: 500 }}>{c.key_value}</h1>
          </div>
          <span className="sub">
            Case #{c.id} · {c.rules.join(", ")} · first attempt {clock(c.first_event_at, true)}
            {lastBan?.ttl_s ? ` · banned for ${lastBan.ttl_s / 3600} h` : ""}
            {c.label === "false_positive" ? " · marked false positive" : ""}
          </span>
        </div>
        {c.key_field === "src_ip" && banned && c.label !== "false_positive" && (
          <ControlButton action="unblock" target={c.key_value} label="Unblock (false positive)" tone="hot"
            confirm={`Remove the ban on ${c.key_value} and record it as a false positive?`} />
        )}
        {[...locked].map((user) => (
          <ControlButton key={user} action="unlock" target={user} label={`Unlock ${user}`} tone="review" />
        ))}
      </header>

      <section className="panel" aria-labelledby="tl">
        <h2 id="tl" className="h">What happened{c.ttb_s != null ? `, ban in ${seconds(c.ttb_s)}` : ""}</h2>
        <ol className="steps">
          {data.timeline.map((s, i) => (
            <li key={i} className={s.title === "block ip" ? "hot" : undefined}>
              <span className="mono note">+{s.offset_s.toFixed(2)} s</span>
              <b>{s.title}</b>
              <span className="note">{s.detail}</span>
            </li>
          ))}
        </ol>
      </section>

      <div className="grid-2">
        <section className="panel" aria-labelledby="why" style={{ paddingInline: 6 }}>
          <h2 id="why" className="h" style={{ marginInline: 10 }}>
            {banned ? "Why it was blocked" : `Why it scored ${top?.score ?? c.score}`}
          </h2>
          {top ? (
            <div className="scroll-x">
              <table className="t">
                <thead><tr><th scope="col" style={{ width: 70 }}>Points</th><th scope="col">Reason</th></tr></thead>
                <tbody>
                  {top.reasons.map((r, i) => (
                    <tr key={i}>
                      <td className={`mono ${r.points > 0 ? "bad" : "ok"}`}>{r.points > 0 ? `+${r.points}` : r.points}</td>
                      <td>{r.reason}</td>
                    </tr>
                  ))}
                </tbody>
                <tfoot><tr><td className="mono">{top.score}</td><td>{top.summary}</td></tr></tfoot>
              </table>
            </div>
          ) : <p className="note">No decision recorded for this case.</p>}
        </section>

        <section className="panel" aria-labelledby="src">
          <h2 id="src" className="h">Source</h2>
          {intelRows.length ? (
            <dl className="kv">
              {intelRows.map(([k, v]) => (
                <div key={k}><dt>{k}</dt><dd className={k === "ASN" ? "mono" : undefined}>{v == null || v === "" ? "–" : String(v)}</dd></div>
              ))}
            </dl>
          ) : <p className="note">No enrichment for this key.</p>}
          {data.detections[0] && (
            <p className="note">Usernames tried: <span className="mono">{data.detections.flatMap((d) => d.usernames).filter((u, i, a) => a.indexOf(u) === i).slice(0, 8).join(", ")}</span></p>
          )}
        </section>
      </div>

      {data.decisions.length > 1 && (
        <section className="panel" aria-labelledby="alld" style={{ paddingInline: 6 }}>
          <h2 id="alld" className="h" style={{ marginInline: 10 }}>All decisions in this case</h2>
          <div className="scroll-x">
            <table className="t">
              <thead><tr><th scope="col">Time</th><th scope="col">Rule</th><th scope="col">Score</th><th scope="col">Verdict</th><th scope="col">Summary</th></tr></thead>
              <tbody>
                {data.decisions.map((d) => (
                  <tr key={d.id}>
                    <td className="mono">{clock(d.created_at, true)}</td><td className="mono">{d.rule_id}</td>
                    <td className="mono">{d.score}</td><td className={`tag ${d.verdict}`}>{verdictLabel[d.verdict]}</td><td>{d.summary}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}

      <section className="panel" aria-labelledby="audit" style={{ paddingInline: 6 }}>
        <h2 id="audit" className="h" style={{ marginInline: 10 }}>Actions (audit trail)</h2>
        <div className="scroll-x">
          <table className="t">
            <thead><tr><th scope="col">Time</th><th scope="col">Action</th><th scope="col">Result</th><th scope="col">Detail</th><th scope="col">By</th></tr></thead>
            <tbody>
              {data.actions.map((a, i) => (
                <tr key={i}>
                  <td className="mono">{clock(a.at, true)}</td><td className="mono">{a.type}</td>
                  <td className={a.result === "applied" && FORCEFUL.has(a.type) ? "bad" : RESULT_CLASS[a.result]}>{a.result}</td><td>{a.detail || a.target}</td><td>{a.actor}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        {data.actions.length === 0 && <p className="note" style={{ marginInline: 10 }}>No actions taken.</p>}
      </section>
    </main>
  );
}
