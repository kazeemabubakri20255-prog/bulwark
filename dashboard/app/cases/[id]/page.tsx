import Link from "next/link";
import { notFound } from "next/navigation";
import { ControlButton } from "@/components/control";
import { api, type CaseDetail } from "@/lib/api";
import { caseNo, clock, seconds, timecode, verdictLabel } from "@/lib/format";

export const dynamic = "force-dynamic";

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
  const ban = data.actions.find((a) => a.type === "block_ip" && a.result === "applied");
  const locked = new Set<string>();
  for (const a of data.actions) {
    if (a.result !== "applied") continue;
    if (a.type === "lock_account") locked.add(a.target);
    if (a.type === "unlock_account") locked.delete(a.target);
  }
  const steps = data.timeline.filter((s, i, all) => i === 0 || s.title !== all[i - 1].title);
  const span = Math.max(steps.at(-1)?.offset_s ?? 1, 0.5);
  const usernames = [...new Set(data.detections.flatMap((d) => d.usernames))];
  const intelRows: [string, unknown][] = intel
    ? [
        ["Network", String(intel.as_org ?? "").replace(" (simulated)", "")],
        ["ASN", intel.asn ? `AS${intel.asn}` : null],
        ["Country", intel.country],
        ["Abuse confidence", intel.abuse_confidence != null ? `${intel.abuse_confidence}%` : null],
        ["Hosting / VPS", intel.hosting ? "Yes" : "No"],
        ["Tor exit", intel.is_tor ? "Yes" : "No"],
      ]
    : [];
  const status = c.label === "false_positive" ? "Released, false positive" : c.status === "open" ? "Open" : "Closed";

  return (
    <main className="page">
      <div className="slate">
        <Link href="/cases" className="cap">← Cases</Link>
        <span className="cap">Case file</span>
        <span className="cap">Opened <b>{clock(c.first_event_at, true)}</b></span>
        <span className="cap">Status <b>{status}</b></span>
        <span className="cap">Key <b>{c.key_field}</b></span>
      </div>

      <header className="file-head">
        <div style={{ display: "flex", flexDirection: "column", gap: 14, minWidth: 0 }}>
          <p className="serif file-no">Case № {caseNo(c.id)}</p>
          <h1 className="subject">{c.key_value}</h1>
          <div className="row" style={{ display: "flex", flexWrap: "wrap", gap: 10, alignItems: "center" }}>
            <span className={`tag ${c.label === "false_positive" ? "fp" : c.verdict}`}>
              {c.label === "false_positive" ? "False positive" : verdictLabel[c.verdict]}
            </span>
            <span className="cap">{c.rules.join(" · ")}</span>
            {ban?.ttl_s ? <span className="cap">Ban {ban.ttl_s / 3600}h</span> : null}
          </div>
        </div>
        <div className="verdict-box">
          <p className="display score-big">{top?.score ?? c.score}<small>/100</small></p>
          <span className="cap">{ban ? `Banned ${seconds(c.ttb_s)} after the first attempt` : "Not banned"}</span>
          <div style={{ display: "flex", flexWrap: "wrap", gap: 8, justifyContent: "flex-end" }}>
            {c.key_field === "src_ip" && ban && c.label !== "false_positive" && (
              <ControlButton action="unblock" target={c.key_value} label="Release · false positive"
                confirm={`Remove the ban on ${c.key_value} and record it as a false positive?`} />
            )}
            {[...locked].map((u) => (
              <ControlButton key={u} action="unlock" target={u} label={`Unlock ${u}`} />
            ))}
          </div>
        </div>
      </header>

      <section className="sec" aria-labelledby="tl-h">
        <div className="sec-head"><h2 id="tl-h"><span>01</span>Timeline</h2><span className="cap">scaled to real time</span></div>
        <div className="timeline">
          <div className="timeline-track" aria-hidden="true">
            {steps.map((s, i) => (
              <div key={i} className={`timeline-mark ${s.title === "block ip" ? "hot" : ""}`}
                style={{ left: `${(s.offset_s / span) * 100}%`, top: `${-6 - (i % 3) * 16}px`, height: `${14 + (i % 3) * 16}px` }}>
                <span className="cap">{i + 1}</span>
              </div>
            ))}
          </div>
          <ol className="timeline-list">
            {steps.map((s, i) => (
              <li key={i} className={s.title === "block ip" ? "hot" : undefined}>
                <span className="cap">{String(i + 1).padStart(2, "0")}</span>
                <span className="mono">{timecode(s.offset_s)}</span>
                <b>{s.title === "block ip" ? "Banned at the edge" : s.title.charAt(0).toUpperCase() + s.title.slice(1)}</b>
                <span className="dim">{s.detail}</span>
              </li>
            ))}
          </ol>
        </div>
      </section>

      <div className="cols cols-2">
        <section className="sec" aria-labelledby="ledger-h">
          <div className="sec-head">
            <h2 id="ledger-h"><span>02</span>{ban ? "Why it was banned" : "How it scored"}</h2>
            {top && <span className="cap">decision {top.id.slice(-8).toLowerCase()} · {clock(top.created_at, true)}</span>}
          </div>
          {top ? (
            <div className="ledger">
              {top.reasons.map((r, i) => (
                <div className="ledger-row" key={i}>
                  <span className="reason"><span>{r.reason}</span></span>
                  <span className={`pts ${r.points < 0 ? "amber" : ""}`} style={{ color: r.points < 0 ? undefined : "var(--paper)" }}>
                    {r.points > 0 ? `+${r.points}` : r.points}
                  </span>
                </div>
              ))}
              <div className="ledger-total">
                <span className="cap" style={{ color: "var(--paper)" }}>
                  Total · {top.verdict === "block" ? "80 or more blocks" : top.verdict === "escalate" ? "50 to 79 goes to review" : "under 50 is logged"}
                </span>
                <span className="display" style={{ fontSize: 44, color: top.verdict === "block" ? "var(--hot)" : undefined }}>{top.score}</span>
              </div>
            </div>
          ) : <p className="cap">No decision recorded.</p>}
        </section>

        <section className="sec" aria-labelledby="src-h">
          <div className="sec-head"><h2 id="src-h"><span>03</span>Source</h2><span className="cap">{intel ? String((intel.sources as string[] | undefined)?.join(", ") ?? "") : ""}</span></div>
          {intelRows.length ? (
            <dl className="kv">
              {intelRows.map(([k, v]) => (
                <div key={k}><dt>{k}</dt><dd className={k === "ASN" ? "mono" : undefined}>{v == null || v === "" ? "–" : String(v)}</dd></div>
              ))}
            </dl>
          ) : <p className="cap">No enrichment for this key.</p>}
          {usernames.length > 0 && (
            <div style={{ display: "flex", flexDirection: "column", gap: 8, marginTop: 8 }}>
              <span className="cap">Usernames tried</span>
              <div className="chips">{usernames.slice(0, 12).map((u) => <span key={u} className="chip">{u}</span>)}</div>
            </div>
          )}
        </section>
      </div>

      <section className="sec" aria-labelledby="ev-h">
        <div className="sec-head"><h2 id="ev-h"><span>04</span>Evidence</h2><span className="cap">{data.detections.length} detections</span></div>
        <div className="scroll-x">
          <table className="t">
            <thead><tr><th scope="col">Item</th><th scope="col">Rule</th><th scope="col">Window</th><th scope="col">Matched</th><th scope="col">Summary</th></tr></thead>
            <tbody>
              {data.detections.map((d, i) => (
                <tr key={d.id}>
                  <td className="mono">E-{String(i + 1).padStart(2, "0")}</td>
                  <td className="mono">{d.rule_id}</td>
                  <td className="mono dim">{clock(d.first_seen, true)} – {clock(d.last_seen, true)}</td>
                  <td className="mono">{d.matched}</td>
                  <td>{d.summary}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      <section className="sec" aria-labelledby="cus-h">
        <div className="sec-head"><h2 id="cus-h"><span>05</span>Chain of custody</h2><span className="cap">every action, who took it</span></div>
        <div className="scroll-x">
          <table className="t">
            <thead><tr><th scope="col">Time</th><th scope="col">Action</th><th scope="col">Result</th><th scope="col">Detail</th><th scope="col">By</th></tr></thead>
            <tbody>
              {data.actions.map((a, i) => (
                <tr key={i}>
                  <td className="mono dim">{clock(a.at, true)}</td>
                  <td className="mono">{a.type}</td>
                  <td className={a.result === "applied" && FORCEFUL.has(a.type) ? "hot" : a.result === "refused" || a.result === "failed" ? "hot" : ""}>{a.result}</td>
                  <td>{a.detail || a.target}</td>
                  <td className="mono dim">{a.actor}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        {data.actions.length === 0 && <p className="cap">No actions taken.</p>}
      </section>
    </main>
  );
}
