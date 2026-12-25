import Link from "next/link";
import { api, type Metrics } from "@/lib/api";
import { caseNo, seconds } from "@/lib/format";

export const dynamic = "force-dynamic";

const TARGET_S = 15;

export default async function MetricsPage() {
  const m = await api<Metrics>("/api/metrics");
  const maxRule = Math.max(1, ...m.rules.map((r) => r.n));
  const blocks = m.recent_blocks;
  const axisMax = Math.max(TARGET_S + 3, ...blocks.map((b) => b.ttb_s + 1));
  const x = (s: number) => (s / axisMax) * 1000;

  return (
    <main className="page">
      <div className="slate">
        <span className="cap">Metrics</span>
        <span className="cap">Cases <b>{m.cases}</b></span>
        <span className="cap">{Object.entries(m.by_verdict).map(([k, v]) => `${v} ${k}`).join(" · ") || "no cases yet"}</span>
      </div>
      <header className="head">
        <h1 className="display">Metrics</h1>
        <p>How fast Bulwark acts and how often it&apos;s wrong, from every case in the store. The full S1–S8 evaluation lives in results/eval.md.</p>
      </header>

      <div className="stats">
        <div className="stat"><span className="cap">Median time to ban</span><span className="display">{m.ttb.median_s?.toFixed(1) ?? "–"}<small>s</small></span></div>
        <div className="stat"><span className="cap">Slowest ban</span><span className="display">{m.ttb.max_s?.toFixed(1) ?? "–"}<small>s</small></span></div>
        <div className="stat"><span className="cap">Cases</span><span className="display">{m.cases}</span></div>
        <div className="stat"><span className="cap">False positives</span><span className="display">{m.false_positives}</span></div>
      </div>

      <section className="sec" aria-labelledby="ttb-h">
        <div className="sec-head"><h2 id="ttb-h"><span>01</span>Time to ban, one mark per ban</h2><span className="cap">first attempt → firewall rule · target {TARGET_S}s</span></div>
        {blocks.length === 0 ? <p className="cap">No bans yet.</p> : (
          <div className="strip">
            <svg viewBox="0 0 1000 120" preserveAspectRatio="none" role="img"
              aria-label={`${blocks.length} bans, median ${seconds(m.ttb.median_s)}, target ${TARGET_S} seconds`}>
              <rect x={x(TARGET_S)} y="0" width={1000 - x(TARGET_S)} height="88" fill="#181715" />
              <line x1="0" x2="1000" y1="88" y2="88" stroke="#3a3732" vectorEffect="non-scaling-stroke" />
              <line x1={x(TARGET_S)} x2={x(TARGET_S)} y1="0" y2="88" stroke="#e8392a" strokeDasharray="4 4" vectorEffect="non-scaling-stroke" />
              {blocks.map((b, i) => (
                <line key={b.case_id} x1={x(b.ttb_s)} x2={x(b.ttb_s)} y1={20 + (i % 4) * 14} y2="80" stroke="#ede9e2" strokeWidth="2" vectorEffect="non-scaling-stroke" />
              ))}
              {m.ttb.median_s != null && (
                <line x1={x(m.ttb.median_s)} x2={x(m.ttb.median_s)} y1="0" y2="88" stroke="#e7b431" strokeWidth="1" vectorEffect="non-scaling-stroke" />
              )}
            </svg>
            <div className="cap" style={{ position: "absolute", left: 0, top: 96 }}>0s</div>
            <div className="cap" style={{ position: "absolute", left: `${(TARGET_S / axisMax) * 100}%`, top: 96, transform: "translateX(-50%)", color: "var(--hot)" }}>{TARGET_S}s target</div>
            {m.ttb.median_s != null && (
              <div className="cap" style={{ position: "absolute", left: `${(m.ttb.median_s / axisMax) * 100}%`, top: -18, transform: "translateX(-50%)", color: "var(--amber)" }}>median</div>
            )}
          </div>
        )}
      </section>

      <div className="cols cols-2e">
        <section className="sec" aria-labelledby="rules-h">
          <div className="sec-head"><h2 id="rules-h"><span>02</span>Detections by rule</h2></div>
          <div className="bars">
            {m.rules.map((r) => (
              <Row key={r.rule_id} label={r.rule_id} width={(r.n / maxRule) * 100} value={r.n} />
            ))}
          </div>
        </section>
        <section className="sec" aria-labelledby="recent-h">
          <div className="sec-head"><h2 id="recent-h"><span>03</span>Latest bans</h2></div>
          <table className="t">
            <thead><tr><th scope="col">Case</th><th scope="col">IP</th><th scope="col">Rules</th><th scope="col" style={{ textAlign: "right" }}>Time</th></tr></thead>
            <tbody>
              {blocks.slice(0, 8).map((b) => (
                <tr key={b.case_id}>
                  <td><Link href={`/cases/${b.case_id}`} className="serif" style={{ fontSize: 16 }}>№ {caseNo(b.case_id)}</Link></td>
                  <td className="mono">{b.key_value}</td>
                  <td className="mono dim">{b.rules.join(" ")}</td>
                  <td className="mono" style={{ textAlign: "right" }}>{seconds(b.ttb_s)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>
      </div>

      <section className="sec" aria-labelledby="act-h">
        <div className="sec-head"><h2 id="act-h"><span>04</span>Actions taken</h2></div>
        <div className="scroll-x">
          <table className="t">
            <thead><tr><th scope="col">Action</th><th scope="col">Result</th><th scope="col" style={{ textAlign: "right" }}>Count</th></tr></thead>
            <tbody>
              {m.actions.map((a) => (
                <tr key={`${a.type}-${a.result}`}><td className="mono">{a.type}</td><td>{a.result}</td><td className="mono" style={{ textAlign: "right" }}>{a.n}</td></tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </main>
  );
}

function Row({ label, width, value }: { label: string; width: number; value: number }) {
  return (
    <>
      <span>{label}</span>
      <div className="meter"><i style={{ width: `${width}%` }} /></div>
      <span style={{ textAlign: "right" }}>{value}</span>
    </>
  );
}
