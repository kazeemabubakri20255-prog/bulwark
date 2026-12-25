import Link from "next/link";
import { api, type Metrics } from "@/lib/api";
import { seconds } from "@/lib/format";

export const dynamic = "force-dynamic";

export default async function MetricsPage() {
  const m = await api<Metrics>("/api/metrics");
  const maxTtb = Math.max(3, ...m.recent_blocks.map((b) => b.ttb_s));
  const maxRule = Math.max(1, ...m.rules.map((r) => r.n));

  return (
    <main style={{ display: "flex", flexDirection: "column", gap: 16 }}>
      <div>
        <h1 className="page-title">Metrics</h1>
        <p className="sub">From every case in the store.</p>
      </div>
      <div className="grid-3" style={{ gridTemplateColumns: "repeat(auto-fit, minmax(200px, 1fr))" }}>
        <div className="panel stat"><b className="h">Cases</b><span>{m.cases}</span>
          <small className="note">{Object.entries(m.by_verdict).map(([k, v]) => `${v} ${k}`).join(" · ") || "none yet"}</small></div>
        <div className="panel stat"><b className="h">False positives</b><span>{m.false_positives}</span>
          <small className="note">bans undone by a person</small></div>
        <div className="panel stat"><b className="h">Time to ban</b><span>{seconds(m.ttb.median_s)}</span>
          <small className="note">median · p95 {seconds(m.ttb.p95_s)} · target 15 s</small></div>
        <div className="panel stat"><b className="h">Slowest ban</b><span>{seconds(m.ttb.max_s)}</span>
          <small className="note">first attempt to firewall rule</small></div>
      </div>

      <section className="panel" aria-labelledby="ttb">
        <div className="row" style={{ justifyContent: "space-between" }}>
          <h2 id="ttb" className="h">Time to block, latest bans</h2>
          <span className="note">seconds from first attempt</span>
        </div>
        <div className="bars" style={{ gridTemplateColumns: "minmax(120px, 200px) minmax(0, 1fr) 50px" }}>
          {m.recent_blocks.map((b) => (
            <Row key={b.case_id} label={<Link href={`/cases/${b.case_id}`} className="mono">{b.key_value}</Link>}
              width={(b.ttb_s / maxTtb) * 100} value={b.ttb_s.toFixed(1)} colour="#FF5A36" />
          ))}
        </div>
        {m.recent_blocks.length === 0 && <p className="note">No bans yet.</p>}
      </section>

      <div className="grid-2">
        <section className="panel" aria-labelledby="rules">
          <h2 id="rules" className="h">Detections by rule</h2>
          <div className="bars">
            {m.rules.map((r) => <Row key={r.rule_id} label={<span className="mono">{r.rule_id}</span>} width={(r.n / maxRule) * 100} value={String(r.n)} colour="#3D8BFF" />)}
          </div>
        </section>
        <section className="panel" aria-labelledby="acts" style={{ paddingInline: 6 }}>
          <h2 id="acts" className="h" style={{ marginInline: 10 }}>Actions</h2>
          <table className="t">
            <thead><tr><th scope="col">Action</th><th scope="col">Result</th><th scope="col">Count</th></tr></thead>
            <tbody>
              {m.actions.map((a) => (
                <tr key={`${a.type}-${a.result}`}><td className="mono">{a.type}</td><td>{a.result}</td><td className="mono">{a.n}</td></tr>
              ))}
            </tbody>
          </table>
        </section>
      </div>
    </main>
  );
}

function Row({ label, width, value, colour }: { label: React.ReactNode; width: number; value: string; colour: string }) {
  return (
    <>
      <span>{label}</span>
      <div className="bar"><div style={{ width: `${width}%`, background: colour }} /></div>
      <span className="mono" style={{ textAlign: "right" }}>{value}</span>
    </>
  );
}
