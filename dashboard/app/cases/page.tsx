import Link from "next/link";
import { api, type Case } from "@/lib/api";
import { clock, seconds, verdictLabel } from "@/lib/format";

export const dynamic = "force-dynamic";

const FILTERS = [
  { label: "All", query: "" },
  { label: "Blocked", query: "verdict=block" },
  { label: "Needs review", query: "verdict=escalate" },
  { label: "Logged", query: "verdict=log" },
];

export default async function Cases({ searchParams }: { searchParams: Promise<{ verdict?: string }> }) {
  const { verdict } = await searchParams;
  const query = verdict ? `verdict=${encodeURIComponent(verdict)}` : "";
  const cases = await api<Case[]>(`/api/cases?limit=200&${query}`);

  return (
    <main style={{ display: "flex", flexDirection: "column", gap: 16 }}>
      <div>
        <h1 className="page-title">Cases</h1>
        <p className="sub">One case per attacker, kept open while it stays active. Every decision is here, including the ones Bulwark only logged.</p>
      </div>
      <nav className="row" aria-label="Filter">
        {FILTERS.map((f) => (
          <Link key={f.label} href={f.query ? `/cases?${f.query}` : "/cases"} className="tab"
            aria-current={f.query === query ? "page" : undefined}>{f.label}</Link>
        ))}
      </nav>
      <section className="panel" style={{ paddingInline: 6 }}>
        {cases.length === 0 ? (
          <p className="note" style={{ marginInline: 10 }}>No cases yet.</p>
        ) : (
          <div className="scroll-x">
            <table className="t">
              <thead>
                <tr><th scope="col">Verdict</th><th scope="col">Attacker</th><th scope="col">Score</th><th scope="col">Rules</th>
                  <th scope="col">Source</th><th scope="col">First seen</th><th scope="col">Time to ban</th><th scope="col">Status</th></tr>
              </thead>
              <tbody>
                {cases.map((c) => (
                  <tr key={c.id}>
                    <td><span className={`badge ${c.verdict}`}>{verdictLabel[c.verdict]}</span></td>
                    <td><Link href={`/cases/${c.id}`} className="mono">{c.key_value}</Link>
                      {c.key_field !== "src_ip" && <span className="note"> ({c.key_field})</span>}</td>
                    <td className="mono">{c.score}</td>
                    <td className="mono">{c.rules.join(" ")}</td>
                    <td>{[c.network, c.country].filter(Boolean).join(" · ") || "–"}</td>
                    <td className="mono">{clock(c.first_event_at)}</td>
                    <td className="mono">{c.blocked_at ? seconds(c.ttb_s) : "–"}</td>
                    <td>{c.label === "false_positive" ? "false positive" : c.verdict === "block" && !c.blocked_at ? "not banned (paused or dry run)" : c.status}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </main>
  );
}
