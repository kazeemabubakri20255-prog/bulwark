import Link from "next/link";
import { api, type Case } from "@/lib/api";
import { caseNo, clock, seconds, verdictLabel } from "@/lib/format";

export const dynamic = "force-dynamic";

const FILTERS = [
  { label: "All", query: "" },
  { label: "Blocked", query: "verdict=block" },
  { label: "Review", query: "verdict=escalate" },
  { label: "Logged", query: "verdict=log" },
];

export default async function Cases({ searchParams }: { searchParams: Promise<{ verdict?: string }> }) {
  const { verdict } = await searchParams;
  const query = verdict ? `verdict=${encodeURIComponent(verdict)}` : "";
  const cases = await api<Case[]>(`/api/cases?limit=200&${query}`);

  return (
    <main className="page">
      <div className="band">
      <div className="slate">
        <span className="cap">Cases</span>
        <span className="cap">Showing <b>{cases.length}</b></span>
        <span className="cap">One case per attacker, open while it stays active</span>
      </div>
      <header className="head">
        <h1 className="display">Cases</h1>
        <p>Every decision Bulwark made, including the ones it only logged. Open a case to see each point of its score and every action taken.</p>
      </header>
      </div>
      <nav className="filters" aria-label="Filter by verdict">
        {FILTERS.map((f) => (
          <Link key={f.label} href={f.query ? `/cases?${f.query}` : "/cases"} aria-current={f.query === query ? "page" : undefined}>{f.label}</Link>
        ))}
      </nav>
      {cases.length === 0 ? (
        <p className="cap">No cases yet.</p>
      ) : (
        <div className="scroll-x">
          <table className="t">
            <thead>
              <tr><th scope="col">№</th><th scope="col">Verdict</th><th scope="col">Attacker</th><th scope="col">Score</th><th scope="col">Rules</th>
                <th scope="col">Source</th><th scope="col">First seen</th><th scope="col">Time to ban</th><th scope="col">Status</th></tr>
            </thead>
            <tbody>
              {cases.map((c) => (
                <tr key={c.id}>
                  <td className="serif" style={{ fontSize: 18, color: "var(--ink-3)" }}>{caseNo(c.id)}</td>
                  <td><span className={`tag ${c.label === "false_positive" ? "fp" : c.verdict}`}>{c.label === "false_positive" ? "Released" : verdictLabel[c.verdict]}</span></td>
                  <td><Link href={`/cases/${c.id}`} className="mono" style={{ color: "var(--ink)", fontWeight: 700 }}>{c.key_value}</Link>
                    {c.key_field !== "src_ip" && <span className="cap"> {c.key_field}</span>}</td>
                  <td className="mono">{c.score}</td>
                  <td className="mono dim">{c.rules.join(" ")}</td>
                  <td>{[c.country, c.network?.replace(" (simulated)", "")].filter(Boolean).join(" · ") || "–"}</td>
                  <td className="mono dim">{clock(c.first_event_at)}</td>
                  <td className="mono">{c.blocked_at ? seconds(c.ttb_s) : "–"}</td>
                  <td>{c.verdict === "block" && !c.blocked_at ? "not applied (paused or dry run)" : c.status}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </main>
  );
}
