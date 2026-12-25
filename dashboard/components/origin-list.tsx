import type { Overview } from "@/lib/api";

const NAMES: Record<string, string> = {
  NG: "Nigeria", NL: "Netherlands", DE: "Germany", FR: "France", GB: "United Kingdom", US: "United States",
  CA: "Canada", BR: "Brazil", RU: "Russia", UA: "Ukraine", CN: "China", HK: "Hong Kong", JP: "Japan",
  KR: "South Korea", IN: "India", SG: "Singapore", VN: "Vietnam", ID: "Indonesia", TR: "Türkiye",
  ZA: "South Africa", KE: "Kenya", EG: "Egypt", GH: "Ghana", AU: "Australia", PL: "Poland", RO: "Romania",
};

export function OriginList({ data }: { data?: Overview }) {
  const banned = new Set(data?.arcs.filter((a) => a.banned).map((a) => a.country) ?? []);
  const sources = data?.top_sources ?? [];
  const max = Math.max(1, ...sources.map((s) => s.cases));
  if (data && sources.length === 0) return <p className="cap">No located sources this hour.</p>;
  return (
    <ul className="origins">
      {sources.map((s) => (
        <li key={s.country}>
          <span>{NAMES[s.country] ?? s.country}</span>
          <span className="mono dimmer">{s.country}</span>
          <div className={`meter ${banned.has(s.country) ? "hot" : "ok"}`}><i style={{ width: `${(s.cases / max) * 100}%` }} /></div>
          <span className="mono">{s.cases}</span>
        </li>
      ))}
    </ul>
  );
}
