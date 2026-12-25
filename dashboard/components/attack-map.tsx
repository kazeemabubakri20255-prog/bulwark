import Link from "next/link";
import type { Overview } from "@/lib/api";
import { arcPath, centre, MAP_H, MAP_W, project } from "@/lib/geo";
import { seconds } from "@/lib/format";

const STROKE: Record<string, string> = { block: "#FF5A36", escalate: "#BFD4FF", log: "#3D8BFF", ignore: "#3D8BFF" };
const COMET: Record<string, string> = { block: "#FF7A55", escalate: "#DCE8FF", log: "#5FA4FF", ignore: "#5FA4FF" };

export function AttackMap({ data }: { data?: Overview }) {
  const target = data ? project(data.target.lat, data.target.lon) : project(6.52, 3.38);
  const seen = new Set<string>();
  const arcs = (data?.arcs ?? []).flatMap((a) => {
    const from = centre(a.country);
    // one line per country and verdict, the worst first
    const k = `${a.country}:${a.verdict}`;
    if (!from || seen.has(k)) return [];
    seen.add(k);
    const jitter = (a.case_id % 7) * 6 - 18;
    const start: [number, number] = [from[0] + jitter, from[1] - jitter / 2];
    return [{ ...a, from: start, d: arcPath(start, target) }];
  });
  const latest = data?.arcs.find((a) => a.banned);
  const k = data?.kpis;

  return (
    <section className="map" aria-label="Live attack map">
      <div className="map-inner">
        <div className="map-canvas">
        {/* eslint-disable-next-line @next/next/no-img-element */}
        <img src="/worldmap-dots.svg" alt="" />
        <svg viewBox={`0 0 ${MAP_W} ${MAP_H}`} preserveAspectRatio="xMidYMid slice" role="img"
          aria-label={`${arcs.length} attack sources shown against ${data?.target.name ?? "your server"}`}>
          <defs>
            <filter id="glow" x="-50%" y="-50%" width="200%" height="200%">
              <feGaussianBlur stdDeviation="3.5" result="b" />
              <feMerge><feMergeNode in="b" /><feMergeNode in="SourceGraphic" /></feMerge>
            </filter>
          </defs>
          <g fill="none" strokeLinecap="round">
            {arcs.map((a) => (
              <path key={`l${a.case_id}`} d={a.d} stroke={STROKE[a.verdict]} strokeOpacity={0.4}
                strokeWidth={a.verdict === "block" ? 1.6 : 1.2} strokeDasharray={a.verdict === "escalate" ? "4 6" : undefined} />
            ))}
            <g filter="url(#glow)">
              {arcs.filter((a) => a.verdict !== "escalate").map((a, i) => (
                <path key={`c${a.case_id}`} className="comet" d={a.d} stroke={COMET[a.verdict]}
                  strokeWidth={a.verdict === "block" ? 3 : 2} style={{ animationDelay: `${-i * 0.7}s` }} />
              ))}
            </g>
          </g>
          {arcs.map((a, i) => (
            <g key={`p${a.case_id}`}>
              {a.verdict === "block" && <circle className="ring" cx={a.from[0]} cy={a.from[1]} r="9" fill="none" stroke="#FF5A36" strokeWidth="1.5" />}
              <circle cx={a.from[0]} cy={a.from[1]} r={a.verdict === "block" ? 5 : 3.5} fill={STROKE[a.verdict]}
                filter={a.verdict === "block" ? "url(#glow)" : undefined} />
              {arcs.findIndex((b) => b.country === a.country) === i && (
                <text x={a.from[0] + 14} y={a.from[1] - 10} fontFamily="JetBrains Mono Variable, monospace" fontSize="13" fill="#9AA8BF">{a.country}</text>
              )}
            </g>
          ))}
          <circle className="ring" cx={target[0]} cy={target[1]} r="14" fill="none" stroke="#E8EEF8" strokeWidth="1.5" style={{ animationDuration: "3.2s" }} />
          <circle cx={target[0]} cy={target[1]} r="7" fill="#E8EEF8" filter="url(#glow)" />
          <text x={target[0] + 18} y={target[1] + 26} fontFamily="JetBrains Mono Variable, monospace" fontSize="13" fill="#9AA8BF">
            {(data?.target.name ?? "").toUpperCase()}
          </text>
        </svg>
        {data && arcs.length === 0 && <p className="empty-map">No attacks in the last hour. Run make attacker to see one.</p>}
        </div>

        <div className="map-top">
          <div style={{ display: "flex", flexDirection: "column", gap: 4 }}>
            <h1 className="page-title">Attacks on your servers, live</h1>
            <span className="sub">Last hour · each line is an attacker&apos;s country, aimed at {data?.target.name ?? "your server"}</span>
          </div>
          <div className="kpis">
            <div className="kpi"><b>Blocked</b><span style={{ color: "var(--hot-text)" }}>{k?.blocked ?? "–"}</span></div>
            <div className="kpi"><b>Time to ban</b><span>{seconds(k?.median_ttb_s)}</span></div>
            <div className="kpi"><b>Needs review</b><span style={{ color: "var(--review)" }}>{k?.review ?? "–"}</span></div>
            <div className="kpi"><b>Attempts / min</b><span>{k?.attempts_per_min ?? "–"}</span></div>
          </div>
        </div>

        {latest && (
          <Link href={`/cases/${latest.case_id}`} className="callout" style={{ left: "54%", top: "26%" }}>
            <span className="tag block">BLOCKED · SCORE {latest.score}</span>
            <span className="mono" style={{ fontSize: 15, fontWeight: 600 }}>{latest.key_value}</span>
            <span style={{ fontSize: 12, color: "#D8C2BC" }}>{[latest.network, latest.country].filter(Boolean).join(" · ")}</span>
          </Link>
        )}
        <div className="legend">
          <span><span style={{ width: 18, height: 3, borderRadius: 2, background: "#FF5A36" }} />Blocked</span>
          <span><span style={{ width: 18, borderTop: "2px dashed #BFD4FF" }} />Needs review</span>
          <span><span style={{ width: 18, height: 3, borderRadius: 2, background: "#3D8BFF" }} />Logged</span>
          <span><span style={{ width: 8, height: 8, borderRadius: "50%", background: "#E8EEF8" }} />Your server</span>
        </div>
      </div>
    </section>
  );
}
