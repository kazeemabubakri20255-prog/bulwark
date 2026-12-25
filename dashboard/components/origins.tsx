import type { Overview } from "@/lib/api";
import { centre, MAP_H, MAP_W, project } from "@/lib/geo";

export function Origins({ data }: { data?: Overview }) {
  const banned = new Set(data?.arcs.filter((a) => a.banned).map((a) => a.country) ?? []);
  const sources = data?.top_sources ?? [];
  const max = Math.max(1, ...sources.map((s) => s.cases));
  const target = data ? project(data.target.lat, data.target.lon) : null;

  return (
    <>
      <div className="origins">
        {/* eslint-disable-next-line @next/next/no-img-element */}
        <img src="/origins.svg" alt="" />
        <svg viewBox={`0 0 ${MAP_W} ${MAP_H}`} preserveAspectRatio="xMidYMid slice" role="img"
          aria-label={`Attack origins: ${sources.map((s) => s.country).join(", ") || "none"}`}>
          {target && (
            <g>
              <rect x={target[0] - 9} y={target[1] - 9} width="18" height="18" fill="none" stroke="#ede9e2" strokeWidth="2" />
              <rect x={target[0] - 3} y={target[1] - 3} width="6" height="6" fill="#ede9e2" />
            </g>
          )}
          {sources.map((s) => {
            const p = centre(s.country);
            if (!p) return null;
            const size = 10 + (s.cases / max) * 18;
            const hot = banned.has(s.country);
            return (
              <g key={s.country}>
                <rect x={p[0] - size / 2} y={p[1] - size / 2} width={size} height={size} fill={hot ? "#e8392a" : "#b8b2a8"} />
                <text x={p[0] + size / 2 + 8} y={p[1] + 9} fontSize="26" fill="#ede9e2" fontFamily="Martian Mono Variable, monospace">{s.country}</text>
              </g>
            );
          })}
        </svg>
      </div>
      <div className="origin-list">
        {sources.map((s) => (
          <OriginRow key={s.country} cc={s.country} n={s.cases} width={(s.cases / max) * 100} hot={banned.has(s.country)} />
        ))}
      </div>
      {data && sources.length === 0 && <p className="cap">No located sources this hour.</p>}
    </>
  );
}

function OriginRow({ cc, n, width, hot }: { cc: string; n: number; width: number; hot: boolean }) {
  return (
    <>
      <span>{cc}</span>
      <div className={`meter ${hot ? "hot" : ""}`}><i style={{ width: `${width}%` }} /></div>
      <span style={{ textAlign: "right" }}>{n}</span>
    </>
  );
}
