import Link from "next/link";
import type { Tape as TapeData } from "@/lib/api";
import { verdictLabel } from "@/lib/format";

const W = 1000;
const TICK: Record<string, { y1: number; y2: number; colour: string; width: number }> = {
  failure: { y1: 9, y2: 27, colour: "#2a1d19", width: 1.25 },
  invalid_user: { y1: 13, y2: 23, colour: "#8a7a6c", width: 1.25 },
  success: { y1: 4, y2: 32, colour: "#2f7a68", width: 2 },
};

function axis(window_s: number): { at: number; label: string }[] {
  const step = window_s > 600 ? 300 : window_s > 120 ? 60 : 30;
  const marks = [];
  for (let s = window_s; s > 0; s -= step) {
    marks.push({ at: ((window_s - s) / window_s) * 100, label: s >= 60 ? `−${s / 60}m` : `−${s}s` });
  }
  marks.push({ at: 100, label: "now" });
  return marks;
}

// time from the start of the run of attempts that got banned (gaps over a minute start a new run)
function burstStart(events: [number, string, string][], bannedAt: number): number | null {
  const before = events.filter((e) => e[0] <= bannedAt);
  if (!before.length) return null;
  let start = before[0][0];
  for (let i = 1; i < before.length; i++) if (before[i][0] - before[i - 1][0] > 60) start = before[i][0];
  return Math.max(0, bannedAt - start);
}

export function Tape({ data }: { data?: TapeData }) {
  if (!data) return <div className="tape-empty cap">Reading the stream…</div>;
  if (data.sources.length === 0) {
    return (
      <div className="tape-empty">
        <p className="display" style={{ fontSize: 44 }}>All quiet.</p>
        <p className="cap" style={{ marginTop: 10 }}>No logins in the last {data.window_s / 60} minutes. Run make attacker to see one.</p>
      </div>
    );
  }
  const w = data.window_s;

  return (
    <div className="tape" role="figure" aria-label={`Login attempts per source over the last ${w / 60} minutes`}>
      <div className="tape-axis">
        <span className="cap">Source</span>
        <div className="ticks cap">
          {axis(w).map((m) => <span key={m.label} style={{ left: `${m.at}%` }}>{m.label}</span>)}
        </div>
        <span className="cap" style={{ textAlign: "right" }}>Verdict</span>
      </div>
      {data.sources.map((s) => {
        const bannedAt = s.banned_at == null ? null : Math.max(0, s.banned_at);
        const ttb = bannedAt != null ? burstStart(s.events, bannedAt) : null;
        return (
          <div className="tape-row" key={s.ip}>
            <div className="tape-meta">
              <span className="mono">{s.case_id ? <Link href={`/cases/${s.case_id}`}>{s.ip}</Link> : s.ip}</span>
              <span className="cap">
                {[s.country, s.network?.replace(" (simulated)", "")].filter(Boolean).join(" · ") || "no detections"}
              </span>
            </div>
            <div className="track">
              <svg viewBox={`0 0 ${W} 36`} preserveAspectRatio="none" aria-hidden="true">
                <line x1="0" x2={W} y1="18" y2="18" stroke="#d9ccb6" strokeWidth="1" vectorEffect="non-scaling-stroke" />
                {s.events.map(([t, outcome], i) => {
                  const k = TICK[outcome] ?? TICK.failure;
                  const x = (t / w) * W;
                  return (
                    <line key={i} x1={x} x2={x} y1={k.y1} y2={k.y2} stroke={k.colour}
                      strokeWidth={k.width} vectorEffect="non-scaling-stroke" />
                  );
                })}
              </svg>
              {bannedAt != null && (
                <div className="redact" style={{ left: `${(bannedAt / w) * 100}%` }}>
                  <span>Banned · {s.rules[0] ?? ""} · {s.score}</span>
                </div>
              )}
            </div>
            <div className="tape-verdict">
              {s.verdict ? <span className={`tag ${s.verdict}`}>{verdictLabel[s.verdict]}</span>
                : <span className="tag clean">Clean</span>}
              <span className="cap">{s.events.length} tries{ttb != null ? ` · ${ttb.toFixed(1)}s` : ""}</span>
            </div>
          </div>
        );
      })}
    </div>
  );
}

export function TapeLegend() {
  return (
    <div className="legend cap">
      <span><i style={{ width: 2, height: 14, background: "#2a1d19" }} />Failed login</span>
      <span><i style={{ width: 2, height: 9, background: "#8a7a6c" }} />Unknown user</span>
      <span><i style={{ width: 3, height: 18, background: "#2f7a68" }} />Successful login</span>
      <span><i style={{ width: 22, height: 10, background: "var(--oxblood)", borderLeft: "3px solid var(--hot)" }} />Banned at the edge</span>
    </div>
  );
}
