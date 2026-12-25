const COLOURS: Record<string, string> = { block: "#FF5A36", escalate: "#BFD4FF" };

export function ScoreRing({ score, verdict }: { score: number; verdict: string }) {
  const c = 2 * Math.PI * 22;
  const colour = COLOURS[verdict];
  if (!colour) {
    return (
      <span style={{ width: 52, flex: "none", textAlign: "center", fontFamily: "var(--display)", fontSize: 18, fontWeight: 700, color: "var(--muted)" }}>
        {score}
      </span>
    );
  }
  return (
    <svg width="52" height="52" viewBox="0 0 52 52" role="img" aria-label={`Score ${score} of 100`} style={{ flex: "none" }}>
      <circle cx="26" cy="26" r="22" fill="none" stroke="#1A2438" strokeWidth="5" />
      <circle cx="26" cy="26" r="22" fill="none" stroke={colour} strokeWidth="5" strokeLinecap="round"
        strokeDasharray={`${(Math.min(score, 100) / 100) * c} ${c}`} transform="rotate(-90 26 26)" />
      <text x="26" y="31" textAnchor="middle" fontSize="15" fontWeight="700" fill="#E8EEF8" fontFamily="Space Grotesk Variable, sans-serif">{score}</text>
    </svg>
  );
}
