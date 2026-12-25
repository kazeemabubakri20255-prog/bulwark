export function clock(iso: string, ms = false): string {
  const d = new Date(iso);
  const t = d.toLocaleTimeString("en-GB", { hour12: false, timeZone: process.env.NEXT_PUBLIC_TZ || "Africa/Lagos" });
  return ms ? `${t}.${String(d.getMilliseconds()).padStart(3, "0").slice(0, 1)}` : t;
}

export function seconds(s: number | null | undefined): string {
  if (s == null) return "–";
  return s < 10 ? `${s.toFixed(1)}s` : `${Math.round(s)}s`;
}

export function until(s: number): string {
  if (s < 3600) return `in ${Math.max(1, Math.round(s / 60))} min`;
  if (s < 86400) return `in ${Math.round(s / 3600)} h`;
  return `in ${Math.round(s / 86400)} d`;
}

export const verdictLabel: Record<string, string> = {
  block: "Blocked",
  escalate: "Review",
  log: "Logged",
  ignore: "Ignored",
};

export function caseNo(id: number): string {
  return String(id).padStart(4, "0");
}

export function timecode(s: number): string {
  const m = Math.floor(s / 60);
  const rest = s - m * 60;
  return `+${String(m).padStart(2, "0")}:${rest.toFixed(2).padStart(5, "0")}`;
}
