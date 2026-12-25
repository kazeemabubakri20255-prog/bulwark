import { demoApi } from "@/lib/demo";

const API_URL = process.env.API_URL ?? "http://localhost:8100";
export const DEMO = process.env.NEXT_PUBLIC_BULWARK_DEMO === "1";

export async function api<T>(path: string): Promise<T> {
  if (DEMO) {
    const [p, search] = path.split("?");
    const body = demoApi(p, search ?? "");
    if (body == null) throw new Error(`${path}: 404`);
    return body as T;
  }
  const res = await fetch(`${API_URL}${path}`, { cache: "no-store" });
  if (!res.ok) throw new Error(`${path}: ${res.status}`);
  return res.json() as Promise<T>;
}

export type Verdict = "block" | "escalate" | "log" | "ignore";

export type Case = {
  id: number;
  key_field: string;
  key_value: string;
  status: string;
  verdict: Verdict;
  score: number;
  label: string | null;
  rules: string[];
  country: string | null;
  network: string | null;
  asn?: number | null;
  first_event_at: string;
  last_seen: string;
  blocked_at: string | null;
  ttb_s?: number;
};

export type Overview = {
  mode: string;
  target: { name: string; lat: number; lon: number };
  kpis: { blocked: number; review: number; median_ttb_s: number | null; attempts_per_min: number };
  arcs: { case_id: number; key_field: string; key_value: string; verdict: Verdict; score: number; country: string | null; network: string | null; banned: boolean }[];
  top_sources: { country: string; cases: number }[];
  rules: { rule_id: string; n: number }[];
};

export type DecisionRow = {
  id: string;
  case_id: number;
  rule_id: string;
  score: number;
  verdict: Verdict;
  summary: string;
  created_at: string;
  key_field: string;
  key_value: string;
};

export type AuthEvent = {
  event_id: string;
  ts: string;
  surface: string;
  src_ip: string;
  username: string;
  outcome: string;
  user_exists: boolean;
};

export type Reason = { points: number; reason: string };

export type CaseDetail = {
  case: Case;
  intel: Record<string, unknown> | null;
  detections: { id: string; rule_id: string; rule_name: string; base_score: number; first_seen: string; last_seen: string; summary: string; matched: number; usernames: string[]; surfaces: string[] }[];
  decisions: { id: string; rule_id: string; score: number; verdict: Verdict; reasons: Reason[]; actions: { type: string; target: string }[]; summary: string; created_at: string }[];
  top_decision: string | null;
  actions: { at: string; type: string; target: string; ttl_s: number | null; result: string; detail: string; actor: string; decision_id: string | null }[];
  timeline: { at: string; offset_s: number; title: string; detail: string }[];
};

export type Bans = {
  mode: string;
  bans: { ip: string; expires: string; expires_in_s: number; ban_number: number; case: Case | null }[];
  locked_accounts: { username: string; at: string; case_id: number | null }[];
  allowlist: string[];
  breaker: { limit: number; bans_last_minute: number };
};

export type Metrics = {
  cases: number;
  by_verdict: Record<string, number>;
  false_positives: number;
  ttb: { median_s: number | null; p95_s: number | null; max_s: number | null };
  recent_blocks: { case_id: number; key_value: string; rules: string[]; ttb_s: number }[];
  rules: { rule_id: string; n: number }[];
  actions: { type: string; result: string; n: number }[];
};

export type TapeEvent = [number, string, string];

export type Tape = {
  window_s: number;
  now: string;
  sources: {
    ip: string;
    events: TapeEvent[];
    case_id: number | null;
    verdict: Verdict | null;
    score: number | null;
    rules: string[];
    country: string | null;
    network: string | null;
    banned_at: number | null;
  }[];
};
