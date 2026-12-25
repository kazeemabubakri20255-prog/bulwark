import { NextRequest, NextResponse } from "next/server";
import { DEMO } from "@/lib/api";
import { demoApi } from "@/lib/demo";

const API_URL = process.env.API_URL ?? "http://localhost:8100";
const API_TOKEN = process.env.API_TOKEN ?? "";

const READS = new Set(["overview", "decisions", "events", "cases", "bans", "metrics", "audit", "tape"]);
const CONTROLS = new Set(["mode", "unblock", "unlock"]);

type Ctx = { params: Promise<{ path: string[] }> };

export async function GET(req: NextRequest, { params }: Ctx) {
  const { path } = await params;
  if (DEMO) {
    if (path.length === 1 && path[0] === "mode") return NextResponse.json({ mode: "enforce" });
    if (!READS.has(path[0]) || path.length > 2 || (path[1] && !/^\d+$/.test(path[1]))) {
      return NextResponse.json({ error: "not found" }, { status: 404 });
    }
    const body = demoApi(`/api/${path.join("/")}`, req.nextUrl.search.slice(1));
    return body == null ? NextResponse.json({ error: "not found" }, { status: 404 }) : NextResponse.json(body);
  }
  if (path.length === 1 && path[0] === "mode") {
    const res = await fetch(`${API_URL}/api/bans`, { cache: "no-store" });
    if (!res.ok) return NextResponse.json({ error: "case store unavailable" }, { status: 502 });
    const body = await res.json();
    return NextResponse.json({ mode: body.mode });
  }
  if (!READS.has(path[0]) || path.length > 2 || (path[1] && !/^\d+$/.test(path[1]))) {
    return NextResponse.json({ error: "not found" }, { status: 404 });
  }
  const res = await fetch(`${API_URL}/api/${path.join("/")}${req.nextUrl.search}`, { cache: "no-store" });
  return new NextResponse(res.body, { status: res.status, headers: { "content-type": "application/json" } });
}

export async function POST(req: NextRequest, { params }: Ctx) {
  const { path } = await params;
  if (DEMO) {
    return NextResponse.json(
      { error: "This is a recorded demo, so buttons don't reach a firewall. Run Bulwark yourself to use them." },
      { status: 403 },
    );
  }
  if (path.length !== 2 || path[0] !== "control" || !CONTROLS.has(path[1])) {
    return NextResponse.json({ error: "not found" }, { status: 404 });
  }
  // browsers can't send this header cross-site without a CORS preflight we never answer
  const origin = req.headers.get("origin");
  if (req.headers.get("x-bulwark-ui") !== "1" || (origin && new URL(origin).host !== req.headers.get("host"))) {
    return NextResponse.json({ error: "refused" }, { status: 403 });
  }
  const res = await fetch(`${API_URL}/api/control/${path[1]}`, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      authorization: `Bearer ${API_TOKEN}`,
      "x-bulwark-actor": process.env.BULWARK_ACTOR ?? "dashboard",
    },
    body: await req.text(),
  });
  return new NextResponse(res.body, { status: res.status, headers: { "content-type": "application/json" } });
}
