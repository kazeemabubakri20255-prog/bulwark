"use client";

import Link from "next/link";
import { useState } from "react";
import { ControlButton, sendControl } from "@/components/control";
import { usePoll } from "@/components/use-poll";
import type { Bans } from "@/lib/api";
import { until } from "@/lib/format";

const MODES = [
  { id: "enforce", title: "Enforce", note: "Ban and lock automatically" },
  { id: "dry-run", title: "Dry run", note: "Log what it would do" },
  { id: "paused", title: "Paused", note: "Kill switch: do nothing" },
];

export default function BansPage() {
  const { data, error, reload } = usePoll<Bans>("/api/bans", 3000);
  const [pending, setPending] = useState<string | null>(null);
  const [modeError, setModeError] = useState<string | null>(null);
  const mode = pending ?? data?.mode;

  async function pick(m: string) {
    if (m === data?.mode) return;
    if (m !== "enforce" && !window.confirm(`Switch the responder to ${m}? New attacks will not be blocked.`)) return;
    setPending(m);
    setModeError(null);
    try {
      await sendControl("mode", { mode: m });
      setTimeout(() => { reload(); setPending(null); }, 1200);
    } catch (e) {
      setModeError((e as Error).message);
      setPending(null);
    }
  }

  return (
    <main style={{ display: "flex", flexDirection: "column", gap: 16 }}>
      <div>
        <h1 className="page-title">Bans and controls</h1>
        <p className="sub">Every change here goes through the responder and is written to the audit trail.</p>
      </div>
      {error && <p className="error" role="status">{error}</p>}

      <div className="grid-2">
        <section className="panel" aria-labelledby="mode">
          <h2 id="mode" className="h">Responder mode</h2>
          <div className="modes" role="radiogroup" aria-labelledby="mode">
            {MODES.map((m) => (
              <button key={m.id} type="button" role="radio" aria-checked={mode === m.id} className="mode-option" onClick={() => pick(m.id)}>
                <b>{m.title}</b><small>{m.note}</small>
              </button>
            ))}
          </div>
          {modeError && <p className="error" role="alert">{modeError}</p>}
        </section>
        <section className="panel" aria-labelledby="cb">
          <h2 id="cb" className="h">Circuit breaker</h2>
          <p style={{ margin: 0 }}>
            <span style={{ fontFamily: "var(--display)", fontSize: 22, fontWeight: 700 }}>{data?.breaker.bans_last_minute ?? "–"}</span>
            <span className="note"> / {data?.breaker.limit ?? 30} bans this minute</span>
          </p>
          <div className="bar"><div style={{ width: `${Math.min(100, ((data?.breaker.bans_last_minute ?? 0) / (data?.breaker.limit ?? 30)) * 100)}%`, background: "#3D8BFF" }} /></div>
          <p className="note">Past the limit the responder pauses itself and sends an alert.</p>
        </section>
      </div>

      <section className="panel" aria-labelledby="bans" style={{ paddingInline: 6 }}>
        <div className="row" style={{ justifyContent: "space-between", marginInline: 10 }}>
          <h2 id="bans" className="h">Active bans</h2>
          <span className="note">Bans expire by themselves, even if Bulwark is down</span>
        </div>
        <div className="scroll-x">
          <table className="t">
            <thead><tr><th scope="col">IP</th><th scope="col">Why</th><th scope="col">Score</th><th scope="col">Ban</th><th scope="col">Expires</th><th scope="col"><span className="sr-only">Action</span></th></tr></thead>
            <tbody>
              {data?.bans.map((b) => (
                <tr key={b.ip}>
                  <td className="mono">{b.case ? <Link href={`/cases/${b.case.id}`}>{b.ip}</Link> : b.ip}</td>
                  <td>{b.case ? `${b.case.rules.join(", ")}${b.case.network ? ` · ${b.case.network}` : ""}` : "–"}</td>
                  <td className="mono">{b.case?.score ?? "–"}</td>
                  <td className="mono">#{b.ban_number}</td>
                  <td>{until(b.expires_in_s)}</td>
                  <td><ControlButton action="unblock" target={b.ip} label="Unblock" tone="hot" onDone={reload}
                    confirm={`Remove the ban on ${b.ip} and record it as a false positive?`} /></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        {data && data.bans.length === 0 && <p className="note" style={{ marginInline: 10 }}>No active bans.</p>}
      </section>

      <div className="grid-2">
        <section className="panel" aria-labelledby="locks">
          <h2 id="locks" className="h">Locked accounts</h2>
          {data?.locked_accounts.map((l) => (
            <div key={l.username} className="row" style={{ justifyContent: "space-between" }}>
              <span><span className="mono">{l.username}</span>{l.case_id && <> · <Link href={`/cases/${l.case_id}`}>case #{l.case_id}</Link></>}</span>
              <ControlButton action="unlock" target={l.username} label="Unlock" onDone={reload} />
            </div>
          ))}
          {data && data.locked_accounts.length === 0 && <p className="note">No locked accounts.</p>}
        </section>
        <section className="panel" aria-labelledby="allow">
          <h2 id="allow" className="h">Never banned (allowlist)</h2>
          <div className="row">
            {data?.allowlist.map((a) => <span key={a} className="chip">{a}</span>)}
          </div>
          <p className="note">Set in BULWARK_ALLOWLIST. The responder also refuses reserved ranges.</p>
        </section>
      </div>
    </main>
  );
}
