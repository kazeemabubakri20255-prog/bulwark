"use client";

import Link from "next/link";
import { useState } from "react";
import { ControlButton, sendControl } from "@/components/control";
import { usePoll } from "@/components/use-poll";
import type { Bans } from "@/lib/api";
import { caseNo, until } from "@/lib/format";

const MODES = [
  { id: "enforce", title: "Enforce", note: "Bans and locks happen on their own" },
  { id: "dry-run", title: "Dry run", note: "Writes down what it would do, does nothing" },
  { id: "paused", title: "Paused", note: "Kill switch. No action at all" },
];

export default function BansPage() {
  const { data, error, reload } = usePoll<Bans>("/api/bans", 3000);
  const [pending, setPending] = useState<string | null>(null);
  const [modeError, setModeError] = useState<string | null>(null);
  const mode = pending ?? data?.mode;
  const used = data?.breaker.bans_last_minute ?? 0;
  const limit = data?.breaker.limit ?? 30;

  async function pick(m: string) {
    if (m === data?.mode) return;
    if (m !== "enforce" && !window.confirm(`Switch the responder to ${m}? New attacks won't be blocked.`)) return;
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
    <main className="page">
      <div className="band">
      <div className="slate">
        <span className="cap">Bans</span>
        <span className="cap">Active <b>{data?.bans.length ?? "–"}</b></span>
        <span className="cap">Locked accounts <b>{data?.locked_accounts.length ?? "–"}</b></span>
        {error && <span className="err">{error}</span>}
      </div>
      <header className="head">
        <h1 className="display">Bans</h1>
        <p>Who is shut out right now, and the switches that control the responder. Every change here is signed, sent to the responder and written to the case&apos;s chain of custody.</p>
      </header>
      </div>

      <section className="sec" aria-labelledby="mode-h">
        <div className="sec-head"><h2 id="mode-h">Responder mode</h2><span className="cap">applies to new attacks</span></div>
        <div className="switch" role="radiogroup" aria-labelledby="mode-h">
          {MODES.map((m) => (
            <button key={m.id} type="button" role="radio" aria-checked={mode === m.id} className={m.id} onClick={() => pick(m.id)}>
              <b>{m.title}</b><span className="cap" style={{ color: "inherit" }}>{m.note}</span>
            </button>
          ))}
        </div>
        {modeError && <p className="err" role="alert">{modeError}</p>}
      </section>

      <section className="sec" aria-labelledby="ban-h">
        <div className="sec-head"><h2 id="ban-h">Active bans</h2><span className="cap">they expire on their own, even if Bulwark is down</span></div>
        {data && data.bans.length === 0 ? <p className="cap">Nobody is banned right now.</p> : (
          <div className="scroll-x">
            <table className="t bans">
              <thead><tr><th scope="col">IP</th><th scope="col">Case</th><th scope="col">Why</th><th scope="col">Score</th><th scope="col">Ban</th><th scope="col">Expires</th><th scope="col"><span className="sr-only">Action</span></th></tr></thead>
              <tbody>
                {data?.bans.map((b) => {
                  const total = ([3600, 86400, 604800][Math.min(b.ban_number, 3) - 1]) || 3600;
                  return (
                    <tr key={b.ip}>
                      <td className="mono b-ip" style={{ fontSize: 14 }}>{b.ip}</td>
                      <td className="b-case">{b.case ? <Link href={`/cases/${b.case.id}`} className="serif" style={{ fontSize: 16 }}>№ {caseNo(b.case.id)}</Link> : "–"}</td>
                      <td className="b-why">{b.case ? `${b.case.rules.join(", ")}${b.case.network ? ` · ${b.case.network.replace(" (simulated)", "")}` : ""}` : "–"}</td>
                      <td className="mono b-score">{b.case?.score ?? "–"}</td>
                      <td className="mono b-num">#{b.ban_number}</td>
                      <td className="b-exp">
                        <span className="mono dim">{until(b.expires_in_s)}</span>
                        <div className="expiry"><i style={{ width: `${Math.min(100, (b.expires_in_s / total) * 100)}%` }} /></div>
                      </td>
                      <td className="b-act" style={{ textAlign: "right" }}>
                        <ControlButton small action="unblock" target={b.ip} label="Release" onDone={reload}
                          confirm={`Remove the ban on ${b.ip} and record it as a false positive?`} />
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <div className="cols cols-3">
        <section className="sec" aria-labelledby="cb-h">
          <div className="sec-head"><h2 id="cb-h">Circuit breaker</h2><span className="cap">{used} / {limit} this minute</span></div>
          <div className="segments" role="meter" aria-valuenow={used} aria-valuemin={0} aria-valuemax={limit} aria-label="Bans in the last minute">
            {Array.from({ length: limit }, (_, i) => (
              <i key={i} className={i < used ? `on ${i >= limit - 3 ? "trip" : i >= limit * 0.6 ? "warn" : ""}` : ""} />
            ))}
          </div>
          <p className="dim" style={{ fontSize: 13 }}>If {limit} bans happen inside a minute, the responder pauses itself and alerts you. A flood that big is more likely a bug or a spoofed attack than {limit} real attackers.</p>
        </section>
        <section className="sec" aria-labelledby="lock-h">
          <div className="sec-head"><h2 id="lock-h">Locked accounts</h2></div>
          {data?.locked_accounts.map((l) => (
            <div key={l.username} style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 12, paddingBottom: 10, borderBottom: "1px solid var(--rule)" }}>
              <span>
                <span className="mono" style={{ fontSize: 14 }}>{l.username}</span>
                {l.case_id && <Link href={`/cases/${l.case_id}`} className="cap"> · № {caseNo(l.case_id)}</Link>}
              </span>
              <ControlButton small action="unlock" target={l.username} label="Unlock" onDone={reload} />
            </div>
          ))}
          {data && data.locked_accounts.length === 0 && <p className="cap">No locked accounts.</p>}
        </section>
        <section className="sec" aria-labelledby="allow-h">
          <div className="sec-head"><h2 id="allow-h">Never banned</h2></div>
          <div className="chips">{data?.allowlist.map((a) => <span key={a} className="chip">{a}</span>)}</div>
          <p className="dim" style={{ fontSize: 13 }}>Set in BULWARK_ALLOWLIST. Reserved and private ranges are refused too.</p>
        </section>
      </div>
    </main>
  );
}
