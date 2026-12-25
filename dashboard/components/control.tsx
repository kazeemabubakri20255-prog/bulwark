"use client";

import { useState } from "react";

export async function sendControl(action: "mode" | "unblock" | "unlock", body: object) {
  const res = await fetch(`/api/control/${action}`, {
    method: "POST",
    headers: { "content-type": "application/json", "x-bulwark-ui": "1" },
    body: JSON.stringify(body),
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error(err.detail ?? err.error ?? `failed (${res.status})`);
  }
}

type Props = {
  action: "unblock" | "unlock";
  target: string;
  label: string;
  confirm?: string;
  small?: boolean;
  onDone?: () => void;
};

export function ControlButton({ action, target, label, confirm, small, onDone }: Props) {
  const [state, setState] = useState<"idle" | "sending" | "sent">("idle");
  const [error, setError] = useState<string | null>(null);

  async function go() {
    if (confirm && !window.confirm(confirm)) return;
    setState("sending");
    setError(null);
    try {
      await sendControl(action, { target });
      setState("sent");
      onDone?.();
    } catch (e) {
      setError((e as Error).message);
      setState("idle");
    }
  }

  return (
    <span style={{ display: "inline-flex", alignItems: "center", gap: 10 }}>
      <button type="button" className={`btn ${small ? "small" : ""}`} onClick={go} disabled={state !== "idle"}>
        {state === "sent" ? "Sent to responder" : state === "sending" ? "Sending…" : label}
      </button>
      {error && <span className="err" role="alert">{error}</span>}
    </span>
  );
}
