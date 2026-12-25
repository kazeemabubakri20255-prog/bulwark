"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { useEffect, useState } from "react";
import { usePoll } from "@/components/use-poll";

const TABS = [
  { href: "/", label: "Live" },
  { href: "/cases", label: "Cases" },
  { href: "/bans", label: "Bans" },
  { href: "/metrics", label: "Metrics" },
];

const MODE_SQ: Record<string, string> = { enforce: "live", "dry-run": "amber", paused: "" };

function Clock() {
  const [now, setNow] = useState("");
  useEffect(() => {
    const tick = () =>
      setNow(new Date().toLocaleTimeString("en-GB", { hour12: false, timeZone: "Africa/Lagos" }));
    tick();
    const id = setInterval(tick, 1000);
    return () => clearInterval(id);
  }, []);
  return <span className="cap" style={{ color: "var(--paper-2)" }}>{now} WAT</span>;
}

export function TopBar() {
  const path = usePathname();
  const { data, error } = usePoll<{ mode: string }>("/api/mode", 5000);
  const mode = data?.mode;

  return (
    <header className="bar">
      <Link href="/" className="mark" aria-label="Bulwark, live view">
        <span className="display">Bulwark</span>
        <span className="cap">v1.0</span>
      </Link>
      <nav className="nav" aria-label="Main">
        {TABS.map((t, i) => {
          const active = t.href === "/" ? path === "/" : path.startsWith(t.href);
          return (
            <Link key={t.href} href={t.href} aria-current={active ? "page" : undefined}>
              <span>0{i + 1}</span>{t.label}
            </Link>
          );
        })}
      </nav>
      <div className="bar-right">
        {error ? (
          <span className="status cap"><i className="sq" />Link lost</span>
        ) : mode ? (
          <Link href="/bans" className="status cap" style={{ color: "var(--paper)" }} title="Responder mode">
            <i className={`sq ${MODE_SQ[mode] ?? ""}`} />{mode.replace("-", " ")}
          </Link>
        ) : null}
        <Clock />
      </div>
    </header>
  );
}
