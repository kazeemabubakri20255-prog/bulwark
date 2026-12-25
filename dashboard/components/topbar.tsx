"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { useEffect, useState } from "react";
import { usePoll } from "@/components/use-poll";

const TABS = [
  { href: "/", label: "Live" },
  { href: "/cases", label: "Cases" },
  { href: "/bans", label: "Bans and controls" },
  { href: "/metrics", label: "Metrics" },
];

function Clock() {
  const [now, setNow] = useState<string>("");
  useEffect(() => {
    const tick = () =>
      setNow(new Date().toLocaleTimeString("en-GB", { hour12: false, timeZone: "Africa/Lagos" }));
    tick();
    const id = setInterval(tick, 1000);
    return () => clearInterval(id);
  }, []);
  return <span className="mono" style={{ fontSize: 13, color: "var(--text-2)" }}>{now} WAT</span>;
}

export function Shield({ size = 28 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="#FF5A36" strokeWidth="2" aria-hidden="true">
      <path d="M12 3l8 3v6c0 4.5-3.4 8.3-8 9-4.6-.7-8-4.5-8-9V6l8-3z" />
      <path d="M9 12l2 2 4-4" />
    </svg>
  );
}

export function TopBar() {
  const path = usePathname();
  const { data } = usePoll<{ mode: string }>("/api/mode", 5000);
  const mode = data?.mode;
  return (
    <header className="topbar">
      <Link href="/" className="brand"><Shield />Bulwark</Link>
      <nav className="tabs" aria-label="Main">
        {TABS.map((t) => {
          const active = t.href === "/" ? path === "/" : path.startsWith(t.href);
          return (
            <Link key={t.href} href={t.href} className="tab" aria-current={active ? "page" : undefined}>
              {t.label}
            </Link>
          );
        })}
      </nav>
      <div className="topbar-right">
        {mode && (
          <Link href="/bans" className={`mode-pill mode-${mode}`} title="Responder mode">
            <span className="dot" />{mode}
          </Link>
        )}
        <Clock />
      </div>
    </header>
  );
}
