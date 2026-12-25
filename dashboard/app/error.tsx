"use client";

export default function Error({ reset }: { error: Error; reset: () => void }) {
  return (
    <main className="panel" style={{ alignItems: "flex-start" }}>
      <h1 className="page-title">Can&apos;t reach the case store</h1>
      <p className="sub">Check that the api service is up: make ps.</p>
      <button type="button" className="btn" onClick={reset}>Try again</button>
    </main>
  );
}
