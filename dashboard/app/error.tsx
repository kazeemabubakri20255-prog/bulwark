"use client";

export default function Error({ reset }: { error: Error; reset: () => void }) {
  return (
    <main className="page">
      <div className="notice">
        <span className="cap">503 · link lost</span>
        <h1 className="display" style={{ fontSize: "clamp(72px, 10vw, 152px)" }}>Can&apos;t reach the case store.</h1>
        <p className="dim">Check the api service is up with make ps.</p>
        <button type="button" className="btn" onClick={reset}>Try again</button>
      </div>
    </main>
  );
}
