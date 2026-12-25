import Link from "next/link";

export default function NotFound() {
  return (
    <main className="page">
      <div className="notice">
        <span className="cap">404 · case not found</span>
        <h1 className="display" style={{ fontSize: "clamp(72px, 10vw, 152px)" }}>No such file.</h1>
        <p className="dim">That case doesn&apos;t exist, or the case store hasn&apos;t seen it yet.</p>
        <Link href="/cases" className="btn">Back to cases</Link>
      </div>
    </main>
  );
}
