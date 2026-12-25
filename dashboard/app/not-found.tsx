import Link from "next/link";

export default function NotFound() {
  return (
    <main className="panel" style={{ alignItems: "flex-start" }}>
      <h1 className="page-title">Not found</h1>
      <p className="sub">That case doesn&apos;t exist, or the case store hasn&apos;t seen it yet.</p>
      <Link href="/cases">Back to cases</Link>
    </main>
  );
}
