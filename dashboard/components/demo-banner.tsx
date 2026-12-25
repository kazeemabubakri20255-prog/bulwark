import { DEMO_PERIOD_S, DEMO_RECORDED } from "@/lib/demo";

export function DemoBanner() {
  if (process.env.NEXT_PUBLIC_BULWARK_DEMO !== "1") return null;
  const recorded = new Date(`${DEMO_RECORDED}T12:00:00Z`).toLocaleDateString("en-GB", { day: "numeric", month: "long", year: "numeric" });
  return (
    <div className="demo-banner" role="note">
      <span className="demo-dot" />
      <span>
        <b>Replay.</b> A real attack session recorded in the Bulwark lab on {recorded}, playing on a loop
        every {Math.round(DEMO_PERIOD_S / 60)} minutes with times shifted to now. Buttons are off in the demo.
      </span>
      <a href="https://github.com/kazeemabubakri20255-prog/bulwark">Run it yourself →</a>
    </div>
  );
}
