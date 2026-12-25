import type { NextConfig } from "next";

// On Vercel there is no pipeline to talk to, so the dashboard replays a recorded session.
const demo = process.env.BULWARK_DEMO ?? (process.env.VERCEL ? "1" : "0");

const config: NextConfig = {
  output: "standalone",
  poweredByHeader: false,
  env: { NEXT_PUBLIC_BULWARK_DEMO: demo },
};

export default config;
