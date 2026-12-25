import "@fontsource-variable/schibsted-grotesk";
import "@fontsource/courier-prime/400.css";
import "@fontsource/courier-prime/700.css";
import "@fontsource/redaction/400.css";
import "@fontsource/redaction/700.css";
import "./globals.css";

import type { Metadata } from "next";
import { DemoBanner } from "@/components/demo-banner";
import { TopBar } from "@/components/topbar";

export const metadata: Metadata = {
  title: "Bulwark",
  description: "Automated brute force detection and response. Every ban traced to its reasons.",
  icons: { icon: "/favicon.svg" },
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body>
        <div className="frame">
          <TopBar />
          <DemoBanner />
          {children}
        </div>
      </body>
    </html>
  );
}
