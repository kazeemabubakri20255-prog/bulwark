import "@fontsource-variable/archivo/wdth.css";
import "@fontsource-variable/martian-mono/wdth.css";
import "@fontsource/redaction/400.css";
import "./globals.css";

import type { Metadata } from "next";
import { TopBar } from "@/components/topbar";

export const metadata: Metadata = {
  title: "Bulwark",
  description: "Brute force detection and response",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body>
        <div className="frame">
          <TopBar />
          {children}
        </div>
      </body>
    </html>
  );
}
