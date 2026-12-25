import "@fontsource-variable/schibsted-grotesk";
import "@fontsource/courier-prime/400.css";
import "@fontsource/courier-prime/700.css";
import "@fontsource/redaction/400.css";
import "@fontsource/redaction/700.css";
import "./globals.css";

import type { Metadata } from "next";
import { TopBar } from "@/components/topbar";

export const metadata: Metadata = {
  title: "Bulwark",
  description: "Brute force detection and response",
  icons: { icon: "/favicon.svg" },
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
