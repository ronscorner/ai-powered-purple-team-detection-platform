import type { Metadata } from "next";

import "./globals.css";

export const metadata: Metadata = {
  title: "AI-Assisted Detection Engineering Platform for Elastic/Kibana",
  description: "Generate MITRE-aligned KQL detections for Elastic and Kibana from attack telemetry."
};

export default function RootLayout({
  children
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en">
      <body className="antialiased">{children}</body>
    </html>
  );
}
