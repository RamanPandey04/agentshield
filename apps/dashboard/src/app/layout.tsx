import type { Metadata } from "next";
import Link from "next/link";
import "./globals.css";

export const metadata: Metadata = {
  title: "AgentShield Dashboard",
  description: "Audit events and approval review for AgentShield.",
};

export default function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  return (
    <html lang="en">
      <body>
        <header className="site-header">
          <Link className="brand" href="/" aria-label="AgentShield overview">
            <span className="brand-mark" aria-hidden="true">AS</span>
            <span>AgentShield</span>
          </Link>
          <nav aria-label="Main navigation" className="main-nav">
            <Link href="/">Overview</Link>
            <Link href="/events">Events</Link>
            <Link href="/approvals">Approvals</Link>
          </nav>
        </header>
        {children}
      </body>
    </html>
  );
}
