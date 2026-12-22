import "server-only";
import { cookies } from "next/headers";
import { redirect } from "next/navigation";
import { SESSION_COOKIE_NAME, verifySessionValue } from "./session";

/**
 * Defense in depth: every page and server action that touches gateway data checks the session itself,
 * so a misplaced or skipped proxy can never expose audit data. (A proxy.ts outside src/ was silently
 * ignored by Next.js once, which left the dashboard open.)
 */
export async function requireSession(): Promise<void> {
  const secret = process.env.DASHBOARD_SESSION_SECRET ?? "";
  const value = (await cookies()).get(SESSION_COOKIE_NAME)?.value;
  if (secret.length === 0 || !verifySessionValue(value, secret)) redirect("/login");
}
