"use server";

import { cookies } from "next/headers";
import { redirect } from "next/navigation";
import { constantTimeStringEqual, createSessionValue, SESSION_COOKIE_NAME, SESSION_TTL_SECONDS } from "@/lib/session";

/**
 * Secure cookies are decided by deployment mode, never by request headers: a client can send any
 * Host or X-Forwarded-Host value, so trusting them would let an attacker turn the Secure flag off.
 * Set DASHBOARD_INSECURE_COOKIES=true only for local http development.
 */
function secureCookies(): boolean {
  return process.env.DASHBOARD_INSECURE_COOKIES !== "true";
}

export async function login(formData: FormData): Promise<void> {
  const password = formData.get("password");
  const expected = process.env.DASHBOARD_PASSWORD;
  const secret = process.env.DASHBOARD_SESSION_SECRET;
  if (!expected || !secret) redirect("/login?error=config");
  if (typeof password !== "string" || !constantTimeStringEqual(password, expected)) redirect("/login?error=invalid");

  const cookieStore = await cookies();
  cookieStore.set(SESSION_COOKIE_NAME, createSessionValue(secret), {
    httpOnly: true,
    secure: secureCookies(),
    sameSite: "strict",
    path: "/",
    maxAge: SESSION_TTL_SECONDS,
  });
  redirect("/");
}
