import { createHmac, createHash, timingSafeEqual } from "node:crypto";

export const SESSION_COOKIE_NAME = "agentshield_dashboard_session";
export const SESSION_TTL_SECONDS = 12 * 60 * 60;

function signature(expiresAt: number, secret: string): Buffer {
  return createHmac("sha256", secret).update(String(expiresAt)).digest();
}

export function createSessionValue(secret: string, nowMs = Date.now()): string {
  const expiresAt = Math.floor(nowMs / 1000) + SESSION_TTL_SECONDS;
  return `${expiresAt}.${signature(expiresAt, secret).toString("base64url")}`;
}

export function verifySessionValue(value: string | undefined, secret: string, nowMs = Date.now()): boolean {
  if (!value || !secret) return false;
  const separator = value.indexOf(".");
  if (separator < 1 || separator !== value.lastIndexOf(".")) return false;
  const expiryText = value.slice(0, separator);
  if (!/^\d+$/.test(expiryText)) return false;
  const expiresAt = Number(expiryText);
  if (!Number.isSafeInteger(expiresAt) || expiresAt <= Math.floor(nowMs / 1000)) return false;
  const encodedSignature = value.slice(separator + 1);
  if (!/^[A-Za-z0-9_-]{43}$/.test(encodedSignature)) return false;

  let received: Buffer;
  try {
    received = Buffer.from(encodedSignature, "base64url");
  } catch {
    return false;
  }
  const expected = signature(expiresAt, secret);
  return received.length === expected.length && timingSafeEqual(received, expected);
}

export function constantTimeStringEqual(left: string, right: string): boolean {
  const leftDigest = createHash("sha256").update(left, "utf8").digest();
  const rightDigest = createHash("sha256").update(right, "utf8").digest();
  return timingSafeEqual(leftDigest, rightDigest) && left.length === right.length;
}
