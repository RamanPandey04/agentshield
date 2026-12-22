import { createHash, timingSafeEqual } from "node:crypto";
import type { MiddlewareHandler } from "hono";
import type { GatewayEnv } from "./http-types.js";

export type AuthResult = { kind: "agent"; agentId: string } | { kind: "admin" } | { kind: "invalid" };

function equalSecret(left: string, right: string): boolean {
  const leftDigest = createHash("sha256").update(left).digest();
  const rightDigest = createHash("sha256").update(right).digest();
  return timingSafeEqual(leftDigest, rightDigest);
}

export function authenticateKey(token: string, agentKeys: ReadonlyMap<string, string>, adminKey: string): AuthResult {
  let matchedAgentId: string | undefined;
  for (const [agentId, key] of agentKeys) {
    if (equalSecret(token, key)) matchedAgentId = agentId;
  }
  const isAdmin = equalSecret(token, adminKey);
  if (isAdmin) return { kind: "admin" };
  if (matchedAgentId !== undefined) return { kind: "agent", agentId: matchedAgentId };
  return { kind: "invalid" };
}

function bearerToken(header: string | undefined): string | undefined {
  if (header === undefined) return undefined;
  const match = /^Bearer ([^\s]+)$/iu.exec(header);
  return match?.[1];
}

export function agentAuth(agentKeys: ReadonlyMap<string, string>, adminKey: string): MiddlewareHandler<GatewayEnv> {
  return async (context, next) => {
    const token = bearerToken(context.req.header("Authorization"));
    if (token === undefined) return context.json({ error: { code: "UNAUTHORIZED", message: "A bearer API key is required" } }, 401);
    const result = authenticateKey(token, agentKeys, adminKey);
    if (result.kind === "admin") return context.json({ error: { code: "FORBIDDEN", message: "An agent API key is required" } }, 403);
    if (result.kind !== "agent") return context.json({ error: { code: "UNAUTHORIZED", message: "The API key is invalid" } }, 401);
    context.set("authRole", "agent");
    context.set("agentId", result.agentId);
    await next();
  };
}

export function adminAuth(agentKeys: ReadonlyMap<string, string>, adminKey: string): MiddlewareHandler<GatewayEnv> {
  return async (context, next) => {
    const token = bearerToken(context.req.header("Authorization"));
    if (token === undefined) return context.json({ error: { code: "UNAUTHORIZED", message: "A bearer API key is required" } }, 401);
    const result = authenticateKey(token, agentKeys, adminKey);
    if (result.kind === "agent") return context.json({ error: { code: "FORBIDDEN", message: "Administrator access is required" } }, 403);
    if (result.kind !== "admin") return context.json({ error: { code: "UNAUTHORIZED", message: "The API key is invalid" } }, 401);
    context.set("authRole", "admin");
    await next();
  };
}

export function eitherAuth(agentKeys: ReadonlyMap<string, string>, adminKey: string): MiddlewareHandler<GatewayEnv> {
  return async (context, next) => {
    const token = bearerToken(context.req.header("Authorization"));
    if (token === undefined) return context.json({ error: { code: "UNAUTHORIZED", message: "A bearer API key is required" } }, 401);
    const result = authenticateKey(token, agentKeys, adminKey);
    if (result.kind === "invalid") return context.json({ error: { code: "UNAUTHORIZED", message: "The API key is invalid" } }, 401);
    context.set("authRole", result.kind);
    if (result.kind === "agent") context.set("agentId", result.agentId);
    await next();
  };
}
