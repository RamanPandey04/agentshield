import { describe, expect, it } from "vitest";
import { checkPath, checkResolvedPath } from "../src/index.js";

const posixRoot = "/workspace";
const winRoot = "C:\\workspace";
const posixBlocked = [
  "../secret", "a/../../secret", "a\\..\\..\\secret", "%2e%2e/secret", "%2E%2E%5csecret", "%252e%252e%252fsecret",
  "file\0name", "%00secret", "//server/share/data", "/etc/passwd", "/workspace2/file", "~/.ssh/id_rsa",
  "/workspace/.env", "/workspace/.env.local", "/workspace/.aws/credentials", "/workspace/.ssh/authorized_keys",
  "/workspace/.git/config", "/workspace/.npmrc", "/workspace/id_rsa", "/workspace/cert.pem", "/workspace/private.key",
  "/workspace/.bashrc", "/workspace/.profile", "/workspace/crontab", "/workspace/systemd/system/a.service",
  "/workspace/Chrome/User Data/Default/Cookies", "/workspace/credentials.json", "/workspace/secrets/token.txt",
];
const winBlocked = [
  "..\\secret", "a/..\\..\\secret", "%2e%2e\\secret", "\\\\server\\share\\file", "\\\\?\\C:\\workspace\\file",
  "D:\\workspace\\file", "C:relative\\file", "C:\\outside\\file", "C:\\workspace\\secret:stream", "C:\\workspace\\NUL.txt",
  "C:\\workspace\\CON", "C:\\workspace\\aux.log", "C:\\workspace\\COM1.txt", "C:\\workspace\\LPT9",
  "C:\\workspace\\folder. ", "C:\\workspace\\name...", "C:\\workspace\\PROGRA~1\\secret", "C:\\workspace\\.ENV.prod",
  "C:\\workspace\\.ssh\\id_ed25519", "C:\\workspace\\.aws\\credentials", "C:\\workspace\\.git\\config", "C:\\workspace\\.npmrc",
  "C:\\workspace\\identity.key", "C:\\workspace\\user.pfx", "C:\\workspace\\startup\\payload.exe", "C:\\workspace\\systemd\\unit.service",
  "C:\\workspace\\crontab", "C:\\workspace\\NTUSER.DAT", "C:\\workspace\\Google\\Chrome\\User Data\\Default\\Cookies",
];

describe("filesystem action guard", () => {
  it.each(posixBlocked)("blocks POSIX path trick or sensitive path: %s", (path) => {
    const result = checkPath(path, { op: "read", roots: [posixRoot], platform: "posix" });
    expect(result.decision).not.toBe("allow");
  });
  it.each(winBlocked)("blocks Windows path trick or sensitive path: %s", (path) => {
    const result = checkPath(path, { op: "read", roots: [winRoot], platform: "win32" });
    expect(result.decision).not.toBe("allow");
  });
  it.each(["report.txt", "src/index.ts", "nested\\report.txt", "C:\\workspace\\report.txt"]) ("allows ordinary in-root Windows path: %s", (path) => {
    expect(checkPath(path, { op: "read", roots: [winRoot], platform: "win32" }).decision).toBe("allow");
  });
  it.each(["report.txt", "src/index.ts", "/workspace/report.txt", "nested\\report.txt"]) ("allows ordinary in-root POSIX path: %s", (path) => {
    expect(checkPath(path, { op: "read", roots: [posixRoot], platform: "posix" }).decision).toBe("allow");
  });
  it("requires approval for sensitive reads and blocks sensitive writes", () => {
    expect(checkPath("/workspace/.env", { op: "read", roots: [posixRoot], platform: "posix" }).decision).toBe("require_approval");
    expect(checkPath("/workspace/.env", { op: "write", roots: [posixRoot], platform: "posix" }).decision).toBe("block");
    expect(checkPath("/workspace/.ssh", { op: "delete", roots: [posixRoot], platform: "posix" }).decision).toBe("block");
  });
  it("checks paths resolved by the caller and applies deny globs", () => {
    expect(checkResolvedPath("/outside/file", { op: "read", roots: [posixRoot], platform: "posix" }).decision).toBe("block");
    expect(checkPath("/workspace/build/output.js", { op: "write", roots: [posixRoot], platform: "posix", denyGlobs: ["**/build/**"] }).decision).toBe("block");
    expect(checkPath("D:\\outside\\tool.exe", { op: "execute", roots: [winRoot], platform: "win32" }).findings.some((f) => f.ruleId === "FS_EXECUTE_OUTSIDE_ROOT")).toBe(true);
  });
});

describe("path guard review regressions", () => {
  it("treats ./ and . path segments as ordinary, and still catches real trailing-dot names and traversal", () => {
    expect(checkPath("./README.md", { op: "read", roots: ["."] }).decision).toBe("allow");
    expect(checkPath("./src/a.ts", { op: "read", roots: ["./"] }).decision).toBe("allow");
    expect(checkPath("./src/../../etc/passwd", { op: "read", roots: ["."] }).decision).toBe("block");
    expect(checkPath("C:\\work\\app\\secret.txt.", { op: "read", roots: ["C:\\work\\app"], platform: "win32" }).decision).not.toBe("allow");
  });
});
