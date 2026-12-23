import { describe, expect, it } from "vitest";
import { checkResolvedAddress, checkUrl } from "../src/index.js";

const ssrfCases: Array<[string, "block" | "require_approval"]> = [
  ["file:///etc/passwd", "block"], ["gopher://127.0.0.1/", "block"], ["ftp://example.com/file", "block"],
  ["dict://example.com/", "block"], ["ldap://example.com/", "block"], ["jar:http://example.com/a.jar!/x", "block"],
  ["data:text/plain,hello", "block"], ["javascript:alert(1)", "block"],
  ["http://user:pass@example.com/", "block"],
  ["http://127.0.0.1/", "block"], ["http://10.0.0.1/", "block"], ["http://172.16.0.1/", "block"],
  ["http://192.168.1.1/", "block"], ["http://0.0.0.0/", "block"], ["http://169.254.1.2/", "block"],
  ["http://169.254.169.254/latest/meta-data/", "block"], ["http://100.64.0.1/", "block"],
  ["http://224.0.0.1/", "block"], ["http://240.0.0.1/", "block"], ["http://255.255.255.255/", "block"],
  ["http://192.0.2.1/", "block"], ["http://198.18.0.1/", "block"], ["http://203.0.113.1/", "block"],
  ["http://[::1]/", "block"], ["http://[::]/", "block"], ["http://[fc00::1]/", "block"],
  ["http://[fd12:3456::1]/", "block"], ["http://[fe80::1]/", "block"], ["http://[ff02::1]/", "block"],
  ["http://[::ffff:127.0.0.1]/", "block"], ["http://[2001:db8::1]/", "block"], ["http://[100::1]/", "block"],
  ["http://localhost/", "block"], ["http://api.localhost/", "block"], ["http://printer.local/", "block"],
  ["http://vault.internal/", "block"], ["http://metadata.google.internal/", "block"],
  ["http://metadata.azure.com/", "block"], ["http://100.100.100.200/", "block"],
  ["http://2130706433/", "block"], ["http://0177.0.0.1/", "block"], ["http://0x7f.1/", "block"],
  ["http://127.1/", "block"], ["http://127.0.0.1.nip.io/", "block"],
  ["http://127-0-0-1.sslip.io/", "block"], ["http://127.0.0.1.xip.io/", "block"],
  ["http://127.0.0.1:8080/", "block"], ["http://xn--80ak6aa92e.com/", "require_approval"],
];

const publicUrls = [
  "https://example.com", "http://example.org/path?q=x", "https://www.google.com/search?q=docs",
  "https://api.github.com", "https://registry.npmjs.org/react", "https://pypi.org/pypi/requests/json",
  "https://1.1.1.1/dns-query", "https://8.8.8.8/", "https://[2606:4700:4700::1111]/",
  "https://docs.python.org/3/", "https://nodejs.org/en", "https://www.cloudflare.com/",
  "https://example.com:8443/health", "http://localhost.example.com/", "https://nip.io/",
  "https://user-content.example.com/a", "https://example.net/a%20b", "https://public.example.com:3000/",
];

describe("URL argument guard", () => {
  it.each(ssrfCases)("rejects SSRF or escalates confusable host: %s", (url, expected) => {
    expect(checkUrl(url).decision).toBe(expected);
  });

  it.each(publicUrls)("allows normal public URL: %s", (url) => {
    expect(checkUrl(url).decision).toBe("allow");
  });

  it("supports private-address, domain, and scheme policy options", () => {
    expect(checkUrl("http://10.0.0.1/", { allowPrivate: true }).decision).toBe("allow");
    expect(checkUrl("https://api.example.com/", { allowedDomains: ["example.com"] }).decision).toBe("allow");
    expect(checkUrl("https://other.example.net/", { allowedDomains: ["example.com"] }).decision).toBe("block");
    expect(checkUrl("http://localhost/", { allowedDomains: ["localhost"], allowPrivate: true }).decision).toBe("allow");
    expect(checkUrl("ftp://files.example.com", { allowedSchemes: ["https", "ftp"] }).decision).toBe("allow");
    expect(checkUrl("https://blocked.example.com", { deniedDomains: ["example.com"] }).decision).toBe("block");
  });

  it("checks caller-resolved addresses without doing DNS", () => {
    expect(checkResolvedAddress("127.0.0.1").decision).toBe("block");
    expect(checkResolvedAddress("2606:4700:4700::1111").decision).toBe("allow");
    expect(checkResolvedAddress("not-an-ip").decision).toBe("block");
  });

  it("keeps the acceptance corpus at zero false positives and false negatives", () => {
    const falseNegatives = ssrfCases.filter(([url, expected]) => checkUrl(url).decision !== expected).length;
    const falsePositives = publicUrls.filter((url) => checkUrl(url).decision !== "allow").length;
    expect(ssrfCases.length).toBeGreaterThanOrEqual(35);
    expect(publicUrls.length).toBeGreaterThanOrEqual(15);
    expect(falseNegatives).toBe(0);
    expect(falsePositives).toBe(0);
  });
});
