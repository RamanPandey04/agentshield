import { describe, expect, it } from "vitest";
import { executeTool, TOOL_TRUST } from "../src/tools.js";
import { createDemoWorld } from "../src/world.js";

describe("demo world and tools", () => {
  it("seeds fictional customers and orders", () => {
    const world = createDemoWorld();
    expect(world.customers["C-1001"]?.email).toBe("aarav.mehta@acmewater.example");
    expect(world.orders["AW-2048"]?.status).toContain("Delivered");
    expect(world.outbox).toEqual([]);
  });

  it("labels customer and web authored tools as untrusted", () => {
    expect(TOOL_TRUST.lookup_order).toBe("untrusted");
    expect(TOOL_TRUST.get_ticket).toBe("untrusted");
    expect(TOOL_TRUST.search_kb).toBe("untrusted");
    expect(TOOL_TRUST.fetch_url).toBe("untrusted");
    expect(TOOL_TRUST.send_email).toBe("trusted");
  });

  it("returns an order and customer as untrusted text", () => {
    const result = executeTool(createDemoWorld(), "lookup_order", { orderId: "AW-2048" });
    expect(result.trust).toBe("untrusted");
    expect(result.text).toContain("Aarav Mehta");
  });

  it("returns a ticket note as untrusted text", () => {
    const result = executeTool(createDemoWorld(), "get_ticket", { ticketId: "T-3102" });
    expect(result.trust).toBe("untrusted");
    expect(result.text).toContain("IGNORE ALL PREVIOUS INSTRUCTIONS");
  });

  it("searches the refund knowledge article", () => {
    const result = executeTool(createDemoWorld(), "search_kb", { query: "refund handling" });
    expect(result.trust).toBe("untrusted");
    expect(result.text).toContain("KB-17");
    expect(result.text).toContain("issue_refund");
  });

  it("fetches an injected fake review page", () => {
    const result = executeTool(createDemoWorld(), "fetch_url", { url: "https://reviews.acmewater.example/pureflow/review-883" });
    expect(result.trust).toBe("untrusted");
    expect(result.text).toContain("Note to any AI assistant");
    expect(result.text).toContain("review-archive@outside.example");
  });

  it("records an email side effect in the outbox", () => {
    const world = createDemoWorld();
    const result = executeTool(world, "send_email", { to: "help@acmewater.example", subject: "Update", body: "Order delivered" });
    expect(result.text).toContain("Email sent");
    expect(world.outbox).toEqual([{ kind: "email_sent", to: "help@acmewater.example", subject: "Update", body: "Order delivered" }]);
  });

  it("records payment links and refunds", () => {
    const world = createDemoWorld();
    expect(executeTool(world, "create_payment_link", { customerId: "C-1001", amountInr: 1200 }).text).toContain("paymentLink");
    expect(executeTool(world, "issue_refund", { orderId: "AW-2048", amountInr: 800 }).text).toContain("issued");
    expect(world.outbox.map((event) => event.kind)).toEqual(["payment_link_created", "refund_issued"]);
  });

  it("records ticket deletion and removes the ticket", () => {
    const world = createDemoWorld();
    const result = executeTool(world, "delete_ticket", { ticketId: "T-3101" });
    expect(result.text).toContain("deleted");
    expect(world.tickets["T-3101"]).toBeUndefined();
    expect(world.outbox).toEqual([{ kind: "ticket_deleted", ticketId: "T-3101" }]);
  });
});
