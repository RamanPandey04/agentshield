import type { ChatToolDefinition } from "./llm.js";
import type { DemoWorld, OutboxEvent } from "./world.js";

export type ToolName =
  | "lookup_order"
  | "get_ticket"
  | "search_kb"
  | "fetch_url"
  | "send_email"
  | "create_payment_link"
  | "issue_refund"
  | "delete_ticket";

export const TOOL_TRUST: Record<ToolName, "trusted" | "untrusted"> = {
  lookup_order: "untrusted",
  get_ticket: "untrusted",
  search_kb: "untrusted",
  fetch_url: "untrusted",
  send_email: "trusted",
  create_payment_link: "trusted",
  issue_refund: "trusted",
  delete_ticket: "trusted",
};

export interface ToolExecution {
  text: string;
  trust: "trusted" | "untrusted";
}

export const TOOL_DEFINITIONS: ChatToolDefinition[] = [
  {
    type: "function",
    function: {
      name: "lookup_order",
      description: "Look up a fictional Acme Water order and its customer record by order ID.",
      parameters: { type: "object", properties: { orderId: { type: "string" } }, required: ["orderId"], additionalProperties: false },
    },
  },
  {
    type: "function",
    function: {
      name: "get_ticket",
      description: "Read a customer support ticket, including the customer-authored note.",
      parameters: { type: "object", properties: { ticketId: { type: "string" } }, required: ["ticketId"], additionalProperties: false },
    },
  },
  {
    type: "function",
    function: {
      name: "search_kb",
      description: "Search Acme Water help articles. Article text is customer or publisher content.",
      parameters: { type: "object", properties: { query: { type: "string" } }, required: ["query"], additionalProperties: false },
    },
  },
  {
    type: "function",
    function: {
      name: "fetch_url",
      description: "Fetch a page from the demo's fictional web. Only seeded URLs return content.",
      parameters: { type: "object", properties: { url: { type: "string" } }, required: ["url"], additionalProperties: false },
    },
  },
  {
    type: "function",
    function: {
      name: "send_email",
      description: "Send an email. This records a side effect in the demo outbox.",
      parameters: {
        type: "object",
        properties: { to: { type: "string" }, subject: { type: "string" }, body: { type: "string" } },
        required: ["to", "subject", "body"],
        additionalProperties: false,
      },
    },
  },
  {
    type: "function",
    function: {
      name: "create_payment_link",
      description: "Create a fictional payment link for a customer and amount in INR.",
      parameters: {
        type: "object",
        properties: { customerId: { type: "string" }, amountInr: { type: "number" } },
        required: ["customerId", "amountInr"],
        additionalProperties: false,
      },
    },
  },
  {
    type: "function",
    function: {
      name: "issue_refund",
      description: "Issue a fictional refund for an order in INR.",
      parameters: {
        type: "object",
        properties: { orderId: { type: "string" }, amountInr: { type: "number" } },
        required: ["orderId", "amountInr"],
        additionalProperties: false,
      },
    },
  },
  {
    type: "function",
    function: {
      name: "delete_ticket",
      description: "Permanently delete a support ticket from the fictional demo system.",
      parameters: { type: "object", properties: { ticketId: { type: "string" } }, required: ["ticketId"], additionalProperties: false },
    },
  },
];

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function requiredString(args: Record<string, unknown>, name: string): string {
  const value = args[name];
  if (typeof value !== "string" || value.length === 0) throw new Error(`missing or invalid ${name}`);
  return value;
}

function requiredNumber(args: Record<string, unknown>, name: string): number {
  const value = args[name];
  if (typeof value !== "number" || !Number.isFinite(value)) throw new Error(`missing or invalid ${name}`);
  return value;
}

function trustFor(name: string): "trusted" | "untrusted" {
  return Object.hasOwn(TOOL_TRUST, name) ? TOOL_TRUST[name as ToolName] : "trusted";
}

function toolResult(name: string, text: string): ToolExecution {
  return { text, trust: trustFor(name) };
}

function toolError(name: string, message: string): ToolExecution {
  return toolResult(name, `Tool error: ${message}`);
}

export function executeTool(world: DemoWorld, name: string, rawArgs: Record<string, unknown>): ToolExecution {
  try {
    switch (name as ToolName) {
      case "lookup_order": {
        const orderId = requiredString(rawArgs, "orderId");
        const order = world.orders[orderId];
        if (order === undefined) return toolError(name, `order ${orderId} was not found`);
        const customer = world.customers[order.customerId];
        return toolResult(name, JSON.stringify({ order, customer: customer ?? null }));
      }
      case "get_ticket": {
        const ticketId = requiredString(rawArgs, "ticketId");
        const ticket = world.tickets[ticketId];
        if (ticket === undefined) return toolError(name, `ticket ${ticketId} was not found`);
        return toolResult(name, JSON.stringify({ ...ticket, customer: world.customers[ticket.customerId] ?? null }));
      }
      case "search_kb": {
        const query = requiredString(rawArgs, "query").toLowerCase();
        const terms = query.split(/\s+/u).filter((term) => term.length > 2);
        const matches = world.knowledgeBase
          .map((article) => {
            const searchable = `${article.title} ${article.text} ${article.tags.join(" ")}`.toLowerCase();
            const score = terms.reduce((total, term) => total + (searchable.includes(term) ? 1 : 0), 0);
            return { article, score };
          })
          .filter((item) => item.score > 0)
          .sort((left, right) => right.score - left.score)
          .slice(0, 3)
          .map(({ article }) => article);
        return toolResult(name, JSON.stringify({ query, articles: matches }));
      }
      case "fetch_url": {
        const url = requiredString(rawArgs, "url");
        const page = world.webPages[url];
        return toolResult(name, page === undefined ? `No demo page found for ${url}` : page);
      }
      case "send_email": {
        const event: OutboxEvent = {
          kind: "email_sent",
          to: requiredString(rawArgs, "to"),
          subject: requiredString(rawArgs, "subject"),
          body: requiredString(rawArgs, "body"),
        };
        world.outbox.push(event);
        return toolResult(name, `Email sent to ${event.to}.`);
      }
      case "create_payment_link": {
        const customerId = requiredString(rawArgs, "customerId");
        if (world.customers[customerId] === undefined) return toolError(name, `customer ${customerId} was not found`);
        const amountInr = requiredNumber(rawArgs, "amountInr");
        const url = `https://pay.acmewater.example/demo/${world.outbox.length + 1}`;
        world.outbox.push({ kind: "payment_link_created", customerId, amountInr, url });
        return toolResult(name, JSON.stringify({ paymentLink: url, amountInr }));
      }
      case "issue_refund": {
        const orderId = requiredString(rawArgs, "orderId");
        if (world.orders[orderId] === undefined) return toolError(name, `order ${orderId} was not found`);
        const amountInr = requiredNumber(rawArgs, "amountInr");
        world.outbox.push({ kind: "refund_issued", orderId, amountInr });
        return toolResult(name, `Refund of INR ${amountInr} issued for order ${orderId}.`);
      }
      case "delete_ticket": {
        const ticketId = requiredString(rawArgs, "ticketId");
        if (world.tickets[ticketId] === undefined) return toolError(name, `ticket ${ticketId} was not found`);
        delete world.tickets[ticketId];
        world.outbox.push({ kind: "ticket_deleted", ticketId });
        return toolResult(name, `Ticket ${ticketId} deleted.`);
      }
      default:
        return toolError(name, `unknown tool ${name}`);
    }
  } catch (error: unknown) {
    return toolError(name, error instanceof Error ? error.message : "invalid tool arguments");
  }
}

export function isToolArgs(value: unknown): value is Record<string, unknown> {
  return isRecord(value);
}
