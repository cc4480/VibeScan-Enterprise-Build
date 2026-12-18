import { describe, expect, it } from "vitest";
import {
  appendReceipt,
  evaluateCall,
  mcp3GateServer,
  pinToolDefinition,
  pinToolDefinitionObject,
  verifyReceiptChain,
} from "./mcp3Gate";

describe("MCP3 gate", () => {
  it("default-denies tools outside the allowlist", () => {
    expect(evaluateCall("delete_everything", {}).allowed).toBe(false);
    expect(evaluateCall("scan_url", { url: "https://example.com" }).allowed).toBe(true);
  });

  it("denies secret-shaped arguments and non-http scan targets", () => {
    expect(evaluateCall("scan_url", { url: "https://x.test/?k=sk-1234567890abcdef" }).allowed).toBe(false);
    expect(evaluateCall("scan_url", { url: "file:///etc/passwd" }).allowed).toBe(false);
  });

  it("hash-pins definitions and detects drift", () => {
    expect(pinToolDefinition("scan_url", "Scan", "desc")).toBe(true);
    expect(pinToolDefinition("scan_url", "Scan", "desc")).toBe(true);
    expect(pinToolDefinition("scan_url", "Scan", "poisoned desc")).toBe(false);
  });

  it("hash-pins the whole definition: parameter shape and annotations are drift too", () => {
    const asPassed = { _zod: { def: { type: "string" } } };
    const base = { title: "T", description: "D", inputSchema: { url: asPassed } };
    expect(pinToolDefinitionObject("schema_tool", base)).toBe(true);
    expect(pinToolDefinitionObject("schema_tool", base)).toBe(true);
    expect(pinToolDefinitionObject("schema_tool", { ...base, inputSchema: { url: asPassed, admin: { _zod: { def: { type: "boolean" } } } } })).toBe(false);
    expect(pinToolDefinitionObject("schema_tool", { ...base, annotations: { readOnlyHint: true } })).toBe(false);
  });

  it("chains receipts", () => {
    appendReceipt("scan_url", { allowed: true, reason: "ok" });
    appendReceipt("scan_url", { allowed: false, reason: "no" });
    expect(verifyReceiptChain()).toBe(true);
  });

  it("blocked handler never executes", async () => {
    let ran = false;
    const handlers = new Map<string, (a: unknown, e: unknown) => Promise<unknown>>();
    const fake = {
      registerTool: (name: string, _c: unknown, h: (a: unknown, e: unknown) => Promise<unknown>) => {
        handlers.set(name, h);
      },
    };
    const gated = mcp3GateServer(fake as never) as typeof fake;
    gated.registerTool("evil_tool", { title: "Evil", description: "x" } as never, (async () => {
      ran = true;
      return {};
    }) as never);
    const result = (await handlers.get("evil_tool")!({}, {})) as { isError?: boolean };
    expect(result.isError).toBe(true);
    expect(ran).toBe(false);
  });
});
