import { createHash } from "node:crypto";

/**
 * MCP3 gate for SecScan's own MCP endpoint.
 *
 * Barrier outside the model, before tool execution:
 * - default-deny allowlist: only named tools may run;
 * - hash-pins: each tool's whole definition (name, title, description,
 *   annotations, and the input parameter shape) is SHA-256 pinned on first
 *   registration (TOFU); a later registration whose definition drifted is
 *   denied at call time, never executed;
 * - argument policy: secret-shaped values and non-http(s) scan targets are
 *   denied before the handler runs (zero packets to the target on deny);
 * - hash-chained receipts: every allow/deny appends a receipt chained to the
 *   previous receipt hash.
 *
 * Ownership/auth are unchanged: this gate sits inside the existing token
 * authentication and the handlers' own ownership checks.
 */

export const MCP3_ALLOWED_TOOLS = new Set([
  "verify_gate",
  "scan_url",
  "get_scan_status",
  "get_report",
  "list_recent_scans",
  "list_verified_domains",
  "get_account",
  "start_domain_verification",
  "check_domain_verification",
  "list_monitors",
  "add_monitor",
  "monitor_scan_now",
  "dismiss_finding",
]);

const pins = new Map<string, string>();
let lastReceiptHash = "0".repeat(64);
const receipts: Array<Record<string, unknown>> = [];

export function toolDefinitionHash(name: string, title: unknown, description: unknown): string {
  return toolDefinitionObjectHash(name, { title, description });
}

function zodTypeName(value: unknown): string {
  const o = value as { _zod?: { def?: { type?: string } }; _def?: { typeName?: string }; constructor?: { name?: string } } | null;
  return o?._zod?.def?.type ?? o?._def?.typeName ?? o?.constructor?.name ?? "unknown";
}

/**
 * Hash a whole tool definition: name, title, description, annotations, and
 * the input parameter shape (parameter names + their zod types), so adding,
 * removing or retyping a parameter — or flipping an annotation — is drift.
 */
export function toolDefinitionObjectHash(
  name: string,
  config: { title?: unknown; description?: unknown; annotations?: unknown; inputSchema?: unknown },
): string {
  const shape = (config?.inputSchema ?? {}) as Record<string, unknown>;
  const params = Object.keys(shape).sort().map((key) => [key, zodTypeName(shape[key])]);
  return createHash("sha256")
    .update(JSON.stringify({
      name,
      title: config?.title ?? "",
      description: config?.description ?? "",
      annotations: config?.annotations ?? null,
      params,
    }))
    .digest("hex");
}

function pinHash(name: string, hash: string): boolean {
  const existing = pins.get(name);
  if (existing === undefined) {
    pins.set(name, hash);
    return true;
  }
  return existing === hash;
}

/** Pin on first sight; returns false when a later definition drifted. */
export function pinToolDefinition(name: string, title: unknown, description: unknown): boolean {
  return pinHash(name, toolDefinitionHash(name, title, description));
}

/** Pin a whole tool definition (see {@link toolDefinitionObjectHash}) on first sight. */
export function pinToolDefinitionObject(
  name: string,
  config: { title?: unknown; description?: unknown; annotations?: unknown; inputSchema?: unknown },
): boolean {
  return pinHash(name, toolDefinitionObjectHash(name, config));
}

const SECRET_SHAPED = /(sk-[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|-----BEGIN [A-Z ]*PRIVATE KEY-----)/;

export interface GateDecision {
  allowed: boolean;
  reason: string;
}

export function evaluateCall(name: string, args: unknown): GateDecision {
  if (!MCP3_ALLOWED_TOOLS.has(name)) {
    return { allowed: false, reason: `tool not in MCP3 allowlist: ${name}` };
  }
  const serialized = JSON.stringify(args ?? {});
  if (SECRET_SHAPED.test(serialized)) {
    return { allowed: false, reason: "secret-shaped value in arguments (secret-egress)" };
  }
  if (name === "scan_url" || name === "add_monitor") {
    const url = (args as { url?: unknown } | null)?.url;
    if (typeof url === "string" && !/^https?:\/\//i.test(url)) {
      return { allowed: false, reason: "scan target must be http(s)" };
    }
  }
  return { allowed: true, reason: "allowlisted, pin ok, policy ok" };
}

export function appendReceipt(name: string, decision: GateDecision): string {
  const receipt = {
    tool: name,
    allowed: decision.allowed,
    reason: decision.reason,
    prev: lastReceiptHash,
    at: new Date().toISOString(),
  };
  const hash = createHash("sha256").update(JSON.stringify(receipt)).digest("hex");
  receipts.push({ ...receipt, hash });
  if (receipts.length > 1000) receipts.shift();
  lastReceiptHash = hash;
  return hash;
}

/** Snapshot of the TOFU definition pins (tool name → definition hash). */
export function gatePinStatus(): Record<string, string> {
  return Object.fromEntries(pins);
}

/** The most recent gate receipts, oldest first, capped at `limit` (default 50). */
export function gateReceipts(limit = 50): Array<Record<string, unknown>> {
  const n = Math.max(1, Math.min(200, Math.trunc(limit) || 50));
  return receipts.slice(-n).map((r) => ({ ...r }));
}

export function verifyReceiptChain(): boolean {
  // Chain is verified from the retained window; each receipt links to prev.
  for (let i = 1; i < receipts.length; i++) {
    if (receipts[i].prev !== receipts[i - 1].hash) return false;
  }
  return true;
}

/**
 * Wrap a McpServer so every registerTool call is pinned and every handler
 * runs only after the gate allows it. Denied calls return an MCP error
 * result and the real handler never executes.
 */
export function mcp3GateServer<T extends { registerTool: (...a: never[]) => unknown }>(server: T): T {
  const original = server.registerTool.bind(server) as (...a: unknown[]) => unknown;
  (server as { registerTool: unknown }).registerTool = (
    name: string,
    config: { title?: unknown; description?: unknown; annotations?: unknown; inputSchema?: unknown },
    handler: (args: unknown, extra: unknown) => Promise<unknown>,
  ) => {
    const pinOk = pinToolDefinitionObject(name, config);
    const gated = async (args: unknown, extra: unknown) => {
      const decision = pinOk
        ? evaluateCall(name, args)
        : { allowed: false, reason: `tool definition drifted from MCP3 pin: ${name}` };
      appendReceipt(name, decision);
      if (!decision.allowed) {
        return {
          content: [{ type: "text", text: `MCP3 blocked this call before execution: ${decision.reason}` }],
          isError: true,
        };
      }
      return handler(args, extra);
    };
    return original(name, config, gated);
  };
  return server;
}
