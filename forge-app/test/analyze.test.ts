import { describe, expect, it } from "vitest";
import { scanChange } from "../src/engine/engine";
import { parseUnifiedDiff, wholeFileAsChange } from "../src/engine/diff";
import { maskLine, maskValue } from "../src/engine/mask";
import { addFileDiff, fake, filler } from "./helpers";

const target = { kind: "diff" as const, title: "test" };

describe("secrets", () => {
  it("finds a live Stripe key, masks it everywhere, and blocks the merge", async () => {
    const key = fake("sk_", "live_", filler(32, 3));
    const r = await scanChange(parseUnifiedDiff(addFileDiff("src/pay.ts", ["import Stripe from 'stripe';", `const stripe = new Stripe("${key}");`])), target);
    const f = r.findings.find((x) => x.title === "Stripe Live Secret Key Exposed");
    expect(f).toBeDefined();
    expect(f!.severity).toBe("critical");
    expect(f!.line).toBe(2);
    expect(r.verdict).toBe("block");
    expect(JSON.stringify(r)).not.toContain(key);
  });

  it("ignores placeholders and reads env vars as safe", async () => {
    const r = await scanChange(
      parseUnifiedDiff(addFileDiff("src/pay.ts", ['const a = new Stripe(process.env.STRIPE_SECRET_KEY);', `const b = "${fake("sk_", "live_", "x".repeat(24))}";`])),
      target,
    );
    expect(r.findings.filter((f) => f.source === "secret")).toHaveLength(0);
  });

  it("judges only added lines: a key already in the file is not this change's finding", async () => {
    const key = fake("ghp_", filler(36, 11));
    const head = [`const old = "${key}";`, "const added = 1;"].join("\n");
    const r = await scanChange([{ path: "src/a.ts", status: "modified", added: [{ line: 2, text: "const added = 1;" }], removed: [], headContent: head }], target);
    expect(r.findings).toHaveLength(0);
  });

  it("shows keys in test fixtures at a lower severity", async () => {
    const key = fake("sk_", "live_", filler(32, 5));
    const r = await scanChange(parseUnifiedDiff(addFileDiff("test/fixtures/pay.test.ts", [`const key = "${key}";`])), target);
    const f = r.findings.find((x) => x.source === "secret");
    expect(f).toBeDefined();
    expect(["medium", "low", "info"]).toContain(f!.severity);
  });
});

describe("code and configuration rules", () => {
  it("flags SQL built from request data on the added line", async () => {
    const r = await scanChange(
      parseUnifiedDiff(addFileDiff("src/routes.ts", ["app.get('/u', async (req, res) => {", "  const rows = await db.query(`SELECT * FROM users WHERE id = '${req.query.id}'`);", "  res.json(rows);", "});"])),
      target,
    );
    const f = r.findings.find((x) => x.ruleId === "code.sql-built-from-request-data-by-string-interpolation");
    expect(f?.line).toBe(2);
  });

  it("does not blame a change for a rule the file already broke", async () => {
    const head = ["app.get('/u', async (req, res) => {", "  const rows = await db.query(`SELECT * FROM users WHERE id = '${req.query.id}'`);", "  res.json(rows);", "  console.log('ok');", "});"].join("\n");
    const r = await scanChange([{ path: "src/routes.ts", status: "modified", added: [{ line: 4, text: "  console.log('ok');" }], removed: [], headContent: head }], target);
    expect(r.findings.filter((f) => f.source === "code")).toHaveLength(0);
  });

  it("flags a pull_request_target workflow that checks out the PR head", async () => {
    const wf = [
      "name: CI",
      "on:",
      "  pull_request_target:",
      "jobs:",
      "  build:",
      "    runs-on: ubuntu-latest",
      "    steps:",
      "      - uses: actions/checkout@v4",
      "        with:",
      "          ref: ${{ github.event.pull_request.head.sha }}",
      "      - run: npm test",
    ];
    const r = await scanChange([wholeFileAsChange(".github/workflows/ci.yml", wf.join("\n"))], target);
    const f = r.findings.find((x) => /pull-request-code/.test(x.ruleId));
    expect(f?.severity).toBe("high");
    expect(f?.line).toBe(3);
  });

  it("passes a clean pull_request workflow with a pinned checkout (no false positive)", async () => {
    const wf = [
      "name: CI",
      "on:",
      "  pull_request:",
      "jobs:",
      "  build:",
      "    runs-on: ubuntu-latest",
      "    steps:",
      "      - uses: actions/checkout@11bd71901bbe5b1630ceea73d2759731694514839",
      "      - run: npm ci",
      "      - run: npm test",
    ];
    const r = await scanChange([wholeFileAsChange(".github/workflows/ci.yml", wf.join("\n"))], target);
    expect(r.findings.filter((f) => f.path === ".github/workflows/ci.yml")).toEqual([]);
    expect(r.verdict).toBe("pass");
  });

  it("passes a clean change", async () => {
    const r = await scanChange(parseUnifiedDiff(addFileDiff("src/sum.ts", ["export const sum = (a: number, b: number) => a + b;"])), target);
    expect(r.verdict).toBe("pass");
    expect(r.grade).toBe("A");
    expect(r.score).toBe(100);
  });
});

describe("masking", () => {
  it("keeps a recognisable prefix only", () => {
    const v = fake("AKIA", "Q", filler(15, 2, "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"));
    expect(maskValue(v)).toBe(`${v.slice(0, 5)}…(20 chars)`);
  });
  it("masks credentials in URLs and quoted high-entropy strings, but not prose", () => {
    const url = fake("postgres://admin:", filler(16, 9), "@db.example.com:5432/app");
    expect(maskLine(`const u = "${url}";`)).not.toContain(filler(16, 9));
    expect(maskLine('const msg = "Please sign in to continue";')).toBe('const msg = "Please sign in to continue";');
  });
});
