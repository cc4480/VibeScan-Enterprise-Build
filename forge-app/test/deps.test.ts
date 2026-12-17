import { describe, expect, it } from "vitest";
import { scanChange } from "../src/engine/engine";
import { parseUnifiedDiff } from "../src/engine/diff";
import { dependencyChanges, typosquatTarget } from "../src/engine/deps";
import { fakeHttp } from "./helpers";

const pkgDiff = (deps: string[]) =>
  [
    "diff --git a/package.json b/package.json",
    "--- a/package.json",
    "+++ b/package.json",
    `@@ -1,4 +1,${4 + deps.length} @@`,
    " {",
    '   "name": "app",',
    '   "dependencies": {',
    ...deps.map((d) => `+    ${d},`),
    "   }",
  ].join("\n");

describe("dependencies", () => {
  it("reads added npm dependencies with their versions", () => {
    const [file] = parseUnifiedDiff(pkgDiff(['"lodash": "^4.17.20"', '"left-pad": "github:someone/left-pad"']));
    const deps = dependencyChanges(file!);
    expect(deps.map((d) => [d.name, d.version ?? null])).toEqual([["lodash", "4.17.20"], ["left-pad", null]]);
  });

  it("spots lookalike names of popular packages", () => {
    expect(typosquatTarget({ name: "expresss", ecosystem: "npm" })).toBe("express");
    expect(typosquatTarget({ name: "reqeusts", ecosystem: "PyPI" })).toBe("requests");
    expect(typosquatTarget({ name: "express", ecosystem: "npm" })).toBeUndefined();
  });

  it("reports OSV advisories and malicious packages", async () => {
    const http = fakeHttp([
      {
        match: /querybatch$/,
        method: "POST",
        body: (_u: string, init?: { body?: string }) => {
          const q = JSON.parse(init!.body!).queries as { package: { name: string } }[];
          return { results: q.map((x) => (x.package.name === "minimist" ? { vulns: [{ id: "GHSA-xvch-5gv4-984h" }] } : x.package.name === "evil-pkg" ? { vulns: [{ id: "MAL-2025-1" }] } : {})) };
        },
      },
      { match: /vulns\/GHSA-xvch-5gv4-984h$/, body: { id: "GHSA-xvch-5gv4-984h", summary: "Prototype Pollution in minimist", aliases: ["CVE-2021-44906"], database_specific: { severity: "CRITICAL" }, affected: [{ package: { name: "minimist", ecosystem: "npm" }, ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "1.2.6" }] }] }] } },
      { match: /vulns\/MAL-2025-1$/, body: { id: "MAL-2025-1", summary: "Malicious code in evil-pkg", affected: [{ package: { name: "evil-pkg", ecosystem: "npm" } }] } },
    ]);
    const r = await scanChange(parseUnifiedDiff(pkgDiff(['"minimist": "1.2.0"', '"evil-pkg": "1.0.0"'])), { kind: "diff" }, { http });
    const minimist = r.findings.find((f) => f.path === "package.json" && /minimist/.test(f.title));
    const evil = r.findings.find((f) => /evil-pkg/.test(f.title));
    expect(minimist?.severity).toBe("critical");
    expect(minimist?.solution).toMatch(/1\.2\.6/);
    expect(evil?.severity).toBe("critical");
    expect(r.notes).toEqual([]);
  });

  // Live OSV.dev check (one real advisory, not fake HTTP): run with VIBESCAN_LIVE_OSV=1.
  // minimist@1.2.0 is affected by GHSA-xvch-5gv4-984h / CVE-2021-44906, fixed in 1.2.6.
  describe.skipIf(!process.env.VIBESCAN_LIVE_OSV)("live OSV.dev", () => {
    it("flags a real known-vulnerable package version", async () => {
      const liveHttp = (async (url: string, init?: { method?: string; headers?: Record<string, string>; body?: string }) => {
        const res = await fetch(url, init);
        return { ok: res.ok, status: res.status, json: () => res.json(), text: () => res.text() };
      });
      const r = await scanChange(parseUnifiedDiff(pkgDiff(['"minimist": "1.2.0"'])), { kind: "diff" }, { http: liveHttp });
      const hit = r.findings.find((f) => /minimist/.test(f.title));
      expect(hit?.severity).toBe("critical");
      expect(JSON.stringify(r)).toMatch(/GHSA-xvch-5gv4-984h|CVE-2021-44906/);
      expect(r.notes.join(" ")).not.toMatch(/could not be checked/i);
    });
  });

  it("says so when OSV can't be reached, and still runs the other checks", async () => {
    const http = fakeHttp([{ match: /querybatch$/, status: 503, body: {} }]);
    const r = await scanChange(parseUnifiedDiff(pkgDiff(['"expresss": "^4.0.0"'])), { kind: "diff" }, { http });
    expect(r.findings.some((f) => f.ruleId === "dependency.possible-typosquat")).toBe(true);
    expect(r.notes.join(" ")).toMatch(/503/);
  });
});
