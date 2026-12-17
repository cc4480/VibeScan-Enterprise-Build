import { describe, expect, it } from "vitest";
import { bitbucketAuthHeader, loadPullRequest, parsePullRequestUrl, SourceError } from "../src/sources/pullRequests";
import { fakeHttp } from "./helpers";

describe("pull request links", () => {
  it("parses GitHub and Bitbucket links and short forms", () => {
    expect(parsePullRequestUrl("https://github.com/acme/api/pull/42/files")).toMatchObject({ provider: "github", owner: "acme", repo: "api", number: 42 });
    expect(parsePullRequestUrl("https://bitbucket.org/team/web/pull-requests/7/overview")).toMatchObject({ provider: "bitbucket", owner: "team", repo: "web", number: 7 });
    expect(parsePullRequestUrl("acme/api#3")).toMatchObject({ provider: "github", number: 3 });
    expect(parsePullRequestUrl("bitbucket:team/web#9")).toMatchObject({ provider: "bitbucket", number: 9 });
  });
  it("rejects anything else", () => {
    for (const bad of ["", "https://github.com/acme/api", "https://evil.example/acme/api/pull/1", "https://github.com/acme/api/pull/0", "javascript:alert(1)"]) {
      expect(parsePullRequestUrl(bad)).toBeNull();
    }
  });
  it("builds Basic auth for user:secret and Bearer otherwise", () => {
    expect(bitbucketAuthHeader("me@example.com:tok").Authorization).toBe(`Basic ${Buffer.from("me@example.com:tok").toString("base64")}`);
    expect(bitbucketAuthHeader("abc").Authorization).toBe("Bearer abc");
    expect(bitbucketAuthHeader(undefined)).toEqual({});
  });
});

describe("GitHub", () => {
  const ref = parsePullRequestUrl("https://github.com/acme/api/pull/5")!;
  it("reads the pull request, its files and their new content", async () => {
    const http = fakeHttp([
      { match: /api\.github\.com\/repos\/acme\/api\/pulls\/5$/, body: { title: "Add login", html_url: ref.url, user: { login: "dev" }, head: { ref: "feat", sha: "abc123", repo: { full_name: "dev/api" } }, base: { ref: "main" }, changed_files: 2 } },
      { match: /pulls\/5\/files\?per_page=100&page=1$/, body: [{ filename: "src/login.ts", status: "added", patch: "@@ -0,0 +1,2 @@\n+const a = 1;\n+export default a;" }, { filename: "img.png", status: "added", changes: 0 }] },
      { match: /raw\.githubusercontent\.com\/dev\/api\/abc123\/src\/login\.ts$/, body: "const a = 1;\nexport default a;" },
    ]);
    const pr = await loadPullRequest(ref, { http, tokens: { github: "t0k" } });
    expect(pr.target).toMatchObject({ kind: "github-pr", title: "Add login", author: "dev", sourceBranch: "feat", targetBranch: "main" });
    expect(pr.files[0]!.added).toHaveLength(2);
    expect(pr.files[0]!.headContent).toContain("export default");
    expect(pr.files[1]!.binary).toBe(true);
    expect(http.calls[0]!.headers.Authorization).toBe("Bearer t0k");
  });
  it("falls back to the public diff when the anonymous quota is used up", async () => {
    const http = fakeHttp([
      { match: /api\.github\.com/, status: 403, body: {} },
      { match: /github\.com\/acme\/api\/pull\/5\.diff$/, body: "diff --git a/a.ts b/a.ts\n--- a/a.ts\n+++ b/a.ts\n@@ -1 +1,2 @@\n x\n+y" },
    ]);
    const pr = await loadPullRequest(ref, { http });
    expect(pr.files[0]!.added).toEqual([{ line: 2, text: "y" }]);
    expect(pr.notes.join(" ")).toMatch(/quota/);
  });
  it("explains a missing or private repository", async () => {
    const http = fakeHttp([]);
    await expect(loadPullRequest(ref, { http })).rejects.toThrow(SourceError);
    await expect(loadPullRequest(ref, { http })).rejects.toThrow(/private/);
  });
});

describe("Bitbucket", () => {
  it("reads the pull request diff and source files", async () => {
    const ref = parsePullRequestUrl("https://bitbucket.org/team/web/pull-requests/7")!;
    const http = fakeHttp([
      { match: /pullrequests\/7\/diff$/, body: "diff --git a/app.py b/app.py\n--- a/app.py\n+++ b/app.py\n@@ -1 +1,2 @@\n import os\n+print(1)" },
      { match: /pullrequests\/7$/, body: { title: "Fix", author: { display_name: "Sam" }, source: { branch: { name: "fix" }, commit: { hash: "deadbeef" }, repository: { full_name: "team/web" } }, destination: { branch: { name: "main" } }, links: { html: { href: ref.url } } } },
      { match: /src\/deadbeef\/app\.py$/, body: "import os\nprint(1)" },
    ]);
    const pr = await loadPullRequest(ref, { http });
    expect(pr.target).toMatchObject({ kind: "bitbucket-pr", author: "Sam", sourceBranch: "fix" });
    expect(pr.files[0]!.headContent).toBe("import os\nprint(1)");
  });
});
