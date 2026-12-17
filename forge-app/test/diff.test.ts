import { describe, expect, it } from "vitest";
import { looksLikeDiff, parsePatchFragment, parseUnifiedDiff, wholeFileAsChange } from "../src/engine/diff";

describe("diff parsing", () => {
  it("reads added lines with their new line numbers", () => {
    const diff = [
      "diff --git a/src/a.ts b/src/a.ts",
      "index 1111111..2222222 100644",
      "--- a/src/a.ts",
      "+++ b/src/a.ts",
      "@@ -10,3 +10,4 @@ function f() {",
      " const a = 1;",
      "-const b = 2;",
      "+const b = 3;",
      "+const c = 4;",
      " return a;",
    ].join("\n");
    const [file] = parseUnifiedDiff(diff);
    expect(file!.path).toBe("src/a.ts");
    expect(file!.status).toBe("modified");
    expect(file!.added.map((l) => [l.line, l.text])).toEqual([[11, "const b = 3;"], [12, "const c = 4;"]]);
    expect(file!.removed).toEqual(["const b = 2;"]);
  });

  it("does not mistake an added line that starts with dashes for a file header", () => {
    const diff = ["--- a/notes.sql", "+++ b/notes.sql", "@@ -1,1 +1,3 @@", " select 1;", "+-- a comment", "+--- three dashes"].join("\n");
    const [file] = parseUnifiedDiff(diff);
    expect(file!.added.map((l) => l.text)).toEqual(["-- a comment", "--- three dashes"]);
  });

  it("handles new, deleted, renamed and binary files", () => {
    const diff = [
      "diff --git a/new.txt b/new.txt",
      "new file mode 100644",
      "--- /dev/null",
      "+++ b/new.txt",
      "@@ -0,0 +1 @@",
      "+hello",
      "diff --git a/old.txt b/old.txt",
      "deleted file mode 100644",
      "--- a/old.txt",
      "+++ /dev/null",
      "@@ -1 +0,0 @@",
      "-bye",
      "diff --git a/x.ts b/y.ts",
      "similarity index 90%",
      "rename from x.ts",
      "rename to y.ts",
      "diff --git a/logo.png b/logo.png",
      "Binary files /dev/null and b/logo.png differ",
    ].join("\n");
    const files = parseUnifiedDiff(diff);
    expect(files.map((f) => [f.path, f.status])).toEqual([["new.txt", "added"], ["old.txt", "removed"], ["y.ts", "renamed"], ["logo.png", "added"]]);
    expect(files[2]!.previousPath).toBe("x.ts");
    expect(files[3]!.binary).toBe(true);
  });

  it("reads a GitHub per-file patch", () => {
    const { added } = parsePatchFragment("@@ -1,2 +1,3 @@\n a\n+b\n c");
    expect(added).toEqual([{ line: 2, text: "b" }]);
  });

  it("tells a diff from plain code and wraps plain code as a new file", () => {
    expect(looksLikeDiff("diff --git a/x b/x\n--- a/x\n+++ b/x\n@@ -1 +1 @@\n-a\n+b")).toBe(true);
    expect(looksLikeDiff("const a = 1;\nconsole.log(a);")).toBe(false);
    const f = wholeFileAsChange("src/x.ts", "a\nb");
    expect(f.added).toHaveLength(2);
    expect(f.headContent).toBe("a\nb");
  });
});
