/**
 * Unified diff parsing. Reads `git diff` output (Bitbucket's /diff endpoint, GitHub's .diff, a pasted diff) and
 * GitHub's per-file `patch` fragments (hunks with no file header) into ChangedFile records with the line numbers of
 * every added line in the new version of the file.
 */
import type { AddedLine, ChangedFile } from "./types";

const HUNK = /^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@/;

/** Strip the a/ or b/ prefix git puts on paths, and the quotes it adds around paths with unusual characters. */
function cleanPath(raw: string): string {
  let p = raw.trim();
  if (p.startsWith('"') && p.endsWith('"')) p = p.slice(1, -1).replace(/\\"/g, '"').replace(/\\\\/g, "\\");
  if (p === "/dev/null") return p;
  return p.replace(/^[ab]\//, "");
}

/** Parse the hunks of one file (the lines after its header). Used for whole diffs and for GitHub patch fragments. */
export function parseHunks(lines: string[]): { added: AddedLine[]; removed: string[] } {
  const added: AddedLine[] = [];
  const removed: string[] = [];
  let newLine = 0;
  let inHunk = false;
  for (const raw of lines) {
    const h = HUNK.exec(raw);
    if (h) {
      newLine = Number(h[3]);
      inHunk = true;
      continue;
    }
    if (!inHunk) continue;
    if (raw.startsWith("\\")) continue; // "\ No newline at end of file"
    const mark = raw[0];
    const text = raw.slice(1);
    if (mark === "+") {
      added.push({ line: newLine, text });
      newLine++;
    } else if (mark === "-") {
      removed.push(text);
    } else if (mark === " " || raw === "") {
      newLine++;
    }
  }
  return { added, removed };
}

/** Parse one GitHub `patch` fragment (hunks only). */
export function parsePatchFragment(patch: string): { added: AddedLine[]; removed: string[] } {
  return parseHunks(patch.split(/\r?\n/));
}

/** Parse a complete unified diff with one or more files. Hunk line counts decide where a hunk ends, so a removed line
 * that itself starts with "-- " is never mistaken for the next file's header. */
export function parseUnifiedDiff(diff: string): ChangedFile[] {
  const lines = diff.split(/\r?\n/);
  const files: ChangedFile[] = [];
  interface Pending { body: string[]; oldPath?: string; newPath?: string; binary: boolean; renameFrom?: string; renameTo?: string; deleted: boolean; created: boolean }
  let current: Pending | null = null;
  let oldLeft = 0;
  let newLeft = 0;

  const flush = () => {
    if (!current) return;
    const { added, removed } = parseHunks(current.body);
    const newPath = current.renameTo ?? current.newPath;
    const oldPath = current.renameFrom ?? current.oldPath;
    const path = newPath && newPath !== "/dev/null" ? newPath : oldPath ?? "unknown";
    let status: ChangedFile["status"] = "modified";
    if (current.deleted || newPath === "/dev/null") status = "removed";
    else if (current.created || oldPath === "/dev/null") status = "added";
    else if (oldPath && newPath && oldPath !== newPath) status = "renamed";
    files.push({
      path,
      ...(status === "renamed" && oldPath ? { previousPath: oldPath } : {}),
      status,
      added,
      removed,
      ...(current.binary ? { binary: true } : {}),
    });
    current = null;
  };
  const start = (): Pending => ({ body: [], binary: false, deleted: false, created: false });

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]!;
    // Inside a hunk: count lines until the hunk is used up.
    if (current && (oldLeft > 0 || newLeft > 0)) {
      current.body.push(line);
      const mark = line[0];
      if (mark === "+") newLeft--;
      else if (mark === "-") oldLeft--;
      else if (mark === "\\") {
        /* "\ No newline at end of file" does not count */
      } else {
        oldLeft--;
        newLeft--;
      }
      continue;
    }
    if (line.startsWith("diff --git ")) {
      flush();
      current = start();
      const m = /^diff --git "?a\/(.+?)"? "?b\/(.+?)"?$/.exec(line);
      if (m) {
        current.oldPath = cleanPath(m[1]!);
        current.newPath = cleanPath(m[2]!);
      }
      continue;
    }
    if (line.startsWith("--- ") && (lines[i + 1] ?? "").startsWith("+++ ")) {
      // A plain `diff -u` has no git header, so this line starts the file. After a git header it is part of it.
      if (!current || current.body.length > 0) {
        flush();
        current = start();
      }
      current.oldPath = cleanPath(line.slice(4).split("\t")[0]!);
      current.newPath = cleanPath(lines[i + 1]!.slice(4).split("\t")[0]!);
      i++;
      continue;
    }
    if (!current) continue;
    const h = HUNK.exec(line);
    if (h) {
      current.body.push(line);
      oldLeft = h[2] === undefined ? 1 : Number(h[2]);
      newLeft = h[4] === undefined ? 1 : Number(h[4]);
      continue;
    }
    if (line.startsWith("rename from ")) current.renameFrom = cleanPath(line.slice(12));
    else if (line.startsWith("rename to ")) current.renameTo = cleanPath(line.slice(10));
    else if (line.startsWith("deleted file mode")) current.deleted = true;
    else if (line.startsWith("new file mode")) current.created = true;
    else if (/^Binary files .* differ$/.test(line) || line.startsWith("GIT binary patch")) {
      current.binary = true;
      if (/^Binary files \/dev\/null and /.test(line)) current.created = true;
      else if (/ and \/dev\/null differ$/.test(line)) current.deleted = true;
    }
  }
  flush();
  return files;
}

/** Does this text look like a unified diff rather than plain source? */
export function looksLikeDiff(text: string): boolean {
  return /^diff --git /m.test(text) || (/^--- \S/m.test(text) && /^\+\+\+ \S/m.test(text) && HUNK.test(text.split(/\r?\n/).find((l) => l.startsWith("@@")) ?? ""));
}

/** Treat a whole file (pasted code, a new file) as a change that adds every line. */
export function wholeFileAsChange(path: string, content: string): ChangedFile {
  const added = content.split(/\r?\n/).map((text, i) => ({ line: i + 1, text }));
  return { path, status: "added", added, removed: [], headContent: content };
}
