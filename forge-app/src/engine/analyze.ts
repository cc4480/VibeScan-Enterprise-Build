/**
 * Runs the VibeScan rule modules over one changed file and keeps only what the change introduces.
 *
 * Secrets are matched position by position, so a match counts only when it sits on an added line. The code and
 * configuration rules judge a whole file, so they are run twice: on the file after the change and on the same file
 * with the added lines taken out. A rule that fires on the first and not the second was triggered by this change.
 * When the full file could not be fetched, the rules read the added lines alone.
 */
import type { ChangedFile, Finding, FindingSource, Severity } from "./types";
import { SECRET_PATTERNS } from "./rules/secret-pattern-data";
import { isPlaceholderToken } from "./rules/secretPlaceholders";
import { CODE_RULES } from "./rules/repoCheckCode";
import { ciConfigFindings } from "./rules/repoCheckCi";
import { isTestOrExamplePath, namesItselfFake, NOT_THE_PROJECTS_OWN, type RepoRef } from "./rules/repoFinding";
import type { ScanVulnerability } from "./rules/scanner";
import { fingerprint, maskLine, maskValue, normaliseCode } from "./mask";

const REF: RepoRef = { owner: "change", repo: "under-review" };

/** Files larger than this are read from their added lines only. */
export const MAX_FILE_BYTES = 400_000;

export const slug = (s: string): string =>
  s
    .replace(/\s*\((?:in a test or example file|looks like a development default|a value that looks deliberately fake|in source repository)\)$/i, "")
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-|-$/g, "")
    .slice(0, 60);

/** Text the rules read, and a map from its line numbers back to line numbers in the new file. */
interface View {
  text: string;
  /** realLine[i] is the new-file line number of view line i + 1. */
  realLine: number[];
  /** View line numbers (1-based) that the change adds. */
  addedViewLines: Set<number>;
}

function fullView(file: ChangedFile): View {
  const lines = (file.headContent ?? "").split(/\r?\n/);
  const added = new Set(file.added.map((a) => a.line));
  return { text: lines.join("\n"), realLine: lines.map((_, i) => i + 1), addedViewLines: added };
}

function addedOnlyView(file: ChangedFile): View {
  return {
    text: file.added.map((a) => a.text).join("\n"),
    realLine: file.added.map((a) => a.line),
    addedViewLines: new Set(file.added.map((_, i) => i + 1)),
  };
}

/** The new file with the added lines taken out: close to the file before the change. */
function withoutAdded(file: ChangedFile): string {
  if (file.headContent === undefined) return "";
  const added = new Set(file.added.map((a) => a.line));
  return file.headContent
    .split(/\r?\n/)
    .filter((_, i) => !added.has(i + 1))
    .join("\n");
}

const lineAt = (text: string, index: number): number => {
  let n = 1;
  for (let i = 0; i < index && i < text.length; i++) if (text.charCodeAt(i) === 10) n++;
  return n;
};

function viewLineText(view: View, viewLine: number): string {
  return view.text.split("\n")[viewLine - 1] ?? "";
}

function usableView(file: ChangedFile): View {
  return file.headContent !== undefined && file.headContent.length <= MAX_FILE_BYTES ? fullView(file) : addedOnlyView(file);
}

function demote(f: Finding, why: "test-file" | "named-fake"): Finding {
  return {
    ...f,
    title: `${f.title} ${why === "test-file" ? "(in a test or example file)" : "(value looks deliberately fake)"}`,
    severity: "info",
    confidence: 40,
    description: `${f.description} ${
      why === "test-file"
        ? "It is in a test, mock, example or documentation file, where a fake value is the usual reason, so it is shown as information."
        : "The code around it calls it fake (dummy, fixture, example, mock), so it is shown as information."
    } If it is a real credential or the setup of a live service, treat it as a real finding.`,
  };
}

// ── Secrets ─────────────────────────────────────────────────────────────────────────────────────────────────────

const GLOBAL_PATTERNS = SECRET_PATTERNS.map((p) => ({
  ...p,
  global: new RegExp(p.pattern.source, p.pattern.flags.includes("g") ? p.pattern.flags : `${p.pattern.flags}g`),
}));

export function secretFindings(file: ChangedFile): Finding[] {
  const view = usableView(file);
  const out: Finding[] = [];
  const seen = new Set<string>();
  for (const p of GLOBAL_PATTERNS) {
    p.global.lastIndex = 0;
    let guard = 0;
    for (const m of view.text.matchAll(p.global)) {
      if (++guard > 50) break;
      const match = m[0];
      if (match.length === 0) continue;
      const index = m.index ?? 0;
      const vLine = lineAt(view.text, index + match.search(/\S|$/));
      if (!view.addedViewLines.has(vLine)) continue;
      const before = view.text.slice(Math.max(0, index - 60), index);
      if (p.validate && !p.validate(match, before)) continue;
      if (!p.skipPlaceholderCheck && isPlaceholderToken(match)) continue;
      const realLine = view.realLine[vLine - 1];
      const key = `${p.name}|${realLine}`;
      if (seen.has(key)) continue;
      seen.add(key);
      const lineText = viewLineText(view, vLine);
      let f: Finding = {
        ruleId: `secret.${slug(p.name)}`,
        title: p.name,
        severity: p.severity,
        category: "Exposed Secrets / Credentials",
        source: "secret",
        path: file.path,
        ...(realLine !== undefined ? { line: realLine } : {}),
        snippet: maskLine(lineText.trim(), [match]),
        evidence: `Matched value: ${maskValue(match.replace(/^[^A-Za-z0-9-]+/, ""))}`,
        description: p.description,
        solution: p.solution,
        cweId: p.cweId,
        ...(p.cvssScore !== undefined ? { cvss: p.cvssScore } : {}),
        confidence: p.severity === "info" ? 50 : 85,
        fingerprint: fingerprint("secret", p.name, file.path, normaliseCode(maskLine(lineText))),
        references: [cweLink(p.cweId)],
      };
      if (isTestOrExamplePath(file.path) || NOT_THE_PROJECTS_OWN.test(file.path)) f = demote(f, "test-file");
      else if (namesItselfFake(view.text.slice(Math.max(0, index - 80), index))) f = demote(f, "named-fake");
      out.push(f);
    }
  }
  return out;
}

// ── Code and configuration rules ────────────────────────────────────────────────────────────────────────────────

/** Pull a searchable piece of code out of a rule's detail text ("Code: jwt.sign(…", "Variable: VITE_X", "Rule: allow …"). */
function anchorsFrom(detail: string): string[] {
  const out: string[] = [];
  for (const line of detail.split("\n")) {
    const m = /^(?:Code|Variable|Rule|Line|Step|Image|Action|Service|Port|Mount|Run|Command|Uses|Key|Setting|Expression)\s*:\s*(.+)$/i.exec(line.trim());
    const body = (m ? m[1]! : line).replace(/<\d+-character literal>.*$/, "").replace(/….*$/, "").replace(/[.]+$/, "").trim();
    if (body.length >= 4) out.push(body.slice(0, 40));
    const vars = /Variables set:\s*([A-Z0-9_]+)/.exec(line);
    if (vars) out.push(vars[1]!);
  }
  return out;
}

/** Where to look for findings whose detail carries no code (matched on the finding's title). */
const LINE_HINTS: Array<[RegExp, RegExp]> = [
  [/pull_request_target|Pull-Request Code/i, /pull_request_target/],
  [/write-all/i, /permissions\s*:\s*write-all/],
  [/Prints a Secret/i, /\$\{\{\s*secrets\./],
  [/pipes a download/i, /\b(?:curl|wget)\b.*\|\s*(?:ba|z)?sh\b/],
  [/base image|Runs as Root/i, /^\s*FROM\s/i],
];

function locate(view: View, detail: string, title = ""): number | undefined {
  const lines = view.text.split("\n");
  const firstAdded = [...view.addedViewLines].sort((a, b) => a - b)[0];
  for (const [nameRe, lineRe] of LINE_HINTS) {
    if (!nameRe.test(title)) continue;
    const hit = lines.findIndex((l, i) => view.addedViewLines.has(i + 1) && lineRe.test(l));
    if (hit >= 0) return view.realLine[hit];
  }
  for (const anchor of anchorsFrom(detail)) {
    const needle = anchor.replace(/\s+/g, " ");
    const hits: number[] = [];
    lines.forEach((l, i) => {
      if (l.replace(/\s+/g, " ").includes(needle)) hits.push(i + 1);
    });
    const onAdded = hits.find((h) => view.addedViewLines.has(h));
    if (onAdded !== undefined) return view.realLine[onAdded - 1];
    if (hits.length > 0 && firstAdded !== undefined) return view.realLine[firstAdded - 1];
  }
  return firstAdded !== undefined ? view.realLine[firstAdded - 1] : undefined;
}

const cweLink = (cwe?: string | null): string => {
  const n = /CWE-(\d+)/.exec(cwe ?? "")?.[1];
  return n ? `https://cwe.mitre.org/data/definitions/${n}.html` : "https://cwe.mitre.org/";
};

function toFinding(v: ScanVulnerability, source: FindingSource, file: ChangedFile, view: View, detail: string): Finding {
  const line = locate(view, detail, v.name);
  const viewIndex = line !== undefined ? view.realLine.indexOf(line) : -1;
  const lineText = viewIndex >= 0 ? viewLineText(view, viewIndex + 1) : "";
  const evidence = detail
    .split("\n")
    .filter((l) => !/^File:/.test(l))
    .map((l) => maskLine(l))
    .join("\n")
    .trim();
  return {
    ruleId: `${source}.${slug(v.name)}`,
    title: v.name,
    severity: v.severity as Severity,
    category: v.category,
    source,
    path: file.path,
    ...(line !== undefined ? { line } : {}),
    ...(lineText ? { snippet: maskLine(lineText.trim()) } : {}),
    ...(evidence ? { evidence } : {}),
    description: v.description,
    solution: v.solution,
    ...(v.cweId ? { cweId: v.cweId } : {}),
    ...(v.cvssScore !== null && v.cvssScore !== undefined ? { cvss: v.cvssScore } : {}),
    confidence: v.confidence ?? 60,
    fingerprint: fingerprint(source, v.name, file.path, normaliseCode(maskLine(lineText))),
    references: [cweLink(v.cweId)],
  };
}

/** Code-pattern rules. Each returns at most one hit per file. */
export function codeFindings(file: ChangedFile): Finding[] {
  const view = usableView(file);
  const base = file.headContent !== undefined && file.headContent.length <= MAX_FILE_BYTES ? withoutAdded(file) : "";
  const out: Finding[] = [];
  for (const rule of CODE_RULES) {
    let hit: ReturnType<typeof rule.test>;
    try {
      hit = rule.test(file.path, view.text);
    } catch {
      continue;
    }
    if (!hit) continue;
    if (base && rule.test(file.path, base)) continue; // already there before this change
    const v: ScanVulnerability = {
      id: "",
      name: rule.name,
      severity: hit.deliberate ? "info" : rule.severity,
      category: rule.category,
      description: rule.description,
      solution: rule.solution,
      cweId: rule.cweId,
      cvssScore: hit.deliberate ? 0 : rule.cvssScore,
      confidence: hit.deliberate ? 40 : rule.confidence,
    };
    const detail = hit.deliberate ? `${hit.detail}\nNearby code says this is intended ("${hit.deliberate}").` : hit.detail;
    out.push(toFinding(v, "code", file, view, detail));
  }
  return out;
}

/** Workflow, Dockerfile, compose, Firebase rules and Supabase config rules. */
export function configFindings(file: ChangedFile): Finding[] {
  const view = usableView(file);
  const head = ciConfigFindings([{ path: file.path, content: view.text }], REF);
  if (head.length === 0) return [];
  const baseText = file.headContent !== undefined && file.headContent.length <= MAX_FILE_BYTES ? withoutAdded(file) : "";
  const baseNames = new Set(baseText ? ciConfigFindings([{ path: file.path, content: baseText }], REF).map((v) => v.name) : []);
  return head
    .filter((v) => !baseNames.has(v.name))
    .map((v) => {
      const detail = (v.evidence ?? "").split("\n").filter((l) => !/^File:/.test(l)).join("\n");
      return toFinding(v, "config", file, view, detail);
    });
}

/** Files the rules never read: lockfiles, minified bundles, images and the like. */
export function isSkippedPath(path: string): boolean {
  return (
    /(?:^|\/)(?:package-lock\.json|yarn\.lock|pnpm-lock\.yaml|bun\.lockb?|poetry\.lock|Pipfile\.lock|Cargo\.lock|go\.sum|composer\.lock|Gemfile\.lock)$/i.test(path) ||
    /\.(?:min\.(?:js|css)|map|png|jpe?g|gif|webp|ico|svg|pdf|zip|gz|tgz|jar|woff2?|ttf|eot|mp[34]|mov|wasm|exe|dll|so|dylib|bin)$/i.test(path) ||
    /(?:^|\/)(?:node_modules|vendor|dist|build|\.next|coverage)\//.test(path)
  );
}

export function analyseFile(file: ChangedFile): Finding[] {
  if (file.status === "removed" || file.binary || file.added.length === 0 || isSkippedPath(file.path)) return [];
  const findings = [...secretFindings(file), ...codeFindings(file), ...configFindings(file)];
  return findings.map((f) => (f.source !== "secret" && f.severity !== "info" && isTestOrExamplePath(file.path) ? demote(f, "test-file") : f));
}
