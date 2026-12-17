/**
 * Shared types for the VibeScan review engine. The engine is pure TypeScript with no Forge imports, so it runs the
 * same way in a Forge function, in the tests and in any other Node program.
 */

export type Severity = "critical" | "high" | "medium" | "low" | "info";

export const SEVERITY_ORDER: Severity[] = ["critical", "high", "medium", "low", "info"];

export const severityRank = (s: Severity): number => SEVERITY_ORDER.indexOf(s);

/** Is `s` at least as serious as `floor`? */
export const atLeast = (s: Severity, floor: Severity): boolean => severityRank(s) <= severityRank(floor);

export function parseSeverity(value: unknown, fallback: Severity): Severity {
  if (typeof value !== "string") return fallback;
  const v = value.trim().toLowerCase();
  return (SEVERITY_ORDER as string[]).includes(v) ? (v as Severity) : fallback;
}

/** One line the change adds, numbered as in the new version of the file. */
export interface AddedLine {
  line: number;
  text: string;
}

/** One file in a change set, as the engine reads it. */
export interface ChangedFile {
  path: string;
  /** The path before a rename, when there was one. */
  previousPath?: string;
  status: "added" | "modified" | "removed" | "renamed";
  /** Lines the change adds, with their line numbers in the new file. */
  added: AddedLine[];
  /** Lines the change removes (text only). Used for dependency diffs. */
  removed: string[];
  /** The whole file after the change, when it could be fetched. Lets context-aware rules see the full file. */
  headContent?: string;
  binary?: boolean;
}

export type FindingSource = "secret" | "code" | "config" | "dependency";

export interface Finding {
  /** Stable id of the rule that fired, for example `secret.aws-secret-access-key`. */
  ruleId: string;
  title: string;
  severity: Severity;
  category: string;
  source: FindingSource;
  path: string;
  /** Line in the new version of the file, when the finding is tied to one. */
  line?: number;
  /** The flagged line with any secret-like value masked. Never a raw secret. */
  snippet?: string;
  /** Extra evidence (masked). */
  evidence?: string;
  description: string;
  solution: string;
  cweId?: string;
  cvss?: number;
  /** 0-100: how sure the rule is that this is a real problem and not a false positive. */
  confidence: number;
  /** Short stable hash of rule, file and code, used to avoid filing the same Jira issue twice. */
  fingerprint: string;
  /** Extra links: an advisory, the CWE page. */
  references?: string[];
}

export interface DependencyChange {
  ecosystem: "npm" | "PyPI" | "Go";
  name: string;
  /** The version or range as written. */
  spec: string;
  /** A concrete version to check advisories against (the lowest version the range allows), when one can be read. */
  version?: string;
  path: string;
  line?: number;
  dev?: boolean;
}

export interface ScanTarget {
  kind: "github-pr" | "bitbucket-pr" | "snippet" | "diff" | "demo";
  url?: string;
  title?: string;
  author?: string;
  repository?: string;
  sourceBranch?: string;
  targetBranch?: string;
  headCommit?: string;
}

export type Verdict = "block" | "review" | "pass";

export interface ScanStats {
  filesInChange: number;
  filesScanned: number;
  filesSkipped: number;
  linesAdded: number;
  dependenciesChecked: number;
  bySeverity: Record<Severity, number>;
  durationMs: number;
}

export interface ScanReport {
  id: string;
  createdAt: string;
  target: ScanTarget;
  verdict: Verdict;
  /** 0-100, higher is safer. */
  score: number;
  grade: "A" | "B" | "C" | "D" | "F";
  headline: string;
  findings: Finding[];
  stats: ScanStats;
  /** Plain notes on what could not be checked (a file too large, the advisory database unreachable). */
  notes: string[];
}
