/**
 * The scan: changed files in, a scored and ranked report out.
 */
import { randomUUID } from "node:crypto";
import type { ChangedFile, Finding, ScanReport, ScanTarget, Severity, Verdict } from "./types";
import { SEVERITY_ORDER, severityRank } from "./types";
import { analyseFile, isSkippedPath } from "./analyze";
import { dependencyChanges, installScriptFindings, osvFindings, staticDependencyFindings, type HttpFetch } from "./deps";

export interface ScanOptions {
  /** HTTP client for the OSV advisory lookup. Leave out to skip it (the report then says so). */
  http?: HttpFetch;
  /** Notes from fetching the change (files skipped, contents unavailable). */
  notes?: string[];
  /** Files in the change that were not passed in (over the size limit). */
  filesOmitted?: number;
  now?: () => Date;
}

/** Severity weights for the score: a confirmed critical costs 35 points, an info finding nothing. */
const WEIGHT: Record<Severity, number> = { critical: 35, high: 15, medium: 6, low: 2, info: 0 };

export function scoreFindings(findings: Finding[]): number {
  const loss = findings.reduce((sum, f) => sum + WEIGHT[f.severity] * (Math.max(20, Math.min(100, f.confidence)) / 100), 0);
  return Math.max(0, Math.round(100 - loss));
}

export function gradeFor(score: number): ScanReport["grade"] {
  return score >= 90 ? "A" : score >= 75 ? "B" : score >= 60 ? "C" : score >= 40 ? "D" : "F";
}

export function verdictFor(findings: Finding[]): Verdict {
  if (findings.some((f) => f.severity === "critical" || (f.severity === "high" && f.confidence >= 70))) return "block";
  if (findings.some((f) => f.severity === "high" || f.severity === "medium")) return "review";
  return "pass";
}

function headline(verdict: Verdict, findings: Finding[], target: ScanTarget): string {
  const what = target.kind === "github-pr" || target.kind === "bitbucket-pr" ? "This pull request" : target.kind === "demo" ? "The demo change" : "This code";
  const serious = findings.filter((f) => f.severity === "critical" || f.severity === "high");
  if (verdict === "block") {
    const lead = serious[0]!;
    return `${what} should not merge yet: ${serious.length} serious issue${serious.length === 1 ? "" : "s"}, led by "${lead.title}" in ${lead.path}${lead.line ? `:${lead.line}` : ""}.`;
  }
  if (verdict === "review") {
    const n = findings.filter((f) => f.severity !== "info" && f.severity !== "low").length;
    return `${what} needs a closer look: ${n} issue${n === 1 ? "" : "s"} worth checking before merge.`;
  }
  const minor = findings.filter((f) => f.severity === "low").length;
  return minor ? `${what} looks safe to merge, with ${minor} minor note${minor === 1 ? "" : "s"}.` : `${what} looks safe to merge: no security issues found in the added code.`;
}

/** Rank: severity, then confidence, then file and line, so the report reads top-down by importance. */
export function rankFindings(findings: Finding[]): Finding[] {
  return [...findings].sort(
    (a, b) => severityRank(a.severity) - severityRank(b.severity) || b.confidence - a.confidence || a.path.localeCompare(b.path) || (a.line ?? 0) - (b.line ?? 0),
  );
}

/** One finding per rule, file and line: two patterns that see the same key say the same thing. */
export function dedupe(findings: Finding[]): Finding[] {
  const best = new Map<string, Finding>();
  for (const f of findings) {
    const key = f.source === "secret" ? `secret|${f.path}|${f.line}` : `${f.ruleId}|${f.path}|${f.line ?? ""}`;
    const prev = best.get(key);
    if (!prev || severityRank(f.severity) < severityRank(prev.severity) || (f.severity === prev.severity && f.confidence > prev.confidence)) best.set(key, f);
  }
  return [...best.values()];
}

export async function scanChange(files: ChangedFile[], target: ScanTarget, options: ScanOptions = {}): Promise<ScanReport> {
  const started = Date.now();
  const notes = [...(options.notes ?? [])];
  let findings: Finding[] = [];
  let scanned = 0;
  let skipped = options.filesOmitted ?? 0;

  for (const file of files) {
    if (file.status === "removed" || file.binary || isSkippedPath(file.path) || file.added.length === 0) {
      skipped++;
      continue;
    }
    scanned++;
    try {
      findings.push(...analyseFile(file));
    } catch (e) {
      notes.push(`${file.path} could not be analysed (${e instanceof Error ? e.message : "unknown error"}).`);
    }
  }

  const deps = files.filter((f) => f.status !== "removed").flatMap((f) => dependencyChanges(f));
  for (const f of files) findings.push(...installScriptFindings(f));
  for (const d of deps) findings.push(...staticDependencyFindings(d));
  if (deps.length > 0) {
    if (options.http) {
      const osv = await osvFindings(deps, options.http);
      findings.push(...osv.findings);
      if (osv.note) notes.push(osv.note);
    } else {
      notes.push("New dependencies were not checked against the OSV advisory database in this run.");
    }
  }

  findings = rankFindings(dedupe(findings));
  const bySeverity = Object.fromEntries(SEVERITY_ORDER.map((s) => [s, findings.filter((f) => f.severity === s).length])) as Record<Severity, number>;
  const score = scoreFindings(findings);
  const verdict = verdictFor(findings);
  return {
    id: randomUUID(),
    createdAt: (options.now ?? (() => new Date()))().toISOString(),
    target,
    verdict,
    score,
    grade: gradeFor(score),
    headline: headline(verdict, findings, target),
    findings,
    stats: {
      filesInChange: files.length + (options.filesOmitted ?? 0),
      filesScanned: scanned,
      filesSkipped: skipped,
      linesAdded: files.reduce((n, f) => n + (f.status === "removed" ? 0 : f.added.length), 0),
      dependenciesChecked: deps.length,
      bySeverity,
      durationMs: Date.now() - started,
    },
    notes,
  };
}
