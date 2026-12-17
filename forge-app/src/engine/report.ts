/**
 * Turning a ScanReport into what people read: a compact result for the Rovo agent and MCP clients, Markdown for a
 * pull-request comment, and Atlassian Document Format (ADF) for Jira issues and comments.
 */
import type { Finding, ScanReport, Severity } from "./types";
import { atLeast } from "./types";

const ICON: Record<Severity, string> = { critical: "🔴", high: "🟠", medium: "🟡", low: "🔵", info: "⚪" };
const VERDICT_TEXT = { block: "Block merge", review: "Review before merge", pass: "Safe to merge" } as const;

export const location = (f: Finding): string => `${f.path}${f.line ? `:${f.line}` : ""}`;

const firstSentence = (s: string, max = 220): string => {
  const m = /^(.+?[.!?])(?:\s|$)/.exec(s.trim());
  const out = (m ? m[1]! : s.trim()).replace(/\s+/g, " ");
  return out.length > max ? `${out.slice(0, max - 1)}…` : out;
};

export function targetLabel(r: ScanReport): string {
  const t = r.target;
  if (t.kind === "github-pr" || t.kind === "bitbucket-pr") return `${t.repository ?? "pull request"}${t.title ? `: "${t.title}"` : ""}`;
  if (t.kind === "demo") return "the built-in demo change";
  return t.title ?? "pasted code";
}

/** What the Rovo agent and MCP tools return: small enough for a model to reason over, complete enough to act on. */
export function compactResult(r: ScanReport, opts: { minSeverity?: Severity; limit?: number } = {}) {
  const floor = opts.minSeverity ?? "low";
  const shown = r.findings.filter((f) => atLeast(f.severity, floor));
  const limit = opts.limit ?? 15;
  return {
    scanId: r.id,
    target: { ...r.target },
    verdict: r.verdict,
    verdictText: VERDICT_TEXT[r.verdict],
    grade: r.grade,
    score: r.score,
    headline: r.headline,
    counts: r.stats.bySeverity,
    filesScanned: r.stats.filesScanned,
    linesAdded: r.stats.linesAdded,
    dependenciesChecked: r.stats.dependenciesChecked,
    findings: shown.slice(0, limit).map((f, i) => ({
      number: i + 1,
      severity: f.severity,
      title: f.title,
      location: location(f),
      category: f.category,
      confidencePercent: f.confidence,
      ...(f.snippet ? { code: f.snippet } : {}),
      ...(f.evidence ? { evidence: f.evidence } : {}),
      whyItMatters: firstSentence(f.description, 320),
      howToFix: firstSentence(f.solution, 320),
      ...(f.cweId ? { cwe: f.cweId } : {}),
      fingerprint: f.fingerprint,
    })),
    moreFindings: Math.max(0, shown.length - limit),
    hiddenBelowSeverity: r.findings.length - shown.length,
    notes: r.notes,
    markdown: markdownSummary(r, { minSeverity: floor, limit: Math.min(limit, 10) }),
  };
}

export function markdownSummary(r: ScanReport, opts: { minSeverity?: Severity; limit?: number; heading?: boolean } = {}): string {
  const floor = opts.minSeverity ?? "low";
  const shown = r.findings.filter((f) => atLeast(f.severity, floor));
  const c = r.stats.bySeverity;
  const lines: string[] = [];
  if (opts.heading !== false) lines.push(`### VibeScan: ${VERDICT_TEXT[r.verdict]} (grade ${r.grade}, ${r.score}/100)`);
  lines.push(r.headline, "");
  lines.push(`${ICON.critical} ${c.critical} critical · ${ICON.high} ${c.high} high · ${ICON.medium} ${c.medium} medium · ${ICON.low} ${c.low} low · ${ICON.info} ${c.info} info — ${r.stats.filesScanned} files, ${r.stats.linesAdded} added lines, ${r.stats.dependenciesChecked} dependencies checked.`);
  if (shown.length) {
    lines.push("");
    shown.slice(0, opts.limit ?? 10).forEach((f, i) => {
      lines.push(`${i + 1}. ${ICON[f.severity]} **${f.title}** — \`${location(f)}\``);
      if (f.snippet) lines.push(`   \`${f.snippet.replace(/`/g, "'")}\``);
      lines.push(`   Fix: ${firstSentence(f.solution)}`);
    });
    if (shown.length > (opts.limit ?? 10)) lines.push(`…and ${shown.length - (opts.limit ?? 10)} more.`);
  }
  if (r.notes.length) lines.push("", ...r.notes.map((n) => `_Note: ${n}_`));
  return lines.join("\n");
}

/** A comment to post on the pull request (by a person, or by a CI step that holds a token). */
export function pullRequestComment(r: ScanReport): string {
  return `${markdownSummary(r, { minSeverity: "low", limit: 20 })}\n\n<sub>Passive review by VibeScan for Atlassian. Only the lines this pull request adds were judged; secrets are masked.</sub>`;
}

// ── Atlassian Document Format ────────────────────────────────────────────────────────────────────────────────────

type AdfNode = { type: string; attrs?: Record<string, unknown>; content?: AdfNode[]; text?: string; marks?: { type: string; attrs?: Record<string, unknown> }[] };

const text = (t: string, marks?: AdfNode["marks"]): AdfNode => ({ type: "text", text: t, ...(marks ? { marks } : {}) });
const para = (...content: AdfNode[]): AdfNode => ({ type: "paragraph", content });
const heading = (level: number, t: string): AdfNode => ({ type: "heading", attrs: { level }, content: [text(t)] });
const code = (t: string): AdfNode => ({ type: "codeBlock", attrs: {}, content: [text(t)] });
const link = (label: string, href: string): AdfNode => text(label, [{ type: "link", attrs: { href } }]);
const strong = (t: string): AdfNode => text(t, [{ type: "strong" }]);
const PANEL: Record<Severity, string> = { critical: "error", high: "error", medium: "warning", low: "note", info: "info" };

export function adfDoc(content: AdfNode[]) {
  return { type: "doc", version: 1, content };
}

/** Jira priority names that exist on a default Jira Cloud site. */
export const PRIORITY: Record<Severity, string> = { critical: "Highest", high: "High", medium: "Medium", low: "Low", info: "Lowest" };

export function issueSummary(f: Finding): string {
  const s = `[VibeScan] ${f.title} in ${location(f)}`;
  return s.length > 250 ? `${s.slice(0, 247)}...` : s;
}

export function issueDescription(f: Finding, r: ScanReport) {
  const src = r.target.url ? [link(targetLabel(r), r.target.url)] : [text(targetLabel(r))];
  const content: AdfNode[] = [
    { type: "panel", attrs: { panelType: PANEL[f.severity] }, content: [para(strong(`${f.severity.toUpperCase()}`), text(` · ${f.category} · confidence ${f.confidence}%${f.cweId ? ` · ${f.cweId}` : ""}`))] },
    para(strong("Where: "), text(location(f)), text(" in "), ...src),
  ];
  if (f.snippet) content.push(code(f.snippet));
  content.push(heading(3, "Why it matters"), para(text(f.description)));
  if (f.evidence) content.push(heading(3, "Evidence"), code(f.evidence));
  content.push(heading(3, "How to fix"), para(text(f.solution)));
  if (f.references?.length) content.push(para(strong("References: "), ...f.references.flatMap((u, i) => [...(i ? [text(" · ")] : []), link(u.replace(/^https?:\/\//, ""), u)])));
  content.push(para(text(`Found by VibeScan scan ${r.id.slice(0, 8)} on ${r.createdAt.slice(0, 10)}. Fingerprint ${f.fingerprint}. Secrets are masked; rotate any real credential named here, even after the code is fixed.`, [{ type: "em" }])));
  return adfDoc(content);
}

export function scanCommentAdf(r: ScanReport, minSeverity: Severity = "low") {
  const shown = r.findings.filter((f) => atLeast(f.severity, minSeverity)).slice(0, 15);
  const c = r.stats.bySeverity;
  const content: AdfNode[] = [
    { type: "panel", attrs: { panelType: r.verdict === "block" ? "error" : r.verdict === "review" ? "warning" : "success" }, content: [para(strong(`VibeScan: ${VERDICT_TEXT[r.verdict]}`), text(` · grade ${r.grade} (${r.score}/100)`))] },
    para(text(r.headline)),
    para(text(`Reviewed ${r.target.url ? "" : targetLabel(r)}`), ...(r.target.url ? [link(targetLabel(r), r.target.url)] : []), text(`: ${c.critical} critical, ${c.high} high, ${c.medium} medium, ${c.low} low, ${c.info} info.`)),
  ];
  if (shown.length) {
    content.push({
      type: "bulletList",
      content: shown.map((f) => ({ type: "listItem", content: [para(strong(`${f.severity.toUpperCase()} `), text(`${f.title} — `), text(location(f), [{ type: "code" }]), text(`. ${firstSentence(f.solution, 160)}`))] })),
    });
  }
  if (r.notes.length) content.push(para(text(r.notes.join(" "), [{ type: "em" }])));
  return adfDoc(content);
}
