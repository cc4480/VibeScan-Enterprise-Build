/**
 * Rovo actions. The same functions back the VibeScan agent in Rovo chat, the actions other Rovo agents can use, and
 * the tools VibeScan's MCP server offers to outside AI clients. Each returns a JSON object the model can reason over;
 * failures come back as { error } with a message that can be shown to the person as is.
 */
import { makeService } from "./forge";
import { UserFacingError, type VibeScanService } from "./service";
import { location } from "./engine/report";
import type { ScanReport } from "./engine/types";

export { handler as resolverHandler } from "./resolvers";

interface ActionContext {
  cloudId?: string;
  moduleKey?: string;
  accountId?: string;
  jira?: { issueKey?: string; projectKey?: string; url?: string };
  confluence?: unknown;
}
type ActionPayload = Record<string, unknown> & { context?: ActionContext };

async function run<T>(work: (service: VibeScanService) => Promise<T>): Promise<T | { error: string }> {
  try {
    return await work(makeService());
  } catch (e) {
    if (e instanceof UserFacingError) return { error: e.message };
    console.error("VibeScan action failed", e instanceof Error ? e.stack ?? e.message : e);
    return { error: "VibeScan hit an unexpected error. Try again, and if it keeps happening, scan the pasted diff instead of the link." };
  }
}

function nextSteps(r: ScanReport, ctx?: ActionContext): string[] {
  const steps: string[] = [];
  const serious = r.findings.filter((f) => f.severity === "critical" || f.severity === "high").length;
  if (serious > 0) steps.push(`Offer to file ${serious} Jira issue${serious === 1 ? "" : "s"} for the critical and high findings (create-jira-issues-for-findings with scanId ${r.id}${ctx?.jira?.projectKey ? ` and projectKey ${ctx.jira.projectKey}` : ""}).`);
  if (ctx?.jira?.issueKey) steps.push(`Offer to post this summary on ${ctx.jira.issueKey} (comment-scan-on-issue).`);
  if (r.findings.some((f) => f.source === "secret" && (f.severity === "critical" || f.severity === "high"))) steps.push("Tell the person to rotate any real credential found, even after the code is fixed: it stays in Git history.");
  return steps;
}

async function scanResult(service: VibeScanService, r: ScanReport, payload: ActionPayload) {
  return { ...(await service.compact(r, payload.minSeverity, 12)), suggestedNextSteps: nextSteps(r, payload.context) };
}

export const scanPullRequest = (payload: ActionPayload) =>
  run(async (s) => scanResult(s, await s.scanPullRequest({ prUrl: payload.prUrl, issueKey: payload.context?.jira?.issueKey }), payload));

export const scanCode = (payload: ActionPayload) =>
  run(async (s) => scanResult(s, await s.scanCode({ code: payload.code, filename: payload.filename, issueKey: payload.context?.jira?.issueKey }), payload));

export const getScanReport = (payload: ActionPayload) =>
  run(async (s) => {
    const r = await s.getScan(payload.scanId);
    const out = await s.compact(r, payload.minSeverity, 25);
    const n = Number(payload.findingNumber);
    if (Number.isInteger(n) && n > 0) {
      const f = r.findings[n - 1];
      if (!f) return { ...out, error: `Scan ${r.id.slice(0, 8)} has ${r.findings.length} findings; there is no number ${n}.` };
      return { scanId: r.id, finding: { number: n, ...f, location: location(f) } };
    }
    return out;
  });

export const listSecurityRules = (payload: ActionPayload) =>
  run(async (s) => {
    const { total, rules } = s.listRules({ category: payload.category, source: payload.source });
    return { total, rules: rules.map((r) => `${r.severity.toUpperCase()} · ${r.source} · ${r.name} (${r.category})`) };
  });

export const createJiraIssuesForFindings = (payload: ActionPayload) =>
  run((s) => s.fileIssues({ scanId: payload.scanId, projectKey: payload.projectKey, minSeverity: payload.minSeverity, maxIssues: payload.maxIssues, contextProjectKey: payload.context?.jira?.projectKey }));

export const commentScanOnIssue = (payload: ActionPayload) =>
  run((s) => s.commentOnIssue({ scanId: payload.scanId, issueKey: payload.issueKey, contextIssueKey: payload.context?.jira?.issueKey, minSeverity: payload.minSeverity }));
