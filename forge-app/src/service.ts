/**
 * What VibeScan does, independent of Forge. The Rovo actions, the MCP tools and the Jira pages all call these
 * methods; src/index.ts and src/resolvers wire them to the Forge runtime. Tests pass an in-memory store, a fake HTTP
 * client and a fake Jira.
 */
import { scanChange } from "./engine/engine";
import { compactResult, issueDescription, issueSummary, PRIORITY, scanCommentAdf, targetLabel } from "./engine/report";
import { looksLikeDiff, parseUnifiedDiff, wholeFileAsChange } from "./engine/diff";
import { DEMO_TARGET, demoDiff, demoHeadFiles } from "./engine/demo";
import { ruleCatalog, type RuleInfo } from "./engine/catalog";
import type { HttpFetch } from "./engine/deps";
import { atLeast, parseSeverity, type Finding, type ScanReport, type ScanTarget, type Severity } from "./engine/types";
import { loadPullRequest, parsePullRequestUrl, SourceError, type SourceTokens } from "./sources/pullRequests";
import { loadSettings, ScanHistory, TOKEN_KEYS, type ScanSummary, type Store } from "./storage/store";

export interface JiraResponse {
  ok: boolean;
  status: number;
  json(): Promise<unknown>;
  text(): Promise<string>;
}
export interface JiraClient {
  request(path: string, init?: { method?: string; body?: unknown }): Promise<JiraResponse>;
}

export interface ServiceDeps {
  store: Store;
  http: HttpFetch;
  /** Missing where no Jira call is possible (unit tests of scanning). */
  jira?: JiraClient;
  now?: () => Date;
}

/** An error whose message is safe and useful to show to the person (or the agent) as is. */
export class UserFacingError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "UserFacingError";
  }
}

const MAX_CODE_CHARS = 200_000;
const PROJECT_KEY = /^[A-Z][A-Z0-9_]{1,9}$/;
const ISSUE_KEY = /^[A-Z][A-Z0-9_]{1,9}-\d{1,9}$/;
const DEMO_WORDS = /^\s*(?:demo|sample|example|try (?:it|the demo)|the demo(?: pull request| pr)?)\s*$/i;

function clean(value: unknown, max: number): string {
  return typeof value === "string" ? value.trim().slice(0, max) : "";
}

function safeFilename(value: unknown): string {
  const name = clean(value, 200).replace(/\\/g, "/").replace(/^\/+/, "").replace(/\.\.(\/|$)/g, "");
  return /^[\w./@+-]{1,200}$/.test(name) ? name : "pasted-code.ts";
}

/** Wrap an HTTP client so no single call can hang past a deadline. */
function timed(http: HttpFetch, ms: number): HttpFetch {
  return (url, init) =>
    new Promise((resolve, reject) => {
      const t = setTimeout(() => reject(new Error("timed out")), ms);
      http(url, init).then((r) => { clearTimeout(t); resolve(r); }, (e) => { clearTimeout(t); reject(e); });
    });
}

export class VibeScanService {
  readonly history: ScanHistory;
  private baseUrl: string | undefined;

  constructor(private readonly deps: ServiceDeps) {
    this.history = new ScanHistory(deps.store);
  }

  private async tokens(): Promise<SourceTokens> {
    const [github, bitbucket] = await Promise.all([this.deps.store.getSecret(TOKEN_KEYS.github), this.deps.store.getSecret(TOKEN_KEYS.bitbucket)]);
    return { ...(github ? { github } : {}), ...(bitbucket ? { bitbucket } : {}) };
  }

  private async finishScan(files: Parameters<typeof scanChange>[0], target: ScanTarget, extra: { notes?: string[]; filesOmitted?: number; issueKey?: string }) {
    const settings = await loadSettings(this.deps.store);
    const report = await scanChange(files, target, {
      ...(settings.checkOsv ? { http: timed(this.deps.http, 6000) } : {}),
      notes: extra.notes ?? [],
      filesOmitted: extra.filesOmitted ?? 0,
      ...(this.deps.now ? { now: this.deps.now } : {}),
    });
    if (!settings.checkOsv && report.stats.dependenciesChecked > 0) {
      report.notes.push("The OSV advisory check is turned off on the VibeScan settings page.");
    }
    const issueKey = extra.issueKey && ISSUE_KEY.test(extra.issueKey) ? extra.issueKey : undefined;
    await this.history.save(report, issueKey ? { issueKey } : {});
    return report;
  }

  /** Scan a GitHub or Bitbucket Cloud pull request by its link. */
  async scanPullRequest(input: { prUrl?: unknown; issueKey?: unknown }): Promise<ScanReport> {
    const raw = clean(input.prUrl, 500);
    if (DEMO_WORDS.test(raw)) return this.scanDemo({ issueKey: input.issueKey });
    const ref = parsePullRequestUrl(raw);
    if (!ref) {
      throw new UserFacingError(
        raw
          ? `"${raw.slice(0, 120)}" is not a pull request link VibeScan can read. Use a link like https://github.com/owner/repo/pull/12 or https://bitbucket.org/workspace/repo/pull-requests/7, or say "demo" to scan the built-in example.`
          : "Give me a pull request link (GitHub or Bitbucket Cloud), or say \"demo\" to scan the built-in example.",
      );
    }
    try {
      const loaded = await loadPullRequest(ref, { http: this.deps.http, tokens: await this.tokens(), budgetMs: 14_000 });
      if (loaded.files.length === 0) throw new UserFacingError(`${targetLabel({ target: loaded.target } as ScanReport)} has no changed files to scan.`);
      return await this.finishScan(loaded.files, loaded.target, { notes: loaded.notes, filesOmitted: loaded.filesOmitted, issueKey: clean(input.issueKey, 30) });
    } catch (e) {
      if (e instanceof SourceError) throw new UserFacingError(e.message);
      throw e;
    }
  }

  /** Scan pasted code or a pasted unified diff. */
  async scanCode(input: { code?: unknown; filename?: unknown; issueKey?: unknown }): Promise<ScanReport> {
    const code = typeof input.code === "string" ? input.code : "";
    if (DEMO_WORDS.test(code)) return this.scanDemo({ issueKey: input.issueKey });
    if (!code.trim()) throw new UserFacingError("Paste the code or diff you want checked.");
    if (code.length > MAX_CODE_CHARS) throw new UserFacingError(`That is ${code.length.toLocaleString("en-US")} characters; VibeScan reads up to ${MAX_CODE_CHARS.toLocaleString("en-US")} at a time. Scan the pull request by its link instead, or paste one file.`);
    const isDiff = looksLikeDiff(code);
    const files = isDiff ? parseUnifiedDiff(code) : [wholeFileAsChange(safeFilename(input.filename), code)];
    if (files.length === 0) throw new UserFacingError("That looked like a diff, but no changed files could be read from it.");
    const target: ScanTarget = isDiff
      ? { kind: "diff", title: `Pasted diff (${files.length} file${files.length === 1 ? "" : "s"})` }
      : { kind: "snippet", title: `Pasted code (${files[0]!.path})` };
    return this.finishScan(files, target, { issueKey: clean(input.issueKey, 30) });
  }

  /** The built-in example pull request, so the app can be tried with no repository and no tokens. */
  async scanDemo(input: { issueKey?: unknown } = {}): Promise<ScanReport> {
    const files = parseUnifiedDiff(demoDiff());
    const heads = demoHeadFiles();
    for (const f of files) {
      const head = heads[f.path];
      if (head !== undefined) f.headContent = head;
    }
    return this.finishScan(files, DEMO_TARGET, { issueKey: clean(input.issueKey, 30) });
  }

  async getScan(scanId?: unknown): Promise<ScanReport> {
    const id = clean(scanId, 64);
    const report = id && !/^(?:latest|last|recent)$/i.test(id) ? await this.history.get(id) : await this.history.latest();
    if (!report) throw new UserFacingError(id ? `No scan with id ${id} was found. Recent scans are listed on the VibeScan page in Jira.` : "There are no scans yet. Scan a pull request link, paste code, or try the demo.");
    return report;
  }

  async compact(report: ScanReport, minSeverity?: unknown, limit?: number) {
    const settings = await loadSettings(this.deps.store);
    return compactResult(report, { minSeverity: parseSeverity(minSeverity, settings.minSeverity), ...(limit ? { limit } : {}) });
  }

  listRules(input: { category?: unknown; source?: unknown } = {}): { total: number; rules: RuleInfo[] } {
    const q = clean(input.category, 60).toLowerCase();
    const source = clean(input.source, 20).toLowerCase();
    let rules = ruleCatalog();
    if (source) rules = rules.filter((r) => r.source === source.replace(/s$/, ""));
    if (q) rules = rules.filter((r) => r.category.toLowerCase().includes(q) || r.name.toLowerCase().includes(q) || r.source.includes(q));
    return { total: rules.length, rules };
  }

  recent(): Promise<ScanSummary[]> {
    return this.history.recent();
  }

  // ── Jira ───────────────────────────────────────────────────────────────────────────────────────────────────────

  private jira(): JiraClient {
    if (!this.deps.jira) throw new UserFacingError("Jira is not available here.");
    return this.deps.jira;
  }

  private async siteUrl(): Promise<string | undefined> {
    if (this.baseUrl !== undefined) return this.baseUrl || undefined;
    try {
      const res = await this.jira().request("/rest/api/3/serverInfo");
      this.baseUrl = res.ok ? String(((await res.json()) as { baseUrl?: string }).baseUrl ?? "") : "";
    } catch {
      this.baseUrl = "";
    }
    return this.baseUrl || undefined;
  }

  private async issueExists(key: string): Promise<boolean> {
    const res = await this.jira().request(`/rest/api/3/issue/${encodeURIComponent(key)}?fields=summary`);
    return res.ok;
  }

  private async pickIssueType(projectKey: string): Promise<{ projectId: string; issueTypeId: string; issueTypeName: string }> {
    const res = await this.jira().request(`/rest/api/3/project/${encodeURIComponent(projectKey)}`);
    if (res.status === 404) throw new UserFacingError(`There is no Jira project with key ${projectKey}, or you can't see it.`);
    if (!res.ok) throw new UserFacingError(`Jira did not return project ${projectKey} (status ${res.status}).`);
    const project = (await res.json()) as { id: string; issueTypes?: { id: string; name: string; subtask?: boolean }[] };
    const types = (project.issueTypes ?? []).filter((t) => !t.subtask);
    const pick = types.find((t) => /^bug$/i.test(t.name)) ?? types.find((t) => /^task$/i.test(t.name)) ?? types[0];
    if (!pick) throw new UserFacingError(`Project ${projectKey} has no issue type VibeScan can use.`);
    return { projectId: project.id, issueTypeId: pick.id, issueTypeName: pick.name };
  }

  private async createIssue(fields: Record<string, unknown>): Promise<{ key?: string; error?: string }> {
    let attempt = { ...fields };
    for (let i = 0; i < 3; i++) {
      const res = await this.jira().request("/rest/api/3/issue", { method: "POST", body: { fields: attempt } });
      if (res.ok) return { key: ((await res.json()) as { key: string }).key };
      const body = (await res.json().catch(() => ({}))) as { errors?: Record<string, string>; errorMessages?: string[] };
      const bad = Object.keys(body.errors ?? {}).filter((k) => k in attempt && k !== "summary" && k !== "project" && k !== "issuetype");
      // Some projects keep priority or labels off the create screen. Drop what Jira refused and try again.
      if (res.status === 400 && bad.length) {
        attempt = Object.fromEntries(Object.entries(attempt).filter(([k]) => !bad.includes(k)));
        continue;
      }
      return { error: [...(body.errorMessages ?? []), ...Object.values(body.errors ?? {})].join(" ") || `Jira answered ${res.status}.` };
    }
    return { error: "Jira refused the issue fields." };
  }

  /** File one Jira issue per finding at or above a severity, skipping findings already filed. */
  async fileIssues(input: { scanId?: unknown; projectKey?: unknown; minSeverity?: unknown; maxIssues?: unknown; contextProjectKey?: unknown }) {
    const projectKey = (clean(input.projectKey, 20) || clean(input.contextProjectKey, 20)).toUpperCase();
    if (!PROJECT_KEY.test(projectKey)) throw new UserFacingError("Which Jira project should the issues go in? Give its key, for example SEC.");
    const report = await this.getScan(input.scanId);
    const settings = await loadSettings(this.deps.store);
    const floor: Severity = parseSeverity(input.minSeverity, "high");
    const max = Math.min(Math.max(Number(input.maxIssues) || 10, 1), 25);
    const wanted = report.findings.filter((f) => atLeast(f.severity, floor));
    const { projectId, issueTypeId, issueTypeName } = await this.pickIssueType(projectKey);
    const base = await this.siteUrl();
    const link = (key: string) => (base ? `${base.replace(/\/$/, "")}/browse/${key}` : undefined);

    const created: { key: string; url?: string; title: string; severity: Severity; location: string }[] = [];
    const existing: { key: string; url?: string; title: string }[] = [];
    const failed: { title: string; reason: string }[] = [];
    for (const f of wanted) {
      if (created.length >= max) break;
      const known = await this.history.filedIssue(f.fingerprint);
      if (known) {
        if (await this.issueExists(known)) {
          existing.push({ key: known, ...(link(known) ? { url: link(known)! } : {}), title: f.title });
          continue;
        }
        await this.history.forgetIssue(f.fingerprint);
      }
      const result = await this.createIssue({
        project: { id: projectId },
        issuetype: { id: issueTypeId },
        summary: issueSummary(f),
        description: issueDescription(f, report),
        labels: settings.labels,
        priority: { name: PRIORITY[f.severity] },
      });
      if (!result.key) {
        failed.push({ title: f.title, reason: result.error ?? "unknown" });
        if (failed.length >= 3 && created.length === 0) break; // the same error every time: stop asking
        continue;
      }
      await this.history.rememberIssue(f.fingerprint, result.key);
      await this.history.linkToIssue(result.key, report.id);
      if (report.target.url) await this.addRemoteLink(result.key, report.target.url, targetLabel(report)).catch(() => undefined);
      created.push({ key: result.key, ...(link(result.key) ? { url: link(result.key)! } : {}), title: f.title, severity: f.severity, location: `${f.path}${f.line ? `:${f.line}` : ""}` });
    }
    const left = wanted.length - created.length - existing.length - failed.length;
    return {
      scanId: report.id,
      projectKey,
      issueType: issueTypeName,
      minSeverity: floor,
      created,
      alreadyFiled: existing,
      failed,
      notFiledOverLimit: Math.max(0, left),
      belowSeverity: report.findings.length - wanted.length,
      message:
        wanted.length === 0
          ? `No findings at ${floor} severity or above in this scan, so nothing was filed.`
          : `Filed ${created.length} ${issueTypeName.toLowerCase()}${created.length === 1 ? "" : "s"} in ${projectKey}${existing.length ? `; ${existing.length} were already filed` : ""}${failed.length ? `; ${failed.length} could not be filed` : ""}${left > 0 ? `; ${left} more were left out to stay under ${max}` : ""}.`,
    };
  }

  private async addRemoteLink(issueKey: string, url: string, title: string): Promise<void> {
    await this.jira().request(`/rest/api/3/issue/${encodeURIComponent(issueKey)}/remotelink`, {
      method: "POST",
      body: { globalId: `vibescan:${url}`, object: { url, title: `Pull request: ${title}`.slice(0, 250) } },
    });
  }

  /** Post a scan's summary as a comment on a Jira issue. */
  async commentOnIssue(input: { scanId?: unknown; issueKey?: unknown; contextIssueKey?: unknown; minSeverity?: unknown }) {
    const issueKey = (clean(input.issueKey, 30) || clean(input.contextIssueKey, 30)).toUpperCase();
    if (!ISSUE_KEY.test(issueKey)) throw new UserFacingError("Which Jira issue should get the comment? Give its key, for example SEC-12.");
    const report = await this.getScan(input.scanId);
    const settings = await loadSettings(this.deps.store);
    const res = await this.jira().request(`/rest/api/3/issue/${encodeURIComponent(issueKey)}/comment`, {
      method: "POST",
      body: { body: scanCommentAdf(report, parseSeverity(input.minSeverity, settings.minSeverity)) },
    });
    if (res.status === 404) throw new UserFacingError(`Issue ${issueKey} doesn't exist or you can't see it.`);
    if (!res.ok) throw new UserFacingError(`Jira did not accept the comment on ${issueKey} (status ${res.status}).`);
    await this.history.linkToIssue(issueKey, report.id);
    const base = await this.siteUrl();
    return { issueKey, scanId: report.id, ...(base ? { url: `${base.replace(/\/$/, "")}/browse/${issueKey}` } : {}), message: `Posted the VibeScan summary on ${issueKey}.` };
  }
}

/** Findings above a floor, for the UI. */
export const visibleFindings = (r: ScanReport, floor: Severity): Finding[] => r.findings.filter((f) => atLeast(f.severity, floor));
