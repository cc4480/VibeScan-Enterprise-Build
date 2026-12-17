/**
 * Backend for the Jira pages (UI Kit). The dashboard and issue panel call these through @forge/bridge invoke().
 * Token settings are only accepted from the admin page and only from a Jira administrator.
 */
import Resolver from "@forge/resolver";
import api, { route } from "@forge/api";
import { makeService, forgeStore } from "../forge";
import { UserFacingError, type VibeScanService } from "../service";
import { compactResult } from "../engine/report";
import { ruleCatalog } from "../engine/catalog";
import { parsePullRequestUrl } from "../sources/pullRequests";
import { loadSettings, saveSettings, TOKEN_KEYS } from "../storage/store";
import type { ScanReport } from "../engine/types";

const resolver = new Resolver();

interface Ctx {
  moduleKey?: string;
  accountId?: string;
  extension?: { issue?: { key?: string; id?: string }; project?: { key?: string } };
}
type Req = { payload: Record<string, unknown>; context: Ctx };

async function safe<T>(work: () => Promise<T>): Promise<T | { error: string }> {
  try {
    return await work();
  } catch (e) {
    if (e instanceof UserFacingError) return { error: e.message };
    console.error("VibeScan resolver failed", e instanceof Error ? e.stack ?? e.message : e);
    return { error: "Something went wrong on VibeScan's side. Try again." };
  }
}

/** What the UI shows for a report: the whole finding list, already masked. */
function view(r: ScanReport) {
  return { ...compactResult(r, { minSeverity: "info", limit: 200 }), createdAt: r.createdAt, stats: r.stats };
}

async function scanFrom(s: VibeScanService, payload: Record<string, unknown>, issueKey?: string) {
  const mode = String(payload.mode ?? "");
  if (mode === "demo") return s.scanDemo({ issueKey });
  if (mode === "code") return s.scanCode({ code: payload.code, filename: payload.filename, issueKey });
  return s.scanPullRequest({ prUrl: payload.prUrl, issueKey });
}

resolver.define("getDashboard", ({ context }: Req) =>
  safe(async () => {
    const s = makeService();
    const [recent, settings] = await Promise.all([s.recent(), loadSettings(forgeStore)]);
    return { recent, settings, ruleCount: ruleCatalog().length, projectKey: context.extension?.project?.key ?? null };
  }),
);

resolver.define("scan", ({ payload, context }: Req) =>
  safe(async () => {
    const s = makeService();
    return view(await scanFrom(s, payload, context.extension?.issue?.key));
  }),
);

resolver.define("getScan", ({ payload }: Req) => safe(async () => view(await makeService().getScan(payload.scanId))));

resolver.define("listRules", () => safe(async () => ({ rules: ruleCatalog() })));

resolver.define("fileIssues", ({ payload, context }: Req) =>
  safe(() => makeService("user").fileIssues({ scanId: payload.scanId, projectKey: payload.projectKey, minSeverity: payload.minSeverity, maxIssues: payload.maxIssues, contextProjectKey: context.extension?.project?.key })),
);

resolver.define("commentOnIssue", ({ payload, context }: Req) =>
  safe(() => makeService("user").commentOnIssue({ scanId: payload.scanId, issueKey: payload.issueKey, contextIssueKey: context.extension?.issue?.key, minSeverity: payload.minSeverity })),
);

/** Issue panel: scans already linked to this issue, and pull request links found on it. */
resolver.define("getIssueContext", ({ context }: Req) =>
  safe(async () => {
    const issueKey = context.extension?.issue?.key;
    if (!issueKey) return { issueKey: null, scans: [], pullRequests: [] };
    const s = makeService();
    const scans = await s.history.forIssue(issueKey);
    const found = new Set<string>();
    const collect = (text: string) => {
      for (const m of text.matchAll(/https?:\/\/(?:www\.)?(?:github\.com|bitbucket\.org)\/[^\s"'<>)\]]+/g)) {
        const ref = parsePullRequestUrl(m[0]);
        if (ref) found.add(ref.url);
      }
    };
    const [issue, links] = await Promise.all([
      api.asUser().requestJira(route`/rest/api/3/issue/${issueKey}?fields=summary,description&expand=renderedFields`, { headers: { Accept: "application/json" } }),
      api.asUser().requestJira(route`/rest/api/3/issue/${issueKey}/remotelink`, { headers: { Accept: "application/json" } }),
    ]);
    if (issue.ok) collect(JSON.stringify(await issue.json()));
    if (links.ok) collect(JSON.stringify(await links.json()));
    const latest = scans[0] ? await s.history.get(scans[0].id) : undefined;
    return { issueKey, scans, pullRequests: [...found].slice(0, 5), latest: latest ? view(latest) : null };
  }),
);

// ── Admin settings ───────────────────────────────────────────────────────────────────────────────────────────────

async function requireAdmin(context: Ctx): Promise<void> {
  if (!/admin/i.test(context.moduleKey ?? "")) throw new UserFacingError("Settings can only be changed from the VibeScan settings page.");
  const res = await api.asUser().requestJira(route`/rest/api/3/mypermissions?permissions=ADMINISTER`, { headers: { Accept: "application/json" } });
  const body = res.ok ? ((await res.json()) as { permissions?: { ADMINISTER?: { havePermission?: boolean } } }) : {};
  if (!body.permissions?.ADMINISTER?.havePermission) throw new UserFacingError("Only a Jira administrator can change VibeScan settings.");
}

resolver.define("getSettings", ({ context }: Req) =>
  safe(async () => {
    await requireAdmin(context);
    const [settings, github, bitbucket] = await Promise.all([loadSettings(forgeStore), forgeStore.getSecret(TOKEN_KEYS.github), forgeStore.getSecret(TOKEN_KEYS.bitbucket)]);
    // The browser only learns whether a token is saved, never the token.
    return { settings, tokens: { github: Boolean(github), bitbucket: Boolean(bitbucket) } };
  }),
);

resolver.define("saveSettings", ({ payload, context }: Req) =>
  safe(async () => {
    await requireAdmin(context);
    return { settings: await saveSettings(forgeStore, payload as Record<string, never>) };
  }),
);

resolver.define("setToken", ({ payload, context }: Req) =>
  safe(async () => {
    await requireAdmin(context);
    const provider = payload.provider === "bitbucket" ? "bitbucket" : payload.provider === "github" ? "github" : null;
    if (!provider) throw new UserFacingError("Choose GitHub or Bitbucket.");
    const value = typeof payload.token === "string" ? payload.token.trim() : "";
    if (!value) {
      await forgeStore.deleteSecret(TOKEN_KEYS[provider]);
      return { provider, saved: false };
    }
    if (value.length > 500 || /\s/.test(value)) throw new UserFacingError("That doesn't look like a token. Paste it without spaces or line breaks.");
    await forgeStore.setSecret(TOKEN_KEYS[provider], value);
    return { provider, saved: true };
  }),
);

export const handler = resolver.getDefinitions();
