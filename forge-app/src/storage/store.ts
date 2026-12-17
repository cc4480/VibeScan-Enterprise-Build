/**
 * App storage. Reports, the recent-scans list, the finding → Jira issue map and settings live in Forge KVS; source
 * tokens live in KVS secret storage, which is encrypted and never returned to the browser.
 *
 * The Store interface lets tests use an in-memory map instead of the Forge runtime.
 */
import type { ScanReport, Severity, Verdict } from "../engine/types";
import { parseSeverity } from "../engine/types";

export interface Store {
  get<T>(key: string): Promise<T | undefined>;
  set(key: string, value: unknown): Promise<void>;
  delete(key: string): Promise<void>;
  getSecret(key: string): Promise<string | undefined>;
  setSecret(key: string, value: string): Promise<void>;
  deleteSecret(key: string): Promise<void>;
}

export class MemoryStore implements Store {
  readonly data = new Map<string, unknown>();
  readonly secrets = new Map<string, string>();
  async get<T>(key: string) { return structuredClone(this.data.get(key)) as T | undefined; }
  async set(key: string, value: unknown) { this.data.set(key, structuredClone(value)); }
  async delete(key: string) { this.data.delete(key); }
  async getSecret(key: string) { return this.secrets.get(key); }
  async setSecret(key: string, value: string) { this.secrets.set(key, value); }
  async deleteSecret(key: string) { this.secrets.delete(key); }
}

export interface ScanSummary {
  id: string;
  createdAt: string;
  kind: ScanReport["target"]["kind"];
  title: string;
  url?: string;
  repository?: string;
  verdict: Verdict;
  grade: ScanReport["grade"];
  score: number;
  counts: Record<Severity, number>;
  issueKey?: string;
  requestedBy?: string;
}

export interface Settings {
  /** Lowest severity the agent shows and files by default. */
  minSeverity: Severity;
  /** Check new dependencies against OSV.dev. */
  checkOsv: boolean;
  /** Labels put on every Jira issue VibeScan files. */
  labels: string[];
}

export const DEFAULT_SETTINGS: Settings = { minSeverity: "low", checkOsv: true, labels: ["vibescan", "security"] };

const RECENT = "scans:recent";
const MAX_RECENT = 40;
const KEY_SAFE = /[^A-Za-z0-9:._\-#]/g; // Forge KVS keys allow letters, digits and :._-#

export const scanKey = (id: string): string => `scan:${id.replace(KEY_SAFE, "")}`;
export const issueMapKey = (fingerprint: string): string => `finding:${fingerprint.replace(KEY_SAFE, "")}`;
export const issueScansKey = (issueKey: string): string => `issue-scans:${issueKey.replace(KEY_SAFE, "")}`;
export const TOKEN_KEYS = { github: "token:github", bitbucket: "token:bitbucket" } as const;

/** KVS values are capped at 240 KiB. Keep a stored report well under that. */
export function trimForStorage(r: ScanReport): ScanReport {
  const cut = (s: string | undefined, n: number) => (s && s.length > n ? `${s.slice(0, n - 1)}…` : s);
  return {
    ...r,
    findings: r.findings.slice(0, 150).map((f) => ({
      ...f,
      snippet: cut(f.snippet, 240),
      evidence: cut(f.evidence, 1200),
      description: cut(f.description, 1500)!,
      solution: cut(f.solution, 1200)!,
      references: f.references?.slice(0, 6),
    })),
    notes: r.notes.slice(0, 12).map((n) => cut(n, 400)!),
  };
}

export function summarise(r: ScanReport, extra: { issueKey?: string; requestedBy?: string } = {}): ScanSummary {
  return {
    id: r.id,
    createdAt: r.createdAt,
    kind: r.target.kind,
    title: r.target.title ?? (r.target.kind === "demo" ? "Demo pull request" : "Pasted code"),
    ...(r.target.url ? { url: r.target.url } : {}),
    ...(r.target.repository ? { repository: r.target.repository } : {}),
    verdict: r.verdict,
    grade: r.grade,
    score: r.score,
    counts: r.stats.bySeverity,
    ...(extra.issueKey ? { issueKey: extra.issueKey } : {}),
    ...(extra.requestedBy ? { requestedBy: extra.requestedBy } : {}),
  };
}

export class ScanHistory {
  constructor(private readonly store: Store) {}

  async save(r: ScanReport, extra: { issueKey?: string; requestedBy?: string } = {}): Promise<ScanSummary> {
    const summary = summarise(r, extra);
    await this.store.set(scanKey(r.id), trimForStorage(r));
    const recent = (await this.store.get<ScanSummary[]>(RECENT)) ?? [];
    const next = [summary, ...recent.filter((s) => s.id !== r.id)];
    for (const old of next.slice(MAX_RECENT)) await this.store.delete(scanKey(old.id));
    await this.store.set(RECENT, next.slice(0, MAX_RECENT));
    if (extra.issueKey) await this.linkToIssue(extra.issueKey, r.id);
    return summary;
  }

  async get(id: string): Promise<ScanReport | undefined> {
    if (!id) return undefined;
    // Accept the short id people see ("3f2a9c1d") as well as the full one.
    const exact = await this.store.get<ScanReport>(scanKey(id));
    if (exact) return exact;
    const match = (await this.recent()).find((s) => s.id.startsWith(id.trim().toLowerCase()));
    return match ? this.store.get<ScanReport>(scanKey(match.id)) : undefined;
  }

  async latest(): Promise<ScanReport | undefined> {
    const first = (await this.recent())[0];
    return first ? this.store.get<ScanReport>(scanKey(first.id)) : undefined;
  }

  async recent(): Promise<ScanSummary[]> {
    return (await this.store.get<ScanSummary[]>(RECENT)) ?? [];
  }

  async linkToIssue(issueKey: string, scanId: string): Promise<void> {
    const key = issueScansKey(issueKey);
    const ids = (await this.store.get<string[]>(key)) ?? [];
    await this.store.set(key, [scanId, ...ids.filter((i) => i !== scanId)].slice(0, 10));
  }

  async forIssue(issueKey: string): Promise<ScanSummary[]> {
    const ids = (await this.store.get<string[]>(issueScansKey(issueKey))) ?? [];
    const recent = await this.recent();
    return ids.map((id) => recent.find((s) => s.id === id)).filter((s): s is ScanSummary => Boolean(s));
  }

  async filedIssue(fingerprint: string): Promise<string | undefined> {
    return this.store.get<string>(issueMapKey(fingerprint));
  }

  async rememberIssue(fingerprint: string, issueKey: string): Promise<void> {
    await this.store.set(issueMapKey(fingerprint), issueKey);
  }

  async forgetIssue(fingerprint: string): Promise<void> {
    await this.store.delete(issueMapKey(fingerprint));
  }
}

export async function loadSettings(store: Store): Promise<Settings> {
  const s = (await store.get<Partial<Settings>>("settings")) ?? {};
  return {
    minSeverity: parseSeverity(s.minSeverity, DEFAULT_SETTINGS.minSeverity),
    checkOsv: typeof s.checkOsv === "boolean" ? s.checkOsv : DEFAULT_SETTINGS.checkOsv,
    labels: Array.isArray(s.labels) ? s.labels.filter((l) => typeof l === "string" && /^[^\s]{1,40}$/.test(l)).slice(0, 5) : DEFAULT_SETTINGS.labels,
  };
}

export async function saveSettings(store: Store, input: Partial<Settings>): Promise<Settings> {
  const current = await loadSettings(store);
  const next: Settings = {
    minSeverity: input.minSeverity !== undefined ? parseSeverity(input.minSeverity, current.minSeverity) : current.minSeverity,
    checkOsv: typeof input.checkOsv === "boolean" ? input.checkOsv : current.checkOsv,
    labels: Array.isArray(input.labels) ? input.labels.map((l) => String(l).trim()).filter((l) => /^[^\s]{1,40}$/.test(l)).slice(0, 5) : current.labels,
  };
  await store.set("settings", next);
  return next;
}
