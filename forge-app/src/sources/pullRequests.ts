/**
 * Reading a pull request. VibeScan runs inside Jira, so it reads GitHub and Bitbucket Cloud pull requests over their
 * public REST APIs. Public repositories need no setup; private ones use a token a Jira admin saves on the settings page.
 *
 * Everything here goes through an injected HttpFetch, so tests run without a network and the Forge runtime can pass
 * its own fetch (which is what egress permissions apply to).
 */
import type { HttpFetch } from "../engine/deps";
import { parsePatchFragment, parseUnifiedDiff } from "../engine/diff";
import { isSkippedPath } from "../engine/analyze";
import type { ChangedFile, ScanTarget } from "../engine/types";

export type Provider = "github" | "bitbucket";

export interface PullRequestRef {
  provider: Provider;
  owner: string;
  repo: string;
  number: number;
  url: string;
}

export interface SourceTokens {
  /** GitHub personal access token (fine-grained, read-only "Pull requests" and "Contents"). */
  github?: string;
  /** Bitbucket: "email:api-token" or "username:app-password" (Basic), or a repository access token (Bearer). */
  bitbucket?: string;
}

export interface LoadOptions {
  http: HttpFetch;
  tokens?: SourceTokens;
  /** Stop starting new requests after this long. Forge functions have a hard time limit. */
  budgetMs?: number;
  /** At most this many files get their full new content fetched (needed for code-rule context). */
  maxHeadFiles?: number;
  now?: () => number;
}

export interface LoadedPullRequest {
  target: ScanTarget;
  files: ChangedFile[];
  filesOmitted: number;
  notes: string[];
}

export class SourceError extends Error {
  constructor(message: string, readonly status?: number) {
    super(message);
    this.name = "SourceError";
  }
}

const GITHUB_PR = /^https?:\/\/(?:www\.)?github\.com\/([\w.-]+)\/([\w.-]+)\/pull\/(\d+)(?:[/?#].*)?$/i;
const BITBUCKET_PR = /^https?:\/\/(?:www\.)?bitbucket\.org\/([\w.-]+)\/([\w.-]+)\/pull-requests\/(\d+)(?:[/?#].*)?$/i;
const SAFE_NAME = /^[\w.-]{1,100}$/;

/** Accepts a pull request link as pasted from the browser, or the short forms owner/repo#12 and bitbucket:ws/repo#12. */
export function parsePullRequestUrl(input: string): PullRequestRef | null {
  const text = (input ?? "").trim().replace(/^<|>$/g, "");
  let m = GITHUB_PR.exec(text);
  let provider: Provider | null = m ? "github" : null;
  if (!m) {
    m = BITBUCKET_PR.exec(text);
    if (m) provider = "bitbucket";
  }
  if (!m) {
    const short = /^(bitbucket:|github:)?([\w.-]+)\/([\w.-]+)#(\d+)$/i.exec(text);
    if (short) {
      m = [text, short[2]!, short[3]!, short[4]!] as unknown as RegExpExecArray;
      provider = /^bitbucket:/i.test(short[1] ?? "") ? "bitbucket" : "github";
    }
  }
  if (!m || !provider) return null;
  const owner = m[1] ?? "";
  const repo = (m[2] ?? "").replace(/\.git$/i, "");
  const number = Number(m[3]);
  if (!SAFE_NAME.test(owner) || !SAFE_NAME.test(repo) || !Number.isSafeInteger(number) || number <= 0) return null;
  const url = provider === "github" ? `https://github.com/${owner}/${repo}/pull/${number}` : `https://bitbucket.org/${owner}/${repo}/pull-requests/${number}`;
  return { provider, owner, repo, number, url };
}

const enc = encodeURIComponent;
const encPath = (p: string): string => p.split("/").map(enc).join("/");

function budget(options: LoadOptions) {
  const now = options.now ?? Date.now;
  const deadline = now() + (options.budgetMs ?? 15_000);
  return { left: () => deadline - now(), expired: () => now() >= deadline };
}

/** Run tasks with a small pool, stopping when the budget runs out. Returns how many were skipped. */
async function pool<T>(items: T[], size: number, expired: () => boolean, work: (item: T) => Promise<void>): Promise<number> {
  let next = 0;
  let skipped = 0;
  const runners = Array.from({ length: Math.min(size, items.length) }, async () => {
    while (next < items.length) {
      const item = items[next++]!;
      if (expired()) {
        skipped++;
        continue;
      }
      await work(item);
    }
  });
  await Promise.all(runners);
  return skipped;
}

function withTimeout<T>(p: Promise<T>, ms: number, what: string): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const t = setTimeout(() => reject(new SourceError(`${what} took too long to answer.`)), Math.max(1000, ms));
    p.then((v) => { clearTimeout(t); resolve(v); }, (e) => { clearTimeout(t); reject(e); });
  });
}

function explainStatus(provider: Provider, status: number, authed: boolean): string {
  const name = provider === "github" ? "GitHub" : "Bitbucket";
  if (status === 404 || (provider === "bitbucket" && status === 403 && !authed)) {
    return authed
      ? `${name} could not find that pull request with the saved token. Check the link and that the token can read this repository.`
      : `${name} could not find that pull request. If the repository is private, a Jira admin can add a ${name} token on the VibeScan settings page.`;
  }
  if (status === 401) return `${name} rejected the saved token. A Jira admin can replace it on the VibeScan settings page.`;
  if (status === 403 || status === 429) {
    return authed
      ? `${name} is rate-limiting the saved token right now. Try again in a few minutes.`
      : `${name} is rate-limiting anonymous requests right now. A Jira admin can add a ${name} token on the VibeScan settings page, or try again later.`;
  }
  return `${name} answered with status ${status}.`;
}

// ── GitHub ──────────────────────────────────────────────────────────────────────────────────────────────────────

interface GhPull {
  title?: string;
  html_url?: string;
  user?: { login?: string };
  head?: { ref?: string; sha?: string; repo?: { full_name?: string } | null };
  base?: { ref?: string; repo?: { full_name?: string } };
  changed_files?: number;
}
interface GhFile {
  filename: string;
  previous_filename?: string;
  status: string;
  patch?: string;
  changes?: number;
}

const GH_STATUS: Record<string, ChangedFile["status"]> = { added: "added", removed: "removed", renamed: "renamed", copied: "added" };

async function loadGithub(ref: PullRequestRef, options: LoadOptions): Promise<LoadedPullRequest> {
  const { http } = options;
  const b = budget(options);
  const token = options.tokens?.github?.trim();
  const headers: Record<string, string> = { Accept: "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "vibescan-forge" };
  if (token) headers.Authorization = `Bearer ${token}`;
  const api = `https://api.github.com/repos/${enc(ref.owner)}/${enc(ref.repo)}`;
  const notes: string[] = [];

  const prRes = await withTimeout(http(`${api}/pulls/${ref.number}`, { headers }), b.left(), "GitHub");
  if (!prRes.ok) {
    // Anonymous API calls share a small hourly quota. The public .diff link is served separately, so fall back to it.
    if (!token && (prRes.status === 403 || prRes.status === 429)) return loadGithubDiffFallback(ref, options, notes);
    throw new SourceError(explainStatus("github", prRes.status, Boolean(token)), prRes.status);
  }
  const pr = (await prRes.json()) as GhPull;
  const headRepo = pr.head?.repo?.full_name ?? `${ref.owner}/${ref.repo}`;
  const sha = pr.head?.sha;

  const ghFiles: GhFile[] = [];
  for (let page = 1; page <= 30 && !b.expired(); page++) {
    const res = await withTimeout(http(`${api}/pulls/${ref.number}/files?per_page=100&page=${page}`, { headers }), b.left(), "GitHub");
    if (!res.ok) {
      if (page === 1) throw new SourceError(explainStatus("github", res.status, Boolean(token)), res.status);
      notes.push(`GitHub stopped listing changed files after ${ghFiles.length}.`);
      break;
    }
    const batch = (await res.json()) as GhFile[];
    ghFiles.push(...batch);
    if (batch.length < 100) break;
  }

  let filesOmitted = Math.max(0, (pr.changed_files ?? ghFiles.length) - ghFiles.length);
  const files: ChangedFile[] = [];
  for (const g of ghFiles) {
    const status = GH_STATUS[g.status] ?? "modified";
    if (g.patch === undefined && status !== "removed") {
      // GitHub leaves out the patch for binary files and for very large diffs.
      files.push({ path: g.filename, status, added: [], removed: [], binary: true });
      if ((g.changes ?? 0) > 0) notes.push(`${g.filename} is too large for GitHub to show its diff, so it was not scanned.`);
      continue;
    }
    const { added, removed } = parsePatchFragment(g.patch ?? "");
    files.push({ path: g.filename, ...(g.previous_filename ? { previousPath: g.previous_filename } : {}), status, added, removed });
  }

  if (sha) {
    const wanted = files.filter((f) => f.status !== "removed" && !f.binary && f.added.length > 0 && !isSkippedPath(f.path)).slice(0, options.maxHeadFiles ?? 40);
    const skipped = await pool(wanted, 8, b.expired, async (f) => {
      try {
        const res = await withTimeout(http(`https://raw.githubusercontent.com/${encPath(headRepo)}/${enc(sha)}/${encPath(f.path)}`, { headers: token ? { Authorization: `Bearer ${token}` } : {} }), b.left(), "GitHub");
        if (res.ok) f.headContent = await res.text();
      } catch {
        /* the added lines alone are still scanned */
      }
    });
    if (skipped > 0) notes.push(`${skipped} files were scanned from their changed lines only, without the surrounding file, to stay within the time limit.`);
  }

  return {
    target: {
      kind: "github-pr",
      url: pr.html_url ?? ref.url,
      title: pr.title ?? `Pull request #${ref.number}`,
      ...(pr.user?.login ? { author: pr.user.login } : {}),
      repository: `${ref.owner}/${ref.repo}`,
      ...(pr.head?.ref ? { sourceBranch: pr.head.ref } : {}),
      ...(pr.base?.ref ? { targetBranch: pr.base.ref } : {}),
      ...(sha ? { headCommit: sha } : {}),
    },
    files,
    filesOmitted,
    notes,
  };
}

async function loadGithubDiffFallback(ref: PullRequestRef, options: LoadOptions, notes: string[]): Promise<LoadedPullRequest> {
  const b = budget(options);
  const res = await withTimeout(options.http(`${ref.url}.diff`, { headers: { "User-Agent": "vibescan-forge", Accept: "text/plain" } }), b.left(), "GitHub");
  if (!res.ok) throw new SourceError(explainStatus("github", res.status, false), res.status);
  const files = parseUnifiedDiff(await res.text());
  notes.push("GitHub's API quota for anonymous requests was used up, so this scan read the pull request's public diff and judged the changed lines without the rest of each file.");
  return {
    target: { kind: "github-pr", url: ref.url, title: `Pull request #${ref.number}`, repository: `${ref.owner}/${ref.repo}` },
    files,
    filesOmitted: 0,
    notes,
  };
}

// ── Bitbucket Cloud ──────────────────────────────────────────────────────────────────────────────────────────────

interface BbPull {
  title?: string;
  author?: { display_name?: string; nickname?: string };
  links?: { html?: { href?: string } };
  source?: { branch?: { name?: string }; commit?: { hash?: string }; repository?: { full_name?: string } };
  destination?: { branch?: { name?: string } };
}

export function bitbucketAuthHeader(credential: string | undefined): Record<string, string> {
  const c = credential?.trim();
  if (!c) return {};
  if (c.includes(":")) return { Authorization: `Basic ${Buffer.from(c, "utf8").toString("base64")}` };
  return { Authorization: `Bearer ${c}` };
}

async function loadBitbucket(ref: PullRequestRef, options: LoadOptions): Promise<LoadedPullRequest> {
  const { http } = options;
  const b = budget(options);
  const auth = bitbucketAuthHeader(options.tokens?.bitbucket);
  const authed = Object.keys(auth).length > 0;
  const headers = { Accept: "application/json", ...auth };
  const api = `https://api.bitbucket.org/2.0/repositories/${enc(ref.owner)}/${enc(ref.repo)}/pullrequests/${ref.number}`;
  const notes: string[] = [];

  const prRes = await withTimeout(http(api, { headers }), b.left(), "Bitbucket");
  if (!prRes.ok) throw new SourceError(explainStatus("bitbucket", prRes.status, authed), prRes.status);
  const pr = (await prRes.json()) as BbPull;

  const diffRes = await withTimeout(http(`${api}/diff`, { headers: { ...auth, Accept: "text/plain" } }), b.left(), "Bitbucket");
  if (!diffRes.ok) throw new SourceError(explainStatus("bitbucket", diffRes.status, authed), diffRes.status);
  const files = parseUnifiedDiff(await diffRes.text());

  const commit = pr.source?.commit?.hash;
  const sourceRepo = pr.source?.repository?.full_name ?? `${ref.owner}/${ref.repo}`;
  if (commit) {
    const wanted = files.filter((f) => f.status !== "removed" && !f.binary && f.added.length > 0 && !isSkippedPath(f.path)).slice(0, options.maxHeadFiles ?? 40);
    const skipped = await pool(wanted, 6, b.expired, async (f) => {
      try {
        const res = await withTimeout(http(`https://api.bitbucket.org/2.0/repositories/${encPath(sourceRepo)}/src/${enc(commit)}/${encPath(f.path)}`, { headers: { ...auth } }), b.left(), "Bitbucket");
        if (res.ok) f.headContent = await res.text();
      } catch {
        /* the added lines alone are still scanned */
      }
    });
    if (skipped > 0) notes.push(`${skipped} files were scanned from their changed lines only, without the surrounding file, to stay within the time limit.`);
  }

  return {
    target: {
      kind: "bitbucket-pr",
      url: pr.links?.html?.href ?? ref.url,
      title: pr.title ?? `Pull request #${ref.number}`,
      ...(pr.author?.display_name || pr.author?.nickname ? { author: (pr.author.display_name ?? pr.author.nickname)! } : {}),
      repository: `${ref.owner}/${ref.repo}`,
      ...(pr.source?.branch?.name ? { sourceBranch: pr.source.branch.name } : {}),
      ...(pr.destination?.branch?.name ? { targetBranch: pr.destination.branch.name } : {}),
      ...(commit ? { headCommit: commit } : {}),
    },
    files,
    filesOmitted: 0,
    notes,
  };
}

export async function loadPullRequest(ref: PullRequestRef, options: LoadOptions): Promise<LoadedPullRequest> {
  return ref.provider === "github" ? loadGithub(ref, options) : loadBitbucket(ref, options);
}
