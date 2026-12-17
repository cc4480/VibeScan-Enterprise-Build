/**
 * Dependency review for the dependencies a change adds or upgrades.
 *
 * Reads package.json, requirements*.txt and go.mod lines that the change adds, then checks each new or changed
 * dependency four ways, all passively:
 *   1. Known vulnerabilities and known-malicious packages, from the OSV.dev database (osv.dev, run by Google).
 *   2. A name one typo away from a very popular package (typosquatting).
 *   3. A source outside the registry (a git URL, a tarball over plain HTTP, a local path) or no version limit at all.
 *   4. New install-time scripts in package.json, which run on every developer machine and CI runner.
 */
import type { ChangedFile, DependencyChange, Finding, Severity } from "./types";
import { fingerprint } from "./mask";

// ── Reading dependency changes ──────────────────────────────────────────────────────────────────────────────────

const isPackageJson = (p: string) => /(?:^|\/)package\.json$/i.test(p) && !/node_modules\//.test(p);
const isRequirements = (p: string) => /(?:^|\/)(?:requirements[\w.-]*\.txt|requirements\/[\w.-]+\.txt|constraints\.txt)$/i.test(p);
const isGoMod = (p: string) => /(?:^|\/)go\.mod$/i.test(p);

export const isDependencyManifest = (p: string) => isPackageJson(p) || isRequirements(p) || isGoMod(p);

const NPM_SECTIONS = ["dependencies", "devDependencies", "optionalDependencies", "peerDependencies"];

/** The lowest concrete version a semver range allows, when it names one ("^1.2.3" gives 1.2.3). */
export function floorVersion(spec: string): string | undefined {
  const s = spec.trim();
  if (/^(?:\*|latest|x|)$/i.test(s)) return undefined;
  if (/^(?:git|github|gitlab|bitbucket|file|link|http|https|npm|workspace|portal|patch):/i.test(s) || s.includes("/")) return undefined;
  const m = /(\d+)(?:\.(\d+|x|\*))?(?:\.(\d+|x|\*))?(-[0-9A-Za-z.-]+)?/.exec(s.split("||")[0]!.trim());
  if (!m) return undefined;
  const part = (x: string | undefined) => (x === undefined || x === "x" || x === "*" ? "0" : x);
  return `${m[1]}.${part(m[2])}.${part(m[3])}${m[4] ?? ""}`;
}

/** Which package.json section is each line in? Needs the whole file; falls back to "dependencies". */
function npmSectionsByLine(content: string | undefined): Map<number, string> {
  const map = new Map<number, string>();
  if (!content) return map;
  let section = "";
  let depth = 0;
  content.split(/\r?\n/).forEach((line, i) => {
    const open = /^\s*"([^"]+)"\s*:\s*\{/.exec(line);
    if (open && depth === 1) section = open[1]!;
    map.set(i + 1, depth >= 2 ? section : "");
    for (const ch of line.replace(/"(?:[^"\\]|\\.)*"/g, "")) {
      if (ch === "{") depth++;
      else if (ch === "}") {
        depth--;
        if (depth <= 1) section = "";
      }
    }
  });
  return map;
}

export function dependencyChanges(file: ChangedFile): DependencyChange[] {
  const out: DependencyChange[] = [];
  if (isPackageJson(file.path)) {
    const sections = npmSectionsByLine(file.headContent);
    for (const a of file.added) {
      const m = /^\s*"(@?[a-z0-9][\w.-]*(?:\/[\w.-]+)?)"\s*:\s*"([^"]*)"\s*,?\s*$/i.exec(a.text);
      if (!m) continue;
      const section = sections.get(a.line) ?? (file.headContent ? "" : "dependencies");
      if (!NPM_SECTIONS.includes(section)) continue;
      const version = floorVersion(m[2]!);
      out.push({ ecosystem: "npm", name: m[1]!, spec: m[2]!, ...(version ? { version } : {}), path: file.path, line: a.line, dev: section === "devDependencies" });
    }
  } else if (isRequirements(file.path)) {
    for (const a of file.added) {
      const t = a.text.replace(/#.*$/, "").trim();
      if (!t || t.startsWith("-")) continue;
      const m = /^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*(?:(==|>=|~=|<=|>|<|!=|===)\s*([\w.*+-]+))?/.exec(t);
      if (!m) continue;
      const exact = m[2] === "==" || m[2] === "===" || m[2] === ">=" || m[2] === "~=";
      out.push({ ecosystem: "PyPI", name: m[1]!.toLowerCase().replace(/_/g, "-"), spec: m[2] ? `${m[2]}${m[3]}` : "", ...(exact && m[3] && !m[3].includes("*") ? { version: m[3] } : {}), path: file.path, line: a.line });
    }
    // A direct URL requirement: name @ git+https://...
    for (const a of file.added) {
      const m = /^([A-Za-z0-9][A-Za-z0-9._-]*)\s*@\s*((?:git\+)?\S+:\/\/\S+)/.exec(a.text.trim());
      if (m) out.push({ ecosystem: "PyPI", name: m[1]!.toLowerCase(), spec: m[2]!, path: file.path, line: a.line });
    }
  } else if (isGoMod(file.path)) {
    for (const a of file.added) {
      const m = /^\s*(?:require\s+)?([a-z0-9.-]+\.[a-z]{2,}\/[\w./-]+)\s+(v[\w.+-]+)/i.exec(a.text);
      if (m) out.push({ ecosystem: "Go", name: m[1]!, spec: m[2]!, version: m[2]!, path: file.path, line: a.line });
    }
  }
  return out;
}

// ── Checks that need no network ─────────────────────────────────────────────────────────────────────────────────

const POPULAR_NPM = [
  "react", "react-dom", "lodash", "express", "axios", "chalk", "commander", "debug", "moment", "request", "async", "underscore",
  "vue", "next", "typescript", "webpack", "babel-core", "eslint", "prettier", "jest", "mocha", "chai", "uuid", "dotenv", "cors",
  "body-parser", "jsonwebtoken", "bcrypt", "bcryptjs", "mongoose", "mysql", "mysql2", "pg", "redis", "ioredis", "socket.io", "ws",
  "yargs", "minimist", "glob", "rimraf", "mkdirp", "semver", "colors", "inquirer", "node-fetch", "cross-env", "nodemon", "rxjs",
  "classnames", "prop-types", "styled-components", "tailwindcss", "postcss", "autoprefixer", "vite", "esbuild", "rollup", "sharp",
  "dayjs", "date-fns", "zod", "yup", "joi", "graphql", "apollo-server", "prisma", "sequelize", "knex", "passport", "helmet",
  "morgan", "winston", "pino", "multer", "cheerio", "puppeteer", "playwright", "electron", "openai", "stripe", "firebase",
  "@supabase/supabase-js", "nanoid", "qs", "cookie-parser", "express-session", "http-proxy", "tslib", "core-js", "ethers", "web3",
  "discord.js", "twilio", "nodemailer", "aws-sdk", "mime", "form-data", "superagent", "got", "ora", "fs-extra", "jquery", "bootstrap",
];
const POPULAR_PYPI = [
  "requests", "numpy", "pandas", "django", "flask", "fastapi", "urllib3", "boto3", "botocore", "setuptools", "pip", "six", "pyyaml",
  "cryptography", "pillow", "scipy", "matplotlib", "sqlalchemy", "jinja2", "click", "pytest", "selenium", "beautifulsoup4", "lxml",
  "openai", "anthropic", "transformers", "torch", "tensorflow", "scikit-learn", "pydantic", "uvicorn", "gunicorn", "celery", "redis",
  "psycopg2", "psycopg2-binary", "pymongo", "paramiko", "colorama", "python-dateutil", "certifi", "idna", "charset-normalizer",
  "aiohttp", "httpx", "websockets", "pyjwt", "bcrypt", "python-dotenv", "tqdm", "rich", "typer", "docker", "kubernetes",
];

/** Damerau-Levenshtein distance, capped: we only care whether it is exactly 1. */
function editDistance(a: string, b: string): number {
  if (Math.abs(a.length - b.length) > 1) return 2;
  const d: number[][] = Array.from({ length: a.length + 1 }, (_, i) => Array.from({ length: b.length + 1 }, (_, j) => (i === 0 ? j : j === 0 ? i : 0)));
  for (let i = 1; i <= a.length; i++) {
    for (let j = 1; j <= b.length; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      let v = Math.min(d[i - 1]![j]! + 1, d[i]![j - 1]! + 1, d[i - 1]![j - 1]! + cost);
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) v = Math.min(v, d[i - 2]![j - 2]! + 1);
      d[i]![j] = v;
    }
  }
  return d[a.length]![b.length]!;
}

/** The popular package this name imitates, if it is one edit away (or differs only by - _ . separators). */
export function typosquatTarget(dep: Pick<DependencyChange, "ecosystem" | "name">): string | undefined {
  const list = dep.ecosystem === "npm" ? POPULAR_NPM : dep.ecosystem === "PyPI" ? POPULAR_PYPI : [];
  const name = dep.name.toLowerCase();
  if (list.includes(name) || name.length < 4) return undefined;
  const squash = (s: string) => s.replace(/[-_.]/g, "");
  for (const p of list) {
    if (p.length < 4) continue;
    if (squash(p) === squash(name) && dep.ecosystem === "npm") return p;
    if (editDistance(name, p) === 1) return p;
  }
  return undefined;
}

function depFinding(dep: DependencyChange, f: Omit<Finding, "source" | "path" | "fingerprint" | "category"> & { category?: string }): Finding {
  return {
    category: "Vulnerable and Risky Dependencies",
    ...f,
    source: "dependency",
    path: dep.path,
    ...(dep.line !== undefined ? { line: dep.line } : {}),
    fingerprint: fingerprint("dependency", f.ruleId, dep.ecosystem, dep.name, dep.spec),
  };
}

export function staticDependencyFindings(dep: DependencyChange): Finding[] {
  const out: Finding[] = [];
  const snippet = dep.ecosystem === "npm" ? `"${dep.name}": "${dep.spec}"` : `${dep.name}${dep.spec.startsWith("v") ? ` ${dep.spec}` : dep.spec}`;
  const squat = typosquatTarget(dep);
  if (squat) {
    out.push(depFinding(dep, {
      ruleId: "dependency.possible-typosquat",
      title: `Dependency name is one typo away from "${squat}"`,
      severity: "high",
      snippet,
      evidence: `${dep.ecosystem} package "${dep.name}" differs from the popular package "${squat}" by one character.`,
      description: `The change adds "${dep.name}", whose name is one character away from the widely used package "${squat}". Attackers publish packages with names like this so that a typo installs their code, which then runs with the developer's and the CI runner's access (install scripts can read tokens and SSH keys).`,
      solution: `Check that "${dep.name}" is the package you meant. If you meant "${squat}", fix the name and re-run the install; if a look-alike was installed anywhere, treat that machine's credentials as exposed and rotate them.`,
      cweId: "CWE-829",
      cvss: 8.1,
      confidence: 60,
      references: ["https://cwe.mitre.org/data/definitions/829.html"],
    }));
  }
  if (/^(?:git\+?|github:|gitlab:|bitbucket:|https?:\/\/|file:|link:)/i.test(dep.spec) || (dep.ecosystem === "npm" && /^[\w-]+\/[\w.-]+(?:#.*)?$/.test(dep.spec))) {
    const insecure = /^(?:git:\/\/|http:\/\/)/i.test(dep.spec);
    out.push(depFinding(dep, {
      ruleId: "dependency.installed-from-outside-the-registry",
      title: insecure ? "Dependency downloaded over an unencrypted connection" : "Dependency installed from outside the package registry",
      severity: insecure ? "high" : "medium",
      snippet,
      evidence: `Source: ${dep.spec.replace(/\/\/[^@/]+@/, "//••••@")}`,
      description: insecure
        ? "A dependency is fetched over plain git:// or http://, so anyone on the network path can swap in their own code during install."
        : "A dependency comes straight from a git repository, a URL or a local path instead of the registry. It skips the registry's integrity and malware checks, is not covered by advisory databases, and a branch or tag reference can change underneath you after review.",
      solution: "Use the published registry version, or pin the source to a full commit hash over HTTPS and record why the fork is needed.",
      cweId: insecure ? "CWE-494" : "CWE-829",
      cvss: insecure ? 7.4 : 5.3,
      confidence: 80,
      references: [`https://cwe.mitre.org/data/definitions/${insecure ? 494 : 829}.html`],
    }));
  } else if (dep.ecosystem === "npm" && /^(?:\*|latest|x|>=?\s*0(?:\.0)*)$/i.test(dep.spec.trim())) {
    out.push(depFinding(dep, {
      ruleId: "dependency.unpinned-version",
      title: "Dependency accepts any future version",
      severity: "low",
      snippet,
      description: `"${dep.name}" is added with the range "${dep.spec}", so the next install takes whatever is newest, including a hijacked release. A compromised maintainer account is how most recent npm supply-chain attacks spread.`,
      solution: "Pin a version range you have reviewed (for example ^1.4.2) and commit the lockfile.",
      cweId: "CWE-1104",
      cvss: 3.7,
      confidence: 85,
      references: ["https://cwe.mitre.org/data/definitions/1104.html"],
    }));
  }
  return out;
}

/** New preinstall / install / postinstall scripts in a package.json. */
export function installScriptFindings(file: ChangedFile): Finding[] {
  if (!isPackageJson(file.path)) return [];
  const out: Finding[] = [];
  for (const a of file.added) {
    const m = /^\s*"(preinstall|install|postinstall|prepare)"\s*:\s*"([^"]*)"/.exec(a.text);
    if (!m) continue;
    const cmd = m[2]!;
    const risky = /\b(?:curl|wget|bash|sh|powershell|iwr|Invoke-WebRequest|node\s+-e|eval|base64|nc\s|\|\s*sh)\b/i.test(cmd);
    if (m[1] === "prepare" && !risky) continue; // prepare running husky or a build is normal
    out.push({
      ruleId: "dependency.install-script",
      title: risky ? "Install script downloads or runs code" : `New "${m[1]}" script runs on every install`,
      severity: risky ? "high" : "low",
      category: "Vulnerable and Risky Dependencies",
      source: "dependency",
      path: file.path,
      line: a.line,
      snippet: a.text.trim().slice(0, 200),
      description: risky
        ? "An install-time script fetches or executes code (curl, wget, a shell pipe, eval or encoded data). It runs automatically on every developer machine and CI runner that installs the project, which is how malicious packages steal tokens."
        : "A script that npm runs automatically during install was added. It executes on every developer machine and CI runner, so a change to it deserves the same review as a change to the build.",
      solution: risky
        ? "Remove the download from the install hook. Vendor the tool or install it as a pinned dependency, and never pipe a download into a shell."
        : "Confirm the script is needed at install time; build steps usually belong in an explicit build script instead.",
      cweId: "CWE-494",
      cvss: risky ? 8.1 : 2.0,
      confidence: risky ? 75 : 60,
      fingerprint: fingerprint("dependency", "install-script", file.path, cmd),
      references: ["https://docs.npmjs.com/cli/using-npm/scripts#life-cycle-scripts"],
    });
  }
  return out;
}

// ── OSV.dev ─────────────────────────────────────────────────────────────────────────────────────────────────────

export type HttpFetch = (url: string, init?: { method?: string; headers?: Record<string, string>; body?: string }) => Promise<{ ok: boolean; status: number; json(): Promise<unknown>; text(): Promise<string> }>;

interface OsvVuln {
  id: string;
  summary?: string;
  details?: string;
  aliases?: string[];
  severity?: { type: string; score: string }[];
  database_specific?: { severity?: string };
  affected?: { package?: { name?: string; ecosystem?: string }; ranges?: { events?: { introduced?: string; fixed?: string }[] }[]; database_specific?: Record<string, unknown> }[];
  references?: { type?: string; url?: string }[];
}

const OSV = "https://api.osv.dev/v1";

function osvSeverity(v: OsvVuln): Severity {
  if (v.id.startsWith("MAL-")) return "critical";
  const label = (v.database_specific?.severity ?? "").toUpperCase();
  if (label === "CRITICAL") return "critical";
  if (label === "HIGH") return "high";
  if (label === "MODERATE" || label === "MEDIUM") return "medium";
  if (label === "LOW") return "low";
  const cvss = cvssFromVector(v.severity?.find((s) => /CVSS_V3|CVSS_V4/.test(s.type))?.score);
  if (cvss !== undefined) return cvss >= 9 ? "critical" : cvss >= 7 ? "high" : cvss >= 4 ? "medium" : "low";
  return "medium";
}

/** A CVSS v3 base score from its vector, enough to rank severity. Returns undefined when the vector is not v3. */
export function cvssFromVector(vector?: string): number | undefined {
  if (!vector || !/^CVSS:3\.[01]\//.test(vector)) return undefined;
  const m = Object.fromEntries(vector.split("/").slice(1).map((p) => p.split(":") as [string, string]));
  const AV = { N: 0.85, A: 0.62, L: 0.55, P: 0.2 }[m["AV"] as "N"] ?? 0.85;
  const AC = { L: 0.77, H: 0.44 }[m["AC"] as "L"] ?? 0.77;
  const scopeChanged = m["S"] === "C";
  const PR = scopeChanged ? ({ N: 0.85, L: 0.68, H: 0.5 }[m["PR"] as "N"] ?? 0.85) : ({ N: 0.85, L: 0.62, H: 0.27 }[m["PR"] as "N"] ?? 0.85);
  const UI = { N: 0.85, R: 0.62 }[m["UI"] as "N"] ?? 0.85;
  const cia = (k: string) => ({ H: 0.56, L: 0.22, N: 0 }[m[k] as "H"] ?? 0);
  const iss = 1 - (1 - cia("C")) * (1 - cia("I")) * (1 - cia("A"));
  const impact = scopeChanged ? 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15) : 6.42 * iss;
  const exploit = 8.22 * AV * AC * PR * UI;
  if (impact <= 0) return 0;
  const raw = scopeChanged ? Math.min(1.08 * (impact + exploit), 10) : Math.min(impact + exploit, 10);
  return Math.ceil(raw * 10) / 10;
}

function fixedVersions(v: OsvVuln, dep: DependencyChange): string[] {
  const out = new Set<string>();
  for (const a of v.affected ?? []) {
    if (a.package?.name && a.package.name.toLowerCase() !== dep.name.toLowerCase()) continue;
    for (const r of a.ranges ?? []) for (const e of r.events ?? []) if (e.fixed) out.add(e.fixed);
  }
  return [...out].slice(0, 3);
}

/**
 * Query OSV for every dependency in one batch, then read the details of up to `maxDetails` advisories.
 * Returns the findings and a note when the database could not be reached.
 */
export async function osvFindings(deps: DependencyChange[], http: HttpFetch, maxDetails = 20): Promise<{ findings: Finding[]; note?: string }> {
  const queryable = deps.filter((d) => !/:\/\//.test(d.spec));
  if (queryable.length === 0) return { findings: [] };
  const queries = queryable.map((d) => ({ package: { name: d.name, ecosystem: d.ecosystem }, ...(d.version ? { version: d.version } : {}) }));
  let batch: { results?: { vulns?: { id: string }[] }[] };
  try {
    const res = await http(`${OSV}/querybatch`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ queries }) });
    if (!res.ok) return { findings: [], note: `The OSV advisory database answered ${res.status}, so new dependencies were not checked for known vulnerabilities.` };
    batch = (await res.json()) as typeof batch;
  } catch {
    return { findings: [], note: "The OSV advisory database could not be reached, so new dependencies were not checked for known vulnerabilities." };
  }

  // A query without a version returns every advisory ever filed for the package; keep only malware reports then.
  const pairs: { dep: DependencyChange; id: string }[] = [];
  (batch.results ?? []).forEach((r, i) => {
    const dep = queryable[i];
    if (!dep) return;
    for (const v of r.vulns ?? []) if (dep.version || v.id.startsWith("MAL-")) pairs.push({ dep, id: v.id });
  });
  if (pairs.length === 0) return { findings: [] };

  // Malware first, then the rest, so the detail budget goes to what matters most.
  pairs.sort((a, b) => Number(b.id.startsWith("MAL-")) - Number(a.id.startsWith("MAL-")));
  const details = new Map<string, OsvVuln>();
  await Promise.all(
    [...new Set(pairs.map((p) => p.id))].slice(0, maxDetails).map(async (id) => {
      try {
        const res = await http(`${OSV}/vulns/${encodeURIComponent(id)}`);
        if (res.ok) details.set(id, (await res.json()) as OsvVuln);
      } catch {
        /* the id alone still makes a finding */
      }
    }),
  );

  // One finding per dependency: the worst advisory leads, the rest are listed.
  const byDep = new Map<DependencyChange, OsvVuln[]>();
  for (const p of pairs) {
    const v = details.get(p.id) ?? { id: p.id };
    byDep.set(p.dep, [...(byDep.get(p.dep) ?? []), v]);
  }
  const findings: Finding[] = [];
  const order: Severity[] = ["critical", "high", "medium", "low", "info"];
  for (const [dep, vulns] of byDep) {
    vulns.sort((a, b) => order.indexOf(osvSeverity(a)) - order.indexOf(osvSeverity(b)));
    const worst = vulns[0]!;
    const malicious = vulns.some((v) => v.id.startsWith("MAL-"));
    const ids = vulns.map((v) => [v.id, ...(v.aliases ?? []).filter((a) => a.startsWith("CVE-"))].join(" / "));
    const fixes = [...new Set(vulns.flatMap((v) => fixedVersions(v, dep)))];
    const snippet = dep.ecosystem === "npm" ? `"${dep.name}": "${dep.spec}"` : `${dep.name}${dep.spec}`;
    findings.push(depFinding(dep, {
      ruleId: malicious ? "dependency.known-malicious-package" : "dependency.known-vulnerability",
      title: malicious ? `Known malicious package: ${dep.name}` : `${dep.name}${dep.version ? ` ${dep.version}` : ""} has ${vulns.length === 1 ? "a known vulnerability" : `${vulns.length} known vulnerabilities`}`,
      severity: malicious ? "critical" : osvSeverity(worst),
      snippet,
      evidence: `Advisories: ${ids.slice(0, 6).join(", ")}${ids.length > 6 ? ` and ${ids.length - 6} more` : ""}${fixes.length ? `\nFixed in: ${fixes.join(", ")}` : ""}${dep.version && dep.version !== dep.spec ? `\nChecked version ${dep.version}, the lowest that "${dep.spec}" allows.` : ""}`,
      description: malicious
        ? `OSV lists "${dep.name}" as a malicious package (${worst.id}): ${worst.summary ?? "it was published to run harmful code"}. Installing it runs the attacker's code with the installing user's access.`
        : `${worst.summary ?? worst.details?.slice(0, 240) ?? "OSV lists a security advisory for this version."}${vulns.length > 1 ? ` ${vulns.length - 1} more advisor${vulns.length === 2 ? "y" : "ies"} also apply.` : ""}`,
      solution: malicious
        ? "Remove the package now, delete it from lockfiles and caches, and rotate any credentials on machines or CI runners where it was installed."
        : fixes.length
          ? `Upgrade ${dep.name} to ${fixes.join(" or ")} or later and update the lockfile.`
          : `Check the advisory for a fixed release or a workaround, or replace ${dep.name}.`,
      ...(malicious ? { cweId: "CWE-506" } : { cweId: "CWE-1395" }),
      ...(cvssFromVector(worst.severity?.find((s) => /CVSS_V3/.test(s.type))?.score) !== undefined ? { cvss: cvssFromVector(worst.severity?.find((s) => /CVSS_V3/.test(s.type))?.score)! } : {}),
      confidence: dep.version === dep.spec || dep.ecosystem === "Go" ? 95 : 80,
      references: vulns.slice(0, 3).map((v) => `https://osv.dev/vulnerability/${v.id}`),
    }));
  }
  return { findings };
}
