/**
 * The list of checks VibeScan runs, for the "list security rules" action and the dashboard's Rules tab.
 * Secret and code rules are read from the rule tables themselves; configuration checks are written as code, so their
 * names are listed here.
 */
import { SECRET_PATTERNS } from "./rules/secret-pattern-data";
import { CODE_RULES } from "./rules/repoCheckCode";
import { slug } from "./analyze";
import type { FindingSource, Severity } from "./types";

export interface RuleInfo {
  id: string;
  name: string;
  source: FindingSource;
  severity: Severity;
  category: string;
}

const CONFIG_CHECKS: { name: string; severity: Severity; category: string }[] = [
  { name: "Dockerfile Pipes a Download Into a Shell", severity: "medium", category: "Supply Chain Security" },
  { name: "Container Runs as Root", severity: "low", category: "Security Misconfiguration" },
  { name: "Dockerfile Base Image Is Not Pinned", severity: "low", category: "Supply Chain Security" },
  { name: "Compose Service Runs Privileged", severity: "high", category: "Security Misconfiguration" },
  { name: "GitHub Actions Uses Third-Party Actions Pinned to a Mutable Tag", severity: "low", category: "CI/CD Security" },
  { name: "GitHub Actions Passes Every Secret to a Called Workflow", severity: "info", category: "CI/CD Security" },
  { name: "GitHub Actions Workflow Runs Pull-Request Code With Repository Secrets", severity: "high", category: "CI/CD Security" },
  { name: "GitHub Actions Shell Step Interpolates Attacker-Controlled Text", severity: "high", category: "CI/CD Security" },
  { name: "GitHub Actions Workflow Requests write-all Permissions", severity: "medium", category: "CI/CD Security" },
  { name: "GitHub Actions Step Prints a Secret", severity: "medium", category: "CI/CD Security" },
  { name: "Dockerfile Bakes a Credential Into the Image", severity: "high", category: "Exposed Secrets / Credentials" },
  { name: "Webhook Edge Function Accepts Unsigned Requests", severity: "high", category: "Broken Authentication" },
  { name: "Supabase Edge Functions Configured Without JWT Verification", severity: "medium", category: "Broken Access Control" },
  { name: "Supabase Access Decided From user_metadata", severity: "high", category: "Broken Access Control" },
  { name: "Supabase SECURITY DEFINER Function Callable by Anyone", severity: "medium", category: "Broken Access Control" },
  { name: "Supabase Table Holds a Sensitive-Looking Column", severity: "medium", category: "Sensitive Data Exposure" },
  { name: "Supabase Storage Bucket Named Like Private Files Is Public", severity: "medium", category: "Broken Access Control" },
  { name: "Supabase Anonymous Sign-Ins Are Enabled", severity: "medium", category: "Broken Access Control" },
  { name: "Supabase Email Sign-Ups Are Not Confirmed", severity: "low", category: "Authentication" },
];

const DEPENDENCY_CHECKS: { id: string; name: string; severity: Severity; category: string }[] = [
  { id: "dependency.known-vulnerability", name: "Known Vulnerability in an Added Dependency (OSV)", severity: "high", category: "Vulnerable Components" },
  { id: "dependency.known-malicious-package", name: "Known Malicious Package (OSV MAL- advisory)", severity: "critical", category: "Supply Chain Security" },
  { id: "dependency.possible-typosquat", name: "Possible Typosquat of a Popular Package", severity: "high", category: "Supply Chain Security" },
  { id: "dependency.install-script", name: "Install Script That Downloads and Runs Code", severity: "high", category: "Supply Chain Security" },
  { id: "dependency.installed-from-outside-the-registry", name: "Package Installed From Outside the Registry", severity: "medium", category: "Supply Chain Security" },
  { id: "dependency.unpinned-version", name: "Dependency Without a Version Pin (* or latest)", severity: "low", category: "Supply Chain Security" },
];

export function ruleCatalog(): RuleInfo[] {
  const seen = new Set<string>();
  const out: RuleInfo[] = [];
  const add = (source: FindingSource, name: string, severity: Severity, category: string, fixedId?: string) => {
    const id = fixedId ?? `${source}.${slug(name)}`;
    if (seen.has(id)) return;
    seen.add(id);
    out.push({ id, name, source, severity, category });
  };
  for (const p of SECRET_PATTERNS) add("secret", p.name, p.severity as Severity, "Exposed Secrets / Credentials");
  for (const r of CODE_RULES) add("code", r.name, r.severity as Severity, r.category);
  for (const c of CONFIG_CHECKS) add("config", c.name, c.severity, c.category);
  for (const d of DEPENDENCY_CHECKS) add("dependency", d.name, d.severity, d.category, d.id);
  return out;
}
