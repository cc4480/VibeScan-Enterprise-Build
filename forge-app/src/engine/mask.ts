/**
 * Masking. A finding is shown in Rovo chat, stored in app storage and copied into Jira issues, so it must never carry
 * the secret it is about. Every snippet and every piece of evidence passes through here first.
 */
import { createHash } from "node:crypto";
import { isPlaceholderToken, shannonEntropy } from "./rules/secretPlaceholders";

/** "sk_live_51Hx…(32 chars)": enough to recognise which key it was, not enough to use it. */
export function maskValue(value: string): string {
  const v = value.trim();
  if (v.length <= 8) return `${"•".repeat(Math.max(v.length, 4))}`;
  const keep = Math.min(6, Math.floor(v.length / 4));
  return `${v.slice(0, keep)}…(${v.length} chars)`;
}

const QUOTED = /(["'`])((?:(?!\1)[^\\\n]|\\.){8,})\1/g;
const ASSIGNED = /([:=]\s*)([A-Za-z0-9+/_\-.=]{20,})(?=\s|$|[,;)}\]])/g;
const URL_CREDENTIALS = /(\b[a-z][a-z0-9+.-]*:\/\/[^:/\s"'`@]+:)([^@/\s"'`]+)(@)/gi;
const KNOWN_TOKEN = /\b(?:sk|rk|pk)_(?:live|test)_[0-9A-Za-z]{10,}|\bAKIA[0-9A-Z]{16}\b|\bgh[pousr]_[0-9A-Za-z]{30,}|\bgithub_pat_[0-9A-Za-z_]{40,}|\bxox[abprs]-[0-9A-Za-z-]{10,}|\bsk-(?:proj-|ant-)?[0-9A-Za-z_-]{20,}|\beyJ[\w-]{10,}\.eyJ[\w-]{10,}\.[\w-]{10,}|-----BEGIN [A-Z ]*PRIVATE KEY-----|\bAIza[0-9A-Za-z_-]{35}|\bATATT[0-9A-Za-z_=-]{20,}|\bglpat-[0-9A-Za-z_-]{20}/g;

/** Is this literal likely to be key material rather than text? */
function looksSecretish(value: string): boolean {
  if (value.length < 12) return false;
  if (/\s/.test(value) && value.split(/\s+/).length > 2) return false; // a sentence
  if (isPlaceholderToken(value)) return false;
  return shannonEntropy(value) >= 3.3 && /[0-9]/.test(value) && /[A-Za-z]/.test(value);
}

/** Mask anything in a line of code that looks like a credential. */
export function maskLine(line: string, extraSecrets: string[] = []): string {
  let out = line;
  for (const s of extraSecrets) {
    if (!s || s.length < 6) continue;
    // A pattern match can include its label (secretAccessKey: "…"). Mask the key material and keep the label readable.
    const runs = s.match(/[A-Za-z0-9+/=_\-.]{12,}/g) ?? [];
    const core = runs.sort((a, b) => b.length - a.length)[0];
    const target = core && core.length < s.length && looksSecretish(core) ? core : s;
    out = out.split(target).join(maskValue(target));
  }
  out = out.replace(KNOWN_TOKEN, (m) => maskValue(m));
  out = out.replace(URL_CREDENTIALS, (_m, a: string, _pass: string, at: string) => `${a}••••${at}`);
  out = out.replace(QUOTED, (m, q: string, body: string) => (looksSecretish(body) && !body.includes("…(") ? `${q}${maskValue(body)}${q}` : m));
  out = out.replace(ASSIGNED, (m, lead: string, body: string) => (looksSecretish(body) && !body.includes("…(") ? `${lead}${maskValue(body)}` : m));
  return out.length > 220 ? `${out.slice(0, 217)}...` : out;
}

/** Short, stable fingerprint for a finding. The same issue on the same code gives the same fingerprint across scans. */
export function fingerprint(...parts: (string | number | undefined)[]): string {
  return createHash("sha256").update(parts.map((p) => String(p ?? "")).join("\u0000")).digest("hex").slice(0, 16);
}

/** Normalise code for fingerprinting: whitespace changes and line moves should not create a new fingerprint. */
export const normaliseCode = (s: string): string => s.replace(/\s+/g, " ").trim();
