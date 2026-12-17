import type { HttpFetch } from "../src/engine/deps";

/** Build fake credentials at runtime so no key-shaped literal sits in the source (and no scanner flags this repo). */
export const fake = (...parts: string[]): string => parts.join("");
export const filler = (len: number, seed = 7, alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"): string => {
  let x = seed;
  let out = "";
  for (let i = 0; i < len; i++) {
    x = (x * 1103515245 + 12345) % 2147483648;
    out += alphabet[x % alphabet.length];
  }
  return out;
};

type Route = { match: RegExp; method?: string; status?: number; body: unknown | ((url: string, init?: { body?: string }) => unknown) };

/** A fake HTTP client: the first route whose pattern matches answers. Records every call. */
export function fakeHttp(routes: Route[]): HttpFetch & { calls: { url: string; method: string; headers: Record<string, string> }[] } {
  const calls: { url: string; method: string; headers: Record<string, string> }[] = [];
  const fn = (async (url: string, init?: { method?: string; headers?: Record<string, string>; body?: string }) => {
    const method = init?.method ?? "GET";
    calls.push({ url, method, headers: init?.headers ?? {} });
    const r = routes.find((x) => x.match.test(url) && (!x.method || x.method === method));
    if (!r) return { ok: false, status: 404, json: async () => ({}), text: async () => "" };
    const body = typeof r.body === "function" ? (r.body as (u: string, i?: { body?: string }) => unknown)(url, init) : r.body;
    const status = r.status ?? 200;
    return { ok: status < 400, status, json: async () => (typeof body === "string" ? JSON.parse(body) : body), text: async () => (typeof body === "string" ? body : JSON.stringify(body)) };
  }) as HttpFetch & { calls: typeof calls };
  fn.calls = calls;
  return fn;
}

/** A diff that adds the given lines to one file. */
export function addFileDiff(path: string, lines: string[]): string {
  return [`diff --git a/${path} b/${path}`, "new file mode 100644", "--- /dev/null", `+++ b/${path}`, `@@ -0,0 +1,${lines.length} @@`, ...lines.map((l) => `+${l}`)].join("\n");
}
