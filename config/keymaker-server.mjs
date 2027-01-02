// keymaker-server.mjs - standalone key maker UI + API for any harness.
//
// Run:  node config/keymaker-server.mjs
// Open: http://127.0.0.1:7801
//
// Serves keymaker-ui.html (same directory) and a small same-origin API over
// keymaker.mjs (also same directory). Keys can only be written inside the
// workspace directory (KEYMAKER_WORKSPACE, default ../workspace next to config).

import { createServer } from 'node:http';
import { mkdirSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { listMethods, applyMethod, makeKey, planKeyRequest, planKeyRequestWithModel, runPlan, KEYMAKER_GROUPS } from './keymaker.mjs';

const DIR = path.dirname(fileURLToPath(import.meta.url));
const UI_FILE = path.join(DIR, 'keymaker-ui.html');
const WORKSPACE = process.env.KEYMAKER_WORKSPACE
  ? path.resolve(process.env.KEYMAKER_WORKSPACE)
  : path.resolve(DIR, '..', 'workspace');
const parsed = Number(process.env.KEYMAKER_PORT);
const PORT = Number.isInteger(parsed) && parsed > 0 && parsed <= 65535 ? parsed : 7801;
const HOST = '127.0.0.1';
// Extra directories the operator allows key writes in, besides the workspace.
// Colon-separated; the confinement check below still applies to every write.
const ALLOWED_ROOTS = [
  WORKSPACE,
  ...String(process.env.KEYMAKER_ALLOWED_ROOTS || '').split(':').map((x) => x.trim()).filter(Boolean).map((x) => path.resolve(x)),
];
function insideAllowed(target) {
  return ALLOWED_ROOTS.some((root) => target === root || target.startsWith(root + path.sep));
}

function sendJson(res, status, body) {
  const text = JSON.stringify(body);
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
  res.end(text);
}

function readJson(req) {
  return new Promise((resolve, reject) => {
    let raw = '';
    req.on('data', (c) => { raw += c; if (raw.length > 1_000_000) { reject(new Error('body too large')); req.destroy(); } });
    req.on('end', () => { try { resolve(raw ? JSON.parse(raw) : {}); } catch (e) { reject(e); } });
    req.on('error', reject);
  });
}

function sameOrigin(req) {
  const site = req.headers['sec-fetch-site'];
  if (site && site !== 'same-origin' && site !== 'none') return false;
  const origin = req.headers.origin;
  if (origin) {
    try {
      const o = new URL(origin);
      if (o.protocol !== 'http:' && o.protocol !== 'https:') return false;
      return o.host === req.headers.host;
    } catch { return false; }
  }
  return /^(127\.0\.0\.1|localhost)(:\d+)?$/.test(String(req.headers.host || ''));
}

// Optional model interpreter. Reads the connection from the environment
// (OPENAI_BASE_URL / UCP_MODEL_BASE_URL, DEEPAI_TRANSPORT_TOKEN / UCP_MODEL_API_KEY).
async function callModelForPlan(prompt) {
  const base = (process.env.KEYMAKER_MODEL_BASE_URL || process.env.UCP_MODEL_BASE_URL || process.env.OPENAI_BASE_URL || 'http://127.0.0.1:39949/v1').replace(/\/$/, '');
  const key = process.env.KEYMAKER_MODEL_KEY || process.env.UCP_MODEL_API_KEY || process.env.DEEPAI_TRANSPORT_TOKEN || 'relay';
  const model = process.env.KEYMAKER_MODEL || process.env.UCP_MODEL || process.env.DEEPAI_DEFAULT_MODEL || 'deepseek-v4.1-flash';
  const res = await fetch(`${base}/chat/completions`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${key}` },
    body: JSON.stringify({
      model,
      messages: [{ role: 'system', content: 'You are a precise key-maker planner. Reply with JSON only.' }, { role: 'user', content: prompt }],
      max_tokens: 2000,
    }),
    signal: AbortSignal.timeout(120_000),
  });
  const text = await res.text();
  if (!res.ok) throw new Error(`model HTTP ${res.status}`);
  return extractMessageContent(text);
}

function extractMessageContent(text) {
  const trimmed = String(text ?? '').trim();
  if (!trimmed) return '';
  if (trimmed.startsWith('{')) {
    try { return JSON.parse(trimmed).choices?.[0]?.message?.content || ''; } catch { return ''; }
  }
  let out = '';
  for (const line of trimmed.split('\n')) {
    const m = line.match(/^data:\s*(\{.*\})$/);
    if (!m) continue;
    try { out += JSON.parse(m[1]).choices?.[0]?.delta?.content || ''; } catch {}
  }
  return out;
}

const server = createServer(async (req, res) => {
  try {
    const url = new URL(req.url ?? '/', 'http://127.0.0.1');
    const p = url.pathname;

    if (req.method === 'GET' && (p === '/' || p === '/index.html')) {
      const html = readFileSync(UI_FILE);
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' });
      return res.end(html);
    }

    if (req.method === 'GET' && p === '/api/keymaker') {
      const methods = listMethods().map((m) => ({ id: m.id, group: m.group, name: m.name }));
      return sendJson(res, 200, { groups: KEYMAKER_GROUPS, methods, workspace: WORKSPACE, allowedRoots: ALLOWED_ROOTS });
    }

    if (req.method === 'POST' && p === '/api/keymaker') {
      if (!sameOrigin(req)) return sendJson(res, 403, { error: 'keymaker is owner-UI, same-origin only' });
      const body = await readJson(req);
      const ctx = body.ctx && typeof body.ctx === 'object' ? body.ctx : {};
      if (typeof ctx.file === 'string') {
        const resolved = path.resolve(ctx.file);
        if (!insideAllowed(resolved)) {
          return sendJson(res, 400, { error: 'ctx.file must be inside an allowed root', allowed: ALLOWED_ROOTS });
        }
        mkdirSync(path.dirname(resolved), { recursive: true, mode: 0o700 });
      }
      if (body.action === 'plan' || body.action === 'request' || body.action === 'ai-plan' || body.action === 'ai-request') {
        const request = String(body.request ?? '');
        if (!request.trim()) return sendJson(res, 400, { error: 'request (string) required' });
        const useModel = body.action.startsWith('ai-');
        const plan = useModel
          ? await planKeyRequestWithModel(request, ctx, callModelForPlan)
          : planKeyRequest(request, ctx);
        const runs = body.action === 'request' || body.action === 'ai-request';
        return sendJson(res, 200, runs ? { request, plan, ...(await runPlan(plan, ctx)) } : plan);
      }
      const out = body.action === 'makeKey' || !body.method
        ? await makeKey(ctx)
        : { method: body.method, result: await applyMethod(body.method, ctx) };
      return sendJson(res, 200, out);
    }

    if (p.startsWith('/api/')) return sendJson(res, 404, { error: 'not found' });
    return sendJson(res, 404, { error: 'not found' });
  } catch (err) {
    return sendJson(res, 500, { error: err?.message || String(err) });
  }
});

server.listen(PORT, HOST, () => {
  console.log(`keymaker UI: http://${HOST}:${PORT}`);
  console.log(`workspace:   ${WORKSPACE}`);
});
