import { describe, expect, it } from "vitest";
import { scanChange } from "../src/engine/engine";
import { parseUnifiedDiff } from "../src/engine/diff";
import { addFileDiff } from "./helpers";
import type { ScanReport } from "../src/engine/types";

const target = { kind: "diff" as const, title: "test" };

/** Scan an added file and return the report; each test asserts its rule fired by name fragment. */
async function scan(path: string, lines: string[]): Promise<ScanReport> {
  return scanChange(parseUnifiedDiff(addFileDiff(path, lines)), target) as Promise<ScanReport>;
}

const fired = (r: ScanReport, part: string) => r.findings.some((f) => f.title.includes(part));

describe("red-team rules ported from Seclayer probes", () => {
  it("flags an HTML sink assigned from request data (reflected/DOM XSS)", async () => {
    const r = await scan("src/page.ts", ["el.innerHTML = req.query.html;"]);
    expect(fired(r, "HTML Sink Assigned")).toBe(true);
  });

  it("flags a template rendered from request data (SSTI)", async () => {
    const r = await scan("src/mail.ts", ["const html = ejs.render(req.body.template, {});"]);
    expect(fired(r, "Server-Side Template Injection")).toBe(true);
  });

  it("flags a response header built from request data (CRLF)", async () => {
    const r = await scan("src/h.ts", ["res.setHeader('X-Ref', req.query.next);"]);
    expect(fired(r, "CRLF")).toBe(true);
  });

  it("flags an XML parser resolving external entities (XXE)", async () => {
    const r = await scan("src/parse.ts", ["const doc = parser.parse(xml, { resolveEntities: true });"]);
    expect(fired(r, "External Entities")).toBe(true);
  });

  it("flags a NoSQL query given the request object (operator injection)", async () => {
    const r = await scan("src/q.ts", ["const users = await db.collection('users').find(req.body);"]);
    expect(fired(r, "NoSQL Query")).toBe(true);
  });

  it("flags an absolute URL built from the Host header", async () => {
    const r = await scan("src/link.ts", ["const url = `https://${req.headers.host}/reset`;"]);
    expect(fired(r, "Host Header")).toBe(true);
  });

  it("flags unsafe deserialisation of request data", async () => {
    const r = await scan("src/y.ts", ["const cfg = yaml.load(req.body.yaml);"]);
    expect(fired(r, "Deserialisation")).toBe(true);
  });

  it("flags state-changing work in a GET route", async () => {
    const r = await scan("src/routes.ts", [
      "app.get('/cleanup', async (req, res) => {",
      "  await cache.delete(req.query.key);",
      "  res.json({ ok: true });",
      "});",
    ]);
    expect(fired(r, "State-Changing Work in a GET")).toBe(true);
  });

  it("does not flag a read-only GET route", async () => {
    const r = await scan("src/routes.ts", [
      "app.get('/status', async (req, res) => {",
      "  const s = await readStatus();",
      "  res.json(s);",
      "});",
    ]);
    expect(fired(r, "State-Changing Work in a GET")).toBe(false);
  });

  it("flags a login route with no rate limiting visible", async () => {
    const r = await scan("src/auth.ts", [
      "app.post('/api/login', async (req, res) => {",
      "  const u = await findUser(req.body.email);",
      "});",
    ]);
    expect(fired(r, "No Rate Limiting Visible")).toBe(true);
  });

  it("does not flag a login route when rate limiting is present", async () => {
    const r = await scan("src/auth.ts", [
      "import rateLimit from 'express-rate-limit';",
      "app.use('/api', rateLimit({ windowMs: 60000, limit: 10 }));",
      "app.post('/api/login', async (req, res) => {",
      "  const u = await findUser(req.body.email);",
      "});",
    ]);
    expect(fired(r, "No Rate Limiting Visible")).toBe(false);
  });

  it("flags a record fetched by caller-supplied id with no ownership check visible (BOLA shape)", async () => {
    const r = await scan("src/api.ts", [
      "export async function GET(req) {",
      "  const u = await prisma.user.findUnique({ where: { id: req.params.id } });",
      "  return NextResponse.json(u);",
      "}",
    ]);
    expect(fired(r, "Caller-Supplied ID")).toBe(true);
  });

  it("flags a storage bucket made public", async () => {
    const r = await scan("src/storage.ts", ["await s3.send(new PutBucketAclCommand({ Bucket: 'exports', ACL: 'public-read' }));"]);
    expect(fired(r, "Bucket Made Public")).toBe(true);
  });

  it("flags permissive database rules (allow if true)", async () => {
    const r = await scan("firestore.rules", [
      "rules_version = '2';",
      "service cloud.firestore {",
      "  match /databases/{db}/documents {",
      "    match /users/{id} {",
      "      allow read, write: if true;",
      "    }",
      "  }",
      "}",
    ]);
    expect(fired(r, "Permissive Database Rules")).toBe(true);
  });

  it("flags GraphQL introspection enabled", async () => {
    const r = await scan("src/server.ts", ["const server = new ApolloServer({ typeDefs, resolvers, introspection: true });"]);
    expect(fired(r, "GraphQL Introspection")).toBe(true);
  });

  it("flags an endpoint returning user records with no sign-in check visible", async () => {
    const r = await scan("src/api/users.ts", [
      "import express from 'express';",
      "const app = express();",
      "app.get('/api/users', async (req, res) => {",
      "  const users = await listAllUsers();",
      "  res.json(users);",
      "});",
    ]);
    expect(fired(r, "User Records")).toBe(true);
  });

  it("flags deep-merging request data (prototype pollution shape)", async () => {
    const r = await scan("src/merge.ts", ["_.merge({}, req.body);"]);
    expect(fired(r, "Prototype Pollution")).toBe(true);
  });

  it("flags a regular expression built from request data (ReDoS)", async () => {
    const r = await scan("src/search.ts", ["const re = new RegExp(req.query.pattern);"]);
    expect(fired(r, "Regular Expression Built")).toBe(true);
  });

  it("flags deprecated weak cryptography (createCipher / ECB)", async () => {
    const r = await scan("src/crypto.ts", ["const cipher = crypto.createCipher('aes-128-ecb', key);"]);
    expect(fired(r, "Weak Cryptography")).toBe(true);
  });

  it("flags request body passed straight into a create (mass assignment)", async () => {
    const r = await scan("src/api.ts", ["await db.users.create({ ...req.body });"]);
    expect(fired(r, "Mass Assignment")).toBe(true);
  });

  it("flags a debug/diagnostics endpoint being registered", async () => {
    const r = await scan("src/app.ts", ["app.use('/actuator', actuator());"]);
    expect(fired(r, "Debug or Diagnostics")).toBe(true);
  });

  it("flags authorisation decided from an unverified JWT decode", async () => {
    const r = await scan("src/mw.ts", [
      "const claims = jwt.decode(token);",
      "req.user = { id: claims.sub, isAdmin: claims.admin };",
    ]);
    expect(fired(r, "Unverified JWT Decode")).toBe(true);
  });

  it("flags an LDAP filter built from request data", async () => {
    const r = await scan("src/dir.ts", ["const res = await client.search(`(uid=${req.query.u})`, {});"]);
    expect(fired(r, "LDAP Query")).toBe(true);
  });

  it("flags credentials read from the query string", async () => {
    const r = await scan("src/h.ts", ["const token = req.query.access_token;"]);
    expect(fired(r, "Credentials Read From the Query String")).toBe(true);
  });
});

describe("passive/runtime checks ported from Seclayer scanner", () => {
  it("flags a weak TLS minimum version", async () => {
    const r = await scan("src/tls.ts", ["const opts = { minVersion: 'TLSv1' };"]);
    expect(fired(r, "Weak TLS Version")).toBe(true);
  });

  it("flags a CSP that allows unsafe-inline", async () => {
    const r = await scan("src/app.ts", ["app.use(helmet({ contentSecurityPolicy: { directives: { scriptSrc: [\"'self'\", \"'unsafe-inline'\"] } } }));"]);
    expect(fired(r, "Unsafe Inline")).toBe(true);
  });

  it("flags a server entry that sets no security headers", async () => {
    const r = await scan("src/server.ts", [
      "import express from 'express';",
      "const app = express();",
      "app.listen(3000);",
    ]);
    expect(fired(r, "No Security Headers")).toBe(true);
    expect(fired(r, "x-powered-by")).toBe(true);
  });

  it("flags an internal service addressed over plain HTTP", async () => {
    const r = await scan("src/config.ts", ["const USERS_URL = 'http://localhost:4001/users';"]);
    expect(fired(r, "Plain HTTP")).toBe(true);
  });

  it("flags an SPF record that allows every sender", async () => {
    const r = await scan("dns.tf", ['value = "v=spf1 include:_spf.google.com +all"']);
    expect(fired(r, "SPF Record")).toBe(true);
  });

  it("flags a DMARC record left at p=none", async () => {
    const r = await scan("dns.tf", ['value = "v=DMARC1; p=none; rua=mailto:d@x.z"']);
    expect(fired(r, "DMARC Record")).toBe(true);
  });

  it("flags a production build that emits source maps", async () => {
    const r = await scan("vite.config.ts", ["export default defineConfig({ build: { sourcemap: true } });"]);
    expect(fired(r, "Source Maps")).toBe(true);
  });

  it("flags a static server that allows dotfiles", async () => {
    const r = await scan("src/static.ts", ["app.use(express.static(dir, { dotfiles: 'allow' }));"]);
    expect(fired(r, "Dotfiles")).toBe(true);
  });

  it("flags SameSite=None cookie without Secure", async () => {
    const r = await scan("src/cookie.ts", ["res.cookie('sid', v, { sameSite: 'none', secure: false, httpOnly: true });"]);
    expect(fired(r, "SameSite=None")).toBe(true);
  });

  it("flags unsigned serialised data trusted from a cookie", async () => {
    const r = await scan("src/prefs.ts", ["const prefs = JSON.parse(req.cookies.prefs);"]);
    expect(fired(r, "From a Cookie")).toBe(true);
  });

  it("flags an API documentation UI served by the app", async () => {
    const r = await scan("src/docs.ts", ["app.use('/api-docs', swaggerUi.serve, swaggerUi.setup(swaggerDoc));"]);
    expect(fired(r, "API Documentation UI")).toBe(true);
  });

  it("flags a webhook endpoint with no signature verification visible", async () => {
    const r = await scan("src/webhook.ts", [
      "app.post('/webhook/stripe', async (req, res) => {",
      "  const o = await db.orders.create({ data: req.body });",
      "  res.json({ ok: true });",
      "});",
    ]);
    expect(fired(r, "No Signature Verification")).toBe(true);
  });

  it("flags a price taken from the request", async () => {
    const r = await scan("src/pay.ts", ["await stripe.charges.create({ amount: req.body.amount, currency: 'usd' });"]);
    expect(fired(r, "Price Tampering")).toBe(true);
  });

  it("flags user input built into the LLM system prompt", async () => {
    const r = await scan("src/chat.ts", ["const messages = [{ role: 'system', content: 'Answer using: ' + req.query.context }];"]);
    expect(fired(r, "System Prompt")).toBe(true);
  });

  it("flags an OTP endpoint with no rate limiting visible", async () => {
    const r = await scan("src/auth.ts", [
      "app.post('/auth/verify-otp', async (req, res) => {",
      "  const ok = await checkOtp(req.body.code);",
      "});",
    ]);
    expect(fired(r, "OTP or Verification")).toBe(true);
  });

  it("flags a Supabase bucket created public in SQL", async () => {
    const r = await scan("supabase/migrations/001_buckets.sql", ["insert into storage.buckets (id, name, public) values ('exports', 'exports', true);"]);
    expect(fired(r, "Bucket Made Public")).toBe(true);
  });
});

describe("expanded coverage (batch 3 gaps)", () => {
  it("flags a GraphQL server with no depth/cost limit visible", async () => {
    const r = await scan("src/graphql.ts", [
      "import { ApolloServer } from '@apollo/server';",
      "const server = new ApolloServer({ typeDefs, resolvers });",
    ]);
    expect(fired(r, "Depth or Cost")).toBe(true);
  });

  it("flags GraphQL batched requests enabled", async () => {
    const r = await scan("src/graphql.ts", ["const server = new ApolloServer({ typeDefs, allowBatchedHttpRequests: true });"]);
    expect(fired(r, "Batched Requests")).toBe(true);
  });

  it("flags a locale path that skips authentication", async () => {
    const r = await scan("src/middleware.ts", [
      "export function middleware(req) {",
      "  const isLocalePath = req.nextUrl.pathname.startsWith('/en');",
      "  if (isLocalePath) return NextResponse.next();",
      "  return requireLogin(req);",
      "}",
    ]);
    expect(fired(r, "Locale Path Skips")).toBe(true);
  });

  it("flags a cookie-authenticated POST with no CSRF defence visible", async () => {
    const r = await scan("src/routes/profile.ts", [
      "app.post('/profile', async (req, res) => {",
      "  const sid = req.cookies.session;",
      "  const user = await db.users.update({ where: { session: sid }, data: req.body });",
      "  res.json(user);",
      "});",
    ]);
    expect(fired(r, "No CSRF Defence")).toBe(true);
  });

  it("flags a CSP wildcard origin directive", async () => {
    const r = await scan("src/helmet.ts", ["app.use(helmet({ contentSecurityPolicy: { directives: { defaultSrc: [\"'self'\", \"*\"] } } }));"]);
    expect(fired(r, "Wildcard Origin")).toBe(true);
  });

  it("flags a JWT kid header used to load the verification key", async () => {
    const r = await scan("src/auth.ts", ["const key = await fs.readFile(jwt.decode(token, { complete: true }).header.kid, 'utf8');"]);
    expect(fired(r, "kid Header")).toBe(true);
  });

  it("flags a browser redirect to an address from the page URL", async () => {
    const r = await scan("src/go.ts", ["location.href = new URLSearchParams(location.search).get('next');"]);
    expect(fired(r, "Browser Redirect")).toBe(true);
  });

  it("flags CORS allowing any origin", async () => {
    const r = await scan("src/cors.ts", ["app.use(cors({ origin: '*', methods: ['GET'] }));"]);
    expect(fired(r, "CORS Allows Any Origin")).toBe(true);
  });

  it("flags HTTP method override enabled", async () => {
    const r = await scan("src/app.ts", ["app.use(methodOverride('_method'));"]);
    expect(fired(r, "Method Override Enabled")).toBe(true);
  });

  it("flags a password-reset endpoint with no rate limiting visible", async () => {
    const r = await scan("src/auth.ts", [
      "app.post('/auth/forgot-password', async (req, res) => {",
      "  await sendResetEmail(req.body.email);",
      "});",
    ]);
    expect(fired(r, "Password-Reset Endpoint")).toBe(true);
  });
});
