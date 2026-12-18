/**
 * Red-team pattern rules, ported from Seclayer's black-box probe catalogue (seclayer.app: red-team and aggressive
 * tiers plus its API probes) as static, added-line checks for pull-request review. Each entry is the code-visible
 * counterpart of a probe that, against a live site, fires a payload and proves the signal: SQLi/XSS/command/SSRF
 * probes already have static counterparts in repoCheckCode.ts and repoCodeRules.ts, so they are not repeated here.
 * What is ported is everything else the probes cover that a diff can show: SSTI, XXE, NoSQL and LDAP injection,
 * CRLF/header injection, host-header trust, XSS sinks, unsafe deserialisation, prototype pollution, ReDoS,
 * mass assignment, BOLA-shaped fetches, unauthenticated user listings, GET routes that mutate, login routes with
 * no rate limiting visible, public buckets, permissive Firebase rules, GraphQL introspection, debug endpoints,
 * JWT-decode authorisation, credentials in the query string and weak cryptography primitives.
 *
 * Runtime-only checks from the live scanner (served headers, TLS expiry, SPF/DMARC, DNS) have no diff-visible
 * shape and are deliberately not ported: a pull-request rule that guesses at deployment config teaches people to
 * ignore the scanner. Absence-style rules (no rate limiting visible, no sign-in check) follow the existing
 * "no check visible in this file" precedent and carry low confidence.
 */
import { firstInCode, REQ } from "./repoCodeRules";
import { isCodePath, type Rule } from "./repoCodePaths";

const line = (m: RegExpExecArray) => m[0].replace(/\s+/g, " ").slice(0, 110);

/** Server entry-point file names, for the entry-file absence rules below. */
const ENTRY_FILE = /(?:^|\/)(?:index|server|app|main|bootstrap)\.[cm]?[jt]sx?$/i;
/** DNS/Terraform zone files, for the SPF/DMARC record rules below. */
const DNS_FILE = /\.(?:tf|zone|db)$|dns|route53|cloudflare/i;
/** Rate-limiting vocabulary, for the credential-endpoint rules below. */
const RATE_LIMITED = /rate-?limit|throttle|slow-?down|too-many-requests|\b429\b/i;

/** Broad "someone checked who is calling" vocabulary, for the absence-style rules below. */
const AUTH_ANY =
  /\b(?:getUser|getSession|getServerSession|auth|currentUser|requireAuth|withAuth|verifyToken|verifyJwt|jwtVerify|jwt\.verify|isAuthenticated|getToken|validateRequest|requireUser|authenticate|checkAuth|session|authorization|Bearer|getAuth|requireSession|guard|protect)\b|supabase\.auth|clerk|next-auth|lucia/i;

export const RED_TEAM_RULES: Rule[] = [
  {
    name: "HTML Sink Assigned From Request Data or Page URL",
    test: (path, text) => {
      if (!isCodePath(path)) return null;
      const src = String.raw`(?:` + REQ + String.raw`\.\w+|location\.(?:hash|search|href|pathname)|document\.(?:URL|referrer|location|cookie)|searchParams\.get|URLSearchParams)`;
      const m = firstInCode(text, new RegExp(String.raw`(?:innerHTML|outerHTML)\s*[:=][^;\n]{0,160}?` + src + String.raw`|insertAdjacentHTML\s*\([^;\n]{0,160}?` + src + String.raw`|document\.writel?n\s*\([^;\n]{0,160}?` + src));
      return m ? { detail: `Code: ${line(m)}` } : null;
    },
    severity: "high", category: "Injection", cweId: "CWE-79", cvssScore: 7.4, confidence: 65,
    description: "Request data or the page URL is written into the page as HTML (innerHTML, insertAdjacentHTML, document.write). A value such as <img src=x onerror=...> then runs as script in every visitor's browser: reflected/DOM cross-site scripting. This is the static counterpart of Seclayer's reflected-XSS and DOM-XSS probes.",
    solution: "Use textContent or framework rendering (which escapes), and if HTML is unavoidable pass the value through DOMPurify first.",
  },
  {
    name: "Template Rendered From Request Data (Server-Side Template Injection)",
    test: (path, text) => {
      if (!isCodePath(path)) return null;
      const m =
        firstInCode(text, new RegExp(String.raw`\$?\b(?:ejs|nunjucks|pug|handlebars|mustache|eta|liquid)\.(?:render|compile|renderString|parse)\s*\(\s*[^;\n]{0,140}?` + REQ + String.raw`\b`)) ??
        firstInCode(text, /\b(?:compile|renderString|renderTemplate)\s*\(\s*(?:req|request)\.(?:body|query|params)/);
      return m ? { detail: `Code: ${line(m)}` } : null;
    },
    severity: "high", category: "Injection", cweId: "CWE-1336", cvssScore: 9.0, confidence: 75,
    description: "A template engine is handed a template string, name or expression built from request data. The caller controls the template, not just the values in it, so {{7*7}}-style expressions execute server-side: server-side template injection, often straight to remote code execution. Static counterpart of Seclayer's SSTI probe.",
    solution: "Render only templates that live in your codebase, and pass request data as values (locals), never as the template. Reject template names outside a fixed allow-list.",
  },
  {
    name: "Response Header or Cookie Built From Request Data (CRLF Injection)",
    test: (path, text) => {
      if (!isCodePath(path)) return null;
      const m = firstInCode(text, new RegExp(String.raw`\b(?:setHeader|set|header|append|writeHead|cookie)\s*\([^;\n]{0,160}?` + REQ + String.raw`\b`));
      return m ? { detail: `Code: ${line(m)}` } : null;
    },
    severity: "medium", category: "Injection", cweId: "CWE-113", cvssScore: 6.5, confidence: 70,
    description: "A response header or cookie value is built from request data. CR/LF characters in that value split the response and inject whole new headers (Set-Cookie, Location), enabling cache poisoning and response splitting. Static counterpart of Seclayer's CRLF probe.",
    solution: "Reject CR/LF (and other control characters) in header values, or map the input to a fixed allow-list of values before setting the header.",
  },
  {
    name: "XML Parser Configured to Resolve External Entities (XXE)",
    test: (path, text) => {
      if (!isCodePath(path)) return null;
      const m = firstInCode(text, /\b(?:resolveEntities|externalEntities|noent)\s*:\s*true\b|\bnonet\s*:\s*false\b|\bXXE\b[^;\n]{0,60}?\btrue\b/i);
      return m ? { detail: `Code: ${line(m)}` } : null;
    },
    severity: "high", category: "Injection", cweId: "CWE-611", cvssScore: 8.2, confidence: 65,
    description: "An XML parser is configured to resolve external entities (external DTDs/files named by the document). A crafted upload can then read local files or make the server fetch internal URLs (XXE / SSRF). Static counterpart of Seclayer's out-of-band XXE probe.",
    solution: "Parse with external entities disabled (resolveEntities: false, nonet: true) and a DTD-less parser configuration; treat uploaded XML as hostile.",
  },
  {
    name: "NoSQL Query Built From a Request Object (Operator Injection)",
    test: (path, text) => {
      if (!isCodePath(path)) return null;
      const m =
        firstInCode(text, new RegExp(String.raw`\.(?:find|findOne|findOneAndUpdate|updateOne|updateMany|deleteOne|deleteMany|countDocuments|aggregate)\s*\(\s*(?:\{[^}]{0,120}?\}|)` + REQ + String.raw`\b`)) ??
        firstInCode(text, /\$(?:where|regex|gt|ne|in|nin)\s*["'`]?\s*[:=][^;\n]{0,100}?(?:req|request)\.(?:body|query|params)/);
      return m ? { detail: `Code: ${line(m)}` } : null;
    },
    severity: "high", category: "Injection", cweId: "CWE-943", cvssScore: 8.6, confidence: 70,
    description: "A whole request object (or a query built from one) goes into a NoSQL query. JSON bodies can carry operator objects such as {\"$ne\": null} or {\"$gt\": \"\"}, turning an equality lookup into 'any document matches' and bypassing credential checks. Static counterpart of Seclayer's NoSQL operator probe.",
    solution: "Pick the fields you expect and coerce them to primitives (String(...), Number(...)) before querying; never pass req.body straight into find() or update filters.",
  },
  {
    name: "Absolute URL Built From the Host Header",
    test: (path, text) => {
      if (!isCodePath(path)) return null;
      const m = firstInCode(text, /(?:https?:\/\/|["'`])[^;\n]{0,140}?\b(?:req\.headers\.(?:host|x-forwarded-host)|headers\s*\[\s*["'](?:x-forwarded-host|host)["']\s*\]|getHeader\s*\(\s*["']host["']\s*\))/i);
      return m ? { detail: `Code: ${line(m)}` } : null;
    },
    severity: "medium", category: "Injection", cweId: "CWE-601", cvssScore: 6.1, confidence: 60,
    description: "A link, redirect or absolute URL is built from the request's Host header, which the caller controls. A forged Host poisons password-reset links and cache entries with attacker domains. Static counterpart of Seclayer's host-header injection probe.",
    solution: "Build absolute URLs from your configured canonical origin (an environment variable), and only trust forwarded-host headers from your own proxy.",
  },
  {
    name: "Unsafe Deserialisation of Request Data",
    test: (path, text) => {
      if (!isCodePath(path)) return null;
      const m =
        firstInCode(text, new RegExp(String.raw`\b(?:yaml\.load|deserialize|unserialize|v8\.deserialize)\s*\([^;\n]{0,140}?` + REQ + String.raw`\b`)) ??
        firstInCode(text, /\byaml\.load\s*\(\s*(?:req|request)\.(?:body|query|params)/);
      return m ? { detail: `Code: ${line(m)}` } : null;
    },
    severity: "high", category: "Injection", cweId: "CWE-502", cvssScore: 9.0, confidence: 70,
    description: "Caller-supplied bytes are fed to a deserialiser (YAML load, v8.deserialize, a generic deserialize helper). Unsafe formats construct attacker-chosen objects and, in several ecosystems, execute code on the way in. Static counterpart of Seclayer's deserialisation scan.",
    solution: "Parse request data as JSON and validate it against a schema; where YAML is required use the safe loader (yaml.load with a schema that cannot construct arbitrary types).",
  },
  {
    name: "State-Changing Work in a GET Route",
    test: (path, text) => {
      if (!isCodePath(path)) return null;
      const m = firstInCode(text, /\.(?:get)\s*\(\s*["'`][^"'`]+["'`]\s*,[\s\S]{0,500}?\.\s*(?:save|create|insert|update|delete|remove|upsert|destroy|increment|decrement)\s*\(/);
      return m ? { detail: "Code: a GET handler that also writes (see the route in this file)" } : null;
    },
    severity: "medium", category: "Security Misconfiguration", cweId: "CWE-650", cvssScore: 6.5, confidence: 55,
    description: "A GET endpoint creates, updates or deletes data. GETs are meant to be safe and cacheable: browsers, prefetchers, crawlers and link scanners will all fire them, and CSRF protection does not apply (there is usually no token check to bypass — the request itself is the action).",
    solution: "Move the write to POST/PUT/PATCH/DELETE with a session or token check and a CSRF token for cookie-authenticated forms.",
  },
  {
    name: "Login Route With No Rate Limiting Visible",
    test: (path, text) => {
      if (!isCodePath(path)) return null;
      if (/rate-?limit|throttle|slow-?down|too-many-requests|\b429\b/i.test(text)) return null;
      const m = firstInCode(text, /\.(?:post|get|put|all)\s*\(\s*["'`][^"'`]*?(?:login|sign-?in|signin|authenticate)[^"'`]*["'`]/i);
      return m ? { detail: `Code: ${line(m)}; no rate limiting found in this file` } : null;
    },
    severity: "low", category: "Authentication", cweId: "CWE-307", cvssScore: 3.7, confidence: 40,
    description: "A login/sign-in route is added with no rate limiting, throttling or lockout visible in the file. Without it, credential stuffing and password spraying are only limited by bandwidth. The limiter may live in shared middleware this file does not show, so confirm where it is. Static counterpart of Seclayer's auth-rate-limit probe.",
    solution: "Rate-limit credential endpoints per IP and per account (for example express-rate-limit, or your platform's limiter), and add progressive delays/lockout after repeated failures.",
  },
  {
    name: "Record Fetched by Caller-Supplied ID With No Ownership Check Visible",
    test: (path, text) => {
      if (!isCodePath(path)) return null;
      if (/\b(?:req\.user|session\.user|currentUser|owner(?:Id)?\s*===|userId\s*===|belongsTo|requireOwnership)\b/i.test(text)) return null;
      const m = firstInCode(text, new RegExp(String.raw`\.(?:findById|findOneById|getById|findUnique|findFirst)\s*\([^;]{0,160}?` + REQ + String.raw`\b[^;]{0,80}?\)`, "s"));
      return m ? { detail: `Code: ${line(m)}; no ownership check found in this file` } : null;
    },
    severity: "medium", category: "Broken Access Control", cweId: "CWE-862", cvssScore: 7.5, confidence: 45,
    description: "A record is fetched by an id the caller supplied, with no ownership or authorisation check visible in the file. Guessing or enumerating ids then reads other people's records (insecure direct object reference / BOLA). The check may live in middleware, so confirm where it is. Static counterpart of Seclayer's BOLA probes.",
    solution: "Scope the query to the caller (where: { id, userId: session.userId }) or reject when the record's owner is not the caller, before returning anything.",
  },
  {
    name: "Storage Bucket Made Public",
    test: (path, text) => {
      if (!/(?:bucket|acl|storage)/i.test(text)) return null;
      const m = firstInCode(text, /\bpublic-read(?:-write)?\b|\bPublicRead\b|\ballUsers\b|makePublic\s*\(|\.public\s*\(\s*\)|acl\s*[:=]\s*(?:["']public["']|true\b)|storage\.buckets[\s\S]{0,240}?\bpublic\b[^;\n]{0,80}?\btrue\b/i);
      return m ? { detail: `Code: ${line(m)}` } : null;
    },
    severity: "medium", category: "Broken Access Control", cweId: "CWE-732", cvssScore: 6.5, confidence: 70,
    description: "A storage bucket is made world-readable/writable (public ACL, allUsers, makePublic). Everything uploaded lands readable by anyone on the internet, including backups and exports that were meant to be private. Static counterpart of Seclayer's bucket probe.",
    solution: "Keep buckets private and serve files through signed, short-lived URLs or an authorised route; reserve public buckets for assets that are public by design.",
  },
  {
    name: "Permissive Database Rules Allow Anyone to Read or Write",
    test: (path, text) => {
      if (!isCodePath(path) && !/\.rules$/i.test(path)) return null;
      const m = firstInCode(text, /allow\s+(?:read|write|read\s*,\s*write)\s*:\s*if\s+true\s*;/);
      return m ? { detail: `Code: ${line(m)}` } : null;
    },
    severity: "high", category: "Broken Access Control", cweId: "CWE-862", cvssScore: 8.6, confidence: 80,
    description: "Security rules grant read/write to everyone (allow ... : if true). With a public Firebase/Supabase-style client config, anyone on the internet can then read and modify the whole database without signing in. Static counterpart of Seclayer's Firebase-rules probe.",
    solution: "Scope rules per user (request.auth.uid == resource.data.ownerId) and default-deny; test the rules with the emulator before shipping.",
  },
  {
    name: "GraphQL Introspection or Playground Enabled",
    test: (path, text) => {
      if (!isCodePath(path)) return null;
      const m = firstInCode(text, /\bintrospection\s*:\s*true\b|\bplayground\s*:\s*true\b|\bgraphiql\s*:\s*true\b/i);
      return m ? { detail: `Code: ${line(m)}` } : null;
    },
    severity: "low", category: "Security Misconfiguration", cweId: "CWE-200", cvssScore: 3.7, confidence: 60,
    description: "GraphQL introspection and/or the interactive playground is switched on. Introspection hands attackers the full schema (every type, field and mutation) to attack systematically; the playground is a ready-made query console. Fine in development, an information leak in production. Static counterpart of Seclayer's GraphQL checks.",
    solution: "Disable introspection and the playground outside local development (production: introspection: false), and require authentication for schema tooling.",
  },
  {
    name: "Endpoint Returns User Records With No Sign-In Check Visible",
    test: (path, text) => {
      if (!isCodePath(path)) return null;
      if (!/\.(?:get|use|all)\s*\(|export\s+(?:async\s+)?function\s+GET\b|export\s+const\s+GET\b/.test(text)) return null;
      if (AUTH_ANY.test(text)) return null;
      const m = firstInCode(text, /\b(?:res\.json|res\.send|NextResponse\.json)\s*\([^;]{0,160}?\busers\b/i);
      return m ? { detail: `Code: ${line(m)}; no sign-in check found in this file` } : null;
    },
    severity: "medium", category: "Broken Access Control", cweId: "CWE-200", cvssScore: 6.5, confidence: 45,
    description: "A route handler returns user records with no session/token check visible in the file. If nothing earlier in the chain checks the caller, anyone can list users (often with emails/roles) by asking. Static counterpart of Seclayer's exposed-user-list API probe; the check may live in middleware, so confirm where it is.",
    solution: "Require an authenticated admin/caller before returning user collections, and return only the fields the caller is entitled to see.",
  },
  {
    name: "Request Data Deep-Merged Into an Object (Prototype Pollution)",
    test: (path, text) => {
      if (!isCodePath(path)) return null;
      const m =
        firstInCode(text, new RegExp(String.raw`(?:\bmerge\s*\(|(?:_\.|lodash\.)merge\s*\(|defaultsDeep\s*\()[^;\n]{0,160}?` + REQ + String.raw`\b`)) ??
        firstInCode(text, new RegExp(String.raw`Object\.assign\s*\(\s*(?!\{\s*\})[^;\n]{0,140}?` + REQ + String.raw`\b`));
      return m ? { detail: `Code: ${line(m)}` } : null;
    },
    severity: "medium", category: "Injection", cweId: "CWE-1321", cvssScore: 7.5, confidence: 55,
    description: "Caller-supplied JSON is deep-merged or assigned into an existing object. Keys like __proto__ then pollute Object.prototype for the whole process, silently changing defaults (isAdmin, role) everywhere. Static counterpart of Seclayer's parameter-fuzzing class.",
    solution: "Validate and pick fields explicitly before merging; reject __proto__/constructor/prototype keys, or merge with a pollution-safe helper.",
  },
  {
    name: "Regular Expression Built From Request Data (ReDoS)",
    test: (path, text) => {
      if (!isCodePath(path)) return null;
      const m = firstInCode(text, new RegExp(String.raw`new\s+RegExp\s*\([^;\n]{0,140}?` + REQ + String.raw`\b`));
      return m ? { detail: `Code: ${line(m)}` } : null;
    },
    severity: "medium", category: "Injection", cweId: "CWE-1333", cvssScore: 6.5, confidence: 65,
    description: "A regular expression is compiled directly from request data. An attacker supplies a pathological pattern (nested quantifiers) and inputs that make matching run for minutes, tying up the process (ReDoS).",
    solution: "Use fixed patterns from your code and pass user input as the string being tested; if patterns must be dynamic, validate them and bound input length/time.",
  },
  {
    name: "Deprecated or Weak Cryptography Primitive",
    test: (path, text) => {
      if (!isCodePath(path)) return null;
      const m = firstInCode(text, /\bcreateCipher(?:iv)?\s*\(|\bcreateDecipher(?:iv)?\s*\(|["'`](?:des-cbc|des-ede3-cbc|aes-\d+-ecb|rc4|md4)["'`]|CryptoJS\.(?:DES|TripleDES|RC4|Rabbit)\b/i);
      return m ? { detail: `Code: ${line(m)}` } : null;
    },
    severity: "medium", category: "Cryptography", cweId: "CWE-327", cvssScore: 7.4, confidence: 70,
    description: "Deprecated or weak cryptography is used: createCipher (derived key, no IV), DES/3DES, RC4, or ECB mode, which leaks plaintext structure. Static counterpart of Seclayer's weak-crypto checks.",
    solution: "Use createCipheriv with a random IV and an AEAD mode (aes-256-gcm) with a key from a KMS/secret store; retire DES/RC4/ECB entirely.",
  },
  {
    name: "Request Body Passed Straight Into a Database Create (Mass Assignment)",
    test: (path, text) => {
      if (!isCodePath(path)) return null;
      const m = firstInCode(text, new RegExp(String.raw`\.(?:create|insertOne|insertMany|save|upsert)\s*\(\s*(?:\{\s*\.\.\.\s*)?` + REQ + String.raw`\b`));
      return m ? { detail: `Code: ${line(m)}` } : null;
    },
    severity: "medium", category: "Broken Access Control", cweId: "CWE-915", cvssScore: 6.5, confidence: 60,
    description: "The whole request body (or a spread of it) is handed to a database create/update. The caller then chooses fields they should never control — role, isAdmin, balance, ownerId — by simply adding them to the JSON.",
    solution: "Build the record from an explicit allow-list of fields with server-set defaults (owner from the session, never from the body), and validate with a schema.",
  },
  {
    name: "Debug or Diagnostics Endpoint Registered",
    test: (path, text) => {
      if (!isCodePath(path)) return null;
      const m = firstInCode(text, /\.(?:get|use|all|listen)\s*\(\s*["'`](\/(?:actuator|debug|__debug__|heapdump|pprof|phpinfo|adminer|phpmyadmin)[^"'`]*)["'`]/i);
      return m ? { detail: `Code: ${line(m)}` } : null;
    },
    severity: "medium", category: "Security Misconfiguration", cweId: "CWE-489", cvssScore: 6.5, confidence: 60,
    description: "A debug/diagnostics route (/actuator, /debug, heapdump, pprof) is registered in application code. These endpoints dump configuration, env, heap and internals; unauthenticated they are a reconnaissance gift, and reachable ones are routinely chained into full compromise.",
    solution: "Remove debug routes from production builds, or bind them to localhost/an authenticated admin path with its own authorisation.",
  },
  {
    name: "Authorisation Decided From an Unverified JWT Decode",
    test: (path, text) => {
      if (!isCodePath(path)) return null;
      const m = firstInCode(text, /\bjwt\.decode\s*\(/);
      if (!m) return null;
      return /\breq\.user\s*=|isAdmin|isAuthenticated|authori[sz]ation|\brole\b[^;\n]{0,40}[:=]|permissions?\b[^;\n]{0,40}[:=]/i.test(text) ? { detail: `Code: ${line(m)} (in a file that also grants access from token claims)` } : null;
    },
    severity: "high", category: "Authentication", cweId: "CWE-347", cvssScore: 8.1, confidence: 60,
    description: "A JWT is decoded (jwt.decode reads the payload without checking the signature) in a file that also decides who the user is or what they may do. Anyone can forge an unsigned token with any claims. Static counterpart of Seclayer's JWT probes.",
    solution: "Verify the signature with the library's verify step (and check issuer/audience/expiry) before trusting any claim; use decode only for display, never for authorisation.",
  },
  {
    name: "LDAP Query Built From Request Data",
    test: (path, text) => {
      if (!isCodePath(path)) return null;
      const m = firstInCode(text, new RegExp(String.raw`(?:\.search\s*\(\s*` + "`[^`]*\\$\\{\\s*" + REQ + String.raw`|ldap[^;\n]{0,140}?\$\{\s*` + REQ + String.raw`)`));
      return m ? { detail: `Code: ${line(m)}` } : null;
    },
    severity: "medium", category: "Injection", cweId: "CWE-90", cvssScore: 7.5, confidence: 65,
    description: "An LDAP search filter is interpolated with request data. Wildcards and filter metacharacters (*)()\\ in the value change the query's meaning, widening the search or bypassing bind checks (LDAP injection).",
    solution: "Escape LDAP filter values (and DN values) with your directory library's escape helper, or look up by a fixed attribute value.",
  },
  {
    name: "Credentials Read From the Query String",
    test: (path, text) => {
      if (!isCodePath(path)) return null;
      const m =
        firstInCode(text, /\breq\.query\.(?:password|passwd|pwd|token|secret|access_token|apiKey|api_key)\b/i) ??
        firstInCode(text, /\breq\.query\[\s*["'](?:password|passwd|pwd|token|secret|access_token|apiKey|api_key)["']\s*\]/i) ??
        firstInCode(text, /\{\s*[^}]{0,120}?\b(?:password|passwd|token|secret|access_token)\b[^}]{0,120}?\}\s*=\s*(?:req|request)\.query\b/);
      return m ? { detail: `Code: ${line(m)}` } : null;
    },
    severity: "medium", category: "Authentication", cweId: "CWE-359", cvssScore: 6.5, confidence: 70,
    description: "A password or token is read from the query string. Query strings land in access logs, proxies, browser history, Referer headers and analytics — the credential is copied everywhere the URL travels, and stays valid until rotated.",
    solution: "Send credentials in the Authorization header or a POST body over TLS, never in the URL; rotate any token that has travelled in a query string.",
  },
  {
    name: "Weak TLS Version Configured",
    test: (path, text) => {
      if (!isCodePath(path)) return null;
      const m = firstInCode(text, /\bminVersion\s*:\s*["'](?:TLSv1|TLSv1_?0|TLSv1_?1|SSLv3|SSLv2)["']/i) ?? firstInCode(text, /\bsecureProtocol\s*:[^;\n]{0,80}?\b(?:SSLv23|SSLv3|TLSv1)(?!_2|_3)\b/);
      return m ? { detail: `Code: ${line(m)}` } : null;
    },
    severity: "medium", category: "Transport Security", cweId: "CWE-327", cvssScore: 5.9, confidence: 70,
    description: "The TLS minimum version is set below TLS 1.2 (TLS 1.0/1.1 or SSLv3). Those versions have known attacks (BEAST, POODLE-class padding oracles) and are refused by modern clients and compliance baselines. Static counterpart of Seclayer's TLS-posture checks.",
    solution: "Require TLS 1.2 or newer (minVersion: 'TLSv1.2'); let the platform terminate TLS with current settings where possible.",
  },
  {
    name: "Content-Security-Policy Allows Unsafe Inline or Eval",
    test: (path, text) => {
      if (!isCodePath(path)) return null;
      const m = firstInCode(text, /(?:contentSecurityPolicy|content-security-policy|directives|helmet\s*\()[\s\S]{0,300}?(?:unsafe-inline|unsafe-eval)/);
      return m ? { detail: "Code: a Content-Security-Policy that allows 'unsafe-inline'/'unsafe-eval' (see this file)" } : null;
    },
    severity: "low", category: "Security Misconfiguration", cweId: "CWE-693", cvssScore: 3.7, confidence: 60,
    description: "The Content-Security-Policy allows 'unsafe-inline' or 'unsafe-eval', which switches off the main protections CSP exists for: any injected script runs inline and eval'd code is permitted. Static counterpart of Seclayer's security-header checks.",
    solution: "Use nonces or hashes for the scripts you need, drop 'unsafe-inline'/'unsafe-eval', and keep script-src to 'self' plus named origins.",
  },
  {
    name: "Server Entry Sets No Security Headers",
    test: (path, text) => {
      if (!ENTRY_FILE.test(path) || !isCodePath(path)) return null;
      if (!/\bexpress\s*\(\)|\bcreateServer\s*\(/.test(text)) return null;
      if (/helmet|content-security-policy|x-frame-options|strict-transport-security|x-content-type-options|nosniff/i.test(text)) return null;
      return { detail: "Code: server entry with no helmet/CSP/HSTS/X-Frame-Options/nosniff anywhere in this file" };
    },
    severity: "low", category: "Security Misconfiguration", cweId: "CWE-693", cvssScore: 3.7, confidence: 35,
    description: "The server entry file sets none of the standard defensive headers (Content-Security-Policy, Strict-Transport-Security, X-Frame-Options, X-Content-Type-Options). Seclayer tracks exactly these five headers on live sites; in code the shape is their absence. Headers may be added by a proxy/CDN this file does not show, so confirm where they are set.",
    solution: "Add helmet (or set the headers explicitly) in the entry point: CSP, HSTS, X-Frame-Options: DENY/or SAMEORIGIN, X-Content-Type-Options: nosniff.",
  },
  {
    name: "Express x-powered-by Header Not Disabled",
    test: (path, text) => {
      if (!ENTRY_FILE.test(path) || !isCodePath(path)) return null;
      if (!/\bexpress\s*\(\)/.test(text) || /x-powered-by/i.test(text)) return null;
      return { detail: "Code: express() entry with no app.disable('x-powered-by') in this file" };
    },
    severity: "info", category: "Security Misconfiguration", cweId: "CWE-200", cvssScore: 0, confidence: 40,
    description: "Express sends X-Powered-By: Express by default, advertising the framework (and, in old versions, the exact release) to every scanner. Minor on its own, best removed. The setting may live in shared middleware this file does not show.",
    solution: "app.disable('x-powered-by') at startup (helmet does this for you).",
  },
  {
    name: "Internal Service Addressed Over Plain HTTP",
    test: (path, text) => {
      if (!isCodePath(path)) return null;
      const m = firstInCode(text, /\bhttp:\/\/(?:localhost|127\.0\.0\.1|api\.internal|internal\.|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+)(?:[:/"'][^\s"']*)?/);
      return m ? { detail: `Code: ${line(m)}` } : null;
    },
    severity: "low", category: "Transport Security", cweId: "CWE-319", cvssScore: 3.7, confidence: 40,
    description: "An internal/private service address is written as plain HTTP. If this configuration reaches production, credentials and data to that service travel unencrypted and unauthenticated, and anyone on the path can impersonate it. Local development commonly uses http://localhost, so confirm this is not the production value. Static counterpart of Seclayer's HTTP-vs-HTTPS transport check.",
    solution: "Use HTTPS for service URLs outside local development, driven by an environment variable with an https:// default.",
  },
  {
    name: "SPF Record Allows Every Sender (+all)",
    test: (path, text) => {
      if (!DNS_FILE.test(path)) return null;
      const m = firstInCode(text, /v=spf1[^"'\n]{0,200}?(?:\+all|\?all| all(?=\s|["']|$))/i);
      return m ? { detail: `Record: ${line(m)}` } : null;
    },
    severity: "medium", category: "Email Security", cweId: "CWE-862", cvssScore: 5.3, confidence: 80,
    description: "The SPF record ends in +all (or ?all/neutral-all), which tells receivers that ANY server on the internet may send mail as this domain. SPF then provides no protection against spoofing. DNS counterpart of Seclayer's SPF checks.",
    solution: "End SPF with -all (hard fail) listing only your real senders, and publish a DMARC record at enforcement.",
  },
  {
    name: "DMARC Record Set to Monitoring Only (p=none)",
    test: (path, text) => {
      if (!DNS_FILE.test(path)) return null;
      const m = firstInCode(text, /v=DMARC1[^"'\n]{0,200}?p\s*=\s*none\b/i);
      return m ? { detail: `Record: ${line(m)}` } : null;
    },
    severity: "info", category: "Email Security", cweId: "CWE-693", cvssScore: 0, confidence: 80,
    description: "DMARC is published with p=none: reports are collected but nothing is done when mail fails authentication, so spoofed mail still reaches inboxes. p=none is a legitimate first rollout step; it becomes a finding when it stays there. DNS counterpart of Seclayer's DMARC checks.",
    solution: "Once reports look clean, move DMARC to p=quarantine and then p=reject.",
  },
  {
    name: "Production Build Emits Source Maps",
    test: (path, text) => {
      if (!/config|vite|webpack|rollup|esbuild|next|astro|svelte|nuxt/i.test(path)) return null;
      const m = firstInCode(text, /\bsourcemap\s*:\s*true\b|\bsourceMap\s*:\s*true\b|\bproductionBrowserSourceMaps\s*:\s*true\b|\bdevtool\s*:\s*["'](?:eval-)?(?:cheap-)?(?:module-)?source-map["']/i);
      return m ? { detail: `Code: ${line(m)}` } : null;
    },
    severity: "low", category: "Security Misconfiguration", cweId: "CWE-540", cvssScore: 3.7, confidence: 55,
    description: "The build is configured to emit full source maps. If the bundles are deployed to a public origin, anyone can download the .map files and read your original source (comments, structure, and anything accidentally inlined). Static counterpart of Seclayer's exposed-source-map probe.",
    solution: "Emit source maps only in CI and upload them to your error tracker privately; ship production bundles without them (or with hidden maps that are not served).",
  },
  {
    name: "Static File Server Allows Dotfiles",
    test: (path, text) => {
      if (!isCodePath(path)) return null;
      const m = firstInCode(text, /\bdotfiles\s*:\s*["']allow["']/);
      return m ? { detail: `Code: ${line(m)}` } : null;
    },
    severity: "medium", category: "Security Misconfiguration", cweId: "CWE-200", cvssScore: 5.3, confidence: 70,
    description: "The static file server is told to serve dotfiles (dotfiles: 'allow'). That exposes .env, .git/ and other hidden files under the web root to anyone who asks — the same paths Seclayer probes for on live sites.",
    solution: "Use dotfiles: 'deny' (the default in Express static) and keep secrets outside the served root entirely.",
  },
  {
    name: "Session Cookie SameSite=None Without Secure",
    test: (path, text) => {
      if (!isCodePath(path)) return null;
      const m = firstInCode(text, /sameSite\s*:\s*["']none["'][\s\S]{0,200}?\bsecure\s*:\s*false\b|\bsecure\s*:\s*false[\s\S]{0,200}?sameSite\s*:\s*["']none["']/i);
      return m ? { detail: "Code: a cookie configured SameSite=None with Secure turned off (see this file)" } : null;
    },
    severity: "medium", category: "Session Management", cweId: "CWE-1004", cvssScore: 5.3, confidence: 65,
    description: "A cookie is set SameSite=None (sent on cross-site requests) with Secure off, so it also travels over plain HTTP. SameSite=None without Secure is both a CSRF and a transport exposure for a session cookie. Static counterpart of Seclayer's CSRF-posture check.",
    solution: "Use SameSite=Lax/Strict for session cookies where possible; where None is required (embeds), always pair it with Secure: true.",
  },
  {
    name: "Unsigned Serialised Data Trusted From a Cookie",
    test: (path, text) => {
      if (!isCodePath(path)) return null;
      const m = firstInCode(text, /\b(?:JSON\.parse|deserialize|unserialize)\s*\([^;\n]{0,140}?(?:req\.cookies|cookies\s*\[|req\.headers\.cookie)/);
      return m ? { detail: `Code: ${line(m)}` } : null;
    },
    severity: "medium", category: "Injection", cweId: "CWE-502", cvssScore: 6.5, confidence: 60,
    description: "A cookie value — which the client fully controls — is parsed as serialised data and trusted. Tampering with the cookie then changes server-side state or objects (the pattern Seclayer's cookie deserialisation check probes for).",
    solution: "Sign cookies (cookie-parser secret / signed session cookie) and verify before parsing, or keep state server-side and carry only an opaque id.",
  },
  {
    name: "API Documentation UI Served by the App",
    test: (path, text) => {
      if (!isCodePath(path)) return null;
      const m = firstInCode(text, /(?:swaggerUi|swaggerAPIDocs|swaggerDocs|redoc)[^;\n]{0,140}?\.(?:serve|setup)\s*\(|\bapp\.use\s*\(\s*["']\/api-docs["']|\bapp\.use\s*\(\s*["']\/swagger["']/i);
      return m ? { detail: `Code: ${line(m)}` } : null;
    },
    severity: "low", category: "Security Misconfiguration", cweId: "CWE-200", cvssScore: 3.7, confidence: 60,
    description: "Interactive API documentation (Swagger UI / /api-docs) is served by the application. Unauthenticated, it publishes your full API surface and offers a live query console to anyone. Static counterpart of Seclayer's API-schema discovery checks.",
    solution: "Serve docs only in development, or put them behind authentication/a separate admin origin; ship the OpenAPI spec without the interactive UI in production.",
  },
  {
    name: "Webhook Endpoint With No Signature Verification Visible",
    test: (path, text) => {
      if (!isCodePath(path) || !/webhook/i.test(text)) return null;
      if (/(?:constructEvent|verifySignature|signature[^;\n]{0,40}verif|verif[^;\n]{0,40}signature|timingSafeEqual|svix|webhookSecret|whsec_|rawBody)/i.test(text)) return null;
      const m = firstInCode(text, /\.(?:post|all)\s*\(\s*["'`][^"'`]*webhook[^"'`]*["'`]/i);
      return m ? { detail: `Code: ${line(m)}; no signature verification found in this file` } : null;
    },
    severity: "high", category: "Authentication", cweId: "CWE-862", cvssScore: 8.1, confidence: 55,
    description: "A webhook handler is registered with no signature verification visible in the file. Anyone can then forge events (\"payment succeeded\", \"user deleted\") with a simple POST, unless verification happens in middleware this file does not show. Static counterpart of Seclayer's webhook-signature probe.",
    solution: "Verify the provider signature over the raw body (for example Stripe's constructEvent with the webhook secret) before acting on the payload, and reject unsigned requests.",
  },
  {
    name: "Price or Total Taken From the Request (Price Tampering)",
    test: (path, text) => {
      if (!isCodePath(path)) return null;
      const m = firstInCode(text, /\b(?:unitPrice|price|totalAmount|total|amount|cost)\b\s*[:=][^;\n]{0,140}?(?:req|request)\.(?:body|query)\.\w+/i);
      return m ? { detail: `Code: ${line(m)}` } : null;
    },
    severity: "high", category: "Broken Access Control", cweId: "CWE-472", cvssScore: 7.5, confidence: 60,
    description: "A price, total or charge amount comes from the request body/query. The caller sets what they pay — including 0 or a negative amount. Static counterpart of Seclayer's price-manipulation probe.",
    solution: "Compute prices server-side from your product catalogue/price ids; treat any client-sent amount as a display hint, never the charged value.",
  },
  {
    name: "User Input Built Into the LLM System Prompt",
    test: (path, text) => {
      if (!isCodePath(path)) return null;
      const m = firstInCode(text, new RegExp(String.raw`(?:role\s*:\s*["']system["']|systemPrompt|SYSTEM_PROMPT|system\s*:\s*["'` + "`]" + String.raw`)[^;\n]{0,220}?(?:\+\s*|\$\{\s*)[^;\n]{0,140}?` + REQ + String.raw`\b`));
      return m ? { detail: `Code: ${line(m)}` } : null;
    },
    severity: "medium", category: "AI Feature Security", cweId: "CWE-1427", cvssScore: 6.5, confidence: 55,
    description: "Request data is concatenated into the LLM system prompt (or a system-role message). System instructions are the trust boundary for the model; caller text inside them can override behaviour, exfiltrate the prompt, or unlock refused capabilities. Static counterpart of Seclayer's LLM prompt-injection probes.",
    solution: "Keep the system prompt fixed in your code; pass user text only as user messages, and treat model output as untrusted data.",
  },
  {
    name: "OTP or Verification Endpoint With No Rate Limiting Visible",
    test: (path, text) => {
      if (!isCodePath(path) || RATE_LIMITED.test(text)) return null;
      const m = firstInCode(text, /\.(?:post|get|put|all)\s*\(\s*["'`][^"'`]*?(?:otp|totp|2fa|two-?factor|verify-?code|verification)[^"'`]*["'`]/i);
      return m ? { detail: `Code: ${line(m)}; no rate limiting found in this file` } : null;
    },
    severity: "medium", category: "Authentication", cweId: "CWE-307", cvssScore: 5.9, confidence: 45,
    description: "An OTP/2FA verification endpoint is added with no rate limiting, attempt counter or lockout visible in the file. A 4–8 digit code can then be brute-forced online in minutes. The counter may live in shared middleware or the store; confirm where it is. Static counterpart of Seclayer's OTP rate-limit probe.",
    solution: "Limit attempts per code and per account (for example 5 tries, then expire and reissue), with rate limiting by IP as a backstop.",
  },
  {
    name: "GraphQL Server With No Depth or Cost Limit Visible",
    test: (path, text) => {
      if (!isCodePath(path)) return null;
      if (!/\b(?:ApolloServer|graphqlHTTP|createYoga|buildSchema|makeExecutableSchema)\s*\(/.test(text)) return null;
      if (/(?:depthLimit|complexityLimit|queryComplexity|costLimit|maxCost|graphql-depth-limit|graphql-query-complexity|validationRules)/i.test(text)) return null;
      const m = firstInCode(text, /\b(?:ApolloServer|graphqlHTTP|createYoga)\s*\(/);
      return m ? { detail: `Code: ${line(m)}; no depth/cost limit found in this file` } : null;
    },
    severity: "medium", category: "Security Misconfiguration", cweId: "CWE-400", cvssScore: 6.5, confidence: 45,
    description: "A GraphQL server is constructed with no query-depth or cost/complexity limit visible in the file. One request can then alias a field hundreds of times or nest resolvers until the server spends unbounded work answering it (query-cost denial of service). The limit may live in shared server setup this file does not show, so confirm where it is. Static counterpart of Seclayer's GraphQL query-cost probe.",
    solution: "Add a depth limit and a cost/complexity budget (for example graphql-depth-limit / graphql-query-complexity, or Apollo validation rules), and reject queries over budget.",
  },
  {
    name: "GraphQL Batched Requests Enabled",
    test: (path, text) => {
      if (!isCodePath(path)) return null;
      const m = firstInCode(text, /\ballowBatchedHttpRequests\s*:\s*true\b/);
      return m ? { detail: `Code: ${line(m)}` } : null;
    },
    severity: "low", category: "Security Misconfiguration", cweId: "CWE-400", cvssScore: 3.7, confidence: 60,
    description: "Batched GraphQL requests are enabled: one HTTP request can carry hundreds of operations, multiplying the work (and any per-request rate limiting) by the batch size. Static counterpart of Seclayer's GraphQL cost checks.",
    solution: "Leave batched requests off unless a client needs them; if enabled, count every operation in the batch against rate and cost limits.",
  },
  {
    name: "Locale Path Skips Authentication",
    test: (path, text) => {
      if (!isCodePath(path)) return null;
      const m = firstInCode(text, /(?:locale|i18n|intl|lang)[\s\S]{0,260}?(?:startsWith|includes|match)\s*\([\s\S]{0,260}?(?:NextResponse\.next|return\s+next\s*\(|skip|bypass)/i);
      return m ? { detail: "Code: a locale/i18n path check gate that lets the request through (see this file)" } : null;
    },
    severity: "medium", category: "Broken Access Control", cweId: "CWE-862", cvssScore: 6.5, confidence: 35,
    description: "Authentication appears to be skipped for paths matching a locale prefix. If the skip is broader than intended (a locale segment an attacker can prefix to a protected path), protected pages become public. The scanner cannot see the whole middleware chain, so confirm the skip still ends at a login check for protected routes. Static counterpart of Seclayer's locale-route auth-bypass probe.",
    solution: "Scope any locale shortcut to public pages only, and run the auth check for everything else regardless of path prefix.",
  },
  {
    name: "Cookie-Authenticated POST With No CSRF Defence Visible",
    test: (path, text) => {
      if (!isCodePath(path)) return null;
      if (!/\breq\.cookies\b|request\.cookies\b|cookies\(\)/.test(text)) return null;
      if (/\b(?:csrf|xsrf)\b|checkOrigin|origin\s*===|referer|sec-fetch-site/i.test(text)) return null;
      const m = firstInCode(text, /\.(?:post|put|patch|delete)\s*\(\s*["'`][^"'`]+["'`][\s\S]{0,400}?\.\s*(?:save|create|insert|update|delete|remove|upsert)\s*\(/);
      return m ? { detail: "Code: a cookie-using mutating route with no CSRF token/origin check found in this file" } : null;
    },
    severity: "medium", category: "Authentication", cweId: "CWE-352", cvssScore: 6.5, confidence: 35,
    description: "A state-changing route reads cookie authentication and writes data, with no CSRF token, Origin/Referer or Fetch-Metadata check visible in the file. A malicious page can then submit the form from a logged-in browser (CSRF). Bearer-token APIs are not CSRF-able this way, and a framework-wide CSRF middleware may exist elsewhere — confirm where the defence lives. Static counterpart of Seclayer's CSRF-posture check.",
    solution: "Require a CSRF token (or strict Origin/Sec-Fetch-Site validation) on cookie-authenticated mutations, and prefer SameSite=Lax/Strict session cookies.",
  },
  {
    name: "Content-Security-Policy Wildcard Origin",
    test: (path, text) => {
      if (!isCodePath(path)) return null;
      const m = firstInCode(text, /(?:defaultSrc|scriptSrc|connectSrc|imgSrc|styleSrc|fontSrc|frameSrc)\s*:\s*\[([^\]]{0,200})\]/g) ?? null;
      if (!m) return null;
      for (const hit of text.matchAll(/(?:defaultSrc|scriptSrc|connectSrc|imgSrc|styleSrc|fontSrc|frameSrc)\s*:\s*\[([^\]]{0,200})\]/g)) {
        if (/(?:^|[\s,])(?:["']\*["']|\*)/.test(hit[1]!)) {
          return { detail: `Code: directive allows any origin: ${hit[0].replace(/\s+/g, " ").slice(0, 100)}` };
        }
      }
      return null;
    },
    severity: "medium", category: "Security Misconfiguration", cweId: "CWE-693", cvssScore: 5.3, confidence: 65,
    description: "A Content-Security-Policy directive (default/script/connect/…) allows the wildcard origin '*', which lets any site's scripts or connections satisfy the policy — the directive stops restricting anything. Deeper counterpart of Seclayer's served-CSP analysis, in config form.",
    solution: "Replace '*' with 'self' plus the exact origins the app needs; keep script-src narrowest of all.",
  },
  {
    name: "JWT kid Header Used to Load the Verification Key",
    test: (path, text) => {
      if (!isCodePath(path)) return null;
      const m = firstInCode(text, /(?:readFile|readFileSync|createReadStream|fetch|import)\s*\([\s\S]{0,180}?(?:header|headers)\.kid\b/);
      return m ? { detail: `Code: ${line(m)}` } : null;
    },
    severity: "high", category: "Authentication", cweId: "CWE-347", cvssScore: 8.1, confidence: 60,
    description: "The JWT `kid` header — attacker-controlled, inside the unverified token — is used to choose the file or URL the verification key is loaded from. A crafted kid (path traversal, or an attacker-hosted JWKS URL) steers verification onto attacker-chosen key material (JWT kid injection).",
    solution: "Map kid values through a fixed allow-list to keys you hold; never let the token name a filesystem path or URL directly.",
  },
  {
    name: "Browser Redirect to an Address From the Page URL",
    test: (path, text) => {
      if (!isCodePath(path)) return null;
      const m = firstInCode(text, /\blocation\.(?:href|assign|replace)\s*=\s*[^;\n]{0,160}?(?:searchParams|URLSearchParams|location\.search|location\.hash|URLSearchParams\s*\([^)]*\)\.get)/);
      return m ? { detail: `Code: ${line(m)}` } : null;
    },
    severity: "medium", category: "Injection", cweId: "CWE-601", cvssScore: 6.1, confidence: 60,
    description: "Browser code redirects to an address taken from the page URL (a ?next=/?returnUrl= parameter or the hash). A crafted link on your domain then bounces victims to a phishing page under your domain's trust (DOM open redirect). Client-side counterpart of the server redirect rule and Seclayer's open-redirect probe.",
    solution: "Redirect only to relative paths starting with a single '/', or to an allow-list of hosts; reject protocol-relative and absolute URLs from parameters.",
  },
  {
    name: "CORS Allows Any Origin",
    test: (path, text) => {
      if (!isCodePath(path)) return null;
      const m = firstInCode(text, /\borigin\s*:\s*["']\*["']/);
      return m ? { detail: `Code: ${line(m)}` } : null;
    },
    severity: "info", category: "Security Misconfiguration", cweId: "CWE-942", cvssScore: 0, confidence: 40,
    description: "CORS is configured to allow any origin ('*'). For a public read-only API that is a deliberate, reasonable choice; anywhere credentials, cookies or non-public data are involved it lets any website read responses with a victim's browser. Shown as information: confirm the API is meant to be world-readable.",
    solution: "Keep '*' only for genuinely public endpoints; otherwise name the allow-listed origins (required whenever credentials are allowed).",
  },
  {
    name: "HTTP Method Override Enabled",
    test: (path, text) => {
      if (!isCodePath(path)) return null;
      const m = firstInCode(text, /\bmethod-?override\s*\(/i);
      return m ? { detail: `Code: ${line(m)}` } : null;
    },
    severity: "low", category: "Security Misconfiguration", cweId: "CWE-650", cvssScore: 3.7, confidence: 55,
    description: "HTTP method override is enabled (a _method parameter or X-HTTP-Method-Override header rewrites GETs into PUT/DELETE etc.). A cross-site GET — a link, an <img> — can then reach state-changing handlers that CSRF assumptions say GETs never touch.",
    solution: "Drop method override (modern clients send the real method), or require the override only on authenticated non-GET flows with CSRF protection.",
  },
  {
    name: "Password-Reset Endpoint With No Rate Limiting Visible",
    test: (path, text) => {
      if (!isCodePath(path) || RATE_LIMITED.test(text)) return null;
      const m = firstInCode(text, /\.(?:post|get|put|all)\s*\(\s*["'`][^"'`]*?(?:forgot|reset-?password|password-?reset|reset-?link)[^"'`]*["'`]/i);
      return m ? { detail: `Code: ${line(m)}; no rate limiting found in this file` } : null;
    },
    severity: "low", category: "Authentication", cweId: "CWE-307", cvssScore: 3.7, confidence: 40,
    description: "A password-reset/forgot-password endpoint is added with no rate limiting visible in the file. Unthrottled, it becomes a mail-bomb and account-enumeration oracle, and reset tokens can be sprayed. The limiter may live in shared middleware this file does not show, so confirm where it is. Static counterpart of Seclayer's auth-rate-limit probes.",
    solution: "Rate-limit reset requests per account and per IP, return identical responses whether the account exists or not, and expire reset tokens quickly.",
  },
];
