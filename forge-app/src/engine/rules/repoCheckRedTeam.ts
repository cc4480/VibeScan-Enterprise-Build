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
      const m = firstInCode(text, /\bpublic-read(?:-write)?\b|\bPublicRead\b|\ballUsers\b|makePublic\s*\(|\.public\s*\(\s*\)|acl\s*[:=]\s*(?:["']public["']|true\b)/i);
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
      const m = firstInCode(text, /\.(?:get|use|all|listen)\s*\(\s*["'`](\/(?:actuator|debug|__debug__|heapdump|pprof)[^"'`]*)["'`]/i);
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
];
