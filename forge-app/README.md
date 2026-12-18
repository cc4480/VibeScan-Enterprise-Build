# VibeScan for Atlassian

**Passive security review for pull requests, inside Jira and Rovo.**

AI coding tools write a lot of code fast, and the riskiest lines tend to slip through review: a live API key pasted "just for testing", a query built from `req.query`, a GitHub Actions workflow that runs a fork's code with the repository's secrets, a dependency one letter away from `express`. VibeScan reads the lines a pull request adds, flags those problems with the fix for each, and turns them into Jira work in one step.

- **Rovo agent** – ask *"Is https://github.com/acme/api/pull/42 safe to merge?"* and get a verdict, a grade and masked findings with fixes. Say *"file the critical and high ones in SEC"* and the agent creates the issues.
- **MCP server** – the same six tools are available to any MCP client (Claude, Cursor, VS Code…) through Atlassian's Forge MCP endpoint, so a coding agent can check its own pull request before asking for review.
- **Rovo skill** – an open `SKILL.md` that teaches any Rovo agent how to run a pull-request security review with these tools.
- **Jira pages** – a VibeScan page (Apps → VibeScan) to scan a link or pasted diff, see history and browse the rules; a panel on every issue that finds pull-request links on the issue and scans them; an admin page for tokens and defaults.

## What it checks (156 passive rules)

| Kind | Rules | Examples |
| --- | --- | --- |
| Secrets | 64 | Stripe, AWS, GitHub, Slack, OpenAI, Anthropic, Google, Atlassian, Supabase service-role keys, database URLs with passwords, private keys, signed JWTs, generic `password=` with high-entropy values |
| Code | 67 | SQL/NoSQL/LDAP injection, OS commands built from request data, path traversal, open redirects, SSRF, reflected/DOM XSS sinks, SSTI, XXE, CRLF/header injection, host-header trust, unsafe deserialisation, prototype pollution, ReDoS, `eval` on input, hardcoded JWT secrets, `alg: none`, unverified JWT decode for authorisation, `Math.random()` for secrets, MD5 passwords, weak cryptography, insecure cookies, CORS with credentials, mass assignment, BOLA-shaped fetches, unauthenticated user listings, GET routes that mutate, login routes with no rate limiting visible, credentials in the query string, debug endpoints, GraphQL depth/cost limits and batched requests, locale-path auth bypass, cookie-auth CSRF, wildcard CSP/CORS origins, JWT `kid` key loading, browser open redirects, HTTP method override, password-reset rate limiting, server secrets behind `VITE_`/`NEXT_PUBLIC_` |
| Configuration | 19 | `pull_request_target` + PR checkout, shell injection through `${{ github.event… }}`, `write-all` tokens, printed secrets, `curl \| sh` in Dockerfiles, unpinned base images, root containers, credentials baked into layers, Supabase functions without JWT verification |
| Dependencies | 6 | Known vulnerabilities and malicious-package advisories from OSV.dev, typosquats of popular npm and PyPI packages, install scripts that download and run code, Git/tarball sources, `*`/`latest` versions |

**Only added lines count.** Secrets are matched by position on added lines. Code and configuration rules run *differentially*: a rule is reported only if it fires on the new file and not on the same file with the added lines taken out, so existing debt never blocks an unrelated change.

**Nothing leaves masked.** Every snippet and piece of evidence passes through `src/engine/mask.ts` before it is stored, shown in chat or written to Jira (`sk_liv…(40 chars)`). Test fixtures and values named as fakes are shown at a lower severity; placeholders such as `xxxx` and AWS `EXAMPLE` keys are ignored.

**Verdict.** *Block merge* when there is a critical finding, or a high one with confidence of 70% or more; *Review* for other high or medium findings; *Safe to merge* otherwise. The 0–100 score and A–F grade weight each finding by severity and confidence.

## How it fits together

```
Rovo chat ─┐                         ┌─ GitHub REST (api.github.com, raw.githubusercontent.com, .diff fallback)
MCP client ┼─ action functions ──┐   ├─ Bitbucket Cloud REST (api.bitbucket.org)
Jira pages ┘  (src/index.ts)     │   └─ OSV.dev (api.osv.dev) for new dependency versions
   └─ resolvers (src/resolvers)  ▼
                          VibeScanService (src/service.ts)
                                 │
         ┌───────────────────────┼─────────────────────────┐
   src/sources              src/engine                 src/storage
   pull request readers     diff → rules → score       Forge KVS: reports, history,
   (budgeted, 8 at a time)  → masked report            finding→issue map, settings;
                                                       KVS secrets: source tokens
```

- **One Jira app.** The Codegeist developer site has Jira, Confluence, JSM and Rovo but not Bitbucket, and a Forge app can't be installed into both Jira and Bitbucket yet. So VibeScan installs into Jira and reads GitHub and Bitbucket Cloud pull requests over their REST APIs. Public repositories need no setup.
- **Time-boxed.** Reading a pull request stops starting new requests after 14 seconds; files it couldn't fetch whole are scanned from their changed lines and the report says so. The OSV call has its own 6-second limit.
- **Issues without duplicates.** Each finding has a stable fingerprint (rule, file, normalised code). Filing remembers fingerprint → issue key, so asking twice reports *already filed* instead of creating copies. Issues get a Bug type where the project has one (else Task), a priority from the severity, the `vibescan` and `security` labels, and a remote link to the pull request. Fields a project refuses (priority, labels) are dropped and the issue is retried.
- **As the user.** Jira calls are made as the person asking (`asUser`), so issues and comments respect their permissions and show their name. Only where there is no user behind a call does the app fall back to its own identity.

## Set up, test and deploy

Requirements: Node.js 22 or later, an Atlassian account, and the Forge CLI.

```bash
npm install -g @forge/cli          # Forge CLI 16.x
forge login                        # email + Atlassian API token from id.atlassian.com/manage-profile/security/api-tokens

npm install
npm run check                      # TypeScript typecheck and the test suite (91 tests; +1 live OSV.dev test with VIBESCAN_LIVE_OSV=1)
forge lint                         # manifest and code checks against your Forge account

forge site provision               # one-time: the Rovo-enabled Codegeist developer site
forge register "VibeScan"          # gives this copy its own app id in manifest.yml
forge deploy --non-interactive -e development
forge install --non-interactive -e development --demo-site --product jira --confirm-scopes
```

Then, on the site:

1. Open **Apps → VibeScan** in Jira and press **Try the demo pull request**.
2. Open **Rovo chat → Agents → VibeScan** and pick a conversation starter.
3. Optional: **Jira settings → Apps → VibeScan settings** to add a GitHub or Bitbucket token for private repositories or more GitHub API quota.

For production (the install link judges use): `forge deploy -e production`, then in the Developer Console open the app → **Distribution** → **Sharing** and copy the installation link. Don't add a `licensing` section to the manifest; it turns the sharing link off.

### Using the MCP server from outside Atlassian

External MCP access is off by default. After a site or org admin turns it on for VibeScan (see Atlassian's *Forge Rovo MCP* documentation), point an MCP client at:

```
https://mcp.atlassian.com/forge/<app-uuid>
```

where `<app-uuid>` is the part of `app.id` in `manifest.yml` after `app/`. The client signs in to Atlassian and sees the six tools. Third-party agents can load `skills/pr-security-review/SKILL.md` for instructions on using them.

### Tokens

| Provider | What to paste on the settings page |
| --- | --- |
| GitHub | A fine-grained personal access token with read-only *Pull requests* and *Contents* on the repositories to scan. |
| Bitbucket Cloud | `email:api-token` (an Atlassian API token with Bitbucket read scopes) or a repository access token with *Pull requests: Read*. |

Tokens go into Forge's encrypted secret storage (`kvs.setSecret`). The browser can only learn whether a token is saved. Only a Jira administrator, on the admin page, can change them.

## Rovo actions and MCP tools

| Key | Verb | Inputs | Does |
| --- | --- | --- | --- |
| `scan-pull-request` | GET | `prUrl` (or `demo`), `minSeverity` | Scans a GitHub or Bitbucket Cloud pull request |
| `scan-code` | GET | `code`, `filename`, `minSeverity` | Scans pasted code or a unified diff |
| `get-scan-report` | GET | `scanId`, `findingNumber`, `minSeverity` | Returns an earlier scan, or one finding in full |
| `list-security-rules` | GET | `category`, `source` | Lists the checks |
| `create-jira-issues-for-findings` | CREATE | `scanId`, `projectKey`, `minSeverity`, `maxIssues` | Files one issue per finding, without duplicates |
| `comment-scan-on-issue` | CREATE | `scanId`, `issueKey`, `minSeverity` | Posts the summary on an issue |

Inputs are validated server-side (link formats, project and issue key patterns, a 200,000-character limit on pasted code) and errors come back as `{ "error": "…" }` written for the person reading them.

## Project layout

```
manifest.yml                 Forge modules: rovo:agent, action ×6, rovo:mcp, rovo:skill, Jira pages
prompts/agent-prompt.txt     the agent's instructions
skills/pr-security-review/   SKILL.md and references/rules.md
src/engine/                  diff parser, rules, masking, dependency checks, scoring, reports, demo
src/sources/                 GitHub and Bitbucket Cloud pull request readers
src/storage/                 KVS-backed history, issue map and settings
src/service.ts               everything the actions and pages do, without Forge
src/forge.ts                 Forge runtime: KVS, fetch, Jira as user or app
src/index.ts                 Rovo action and MCP tool handlers
src/resolvers/               backend for the Jira pages
src/frontend/                UI Kit pages: dashboard, issue panel, admin
test/                        Vitest suite with fake HTTP, fake Jira and in-memory storage
```

## Limits

- Passive pattern checks only: VibeScan never runs the code, and it does not replace a full review, tests or a dynamic scan.
- Dependency checks read `package.json`, `requirements*.txt` and `go.mod`. Lockfiles are skipped.
- Very large pull requests: up to 40 files are read whole; the rest are judged from their changed lines.

## License

Apache License 2.0. See `LICENSE` and `NOTICE`.
