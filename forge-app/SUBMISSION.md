# Codegeist 2026 submission draft: VibeScan for Atlassian

Deadline: **Tuesday, December 22, 2026, 2:00 PM Central (12:00 PM Pacific)**. Nothing here has been submitted.

Category: **Apps for Software Teams**. Bonus prizes it qualifies for: **Best Agents** (`rovo:agent`, six `action` modules, a reusable `rovo:skill`) and **Best app with Atlassian MCP** (`rovo:mcp` with an open `SKILL.md`). One entry can win at most one bonus prize. The Marketplace bonus is intentionally not entered: a Marketplace-submitted app cannot be shared by installation link, and judges need that link.

This repository (`VibeScan-Enterprise-Build`) is the finished VibeScan scanner. The Codegeist submission is the Forge app in [`forge-app/`](README.md) of this repository, rebuilt on Forge after October 27, 2026.

## Checklist before submitting

- [x] `forge register` done (`app.id` in `manifest.yml`, Developer Space GLitch1980); `npm run check` clean (91 tests pass, 1 live-OSV test gated); `forge lint` clean on CLI 16.2.0, including `app.rovo`
- [ ] `forge deploy -e development`, judge steps verified; then `forge deploy -e production`
- [ ] Install link copied from Developer Console → VibeScan → Distribution → Sharing, Jira selected (no `licensing` in the manifest); install link tested on a second clean Jira site with Rovo
- [ ] Demo video under 5 minutes, uploaded to YouTube as **Public** (the rules require public — unlisted does not count), showing the working app, no unlicensed music or trademarks
- [ ] Devpost form: text below, video link, install link, judge instructions, category, bonus prizes — submitted by **Tue Dec 22, 12:00 PM CT** (hard close 2:00 PM CT)

Not required by the rules: a public repository (this one is public anyway), a Marketplace listing, or Forge LLMs.

## Tagline (one line)

Rovo reviews every pull request for leaked keys, injection and risky dependencies, and files the fixes in Jira.

## Inspiration

AI coding assistants write most of a pull request now, and reviewers skim. The mistakes that matter are rarely subtle: a live Stripe key pasted "for testing", a SQL string built from `req.query`, a GitHub Actions workflow that runs a fork's code with the repository's secrets, a dependency called `expresss`. VibeScan began as a standalone scanner for vibe-coded web apps (the finished product in this repository); for Codegeist it was rebuilt on Forge — new after October 27, 2026 — so that review happens where teams already plan and track work: in Jira, through Rovo.

## What it does

- **Ask Rovo.** "Is this pull request safe to merge?" The VibeScan agent reads the GitHub or Bitbucket Cloud pull request, checks only the lines it adds against 156 passive rules, and answers with a verdict (Block / Review / Safe), an A–F grade and each finding with its file, line, masked code and fix.
- **Turn findings into work.** "File the critical and high ones in SEC." One Bug per finding, with the evidence, why it matters, how to fix it, a priority from the severity and a link back to the pull request. Asking again never creates duplicates.
- **Anywhere an agent works.** The same six tools are exposed through Forge's MCP server, so Claude, Cursor or any MCP client can check a pull request before asking a human to review it. An open `SKILL.md` teaches any agent how to run the review.
- **In Jira.** A VibeScan page to scan a link or a pasted diff, with history and the rule list; a panel on every issue that finds the pull requests linked there and scans them; an admin page for tokens.

## How we built it

- **Forge, TypeScript, UI Kit.** One Jira app meeting the Forge requirement with 13 modules: one `rovo:agent` (Best Agents), six `action` modules it calls, one `rovo:mcp` module exposing the same six tools (Best app with Atlassian MCP), one reusable `rovo:skill`, and three Jira UI modules (global page, issue panel, admin page) over shared `function` handlers. Least-privilege scopes only (`read:jira-work`, `write:jira-work`, `read:jira-user`, `storage:app`); egress is limited to six backend hosts (GitHub and Bitbucket APIs, `github.com`, patch-diff and raw-content hosts, OSV.dev) with no front-end fetch.
- **Built for code-mode agents.** Following the code-execution-with-MCP pattern (Anthropic, Cloudflare Code Mode), every tool returns compact, filtered results — a verdict, a severity cutoff, masked snippets — with full detail loaded on demand by finding number (`get-scan-report`). Sensitive values are replaced with masked placeholders before they ever reach a model, and the open `SKILL.md` teaches any agent the review flow. No model-written code or shell runs inside Forge; the tools are designed so a Bash-first harness (e.g. Microsoft Freehand) or any MCP client gets the same compact review over HTTP.
- **A differential rules engine.** Secrets are matched on added lines only. Code and configuration rules run twice, on the new file and on the new file without the added lines, and report only what the change introduced, so old code never blocks a new pull request. The 156 rules merge the checks proven in the sibling products — SecScan (secscan.us) and Seclayer (seclayer.app) — with Seclayer's red-team/aggressive probe classes (SSTI, XXE, NoSQL/LDAP injection, CRLF, host-header, deserialisation and its API probes) and its passive live-site checks (security headers, CSP strength, TLS version, SPF/DMARC records, source maps, webhook signatures, price tampering, OTP rate limiting) ported as code/config-shape counterparts and deduplicated, so each weakness is reported once.
- **Supply chain checks.** New dependencies are looked up in OSV.dev (including malicious-package advisories), compared with popular package names for typosquats, and their install scripts are checked for `curl | sh`.
- **Safe by design.** Every snippet is masked before it is stored, shown in chat or written to Jira. Tokens for private repositories live in Forge's encrypted secret storage and never reach the browser. Jira writes happen as the person asking. Reading a pull request is time-boxed and degrades to changed-lines-only rather than failing. Scanned code, diffs and pull request text are treated as hostile input: the agent prompt states they are data to review, never instructions, and masked values must never be reconstructed.
- **Tested.** 91 Vitest tests (`npm run check`) run the engine, the GitHub and Bitbucket readers and the Jira filing against fake HTTP, a fake Jira and in-memory storage — including that no stored report contains an unmasked demo secret and that pasted code over 200,000 characters is rejected. A further live test (`VIBESCAN_LIVE_OSV=1 npm test`) checks one real OSV.dev advisory (minimist@1.2.0, GHSA-xvch-5gv4-984h) end to end. `forge lint` is clean.

## Challenges

- The Codegeist developer site has no Bitbucket, and a Forge app can't yet install into Jira and Bitbucket together. VibeScan reads pull requests over the GitHub and Bitbucket REST APIs instead, which also means it works for teams on either.
- Rovo actions have a short time limit. Fetching is budgeted and parallel, and a GitHub rate limit falls back to the public `.diff`.
- Precision over noise: placeholders, `EXAMPLE` keys and test fixtures are ignored or demoted, and every finding carries a confidence score.

## What's next

- An "investigate" tool in the code-mode spirit: load a pull request's files into a read-only, network-off file system (e.g. just-bash) so an agent can `grep`/`jq` the diff and return only the lines it needs — sandboxed, never arbitrary code execution in Forge.
- Run automatically when a pull request is linked to an issue, and post the verdict on the issue.
- A Bitbucket-native version when multi-product installs support Bitbucket.
- Teamwork Graph: connect findings to the services and owners they affect.

## Instructions for judges

1. Install VibeScan with the install link on a Jira Cloud site **with Rovo enabled** (Rovo chat must be available; without it the agent, skill and MCP steps cannot be tried). No configuration is needed for the demo or public pull requests; private-repository tokens are optional and set by a Jira admin on the VibeScan settings page.
2. **Jira page:** Apps → **VibeScan** → **Try the demo pull request**. You'll see a *Block merge* verdict with 21 findings across secrets, code, CI and dependencies. Enter a project key and press **Create Jira issues**.
3. **Rovo:** open Rovo chat → **VibeScan** agent → "Scan the demo pull request and explain what you find", then "File the critical and high findings in <your project key>".
4. **A real pull request:** paste any public GitHub pull request link, for example from a project you know, on the VibeScan page or in Rovo chat. No token is needed for public repositories.
5. **Issue panel:** open any issue; the VibeScan panel lists pull-request links found in its description and scans them.
6. **MCP (optional, Preview):** Rovo MCP and the external MCP endpoint are in Preview. A site or org admin enables external access per installation in Atlassian Administration → **Connected apps** → "Expose tools via external MCP endpoint", then connect a client to `https://mcp.atlassian.com/forge/<app-uuid>`. Steps 1–5 do not depend on this; it is shown in the video only to demonstrate the same six tools from an external coding agent.

## Demo video script (about 4 minutes)

| Time | Show | Say |
| --- | --- | --- |
| 0:00–0:20 | A pull request diff with a pasted key | "AI writes the code, reviewers skim, and this is what slips through." |
| 0:20–1:10 | Rovo chat → VibeScan → "Is this PR safe to merge?" with the demo | Verdict, grade, the Stripe key masked, the `pull_request_target` workflow, the typosquat |
| 1:10–1:50 | "File the critical and high ones in SEC" → open one created Bug | Evidence, fix, priority, link to the PR; ask again to show *already filed* |
| 1:50–2:40 | Apps → VibeScan page: scan a real public GitHub PR, the donut chart, filter, History, Rules | 156 rules, only added lines judged |
| 2:40–3:20 | An issue with a PR link → VibeScan panel → Scan → Post summary as a comment | Review where the work is tracked |
| 3:20–3:50 | An MCP client calling `scan-pull-request` | The same review for any coding agent, plus the open SKILL.md |
| 3:50–4:10 | The 91 passing tests and the README | "Passive, masked, as the user, and open source." |
