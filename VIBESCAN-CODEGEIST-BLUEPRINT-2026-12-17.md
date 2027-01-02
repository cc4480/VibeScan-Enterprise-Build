# VibeScan for Codegeist 2026: build and submission blueprint

Dec 17, 2026 · @Carlos Cuellar

## Summary

VibeScan is already built and meets Codegeist’s Forge requirement; what is left is shipping it to production, recording the video and submitting by Tue Dec 22, 2:00 PM Central (12:00 PM PT).

- The code is real. The private repo cc4480/Vibescan_Forge has one commit with a full Jira Forge app: a Rovo agent, six actions, a rovo:mcp server, a rovo:skill, a Jira page, an issue panel and an admin page. On Dec 17 the TypeScript typecheck was clean and all 35 tests passed.
- Three manifest fixes come first. app.id is still the placeholder of zeros, the app.rovo block is commented out (Atlassian requires it for rovo:skill and rovo:mcp apps from Jan 5, 2027, the day judging starts), and forge lint has never run against a logged-in account.
- Two submission notes in the repo are wrong. The rules say the YouTube video must be public (SUBMISSION.md says unlisted is fine), and they don’t require a public repo.
- Skip the Marketplace bonus. An app submitted for Marketplace listing can’t be shared by installation link, and judges need that link. Enter Best Rovo Agent and Best MCP App; one entry can win one bonus prize at most.
- Code mode and Microsoft Bash: adopt the ideas in the design and the story, not new runtime code. VibeScan’s tools already return compact, filtered results, which is the point of code mode. Running agent-written code or a Bash shell inside Forge is a large security and review risk five days out.

The rest of this doc gives the product story, architecture, research, a rule-by-rule compliance check, best practices, the gap list and a day-by-day plan.

Dec 18 change: the pitch now centres on reduced attack surface, with MCP3, code mode, binary and bash as the security story. What fits inside the app before the deadline is in the Less surface section.

## Product and demo story

VibeScan is a passive security reviewer for pull requests that lives in Jira and Rovo: it reads only the lines a pull request adds, gives a merge verdict, and files the fixes as Jira work.

Category: Apps for Software Teams. Bonus prizes to tick: Best Agents (it uses rovo:agent, action and rovo:skill) and Best app with Atlassian MCP (it uses rovo:mcp with an open SKILL.md).

One-line pitch: AI writes most of the pull request now and reviewers skim; VibeScan catches the live key, the SQL built from req.query and the typosquatted dependency before merge, and turns each into a Jira issue.

Who it is for: software teams on Jira Cloud whose code lives on GitHub or Bitbucket Cloud, above all teams shipping AI-assisted code fast.

What it does:
1. Ask Rovo. “Is this pull request safe to merge?” returns Block, Review or Safe, an A to F grade and each finding with file, line, masked code and fix.
2. Turn findings into work. “File the critical and high ones in SEC” creates one Bug per finding, linked to the pull request, with no duplicates on a second ask.
3. From any agent. The same six tools are served over Atlassian’s Forge MCP endpoint, so Claude, Cursor or VS Code can check a pull request before asking for review.
4. In Jira. A VibeScan page to scan a link or a pasted diff, an issue panel that scans pull requests linked on the issue, and an admin page for tokens.

Why judges should care, mapped to the five criteria:

| Criterion (20% each) | What VibeScan shows |
|---|---|
| Technological implementation | 108 rules, differential scanning (only what the change adds), OSV.dev advisories, typosquat checks, masking, dedup by fingerprint, 35 tests |
| Design | One flow across Rovo chat, a Jira page and an issue panel; every answer ends in a next step |
| Potential impact | Leaked keys and CI injection are among the most common real incidents in AI-written code |
| Innovation | The same review exposed to Rovo, to any MCP client and as a reusable skill |
| Presentation | A video that scans a real public pull request, not only the built-in demo |

Video plan (target 4:00, hard limit under 5:00):

| Time | Show | Say |
|---|---|---|
| 0:00 to 0:20 | A pull request diff with a pasted key | “AI writes the code, reviewers skim, and this is what slips through.” |
| 0:20 to 1:10 | Rovo chat, VibeScan agent, the demo pull request | Verdict, grade, masked Stripe key, pull_request_target workflow, typosquat |
| 1:10 to 1:50 | “File the critical and high ones in SEC”, open one Bug | Evidence, fix, priority, link; ask again to show “already filed” |
| 1:50 to 2:40 | Apps, VibeScan page, scan a real public GitHub pull request | Only added lines are judged, so old code never blocks a new change |
| 2:40 to 3:20 | An issue with a pull request link, the VibeScan panel, post summary | Review where the work is tracked |
| 3:20 to 3:50 | An MCP client calling scan-pull-request | The same review for any coding agent, compact results by design |
| 3:50 to 4:10 | Tests passing, the README | “Passive, masked, acts as the user.” |

The table above is the first outline. The current shot list, rebuilt around less surface on Dec 18, is in the Demo video plan section.
The real public pull request in the 1:50 segment matters: the rules score down “a shallow wrapper or hardcoded demo”, and the built-in demo alone could read that way.

## Architecture

One Jira Forge app serves Rovo, MCP clients and Jira pages through the same service, so every path gets the same rules, masking and time limits. This matches the repo as it stands; no new modules are needed for Codegeist.

Rovo and MCP clients reach the six action functions; the Jira pages reach the resolver. Both call one service that reads the pull request, runs the rules and stores only masked results.

| Part | Manifest entry | Job |
|---|---|---|
| Agent | rovo:agent vibescan-agent | Prompt, 4 conversation starters, 6 actions, 1 skill |
| Actions | 6 action modules | scan-pull-request, scan-code, get-scan-report, list-security-rules (GET); create-jira-issues-for-findings, comment-scan-on-issue (CREATE) |
| MCP | rovo:mcp vibescan-mcp | The same 6 tools at https://mcp.atlassian.com/forge/<app-uuid> |
| Skill | rovo:skill pr-security-review | Open SKILL.md: which tool to call, how to report, when to ask first |
| Jira UI | jira:globalPage, jira:issuePanel, jira:adminPage | Scan page with history and rules; panel that scans linked pull requests; token settings |
| Storage | Forge KVS and KVS secrets | Reports, history, finding-to-issue map, settings; repo tokens encrypted |
| Egress | permissions.external.fetch.backend | api.github.com, github.com, patch-diff.githubusercontent.com, raw.githubusercontent.com, api.bitbucket.org, api.osv.dev |
| Scopes | permissions.scopes | read:jira-work, write:jira-work, read:jira-user, storage:app |
| Runtime | app.runtime | nodejs22.x; add app.rovo (see Gap list) |

## Less surface: MCP3, code mode, binary and bash

Updated Dec 18. You asked for VibeScan to use MCP3 for security and code mode plus bash to shrink the tools, so less is exposed. This section replaces the earlier code mode and Microsoft Bash notes. It is built on your files (the MCP3 survey and teaching report, the MCP3 + codemode agenda, the codemode binary report and the NextGen report) and on fresh research. Numbers from your files are your recorded results. I didn’t re-run them.

Bottom line: reduced attack surface becomes the core of the pitch. VibeScan can show it for real today, because the app is already small. MCP3, the codemode gateway and the binary server can’t run inside a Forge app before Dec 22, so they belong in the pitch and the after-deadline plan. One small piece can be built in Forge if Friday’s deploy goes well: a gate with receipts in front of VibeScan’s two Jira writes.

What each piece is, from your files
- MCP3: your private Rust gate (code name MCP-N) in front of MCP tool calls. It runs ten deterministic checks: strict parse, auth, DPoP, scope, manifest pins, DLP, budgets, a single-use marker, a sandbox and upstream attestation. Every decision gets a signed receipt. Your recorded results are 269/269 Rust tests and 117 of 121 gauntlet checks passing, with 4 stated limits and 0 failures. The report marks it proprietary and says its internals aren’t to be described outside without your word. It also flags that the repo still holds an MIT license file.
- Code mode: the NextGen gateway, a Node daemon on 127.0.0.1:8092. It puts 6,288 tools behind two tools, search and execute, about 720,294 tokens down to about 475. Its own report says it is a separate system from MCP3. Your Dec 17 agenda lists 15 open protection gaps, two of them critical: a sandbox host-realm leak pattern and an approval batching bypass.
- Binary: binary-anything, a zero-dependency Node MCP server over stdio. It has four tools (list, info, help, run) over an allowlist of local programs, with no shell and argv only. The repo is private and holds an MIT license.
- Bash: “Microsoft bash” still reads best as Microsoft Freehand. Microsoft Research published it on Dec 1, 2026 under MIT. It gives the model little more than a Bash shell and a prompt of about 200 words. Across five benchmarks it averaged 63.2% against 58.4% for the first-party harnesses, at $3.41 per task against $6.48. It has no sandbox and no command approval; its README warns that commands run with your permissions and nothing asks first. This is still my reading of your words, so tell me if you meant something else.

What fits in VibeScan before Dec 22 at 2 PM Central

| Piece | Inside the Forge app by the deadline? | Where it goes |
|---|---|---|
| MCP3 Rust gate | No. Forge runs Atlassian’s Node runtime, so it can’t host a Rust gate, and VibeScan’s MCP endpoint is Atlassian’s, not a server you run | Pitch and after-deadline plan. Naming it in public is your call (see the question below) |
| A gate in TypeScript, built on MCP3’s ideas | Yes, if Friday’s deploy and lint are done by Friday night. About half a day | Default-deny list of Jira projects VibeScan may write to, set on the admin page. A hash-chained receipt in Forge storage for every Jira write, with a Verify button on the admin page |
| Code mode | Not inside the app. Running model-written code in Forge would add attack surface, the opposite of the goal | Pitch: VibeScan’s six tool definitions are about 4,800 characters (roughly 1,200 tokens), so it adds little to any agent, and a code-mode client can sit in front of it |
| Binary | No. Forge can’t run local programs or reach a server on your machine | After the deadline: a vibescan command line entry in binary-anything’s allowlist |
| Bash | No runtime use | Pitch: bash-only harnesses cut tool schemas but run with full permissions, so the check has to sit outside the model, before anything is written |

Anything that depends on your workstation would fail for the judges. They test their own installs from Jan 5 to Feb 3, and the video has to show the submitted app working end to end. So the video must only claim what the deployed app does.

The less-surface story VibeScan can prove today

These are true of the code in the repo now:
- Six tools, two that write. The other four only read.
- Four Jira permissions: read work, write work, read users and app storage.
- Six outside hosts: GitHub’s four, Bitbucket’s API and OSV.dev. Nothing else can be reached.
- No shell, no child processes and no code execution in the app’s own code. The only matches for those words are inside the rule set that detects them.
- Secrets are masked before a finding leaves the scan, so a leaked key never lands in Jira.
- Writes ask first. Rovo confirms each write action, and a second ask doesn’t file duplicates.

The pitch line: every tool an agent can reach is attack surface. VibeScan keeps its own small and checks the code agents write before it merges.

Question for you
Your MCP3 report says its internals stay private without your word, and the Devpost page and YouTube video are public. How much of MCP3 should the video and Devpost show? The choices are: leave it out and describe only the idea of a gate outside the model; name MCP3 as your separate product with no internals; or show more. I’ve written the video narration so either of the first two works.
