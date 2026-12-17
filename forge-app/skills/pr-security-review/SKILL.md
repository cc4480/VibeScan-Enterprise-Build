---
name: pr-security-review
description: Review a GitHub or Bitbucket pull request, pasted code or a diff for security issues before it merges (leaked secrets, injection, risky CI and container settings, vulnerable or typosquatted dependencies) and turn the findings into Jira issues. Use when someone asks whether a change is safe to merge, asks for a security review, or wants findings tracked in Jira.
compatibility: Jira Cloud with the VibeScan Forge app installed. Works from Rovo agents and from MCP clients connected to the VibeScan MCP server.
license: Apache-2.0
allowed-tools: scan-pull-request scan-code get-scan-report list-security-rules create-jira-issues-for-findings comment-scan-on-issue
---

# Pull request security review with VibeScan

VibeScan is a passive reviewer: it reads only the lines a change adds and matches them against 100+ checks. It never runs the code and never sends it anywhere except the OSV.dev advisory lookup for new dependency names and versions.

## Choosing the tool

| The user gives you | Call |
| --- | --- |
| A pull request link (github.com/…/pull/N or bitbucket.org/…/pull-requests/N) | `scan-pull-request` with `prUrl` |
| Pasted code or `git diff` output | `scan-code` with `code` (and `filename` for a single file) |
| Nothing, or "show me how it works" | `scan-pull-request` with `prUrl: "demo"` |
| A question about an earlier scan or one finding | `get-scan-report` with `scanId` and optionally `findingNumber` |
| "What do you check?" | `list-security-rules`, optionally with `category` |

## Reading the result

- `verdict` is `block`, `review` or `pass`. `block` means a critical finding or a high one with confidence of 70% or more.
- `grade` (A to F) and `score` (0 to 100) summarise the weight of all findings.
- Each finding has `severity`, `title`, `location` (file:line), masked `code`, `whyItMatters`, `howToFix`, `confidencePercent` and a stable `fingerprint`.
- `notes` say what limited the scan (for example "files scanned from changed lines only"). Pass them on when they change how far the result can be trusted.
- Code is masked before it leaves VibeScan. Do not try to recover a masked value.

## Reporting

1. Verdict and grade first, in one sentence, with the most important finding.
2. Findings most severe first, one line each, with the fix.
3. For any leaked credential: it must be rotated, even after the code is fixed.
4. Offer one next step from `suggestedNextSteps`.

## Changing Jira

`create-jira-issues-for-findings` and `comment-scan-on-issue` create content in Jira. Call them only after the user agrees, and ask which project key to use if it isn't clear. Issues are deduplicated by fingerprint, so a second call does not create duplicates; it reports them under `alreadyFiled`.

## Errors

Actions return `{ "error": "…" }` with a message written for the user. Common ones:
- Not a pull request link: ask for a link in one of the supported forms, or offer the demo.
- Repository private or rate-limited: a Jira admin can add a read-only token on the VibeScan settings page (Jira settings → Apps → VibeScan settings). Never ask for a token in chat.

See `references/rules.md` for what each kind of check looks for.
