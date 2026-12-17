# What VibeScan checks

VibeScan judges only lines a change adds. A rule that needs context (for example "is this handler authenticated?") reads the whole new file, but only reports when the added lines are what make the rule fire.

## Secrets (64 patterns)
Vendor tokens with a known format (Stripe, AWS, GitHub, Slack, OpenAI, Anthropic, Google, Atlassian, npm, PyPI, Supabase service-role keys, database URLs with passwords, private keys, signed JWTs and more), plus generic `password=` / `secret=` assignments with high-entropy values. Placeholders such as `xxxx`, `changeme` and `EXAMPLE` keys are ignored, and test fixtures are shown at lower severity.

## Code (19 rules)
SQL built from request data, OS commands built from request data, file paths and redirects taken from request data, hardcoded JWT secrets, `alg: none`, `Math.random()` for secrets, cookies without `httpOnly`/`secure`, CORS that reflects any origin with credentials, server secrets behind client-side env prefixes (`VITE_`, `NEXT_PUBLIC_`), unauthenticated data-changing handlers, and more.

## Configuration (19 rules)
GitHub Actions: `pull_request_target` that runs the PR's code with secrets, shell steps that interpolate titles or branch names, `write-all` tokens, printed secrets, third-party actions pinned to mutable tags. Docker: `curl | sh`, unpinned base images, running as root, credentials baked into layers, privileged compose services. Supabase: functions without JWT verification, access decided from `user_metadata`, `SECURITY DEFINER` functions callable by anyone.

## Dependencies (6 checks)
New or changed entries in `package.json`, `requirements*.txt` and `go.mod`: known vulnerabilities and malicious-package advisories from OSV.dev, names one edit away from a popular package (typosquats), install scripts that download and run code, packages from Git URLs or tarballs, and `*` / `latest` versions.
