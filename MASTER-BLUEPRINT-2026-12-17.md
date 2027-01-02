# SecScan RedTeam / VibeScan — Master Blueprint

**Date:** 2026-12-17 (America/Chicago)  
**Author context:** Carlos Cuellar / @C3P0-X  
**Status:** Living blueprint (built components verified locally; no pushes/deploys made without explicit go-ahead)  
**Companion artifacts:** `STACK-VISUAL-2026-12-17.html` (presentation), `MODERNIZATION-REPORT-2026-12-17.html` (verified record)

---

## 1. What this app is

A red-team / security-scan product that runs every scan as a local script behind one guard, exposed to an agent as only **two tools** (`search` + `execute`) via CodeMode, with a tamper-evident receipt for every call.

It is not “an agent with 400 tools in context.” It is a **guarded execution surface**:

- **Superagent** decides *what* to do (proactive, policy-driven).
- **CodeMode** exposes *how* the model touches capabilities (2 tools only; intermediate data stays host-side).
- **MCP3** decides *whether* a call is allowed (pin, schema, scope, budget, DLP, receipt) — fail-closed.
- **Scans** are local binaries/scripts (no upstream MCP servers, no schema-per-tool in model context).
- **Receipts** make every decision auditable and tamper-evident.

**Product surfaces (one system, three faces):**
1. **VibeScan Enterprise / SecScan** (`cc4480/VibeScan-Enterprise-Build`) — live scanner product (secscan.us) + API server/gate.
2. **Forge PR engine** (`VibeScan-Enterprise-Build/forge-app/`, branch `codegeist/forge-app`) — Codegeist 2026 submission (Atlassian Forge/Rovo), rebuilt on Forge (Dec 2026, post-Oct-27-2026 requirement).
3. **Superagent harness** (`cc4480/deepseek-super` / hyperpipe-dsh harness profiles) — proactive driver that runs the same guarded surface.

---

## 2. Goals and non-goals

### Goals
- Collapse 6,288-tool catalog exposure (~720k tokens) to a 2-tool CodeMode surface (~475 tokens) without losing capability.
- Make every tool call **pinned, schema-validated, scoped, budgeted, DLP-checked, and receipted** before/around execution.
- Port Seclayer red-team/passive coverage into the Forge PR engine with dedupe, real tests, and no false-positive regressions.
- Run with **no upstream MCP servers** for the scan/tool path; use local binaries/scripts + CodeMode + MCP3.
- Keep claims honest: LIMIT is never PASS; active scans require verified scope; nothing executes unrecorded.
- Ship a Codegeist-ready Forge submission (deadline Tue 2026-12-22 12:00 PM CT, hard close 2:00 PM CT).

### Non-goals (explicit)
- Not a “give the model raw shell + all tools” agent.
- Not relying on upstream/third-party MCP servers for the core 400/6k-tool path.
- Not claiming kernel/microVM isolation where only process confinement exists (reported as LIMIT).
- Not auto-deploying/pushing without explicit go-ahead.
- Not hiding uncertainty: cue-free semantic attacks and same-host loopback reach remain documented LIMITs.

---

## 3. System architecture (the actual shape)

```
                        ┌──────────────────────────────────────────┐
                        │            SUPERAGENT (driver)           │
                        │  GitHub/webhook/poll -> Policy -> Ticket │
                        │  dsh-superagent (paused until armed)     │
                        └───────────────────┬──────────────────────┘
                                            │ task (scoped session)
                                            ▼
                        ┌──────────────────────────────────────────┐
                        │               CODEMODE                   │
                        │   only tools in model context:           │
                        │     - search(query)  -> tool ids/schemas │
                        │     - execute(code)  -> runs program     │
                        │   intermediate results stay host-side    │
                        │   only program return value goes back    │
                        └───────────────────┬──────────────────────┘
                                            │ tool calls (by id)
                                            ▼
                        ┌──────────────────────────────────────────┐
                        │                MCP3 GUARD                │
                        │  pin check (whole object)                │
                        │  schema/arg validation (call-time)       │
                        │  scope / target verification             │
                        │  budgets / rate / size / ttl             │
                        │  DLP (semantic) + markers                │
                        │  DPoP / auth / transport policy          │
                        │  WRITE-AHEAD receipt (hash-chained)      │
                        └───────────────────┬──────────────────────┘
                                            │ allowed only
                                            ▼
                        ┌──────────────────────────────────────────┐
                        │          LOCAL SCAN SCRIPTS/BINARIES     │
                        │  SecScan passive pipeline                │
                        │  Seclayer red-team/probe scripts         │
                        │  Forge rule checks (deterministic)       │
                        │  codemode-binary tools / wrappers        │
                        │  (NO upstream MCP servers)               │
                        └───────────────────┬──────────────────────┘
                                            │ findings + evidence
                                            ▼
                        ┌──────────────────────────────────────────┐
                        │        VERDICT + RECEIPTS + REPORT       │
                        │  structured findings, severity, evidence │
                        │  hash-chained audit / verify_gate        │
                        │  PR comment / report / UI                │
                        └──────────────────────────────────────────┘
```

### Core invariants
1. **Two-tool context:** model sees `search` and `execute` only (not 6,288 schemas).
2. **Search-then-execute:** model discovers ids via `search`, then calls by exact id inside `execute`.
3. **No invented results:** report only what `execute`/tools actually returned.
4. **Pinned definitions:** the tool definition (name/title/description/annotations/input shape) is hashed; mismatch = refuse.
5. **Call-time validation:** args validated against schema at call time, not just at registration.
6. **Fail-closed:** unknown tool, pin mismatch, schema fail, out-of-scope, budget/DLP deny => refused (and receipted).
7. **Write-ahead receipt:** receipt appended before execution; hash-chained (`prev|seq|ts|tool|args` style) so tamper breaks the chain.
8. **Active-scan scope gate:** targetless/out-of-scope active scans refused before anything runs.
9. **Local-only execution path:** no upstream MCP servers for scan capability; local binaries/scripts/wrappers.
10. **Honest limits:** LIMIT never counted as PASS.

---

## 4. Components (what each piece owns)

### 4.1 MCP3 (Rust guard) — the standard
**Repo:** `/home/celos/src/MCP3`  
**Role:** the security barrier. Everything executes through it.

**Owns**
- Whole-object tool pinning (`tool_sha256` over definition, not just name) + lock/verify.
- Call-time argument/schema validation (`validate_call_args`).
- Scope/target enforcement (active tools require verified scope).
- Budgets/rate/size/ttl ceilings.
- DLP (semantic hardening: confusable/leet/structure/exfil/role-spoof cues) + marker-based controls.
- DPoP/auth/transport policy; non-loopback marker-upstream startup refusal.
- Hash-chained, signed receipts / audit verification.

**Key files**
- `rust/mcpn-runtime/src/pinning.rs` — whole-object pinning + call-time schema validation.
- `rust/mcpn-proxy/src/main.rs` — proxy enforcement / marker-upstream startup refusal.
- `rust/mcpn-runtime/src/dlp.rs` — semantic DLP hardening.
- `gauntlet/app/gauntlet_app.py` — adversarial gauntlet probes/LIMIT definitions.

**Verified (2026-12-17)**
- Cargo workspace: **275 pass**.
- Gauntlet: **119/123 PASS, 4 LIMIT, 0 FAIL**, receipt chain VALID.
- LIMITs (documented, not hidden): cue-free paraphrase exfiltration, cue-free steering, same-host loopback reach, kernel/microVM tier (no firecracker).

### 4.2 codemode-binary (local tool runner)
**Repo:** `/home/celos/src/codemode-binary`  
**Role:** collapse many local scripts/binaries behind one MCP3-conforming CodeMode surface.

**Owns**
- MCP server exposing the codemode-style surface over local binaries.
- Env scrub, optional sha256 pin, write-ahead audit, argv caps.
- Manifest conversion (Super Anything manifest -> binaries.converted.json, 67 entries) + `bridge-run.mjs`.
- `secscan-live-scan` wrapper; `verify-audit`.

**Key files**
- `src/server.mjs` — MCP3-standard server (scrub/pin/audit).
- `scripts/convert-super-manifest.mjs`, `scripts/bridge-run.mjs`.
- `binaries.converted.json`.

**Verified**
- Smoke phases 1–3 pass. Commits local (`6f8c5a1`, `0faebfd`, `487acfd`, `6823d9f`).

### 4.3 best-dsh codemode gateway (hyperpipe harness)
**Repo:** `/home/celos/src/best-dsh` (and hyperpipe-dsh-harness variant used for local web run)  
**Role:** the harness-side CodeMode gateway/profile that exposes `search`+`execute` backed by the nextgen MCP gateway.

**Owns**
- Sequential batch stops at first pause.
- Unknown-tool refusal when fresh catalog synced.
- Write-ahead hash-chained audit hook (`GateAuditEntry`, `verifyAuditChain`).
- `nextgen` profile wiring to `http://127.0.0.1:8092/mcp` (gateway) with bearer token.

**Key files**
- `packages/hyperpipe/codemode/src/gate.ts` — pause-stop/catalog-check/write-ahead audit.
- `profiles/nextgen/cordis.patch.yml` — profile (disables built-in tool providers; mounts `mcp-nextgen`).
- `profiles/codemode/cordis.yml` (codemode profile variant).

**Verified**
- 74 tests pass, typecheck clean. Commit `a5df3469` (local).

### 4.4 DeepSeek Super (proactive agent)
**Repo:** `/home/celos/src/deepseek-super`  
**Role:** proactive driver (GitHub/webhook/poll -> Policy -> Tickets -> scoped sessions).

**Owns**
- Superagent/session management, policy gating (paused until armed).
- dsh-codemode binaries with pin/audit (hash-chained, fail-closed).
- Redteam scope gate.

**Key files**
- `src/dsh-codemode/src/binaries.mjs` — binary runner pin/audit.

**Verified**
- dsh-codemode binaries 21/21 pass. Commit `8d37f1da` (local). (Harness-dependent suites need upstream built; binaries suite green.)

### 4.5 VibeScan Enterprise / SecScan (product + gate)
**Repo:** `/home/celos/src/VibeScan-Enterprise-Build`  
**Role:** the live scanner product and the MCP3-conformed scan gate.

**Owns**
- Scan execution (passive pipeline) and report.
- MCP3 gate: whole-definition pin hash (params/annotations) + `verify_gate` tool/receipt helpers.
- `secscan-live-scan` as a codemode binary wrapper over the real pipeline.

**Key files**
- `artifacts/api-server/src/lib/mcp3Gate.ts` — whole-definition pinning + receipt helpers.
- `artifacts/api-server/src/routes/mcpScanTools.ts` — `verify_gate` MCP tool.
- `MODERNIZATION-REPORT-2026-12-17.html`, `STACK-VISUAL-2026-12-17.html`.

**Verified**
- Gate verified by direct execution. Commits `168ba12`, `73634fe` (local).

### 4.6 Forge app (Codegeist submission)
**Path:** `/home/celos/src/VibeScan-Enterprise-Build/forge-app/` (branch `codegeist/forge-app`)  
**Role:** PR-time red-team engine + Rovo agent on Atlassian Forge.

**Owns**
- Deterministic rule engine over PR diffs (156 rules) + dedupe.
- Rovo actions (`vibescan-scan-pr`, `vibescan-explain-finding`, `vibescan-waive-finding`) with prompt-injection guard.
- Demo mode locked to 21 findings.

**Key files**
- `manifest.yml` — app id `ari:cloud:ecosystem::app/a20993ae-ff6b-4851-a0ef-3b4ed76d9254`, rovo enabled.
- `src/engine/rules/repoCheckRedTeam.ts` — Seclayer-derived PR rules.
- `SUBMISSION.md` — checklist/judge steps.

**Verified**
- `npm run check` green, `forge lint` clean. 91 pass + 1 skipped (live OSV gated by `VIBESCAN_LIVE_OSV=1`), demo exactly 21 findings, 156 rules. Commits `bebc7b7`, `958787f`, `afe8560`, `25b7a2d`, `e120f49`.

---

## 5. The CodeMode contract (model-facing)

**Only two tools exposed:**
- `search(query)` -> returns matching tool ids/names/descriptions/schemas (discovery only).
- `execute(code)` -> runs a confined JS program that calls tools by id; returns only the program result.

**Execution model**
- The program calls tools as `codemode.call(toolId, args)` (and/or `codemode.describe(toolId)` for schema) inside `execute` (exact surface per gateway; nextgen profile instructs this).
- Intermediate results are held host-side (handles/variables) — never streamed back as raw giant schemas or raw tool dumps.
- Program output is capped (40k return cap noted in visual; enforce in gateway).

**System discipline (profile persona)**
- ALWAYS search first.
- NEVER claim a tool ran / NEVER invent output — report only what execute actually returned.
- If a call errors or times out, say so plainly and include the error.

**Why this is safe(r)**
- Model cannot spray arbitrary undeclared tools; it must discover then call by id.
- The guard sees every inner call (not just the outer “execute”).
- Context collapse removes the “6k schemas in prompt” failure mode.

---

## 6. Security model (defense in depth)

| Layer | Control | Fail mode |
|---|---|---|
| Exposure | only `search`+`execute` in context | unknown tool id -> refuse |
| Catalog | fresh-catalog check | stale/unknown -> refuse |
| Pinning | whole-definition sha256 (name/desc/annotations/input) | mismatch -> refuse |
| Schema | call-time arg validation | invalid -> refuse |
| Scope | verified target required for active scans | targetless/out-of-scope -> refuse |
| Budget | rate/size/ttl/tool budgets | exceeded -> refuse/pause |
| DLP/markers | semantic cues (confusable/leet/structural/exfil/role-spoof), non-loopback marker-upstream refusal | detected -> refuse |
| Transport/auth | DPoP/auth/localhost rules per component | unauthenticated/bad origin -> refuse |
| Audit | write-ahead, hash-chained, signed receipts | tamper/missing link -> verify fails; execution denied on write failure |
| Execution | local scripts/binaries, env scrub, argv caps | no raw upstream MCP, no unbounded argv/env |

**Receipt formula (MCP3):** `hash = SHA-256(prev | seq | ts | tool | args)`; `prev` of first = 64 zeros; each next `prev = hash`. Verify by recomputing; first broken link => tamper detected. (Production: Ed25519-signed; the visual demo uses WebCrypto SHA-256 of the same structure.)

**Known LIMITs (honest):**
- cue-free paraphrase exfiltration (no lexical cue) — LIMIT.
- cue-free steering — LIMIT.
- same-host loopback reach — LIMIT.
- kernel/microVM isolation tier (no firecracker in this mode) — LIMIT.

---

## 7. Data & interfaces

### 7.1 Tool definition (pinned object)
Minimum pinned fields: `name`, `title`, `description`, `annotations`, `input` (param schema/shape) — the whole definition, not just the name. Any drift => pin mismatch.

### 7.2 Call record / receipt (conceptual)
```json
{
  "seq": 1291,
  "ts": 1766000000000,
  "tool": "secscan__scan_url",
  "args_hash": "...",
  "decision": "allow|deny",
  "reason": "pin_ok+schema_ok+budget_ok",
  "prev": "<sha256>",
  "hash": "<sha256>"
}
```
(Exact field names per component; invariant is: write-ahead, chained, verifiable.)

### 7.3 Finding (normalized)
```json
{
  "id": "rule-or-scan-id",
  "severity": "critical|high|medium|low|info",
  "confidence": "high|medium|low",
  "title": "…",
  "evidence": "…(redacted/masked as needed)…",
  "location": {"file":"","line":0,"url":""},
  "remediation": "…",
  "source": "forge-rule|secscan|seclayer-script"
}
```

### 7.4 Gate verify result
`verify_gate` returns pin/receipt/chain status so the agent (and a human) can confirm integrity before trusting results.

---

## 8. Execution flows

### 8.1 Interactive scan (agent-driven)
1. User asks to scan a target.
2. Superagent/Harness session (nextgen profile) starts with only `search`+`execute`.
3. Model `search`es for the right scan tool.
4. Model `execute`s a program: `verify_gate` -> `scan_*` (target) -> normalize.
5. MCP3/codemode gate: pin+schema+scope+budget+DLP -> write-ahead receipt -> run local script -> receipt/result.
6. Model reports only returned output; verdict + findings surfaced.

### 8.2 PR scan (Forge, Codegeist)
1. PR event / Rovo action triggers `vibescan-scan-pr`.
2. Engine runs deterministic rules (156) over diff, dedupes, masks secrets.
3. Prompt-injection guard sanitizes untrusted PR content before Rovo reasoning.
4. Returns findings (demo locked to 21) / explain / waive actions.
5. (Planned) `delta_scan` + `evidence_pack` for PR diffs.

### 8.3 Proactive (Superagent)
1. Trigger (GitHub/webhook/poll) -> Policy evaluates (paused until armed).
2. Ticket created -> scoped session -> CodeMode -> MCP3 -> local scripts.
3. Receipts + verdict stored; no action outside scope.

---

## 9. Build plan (phased, honest)

### Phase A — DONE (verified 2026-12-17)
- [x] MCP3 whole-object pinning + call-time schema validation + semantic DLP + marker-upstream refusal.
- [x] codemode-binary MCP3-standard server + manifest conversion (67) + `verify-audit` + `secscan-live-scan`.
- [x] best-dsh codemode gate: pause-stop, unknown-tool refusal, write-ahead hash-chained audit.
- [x] SecScan gate `verify_gate` + whole-definition pinning.
- [x] DeepSeek Super binaries pin/audit.
- [x] Forge app integrated into `VibeScan-Enterprise-Build/forge-app/`, real app id, rovo enabled, prompt-injection guard.
- [x] Seclayer ports into Forge engine (batches 1–3, 48 new rules, 156 total) with tests.
- [x] Visual + report artifacts.

### Phase B — NEXT (to make it “one run” live)
- [ ] Start/confirm nextgen gateway (`:8092`) + harness profile end-to-end (token fallback now in place).
- [ ] Register SecScan/codemode-binary scripts as local binaries (no upstreams) and generate/verify MCP3 lock/audit.
- [ ] Fire one real `search -> execute` turn proving `verify_gate`/audit chain against a scoped target.
- [ ] Wire Super Anything 3456 into the same guarded surface (local wrappers only).
- [ ] Durable pause/replay (batch pause -> resume with receipt continuity).
- [ ] ptc-runtime sandbox (C1) verification under this profile.

### Phase C — HARDEN / MEASURE
- [ ] Named-tokenizer re-measurement (confirm ~475-token surface on the exact deployed tool defs).
- [ ] FP canary: known-good corpus gated in CI (zero critical/high on benign fixtures).
- [ ] Receipt signature verification path exposed as a first-class tool (`verify_audit`/`verify_gate` end-to-end).
- [ ] Rate/budget policy tuned per scan class (passive vs active).
- [ ] Same-host loopback mitigation / explicit network egress policy (reduce LIMIT).

### Phase D — SHIP (Codegeist)
- [ ] `forge deploy -e development` then production (from `forge-app/`, only on explicit go-ahead).
- [ ] Create Sharing install link; clean-site install test (fresh Jira/Confluence/Bitbucket).
- [ ] Record & upload Public <5min demo video (show: PR scan -> findings -> Rovo explain/waive -> receipt/tamper proof).
- [ ] Submit Devpost (category: Apps for Software Teams; targets Best Rovo Apps + Best Apps Built Using Atlassian MCP / Rovo Dev where accurate — be precise).
- [ ] Confirm “rebuilt on Forge after Oct 27, 2026” evidenced in SUBMISSION.

---

## 10. File / repo map (source of truth)

| Area | Path | What |
|---|---|---|
| Forge app | `VibeScan-Enterprise-Build/forge-app/` | manifest, rules, Rovo actions, tests, SUBMISSION |
| Forge rules (ported) | `forge-app/src/engine/rules/repoCheckRedTeam.ts` | 156 rules incl. Seclayer ports |
| SecScan gate | `VibeScan-Enterprise-Build/artifacts/api-server/src/lib/mcp3Gate.ts` | whole-definition pin + receipts |
| Gate tool | `VibeScan-Enterprise-Build/artifacts/api-server/src/routes/mcpScanTools.ts` | `verify_gate` |
| Visual | `VibeScan-Enterprise-Build/STACK-VISUAL-2026-12-17.html` | presentation (this blueprint’s visual) |
| Report | `VibeScan-Enterprise-Build/MODERNIZATION-REPORT-2026-12-17.html` | verified record |
| MCP3 guard | `/home/celos/src/MCP3/rust/mcpn-runtime/src/pinning.rs` | pin+schema |
| MCP3 proxy | `/home/celos/src/MCP3/rust/mcpn-proxy/src/main.rs` | enforcement |
| MCP3 DLP | `/home/celos/src/MCP3/rust/mcpn-runtime/src/dlp.rs` | semantic DLP |
| Gauntlet | `/home/celos/src/MCP3/gauntlet/app/gauntlet_app.py` | 119/123/4 |
| codemode-binary | `/home/celos/src/codemode-binary/src/server.mjs` | local codemode server |
| Super codemode | `/home/celos/src/deepseek-super/src/dsh-codemode/src/binaries.mjs` | pin/audit runner |
| dsh gateway gate | `/home/celos/src/best-dsh/packages/hyperpipe/codemode/src/gate.ts` | pause/audit/catalog gate |
| dsh nextgen profile | `/home/celos/src/best-dsh/profiles/nextgen/cordis.patch.yml` | gateway wiring (token-file fallback) |
| hyperpipe-dsh (local) | `/home/celos/src/hyperpipe-dsh-harness/hyperpipe-dsh-harness/` | harness used to run web locally |

---

## 11. Verification matrix (what “done” means)

| Claim | How to verify | Current status |
|---|---|---|
| MCP3 pin+schema enforced | `cargo test` (pinning) + gauntlet | 275 pass; gauntlet green/LIMIT as recorded |
| DLP catches leet/homoglyph/role-spoof | gauntlet cases | PASS (cue-free variants = LIMIT) |
| Receipt chain tamper-evident | verify-audit / gauntlet chain VALID | VALID |
| CodeMode = 2 tools | profile lists search+execute only; built-ins disabled | verified in profiles |
| Unknown/stale tool refused | codemode gate tests | 74 pass (best-dsh) |
| No upstreams for scan path | manifests/binaries converted to local | converted (67) + local wrappers |
| Forge rules real | `npm run check` + rule tests + demo=21 | 91 pass, 1 skipped (live OSV gated), 156 rules |
| Gate verifies before trust | `verify_gate` tool | verified by direct execution |
| End-to-end live scan via harness | `search->execute` against 8092 with real scan | **NOT YET RUN** (gateway up; full live wiring pending) |

**Rule:** a feature is “shipped” only when its gate + test + receipt/verify path is green. A LIMIT stays visible.

---

## 12. Runbook (local)

### Web harness (hyperpipe-dsh, the one you asked for)
```bash
cd /home/celos/src/hyperpipe-dsh-harness/hyperpipe-dsh-harness
export PATH=/home/celos/.local/opt/node-v24.24.0-linux-x64/bin:$PATH
corepack pnpm dsh web --port 7791 --no-open
# (first time: pnpm install && pnpm run build:artifacts)
```
Log: `/tmp/opencode/hyperpipe-dsh-web-7791.log`. Do NOT use 7790 (in use).

### Nextgen gateway (already running)
- `http://127.0.0.1:8092/mcp`, token `~/nextgen/implementation/state/token` (profile now auto-reads it).

### One-shot codemode session (no token chasing)
```bash
cd /home/celos/src/best-dsh
export PATH=/home/celos/.local/opt/node-v24.24.0-linux-x64/bin:$PATH
# NEXTGEN_MCP_TOKEN optional now (profile falls back to ~/nextgen/implementation/state/token)
corepack pnpm dsh nextgen "Use search to find <x>, then execute ... report only what execute returned."
```
Requires funded `DEEPSEEK_API_KEY` (key is in `~/.dsh/.credentials.yaml`; exporting it is the explicit fallback).

### Forge (ONLY on explicit go-ahead)
```bash
cd /home/celos/src/VibeScan-Enterprise-Build/forge-app
npm run check
npx @forge/cli@latest lint
# then (ONLY when told): npx @forge/cli@latest deploy -e development
```

---

## 13. Risks & controls

| Risk | Impact | Control |
|---|---|---|
| Token/secret leakage | cred compromise | env-scrub, no tokens in files, DLP, receipts redact/mask |
| Prompt injection via PR/content | bad agent action | prompt-injection guard, untrusted-content handling, deterministic rules |
| Tool-name spoof / schema drift | wrong tool runs | whole-definition pinning + call-time schema validation |
| Out-of-scope active scan | legal/safety | scope gate fail-closed, verified target required |
| False positives in PR rules | noise / lost trust | tests per rule, demo-lock baseline, FP canary corpus |
| “LIMIT” over-claimed as pass | credibility | LIMIT never counted as PASS; documented |
| Upstream MCP drift/outage | breakage | no upstreams; local binaries only |
| Accidental deploy/push | premature release | explicit go-ahead required; commits local |
| Harness build/env drift | can’t run | pinned node/corepack, build:artifacts before start, logs |

---

## 14. Definition of “ready to show / submit”

- [ ] Live `search -> execute` demo on scoped target returns real result + `verify_gate`/receipt chain proof.
- [ ] Visual (`STACK-VISUAL-2026-12-17.html`) used as the 30-second walkthrough (tamper demo live).
- [ ] Forge app deployed (dev then prod) on explicit go-ahead, clean-site install passes.
- [ ] Public <5min video recorded (no secrets), Devpost submitted before Tue 2026-12-22 12:00 PM CT.
- [ ] Numbers in every artifact match a real run (no inflation).

---

## 15. One-line pitch (for the video / Devpost)

> SecScan collapses a 6,288-tool red-team catalog into two CodeMode tools behind an MCP3 guard that pins, validates, scopes, and hash-receipts every call — so the agent can fire every scan at once, and you can prove nothing ran unapproved.
