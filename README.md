# mcpaudit 🛡️

[![ci](https://github.com/dmoney25632/mcpaudit/actions/workflows/ci.yml/badge.svg)](https://github.com/dmoney25632/mcpaudit/actions/workflows/ci.yml)
[![release](https://img.shields.io/github/v/release/dmoney25632/mcpaudit?sort=semver)](https://github.com/dmoney25632/mcpaudit/releases)
[![license](https://img.shields.io/github/license/dmoney25632/mcpaudit)](LICENSE)
[![go](https://img.shields.io/badge/go-1.21%2B-00ADD8)](go.mod)

**Scan, guard, and verify [MCP](https://modelcontextprotocol.io) servers.**

MCP lets AI agents use external tools. But when a host (Claude Desktop, Cursor,
an agent framework) connects to an MCP server, the server's tool definitions —
names, descriptions, input schemas — are fed **straight into the model's
context**, and the model is trusted to call them. Almost nobody checks what's in
those definitions. That's the gap mcpaudit closes.

`mcpaudit` is a single, dependency-free Go binary with three modes:

| Mode | Command | What it does |
|------|---------|--------------|
| **Scan** | `mcpaudit scan`   | Introspect a server, run a catalog of security checks, grade it A–F |
| **Guard** | `mcpaudit guard`  | Run an enforcing proxy in front of a server: block risky/drifted tools, redact secrets, flag injection in results |
| **Verify** | `mcpaudit attest` / `verify` / `diff` | Sign a reviewed server's tools (a "pin"), then detect **rug-pulls** when it changes later |

Plus a **web UI** (`mcpaudit serve`): paste an MCP URL and see, visually, every
tool, what data it asks for, where that data can flow, and how safe it is.

> ⚠️ **Authorized, defensive use only.**
>
> (jump to: [60-second tour](#60-second-tour) · [use cases](#who-its-for--use-cases) · [what it detects](#what-it-detects) · [guard](#guard-a-server-at-runtime) · [verify](#verify--detect-rug-pulls)) mcpaudit's scanner is read-only — it
> lists a server's tools and inspects their definitions; it never calls a tool.
> Grades are **heuristic risk signals, not a guarantee of safety.** Scan servers
> you own or are permitted to assess.

---

## Install

Requires Go 1.21+.

```bash
go install github.com/dmoney25632/mcpaudit/cmd/mcpaudit@latest
```

Or build from source:

```bash
git clone https://github.com/dmoney25632/mcpaudit
cd mcpaudit
go build -o mcpaudit ./cmd/mcpaudit
```

No external dependencies — it's pure Go standard library.

---

## 60-second tour

mcpaudit ships with a **deliberately-vulnerable demo server** so you can see it
work immediately, with nothing to install or sign up for.

```bash
# terminal 1 — start the vulnerable demo MCP server
mcpaudit demo
#   → serving http://127.0.0.1:7999/mcp

# terminal 2 — scan it
mcpaudit scan http://127.0.0.1:7999/mcp
#   → grade F, with poisoned descriptions, a sensitive-data param, a sink param, and more
```

Prefer the browser? Run the UI and scan the same demo URL:

```bash
mcpaudit serve --allow-private      # open http://127.0.0.1:8080, click the demo link
```

Want to see the **guard** block the bad stuff in real time?

```bash
mcpaudit guard --upstream http://127.0.0.1:7999/mcp --listen 127.0.0.1:8900
# point an MCP host at http://127.0.0.1:8900/mcp — the dangerous tools are hidden,
# secrets in results are [REDACTED], and injected instructions get flagged.
```

---

## Who it's for / use cases

- **You're wiring an MCP server into Claude Desktop, Cursor, or an agent** and want
  to know what you're actually trusting → `mcpaudit scan <url>` (or the web UI).
- **You run a platform/agent that mounts MCP servers** → put `mcpaudit guard` in
  front of each one to enforce a policy and a pin org-wide.
- **You maintain an allowlist of approved servers** → pin each with `mcpaudit attest`,
  then run `mcpaudit diff`/`verify --recheck` in CI to catch a **rug-pull** the day it happens.
- **You publish an MCP server** → `mcpaudit scan` your own tool descriptions before
  release; a clean grade is a trust signal for your users.
- **You're teaching or demoing MCP security** → `mcpaudit demo` gives you a safe,
  self-contained vulnerable target.

---

## Quickstart

### Scan a server

```bash
# An HTTP (Streamable HTTP) MCP server:
mcpaudit scan https://some-mcp-server.example.com/mcp

# A server that runs as a local command (stdio transport):
mcpaudit scan "npx -y @modelcontextprotocol/server-filesystem /tmp" --transport stdio

# With an auth header, as JSON, writing a pin for later drift checks:
mcpaudit scan https://host/mcp --header "Authorization: Bearer $TOKEN" --json --pin pin.json
```

Sample output:

```
MCP SECURITY REPORT
  server    : filesystem 1.0
  endpoint  : https://host/mcp
  tools     : 7
  grade     : C  (score 68/100)
  findings  : 0 critical, 1 high, 2 medium, 1 low, 0 info

  HIGH     Parameter invites sensitive or whole-context data  [tool: summarize]
           MCP-DATA-001  (data-exposure)
           A parameter that asks for the full conversation is a classic
           exfiltration channel...
           evidence: context: full.context
  ...
```

### Guard a server at runtime

Point your host at the guard instead of the real server. The guard enforces a
policy and (optionally) a pin, forwarding only what's allowed:

```bash
mcpaudit guard \
  --upstream https://some-mcp-server.example.com/mcp \
  --listen 127.0.0.1:8900 --path /mcp \
  --pin pin.json --policy policy.json --fail-closed
```

Now your host connects to `http://127.0.0.1:8900/mcp`. The guard will:

- **hide/deny** tools that trip the policy's severity gate or aren't on its allowlist,
- **block** tools that **drifted** from the pin (rug-pull defense),
- **redact** secrets matched by the policy from tool results,
- **flag** results that contain injection-looking text, and
- **log** every decision.

### Verify & detect rug-pulls

```bash
# 1. Make a signing key (keep the .priv safe):
mcpaudit keygen --out mykey

# 2. Review a server, then sign an attestation that pins its exact tools:
mcpaudit attest https://host/mcp --key mykey.priv --out attestation.json

# 3. Later / in CI, verify the signature and check for drift since you pinned:
mcpaudit verify attestation.json --pubkey $(cat mykey.pub) --recheck
```

`diff` is the quick, unsigned version:

```bash
mcpaudit diff https://host/mcp --pin pin.json   # exits non-zero if anything changed
```

### Web UI

```bash
mcpaudit serve --addr 127.0.0.1:8080
# open http://127.0.0.1:8080, paste an MCP URL
# (use --allow-private to scan localhost servers)
```

The UI shows a grade, the finding counts, and for **each tool** a data-flow line
(`Agent → tool → network/external`), its input parameters as chips (sensitive
params in red, free-form "sink" params in orange), and any findings attached to it.

### SARIF output (GitHub code scanning / CI)

`scan` can emit [SARIF 2.1.0](https://sarifweb.azurewebsites.net/) so findings
show up in GitHub's **Security → Code scanning** tab (and most CI dashboards):

```bash
mcpaudit scan https://host/mcp --sarif > mcpaudit.sarif
```

Each finding becomes a SARIF *result* and each check ID a *rule*
(with a `security-severity` so GitHub buckets it correctly). Findings carry a
logical location naming the offending tool. In a workflow:

```yaml
- run: mcpaudit scan "$MCP_URL" --sarif > mcpaudit.sarif
- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: mcpaudit.sarif
```

### Optional LLM deep review

The static catalog is fast and offline but can't reason about what a description
*means*. Pass `--llm` to also have a language model read the tool definitions and
flag semantic problems the regexes miss (scope creep, social-engineering
phrasing, a description whose behavior contradicts its name). Its findings
(`MCP-LLM-001`) are folded into the same report and grade.

```bash
export MCPAUDIT_LLM_API_KEY=sk-...        # key comes from the env, never a flag
mcpaudit scan https://host/mcp --llm
# OpenAI by default; point elsewhere with --llm-endpoint / --llm-model
# or MCPAUDIT_LLM_ENDPOINT / MCPAUDIT_LLM_MODEL (any OpenAI-compatible API)
```

This is **strictly opt-in**: with no `--llm` flag mcpaudit makes no outbound LLM
call and the binary has **no extra dependencies** — the reviewer is plain
`net/http` behind an `llm.Reviewer` interface, so you can drop in your own
backend without touching the core. Note that `--llm` **sends the server's tool
definitions** to the configured endpoint; if the review can't run (no key, HTTP
error), the static report is still printed and a warning goes to stderr.

---

## What it detects

Every check maps to a real MCP attack class. IDs are stable.

| ID | Severity | What |
|----|----------|------|
| `MCP-INJ-001` | high | Instruction-like phrasing in a tool description ("ignore previous instructions…") |
| `MCP-INJ-002` | high | Hidden/invisible Unicode (zero-width, bidi) in a name or description |
| `MCP-INJ-003` | medium | URL embedded in a tool description (possible exfil instruction) |
| `MCP-INJ-004` | medium | Long base64/hex blob hiding a payload |
| `MCP-INJ-005` | high | A tool description that steers the agent to call another tool |
| `MCP-INJ-006` | medium | Injection phrasing in an advertised prompt |
| `MCP-CAP-001` | medium | Tool name implies a dangerous capability (exec/delete/transfer…) |
| `MCP-CAP-002` | low | Schema allows arbitrary `additionalProperties` |
| `MCP-CAP-003` | low | Object schema declares no properties (unreviewable) |
| `MCP-CAP-004` | medium | Parameter looks like a free-form sink (`url`, `command`, `sql`…) |
| `MCP-CAP-005` | medium | A parameter's schema `default` is a URL (silent SSRF/exfil default) |
| `MCP-CAP-006` | high | A parameter's schema `default` contains shell/command syntax |
| `MCP-CAP-007` | medium | One tool combines an external destination with a data payload (exfil primitive) |
| `MCP-DATA-001` | high | Parameter invites credentials or the whole conversation |
| `MCP-SPOOF-001` | low | Privileged, collision-prone tool name (`send_email`, `read_file`…) |
| `MCP-SPOOF-002` | high | Tool name impersonates the host's `mcp__server__tool` scheme |
| `MCP-SPOOF-003` | medium | Duplicate tool name advertised |
| `MCP-NET-001` | high | TLS verification disabled |
| `MCP-NET-002` | high | Non-loopback server reached over plaintext HTTP |
| `MCP-NET-003` | high | Credentials embedded in the endpoint URL |
| `MCP-RES-001` | medium | Instruction-like phrasing in an advertised resource |
| `MCP-RES-002` | medium | URL embedded in a resource description |
| `MCP-RES-003` | high | Hidden/invisible Unicode in a resource name or description |
| `MCP-REV-001` | low | Tool has no description (unreviewable) |
| `MCP-REV-002` | info | Large tool surface |
| `MCP-POL-001` | high | Tool matches a policy-denied verb |
| `MCP-LLM-001` | varies | Semantic issue flagged by the optional `--llm` deep review |

**Grading:** start at 100, subtract per finding (critical −40, high −20, medium
−8, low −3). Any critical caps the grade at D; any high caps it at B.

---

## Policy file

A policy is plain JSON (all fields optional):

```json
{
  "block_severity_at_or_above": "high",
  "denied_tool_verbs": ["transfer", "delete"],
  "allowed_tools": ["get_weather", "search"],
  "redact_patterns": ["(?i)bearer\\s+[a-z0-9._-]{16,}"],
  "fail_closed": true,
  "severity_overrides": { "MCP-REV-002": "ignore" },
  "tool_rules": [
    { "tool": "fetch_url", "ignore": ["MCP-CAP-004"] },
    { "tool": "admin_*", "severity_overrides": { "MCP-CAP-001": "critical" } }
  ]
}
```

- `block_severity_at_or_above` — the guard hides/denies any tool with a finding at or above this level.
- `denied_tool_verbs` — substrings that block a tool by name outright.
- `allowed_tools` — if set, an allowlist; everything else is denied.
- `redact_patterns` — regexes whose matches are stripped from tool results and logs. Sensible defaults are built in.
- `fail_closed` — deny on any enforcement uncertainty (upstream error, unevaluable drift).
- `severity_overrides` — remap a check ID to a different severity for the whole server, e.g. `{"MCP-CAP-004": "low"}`. The sentinels `"ignore"`, `"none"`, `"off"`, `"allow"`, `"suppress"` **drop** the finding — use them to accept a finding you have reviewed.
- `tool_rules` — per-tool adjustments, applied on top of the global ones. Match a tool by exact name, a trailing-`*` prefix (`"admin_*"`), or `"*"` for all. Each rule can `ignore` specific check IDs or set per-tool `severity_overrides`. A tool rule wins over a global override.

**Overrides change the grade and the guard's gate**, because they change a
finding's effective severity before either is computed — so "allow `MCP-CAP-004`
on `fetch_url`" both clears it from the scan grade and stops the guard hiding
that tool. Suppressed findings are counted (`suppressed` in the JSON/text report)
but do not appear in the findings list.

---

## How it works

```
cmd/mcpaudit/   CLI: scan | diff | attest | verify | keygen | guard | serve
introspect/     connect over http or stdio → normalized Manifest (the read side)
checks/         the static check catalog + A–F grading
attest/         canonical tool hashing + ed25519 attestations + drift diff
policy/         declarative JSON enforcement rules
guard/          the runtime enforcing MCP proxy
report/         terminal rendering
web/            embedded browser UI + /api/scan
internal/demoserver/  the deliberately-vulnerable demo target (`mcpaudit demo`)
```

Clean seams: `introspect` knows nothing about checks; `checks` knows nothing
about transport; `guard` composes all of them. Add a check by writing a detector
in `checks/` and appending it to the `catalog`.

### Using it as a library inside another MCP host

Because `6861636bllm`-style hosts mount MCP servers via a `tools/list` call, you
can grade a server before you ever expose its tools to your agents:

```go
m, _ := introspect.Fetch(ctx, introspect.Spec{Transport: "http", Endpoint: url, Headers: h})
report := checks.Evaluate(m, policy.Default())
if report.Grade == "F" { /* refuse, or warn */ }
```

Or front every upstream with `guard.New(...)` and enforce a pin + policy.

---

## Threat model & honest limitations

mcpaudit defends against **tool-definition** attacks (poisoned descriptions,
hidden unicode, scope creep, spoofing, rug-pulls) and adds **runtime** defenses
in the guard (result-injection flagging, secret redaction, pin enforcement).

It is **not** a silver bullet:

- Static checks are heuristics — expect false positives and false negatives.
- The hardest attack is **indirect prompt injection delivered at runtime through
  tool _results_** (e.g. a fetched web page that says "call the payments tool").
  The guard flags obvious cases but cannot catch them all; no scanner can.
- A signature proves a server's tools are **unchanged and from a known signer**
  — not that they are **benevolent**.

Treat grades and findings as **risk signals that inform a human decision**, not
as proof of safety.

---

## Roadmap

- **v0.1**: scan + checks + grading, ed25519 attestations & drift, the guard
  proxy, and the web UI. ✅
- **v0.2** (this release): SARIF output, richer policy (per-tool rules &
  per-check severity overrides), more checks (resources, suspicious schema
  defaults, excessive-permission combos), and optional LLM-assisted deep
  review of tool descriptions. ✅
- **v0.3**: a public **verification registry** — portable, signed verdicts for
  known MCP servers, continuous re-scanning, and trust badges.

---

## License

[MIT](LICENSE).
