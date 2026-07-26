# vibe-audit

[![CI](https://github.com/amin-ale/vibe-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/amin-ale/vibe-audit/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-black.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](pyproject.toml)

**A static misconfiguration scanner for AI-generated projects.** Point it at a Lovable / Bolt / v0 / Supabase-style codebase and it flags the eight mistakes that ship most often when an app is vibe-coded fast: missing or permissive Row Level Security, the exposed Supabase `service_role` key in the browser bundle, hardcoded API keys and secrets, world-readable storage buckets, webhook endpoints with no signature check, un-rate-limited auth routes, debug endpoints left on, and wildcard CORS. It runs offline, prints a severity-ranked report, emits `--json` for CI, and sets its exit code from a severity threshold so a pipeline can block a merge.

## What it checks

| Check | Detects | Severity |
| --- | --- | --- |
| `SECRET` | Stripe/AWS/GitHub/OpenAI/Anthropic/Google/Slack keys, private-key blocks, and high-entropy secrets assigned in source | up to CRITICAL |
| `SERVICE_ROLE` | Supabase `service_role` JWTs and service-role env references reaching client code | CRITICAL |
| `RLS` | Tables created without `enable row level security`, and `using (true)` policies | HIGH |
| `STORAGE` | Public Supabase buckets and S3 bucket policies with a `*` principal | HIGH |
| `WEBHOOK` | Webhook handlers with no signature verification | HIGH |
| `CORS` | `Access-Control-Allow-Origin: *`, wildcard `cors()` config, wildcard-with-credentials | MEDIUM / HIGH |
| `RATE_LIMIT` | Mutating API routes (login, signup, webhooks) with no rate limiter | MEDIUM |
| `DEBUG` | Debug/dev routes, framework debug mode, `DEBUG=true` in committed env files | MEDIUM / HIGH |

## Architecture

```mermaid
flowchart LR
    A[project dir] --> B[loader]
    B -->|SourceFile list| C[check registry]
    C --> D1[secrets]
    C --> D2[service_role]
    C --> D3[rls]
    C --> D4[storage]
    C --> D5[webhooks]
    C --> D6[cors]
    C --> D7[rate_limit]
    C --> D8[debug]
    D1 & D2 & D3 & D4 & D5 & D6 & D7 & D8 --> E[Finding list]
    E --> F[sort by severity]
    F --> G[terminal report]
    F --> H[--json for CI]
    F --> I[exit code vs --fail-on]
```

Each check is a pure function `Project -> list[Finding]`. The loader skips `node_modules`, `.git`, build output and binaries; every check works on plain source text with tuned regexes plus heuristics (client-vs-server file classification, Shannon entropy, JWT role decoding) so it stays dependency-light and runs in well under a second on a typical project.

## Quickstart

```bash
uv venv
uv pip install -e .

vibe-audit scan ./my-project
vibe-audit scan ./my-project --json > findings.json
vibe-audit scan ./my-project --fail-on critical
```

`--fail-on {critical,high,medium,low,info}` controls the exit code: `vibe-audit` exits `1` when any finding is at or above the threshold (default `high`), `0` otherwise, and `2` on a usage error. That makes it a drop-in CI gate.

## A real run against the bundled vulnerable fixture

The repository ships two sample projects under `tests/fixtures/`: one deliberately vulnerable, one clean. The block below is the **actual output** of `vibe-audit scan tests/fixtures/vulnerable_project`, unedited except for stripped trailing whitespace (reproduce with `COLUMNS=94 vibe-audit scan tests/fixtures/vulnerable_project`):

```

╭──────────────────────────────────────────────────╮
│ vibe-audit  ·  tests/fixtures/vulnerable_project │
╰──────────────── 8 files scanned ─────────────────╯
CRITICAL  (3)
┏━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┓
┃ Check        ┃ Location                     ┃ Finding                                      ┃
┡━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┩
│ SECRET       │ .env:4                       │ Stripe live secret key                       │
│              │                              │ Rotate the key in the Stripe dashboard       │
│              │                              │ immediately and load it from a server-only   │
│              │                              │ environment variable.                        │
│ SERVICE_ROLE │ src/lib/supabaseClient.ts:6  │ Supabase service_role JWT in client bundle   │
│              │                              │ The service_role key bypasses RLS. Rotate    │
│              │                              │ it, remove it from source, and only use it   │
│              │                              │ in trusted server environments loaded from   │
│              │                              │ secrets.                                     │
│ SECRET       │ src/lib/supabaseClient.ts:10 │ Stripe live secret key                       │
│              │                              │ Rotate the key in the Stripe dashboard       │
│              │                              │ immediately and load it from a server-only   │
│              │                              │ environment variable.                        │
└──────────────┴──────────────────────────────┴──────────────────────────────────────────────┘

HIGH  (8)
┏━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┓
┃ Check   ┃ Location                               ┃ Finding                                 ┃
┡━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┩
│ SECRET  │ .env:5                                 │ High-entropy secret assigned in source  │
│         │                                        │ Move the value into an untracked        │
│         │                                        │ environment variable and rotate it if   │
│         │                                        │ it was ever committed.                  │
│ WEBHOOK │ app/api/stripe-webhook/route.ts:1      │ Webhook endpoint accepts requests       │
│         │                                        │ without signature verification          │
│         │                                        │ Verify the provider signature (e.g.     │
│         │                                        │ stripe.webhooks.constructEvent or an    │
│         │                                        │ HMAC compare_digest) against the raw    │
│         │                                        │ request body before trusting the        │
│         │                                        │ payload.                                │
│ STORAGE │ infra/bucket-policy.json:6             │ Bucket policy allows access from any    │
│         │                                        │ principal                               │
│         │                                        │ Scope the policy Principal to specific  │
│         │                                        │ accounts or roles, and block public     │
│         │                                        │ access at the account level.            │
│ CORS    │ server/index.ts:8                      │ CORS middleware configured with         │
│         │                                        │ wildcard origin                         │
│         │                                        │ Replace the wildcard/true origin with a │
│         │                                        │ function or list that validates the     │
│         │                                        │ request origin against known frontends. │
│ RLS     │ supabase/migrations/0001_schema.sql:1  │ Table 'profiles' has no row level       │
│         │                                        │ security enabled                        │
│         │                                        │ Run `alter table profiles enable row    │
│         │                                        │ level security;` and add explicit       │
│         │                                        │ policies, otherwise the anon key can    │
│         │                                        │ read and write every row.               │
│ RLS     │ supabase/migrations/0001_schema.sql:20 │ Permissive RLS policy grants access to  │
│         │                                        │ everyone                                │
│         │                                        │ Replace `using (true)` with a predicate │
│         │                                        │ that checks auth.uid() or a role claim  │
│         │                                        │ so rows are scoped to their owner.      │
│ STORAGE │ supabase/migrations/0001_schema.sql:22 │ Storage bucket created as public        │
│         │                                        │ Set the bucket to private and serve     │
│         │                                        │ files through signed URLs or an         │
│         │                                        │ authenticated route unless the content  │
│         │                                        │ is genuinely public.                    │
│ RLS     │ supabase/migrations/0001_schema.sql:28 │ Permissive RLS policy grants access to  │
│         │                                        │ everyone                                │
│         │                                        │ Replace `using (true)` with a predicate │
│         │                                        │ that checks auth.uid() or a role claim  │
│         │                                        │ so rows are scoped to their owner.      │
└─────────┴────────────────────────────────────────┴─────────────────────────────────────────┘

MEDIUM  (4)
┏━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┓
┃ Check      ┃ Location                          ┃ Finding                                   ┃
┡━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┩
│ DEBUG      │ .env:2                            │ Debug flag enabled in committed env file  │
│            │                                   │ Ship .env files out of source control and │
│            │                                   │ keep DEBUG off in any environment that is │
│            │                                   │ publicly reachable.                       │
│ RATE_LIMIT │ app/api/login/route.ts:3          │ API route has no rate limiting            │
│            │                                   │ Add a rate limiter (e.g.                  │
│            │                                   │ @upstash/ratelimit or express-rate-limit) │
│            │                                   │ keyed by IP or user so the endpoint       │
│            │                                   │ cannot be brute-forced or abused.         │
│ RATE_LIMIT │ app/api/stripe-webhook/route.ts:3 │ API route has no rate limiting            │
│            │                                   │ Add a rate limiter (e.g.                  │
│            │                                   │ @upstash/ratelimit or express-rate-limit) │
│            │                                   │ keyed by IP or user so the endpoint       │
│            │                                   │ cannot be brute-forced or abused.         │
│ DEBUG      │ server/index.ts:13                │ Debug/dev route '/__debug/routes' is      │
│            │                                   │ registered                                │
│            │                                   │ Remove the endpoint or guard it behind an │
│            │                                   │ authenticated admin check and a           │
│            │                                   │ production environment flag.              │
└────────────┴───────────────────────────────────┴───────────────────────────────────────────┘

 3 CRITICAL    8 HIGH    4 MEDIUM

11 finding(s) at or above HIGH: failing.

vibe-audit performs static analysis only. Run it only against projects you own or have written
authorization to test. Findings are point-in-time and are not a guarantee of security.
```

The same command against `tests/fixtures/clean_project` prints `No misconfigurations found.` and exits `0`. The fixtures double as the regression suite that keeps false positives from creeping in.

## Field test: a real vibe-coded app

The bundled fixtures are mine, so here is a run against an independent target: the `before` branch of my [vibe-code hardening case study](https://github.com/amin-ale/vibe-hardening-case-study), "Receiptly", a Vite + React + Supabase expense app in the exact shape an AI app-builder ships it, before any hardening. Its holes were catalogued by hand in that repo's `VULNERABILITIES.md` *before* this scanner was pointed at it, so it is a blind check of what the checks actually catch.

Reproduce it:

```bash
git clone -b before <case-study-repo> receiptly-before
vibe-audit scan ./receiptly-before
```

Trimmed finding list from the actual run (`23 files scanned`, `1 CRITICAL  8 HIGH  3 MEDIUM`, exit `1`):

```
CRITICAL SERVICE_ROLE client/src/lib/supabaseClient.js:4        Service-role key referenced in client code
HIGH     SECRET       .env:3                                    Secret committed in a tracked .env file
HIGH     SECRET       .env:4                                    Secret committed in a tracked .env file
HIGH     SECRET       .env:6                                    Secret committed in a tracked .env file
HIGH     RLS          supabase/migrations/0001_init.sql:10      Table 'categories' has no row level security enabled
HIGH     RLS          supabase/migrations/0001_init.sql:18      Table 'expenses' has no row level security enabled
HIGH     RLS          supabase/migrations/0001_init.sql:31      Table 'receipts' has no row level security enabled
HIGH     RLS          supabase/migrations/0001_init.sql:43      Permissive RLS policy grants access to everyone
HIGH     STORAGE      supabase/migrations/0001_init.sql:45      Storage bucket created as public
MEDIUM   CORS         server/app.js:9                           CORS allows any origin (*)
MEDIUM   RATE_LIMIT   server/app.js:18                          API route has no rate limiting
MEDIUM   CORS         tests/exploits/config.test.js:24          CORS allows any origin (*)
```

Cross-checked against that repo's hand-written findings, the scan independently surfaces the service-role key in the browser bundle (V-01), the secrets committed in a tracked `.env` (V-02), row-level security missing on three tables and a permissive `using (true)` policy (V-09 through V-12), the public storage bucket (V-13), wildcard CORS (V-16), and the un-rate-limited paid AI route (V-15). The `WEBHOOK` and `DEBUG` checks stay silent because this app ships neither a webhook handler nor a debug endpoint: nothing to flag, not a missed flag. The remaining case-study findings (auth, object-level authorization, input validation, PII redaction) are logic-and-behavior bugs outside what a static pattern scanner reads; that boundary is spelled out under [Scope and limitations](#scope-and-limitations).

## Use it in CI

```yaml
- name: Security misconfig scan
  run: |
    pip install git+https://github.com/amin-ale/vibe-audit
    vibe-audit scan . --fail-on high
```

## Running the tests

```bash
uv pip install -e ".[dev]"
pytest
```

The suite is fully offline: no network, no live cloud accounts. It asserts that every check fires on the vulnerable fixture, that the clean fixture is silent, and that the CLI exit codes and JSON envelope behave.

## Scope and limitations

`vibe-audit` is a fast static linter, not a substitute for a real audit. It reads source text, so it catches patterns, not runtime behavior: it will not follow values across files, evaluate build-time env injection, or confirm that a flagged key is still live. Treat its output as a prioritized starting list. It is intentionally biased toward catching real leaks over staying quiet, so review each finding in context.

## Authorization

Only run `vibe-audit` against projects you own or have **written authorization** to test. Scanning systems you do not control may be illegal. All findings are point-in-time observations from a single static pass and are not a guarantee of security.

## Hire me

I make AI-era and money-critical code production-safe: RLS, secrets, billing, and webhook correctness. **Full manual audit → [https://amin-ale.github.io/portfolio-site/offer-vibe-hardening.html](https://amin-ale.github.io/portfolio-site/offer-vibe-hardening.html)** · or email [amin.ale.business@gmail.com](mailto:amin.ale.business@gmail.com)

## License

MIT. See [LICENSE](LICENSE).
