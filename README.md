# LaunchGuard

Pre-launch security checks for Supabase Row Level Security migrations, client key hygiene, and billing webhooks. Built by **Havelen** (*Software that holds.*).

LaunchGuard runs locally as a zero-dependency VS Code / Open VSX extension (`havelen.launchguard` for VS Code, Cursor, Windsurf, Antigravity, VSCodium) and a shared CLI (`npx @havelen/launchguard` or global `npm install -g @havelen/launchguard`). Your test JWTs, database rows, and webhook signing secrets stay on your machine.

## Upgrade to Pro (One-Time License via Polar.sh)

Free Core covers static SQL checks (`LG001` to `LG007`), secret/JWT hygiene (`LG008` to `LG012`), editor diagnostics, and CLI `scan`/`demo`. Upgrade once to enable live two-tenant PostgREST RLS proof, signed Stripe/Polar/Shopify webhook stress testing, 1-click SQL remediation migrations, and printable client reports:

| Tier | Price | Machines & Scope | Included | Get License |
| :--- | :--- | :--- | :--- | :--- |
| **Free Core** | `$0` | Unlimited local & CI | 18 rules (`LG001`-`LG018` covering RLS, views, `auth.users`, `storage.objects`, and secrets), inline Quick Fixes, Readiness Dashboard, SARIF 2.1.0, baselines, CLI `scan`/`explain`/`init`/`demo` | Installed |
| **Solo Perpetual Pro** | `$29` one-time (+ applicable tax) | Up to 2 machines (personal or employer repos) | Free Core + `rls-proof`, `webhook-test` (Stripe, Polar, Shopify), `fix-sql` remediation migrations | [Buy Solo Pro ($29)](https://buy.polar.sh/polar_cl_IXtAf1rJnm2gJ84BhD06mgZLSsY1ea5RPvd6Q000PAU) |
| **Agency Pro** | `$59` one-time (+ applicable tax) | Up to 10 machines, unlimited client workspaces | Solo Pro + printable HTML/Markdown/JSON Launch-Readiness Reports (`report`) with SHA-256 digests | [Buy Agency Pro ($59)](https://buy.polar.sh/polar_cl_X0rFerDjiqMTCTShnJE0xOjlTSXAxoVVw9X9s2B0buT) |

Checkout via Polar.sh (Merchant of Record, automatic VAT/sales tax invoice, instant license key + offline `.vsix`/`.tgz` archives). Activate once (shared automatically between editor and CLI via `~/.launchguard/license.json`):

```bash
npx @havelen/launchguard license activate --key YOUR-POLAR-KEY
```

Product page & buyer FAQ: https://havelen.pages.dev/launchguard

## Real Offline Demo Receipt (`npx @havelen/launchguard demo`)

Run the zero-config offline demo locally with zero network calls or API keys:

```text
LaunchGuard Offline Preflight Demo
----------------------------------
Static scan: 11 finding(s) (6 critical, 2 high, 3 medium) | 3 public keys verified safe (LG012)
Remediation SQL: 16 statement(s) addressing 7 SQL issue(s) -> ./demo-output/demo_launchguard_rls_fixes.sql
Two-Tenant RLS Proof: 1/2 table(s) isolated (projects=PASS, invoices=FAIL leak caught) | SHA-256 72f12b4fbcbbd5ba
Stripe Webhook Stress (loopback 127.0.0.1): 6/6 scenarios passed | SHA-256 eb3206b515dc4484
Reports written:
  HTML: ./demo-output/launchguard-report.html
  MD:   ./demo-output/launchguard-report.md
  JSON: ./demo-output/launchguard-report.json
```

## What LaunchGuard Checks

### 1. Chronological Supabase / PostgreSQL RLS Rules (`LG001` to `LG007`)

LaunchGuard parses `supabase/schemas/*.sql`, `supabase/migrations/*.sql`, and SQL files in chronological migration order so later `ALTER TABLE`, `CREATE POLICY`, `DROP POLICY`, `REVOKE`, and `GRANT` statements resolve earlier definitions accurately.

| Rule | Severity | What it catches |
| :--- | :--- | :--- |
| `LG001` | Critical | `public` table created without a matching `ALTER TABLE ... ENABLE ROW LEVEL SECURITY`. |
| `LG002` | Critical | Write policy (`INSERT`, `UPDATE`, `DELETE`, or `ALL`) using `USING (true)` or `WITH CHECK (true)` without restricting `TO service_role`. |
| `LG003` | High | RLS policy trusting user-editable `user_metadata` or `raw_user_meta_data` where server-controlled `app_metadata` belongs. |
| `LG004` | High | `SECURITY DEFINER` function missing explicit `SET search_path = ''` or `SET search_path = public, pg_temp`. |
| `LG005` | Medium | `MATERIALIZED VIEW` in `public` without `REVOKE SELECT ... FROM anon, authenticated`. |
| `LG006` | Medium | Table with RLS enabled and zero active `CREATE POLICY` statements. |
| `LG007` | Medium | Missing explicit 2026 Supabase `GRANT` statements (`42501 permission denied for table`), missing custom schema `GRANT USAGE`, or deprecated legacy `service_role` SQL key references. |
| `LG013` | Critical | Regular `VIEW` in `public` or an exposed schema omitting `WITH (security_invoker = on)`, bypassing RLS as view owner (`security_definer_view`). |
| `LG014` | Critical | Exposed `VIEW`, `MATERIALIZED VIEW`, or `GRANT` exposing `auth.users` PII to `anon` or `authenticated` (`auth_users_exposed`). |
| `LG015` | Critical | Overly permissive `storage.objects` / `realtime.messages` RLS policies or sensitive `storage.buckets` created with `public = true`. |
| `LG016` | High | Open `SELECT USING (true)` policy exposing sensitive tenant/billing tables (`users`, `invoices`, `orders`, `payments`, `profiles`, `messages`, `api_keys`). |
| `LG017` | Low | Unwrapped `auth.uid()`, `auth.jwt()`, or `auth.role()` inside RLS policies causing per-row re-evaluation (`auth_rls_initplan`). |

### 2. Zero-False-Alarm Secret & Key Hygiene (`LG008` to `LG012`)

| Rule | Severity | Behavior |
| :--- | :--- | :--- |
| `LG008` | Critical | Flags `sb_secret_...` exposed in client-prefixed env vars (`NEXT_PUBLIC_`, `VITE_`, `PUBLIC_`, `REACT_APP_`), source code, or tracked `.env` files. |
| `LG009` | Critical | Decodes base64url JWT payloads and flags legacy `role="service_role"` tokens. |
| `LG010` | Critical | Flags Stripe `sk_live_...`, `rk_live_...`, and webhook signing secrets (`whsec_...`, Stripe / Polar / Standard Webhooks) in client code, client-prefixed env vars, or tracked `.env` files. |
| `LG011` | Critical | Flags Polar `polar_oat_...` and `polar_whs_...` in client code, client-prefixed env vars, or tracked `.env` files. |
| `LG012` | Info | Explicitly verifies and whitelists public-by-design keys (`sb_publishable_...`, `pk_live_...`, `pk_test_...`, and decoded `role="anon"` JWTs) with zero warnings. |
| `LG018` | Critical | Flags exposed `postgresql://` URIs with passwords, Supabase PATs (`sbp_`), Shopify (`shpat_`/`shpss_`), AI/email/cloud keys (`sk-proj-`, `sk-ant-`, `re_`, `ghp_`, `AKIA`), PEM private keys, and client-prefixed secret env vars (`NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY`). |

### 3. Pro Verification Suites (Local-Only Execution)

- **Live Two-Tenant Cross-User PostgREST RLS Proof (`launchguard rls-proof`)**: Defaults to safe read-only probes (Tenant A baseline read, anonymous read, Tenant B cross-tenant `GET`) using two locally supplied test JWTs, emitting per-table HTTP pass/fail/inconclusive receipts and a SHA-256 receipt digest. Tables with zero Tenant A rows are marked `INCONCLUSIVE` (seed at least one Tenant A row per table). Pass `--probe-writes` explicitly to opt into destructive cross-tenant `PATCH` and `DELETE` probes.
  - **Destructive write warning (`--probe-writes`):** When `--probe-writes` is enabled, LaunchGuard sends real `PATCH` and `DELETE` requests as Tenant B targeting Tenant A's row. If RLS is missing or misconfigured, those requests will mutate or delete Tenant A's row. Run `--probe-writes` only against local or staging databases with disposable test data.
- **Signed Billing Webhook Stress Harness (`launchguard webhook-test`)**: Enforces strict loopback targeting (`127.0.0.1`, `::1`, `localhost` only), pins connections directly to the validated loopback IP while preserving the original `Host` header, and rejects all HTTP `3xx` redirects. Signs live deliveries for **Stripe** (`Stripe-Signature`), **Polar** (Standard Webhooks `webhook-id`/`webhook-timestamp`/`webhook-signature`, supporting both post-2026-09-08 base64 `whsec_` via `--polar-signing standard` and pre-2026-09-08 raw UTF-8 `whsec_`/`polar_whs_` via `--polar-signing legacy-utf8`), and **Shopify** (`X-Shopify-Hmac-Sha256`). Tests valid delivery, duplicate replay idempotency, out-of-order billing events, expired timestamp rejection, and tampered payload signature rejection.
- **1-Click Remediation SQL Generator (`launchguard fix-sql`)**: Writes a timestamped `supabase/migrations/<timestamp>_launchguard_rls_fixes.sql` migration wrapped in `BEGIN; ... COMMIT;` addressing detected `LG001` through `LG007` issues. Inspects table columns before emitting owner predicates (`user_id`, `owner_id`, `created_by`, `author_id`) and emits a restrictive `false` policy with a `TODO` comment when no owner column is present.
- **Swiss-Style Launch-Readiness Reports (`launchguard report`)**: Exports self-contained printable HTML, Markdown, and JSON reports with a SHA-256 payload digest, optionally combining runtime receipts via `--rls-proof <json>` and `--webhook <json>`.

## CLI Quick Start

Run directly with `npx @havelen/launchguard <command>`, or install globally via `npm install -g @havelen/launchguard` to invoke `launchguard <command>`.

```bash
# Scan a workspace (Free Core)
npx @havelen/launchguard scan .

# Fail CI when critical or high issues exist, or output SARIF 2.1.0 for GitHub Code Scanning
npx @havelen/launchguard scan . --fail-on high
npx @havelen/launchguard scan . --format sarif > launchguard.sarif

# Adopt incrementally in existing repositories with baselines, rules explain, and CI scaffolding
npx @havelen/launchguard scan . --write-baseline .launchguard-baseline.json
npx @havelen/launchguard scan . --baseline .launchguard-baseline.json --fail-on high
npx @havelen/launchguard explain LG013
npx @havelen/launchguard init

# Run the self-contained offline preflight demonstration
npx @havelen/launchguard demo

# Activate a Polar.sh Pro license key
npx @havelen/launchguard license activate --key YOUR-POLAR-KEY

# Generate remediation SQL migration (Solo/Agency Pro)
npx @havelen/launchguard fix-sql .

# Run live two-tenant PostgREST RLS proof (Solo/Agency Pro, read-only by default)
npx @havelen/launchguard rls-proof \
  --url http://127.0.0.1:54321 \
  --anon-key sb_publishable_... \
  --jwt-a "$TENANT_A_JWT" \
  --jwt-b "$TENANT_B_JWT" \
  --tables projects,invoices \
  --json > rls-proof.json

# Opt in to destructive cross-tenant PATCH/DELETE probes (local/staging disposable data ONLY)
npx @havelen/launchguard rls-proof \
  --url http://127.0.0.1:54321 \
  --anon-key sb_publishable_... \
  --jwt-a "$TENANT_A_JWT" \
  --jwt-b "$TENANT_B_JWT" \
  --tables projects,invoices \
  --probe-writes

# Run local webhook stress harness (Solo/Agency Pro, loopback only)
npx @havelen/launchguard webhook-test \
  --provider stripe \
  --url http://127.0.0.1:3000/api/webhooks/stripe \
  --secret "$STRIPE_WEBHOOK_SECRET" \
  --json > webhook-stripe.json

# Run Polar webhook stress test (add --polar-signing legacy-utf8 for pre-2026-09-08 secrets)
npx @havelen/launchguard webhook-test \
  --provider polar \
  --url http://127.0.0.1:3000/api/webhooks/polar \
  --secret "$POLAR_WEBHOOK_SECRET" \
  --json > webhook-polar.json

# Export printable HTML, Markdown, and JSON launch report (Agency Pro)
npx @havelen/launchguard report . \
  --out-dir ./launchguard-report \
  --rls-proof ./rls-proof.json \
  --webhook ./webhook-stripe.json
```

## Scope & Honest Boundaries

LaunchGuard executes local static analysis, two-tenant PostgREST probes, and loopback webhook stress checks. Its reports and SHA-256 digests summarize the checks you ran locally. They are not a SOC 2 certification, penetration test, or legal compliance attestation. Review generated SQL migrations in staging before applying them to production databases.

## License Architecture (Zero-Backend Polar.sh Verification)

LaunchGuard validates licenses directly via Polar.sh public-client license key endpoints (`organization_id`: `83bb33cd-cff4-4d04-9231-51bad889322c`, pinned to `Polar-Version: 2026-10`) with no Havelen backend holding your keys or code. Both the CLI and VS Code / Open VSX extension share `~/.launchguard/license.json` by default (override with `LAUNCHGUARD_LICENSE_FILE`, `--license-file`, or the `launchguard.licenseFile` setting), so activating once in the CLI enables Pro features in your editor automatically.

Cached licenses are re-validated against Polar whenever the 7-day offline grace window expires (or on demand via `npx @havelen/launchguard license validate`). If Polar reports a key as revoked, disabled, expired, or belonging to another product, LaunchGuard immediately deletes the local `license.json` cache.

### Polar Benefit Allow-List

Tier mapping (`solo` vs `agency`) uses a strict fail-closed Polar `benefit_id` allow-list so keys from other products in the same Polar organization are always rejected:
1. **Solo Perpetual Pro (`$29`)**: built-in LaunchGuard Polar benefit ID `47fc09bb-b2da-4087-aa22-486defdbf92a` (optional override via `LAUNCHGUARD_SOLO_BENEFIT_ID` or `launchguard.soloBenefitId`).
2. **Agency Pro (`$59`)**: built-in LaunchGuard Polar benefit ID `f5628fac-deb3-4b19-98cb-6d118079b673` (optional override via `LAUNCHGUARD_AGENCY_BENEFIT_ID` or `launchguard.agencyBenefitId`).
3. Any key with an unrecognized `benefit_id` fails closed, releases its activation slot on Polar, and clears `~/.launchguard/license.json`.

## Support & Contact

- Brand: **Havelen** (`Software that holds.`)
- Product Page: https://havelen.pages.dev/launchguard
- Website: https://havelen.pages.dev/
- Bug reports & feature requests: open an issue in this repository
- Security disclosures: see [SECURITY.md](./SECURITY.md) or email havelenhq@gmail.com
- Support: havelenhq@gmail.com
