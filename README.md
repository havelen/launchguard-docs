# LaunchGuard

Pre-launch security checks for Supabase Row Level Security migrations, client key hygiene, and billing webhooks. Built by **Havelen** (*Software that holds.*).

LaunchGuard runs locally as a zero-dependency VS Code / Open VSX extension (`havelen.launchguard` for VS Code, Cursor, Windsurf, Antigravity, VSCodium) and a shared CLI (`npx @havelen/launchguard` or global `npm install -g @havelen/launchguard`). Your test JWTs, database rows, and webhook signing secrets stay on your machine.

## Upgrade to Pro (One-Time License via Polar.sh)

Free Core covers all 21 static SQL/RLS, frontend correlation, and secret hygiene rules (`LG001` to `LG021`), inline Quick Fixes, Readiness Dashboard, SARIF 2.1.0, baselines, CLI `scan`/`explain`/`init`/`demo`, and 1-table/1-finding `--preview` runs. Upgrade once to enable full multi-table live two-tenant PostgREST RLS proof, runnable multi-tenant pgTAP test generation, signed Stripe/Polar/Shopify webhook stress testing, full 1-click SQL remediation migrations, and branded printable client reports:

| Tier | Price | Machines & Scope | Included | Get License |
| :--- | :--- | :--- | :--- | :--- |
| **Free Core** | `$0` | Unlimited local & CI | 21 rules (`LG001`-`LG021` covering RLS, auth-only policies, column mass-assignment, policy shadowing, frontend `.from()` correlation, views, `auth.users`, `storage.objects`, and secrets), inline Quick Fixes, Readiness Dashboard, SARIF 2.1.0, baselines, CLI `scan`/`explain`/`init`/`demo`, plus 1-table `--preview` for `rls-proof`/`pgtap`/`fix-sql` | Installed |
| **Solo Pro** | `$29` one-time (+ applicable tax) | Up to 2 machines (personal or employer repos) | Free Core + full multi-table `rls-proof` (with `--email-a`/`--password-a` auto-auth & `--probe-writes`), runnable multi-tenant `pgtap` generator, `webhook-test` (Stripe, Polar, Shopify), and full `fix-sql` remediation migrations | [Buy Solo Pro ($29)](https://buy.polar.sh/polar_cl_IXtAf1rJnm2gJ84BhD06mgZLSsY1ea5RPvd6Q000PAU) |
| **Agency Pro** | `$59` one-time (+ applicable tax) | Up to 10 machines, unlimited client workspaces | Solo Pro + branded printable HTML/Markdown/JSON/SARIF Launch-Readiness Reports (`report --client-name --auditor --attest`) with SHA-256 digests and optional signed broker attestation | [Buy Agency Pro ($59)](https://buy.polar.sh/polar_cl_X0rFerDjiqMTCTShnJE0xOjlTSXAxoVVw9X9s2B0buT) |

Checkout via Polar.sh (Merchant of Record, automatic VAT/sales tax invoice, instant license key + offline `.vsix`/`.tgz` archives, 14-day refund guarantee via admin@havelen.cv). Activate once (shared automatically between editor and CLI via `~/.launchguard/license.json`):

```bash
npx @havelen/launchguard license activate --key YOUR-LICENSE-KEY
```

Product page & buyer FAQ: https://havelen.cv/launchguard/

## Real Offline Demo Receipt (`npx @havelen/launchguard demo`)

Run the zero-config offline demo locally with zero network calls or API keys:

```text
LaunchGuard Offline Preflight Demo
----------------------------------
Static scan: 12 finding(s) (6 critical, 3 high, 2 medium, 1 info) | Score 0/100 | 3 public keys verified safe (LG012)
Remediation SQL: 18 statement(s) addressing 7 SQL issue(s) -> ./demo-output/demo_launchguard_rls_fixes.sql
Two-Tenant RLS Proof: 1/2 table(s) isolated (projects=PASS, invoices=FAIL leak caught) | SHA-256 c16b63ffd51fd34e
Stripe Webhook Stress (loopback 127.0.0.1): 6/6 scenarios passed | SHA-256 9bd4d541e1e5005d
Reports written:
  HTML:  ./demo-output/launchguard-report.html
  MD:    ./demo-output/launchguard-report.md
  JSON:  ./demo-output/launchguard-report.json
  SARIF: ./demo-output/launchguard-report.sarif
```

## What LaunchGuard Checks

### 1. Chronological Supabase / PostgreSQL RLS & Semantic Rules (`LG001` to `LG007`, `LG013` to `LG017`, `LG019` to `LG021`)

LaunchGuard parses `supabase/schemas/*.sql`, `supabase/migrations/*.sql`, and SQL files in chronological migration order (skipping rollback/down/seed files automatically) so later `ALTER TABLE`, `CREATE POLICY`, `ALTER POLICY`, `DROP POLICY`, `ALTER VIEW`, `UPDATE storage.buckets`, `REVOKE`, and `GRANT` statements resolve earlier definitions accurately.

| Rule | Severity | What it catches |
| :--- | :--- | :--- |
| `LG001` | Critical | `public` or client-exposed table created without a matching `ALTER TABLE ... ENABLE ROW LEVEL SECURITY` (demoted to Info on non-Supabase Prisma/Drizzle server-ORM repos). |
| `LG002` | Critical | Write policy (`INSERT`, `UPDATE`, `DELETE`, or `ALL`) using trivially true predicates (`true`, `1=1`, `0<1`, `1<>2`, `true AND true`, `OR true`) without restricting `TO service_role`. |
| `LG003` | High | RLS policy trusting user-editable `user_metadata` or `raw_user_meta_data` where server-controlled `app_metadata` belongs. |
| `LG004` | High | `SECURITY DEFINER` function or procedure missing explicit `SET search_path = ''` or `SET search_path = public, pg_temp`. |
| `LG005` | Medium | `MATERIALIZED VIEW` in `public` or an API-exposed custom schema without `REVOKE SELECT ... FROM anon, authenticated`. |
| `LG006` | Medium | Table with RLS enabled and zero active `PERMISSIVE` `CREATE POLICY` statements. |
| `LG007` | Medium / Info | Missing explicit 2026 Supabase `GRANT` statements (`medium` on custom schemas or explicitly revoked tables; `info` advisory on default `public` tables) or deprecated legacy `service_role` SQL key references. |
| `LG013` | Critical | Regular `VIEW` (including `RECURSIVE VIEW`) in `public` or an exposed schema omitting `WITH (security_invoker = on)`, bypassing RLS as view owner (`security_definer_view`). |
| `LG014` | Critical | Exposed `VIEW`, `MATERIALIZED VIEW`, or `GRANT` exposing `auth.users` (or `"auth"."users"`) PII to `anon` or `authenticated` (`auth_users_exposed`). |
| `LG015` | Critical / High | Overly permissive `storage.objects` / `realtime.messages` RLS policies or sensitive `storage.buckets` set to `public = true` via `INSERT` or `UPDATE`. |
| `LG016` | High | Open `SELECT USING (true)` policy exposing sensitive tenant/billing tables (`users`, `invoices`, `orders`, `payments`, `profiles`, `user_profiles`, `billing_invoices`, `messages`, `api_keys`). |
| `LG017` | Low | Unwrapped `auth.uid()`, `auth.jwt()`, `auth.role()`, or `current_setting('request.jwt...')` inside RLS policies causing per-row re-evaluation (`auth_rls_initplan`). |
| `LG019` | High | Auth-only cross-tenant RLS policy (`auth.uid() IS NOT NULL` or `auth.role() = 'authenticated'`) without row ownership or tenant scoping (missed by free Supabase Security Advisor). |
| `LG020` | High | Column mass-assignment on `UPDATE` / `ALL` policies over tables with privileged columns (`role`, `is_admin`, `plan`, `credits`, `stripe_customer_id`) lacking column-level `REVOKE UPDATE` or a `WITH CHECK` immutability lock. |
| `LG021` | High / Medium | OR-merged permissive policy shadowing (a broad permissive policy silently overrides a stricter permissive policy) and frontend `.from('table').insert/update/delete/select()` calls targeting unprotected or policy-blocked SQL tables. |

### 2. Zero-False-Alarm Secret & Key Hygiene (`LG008` to `LG012`, `LG018`)

Scans `.env*`, `.dev.vars`, `.npmrc`, `Dockerfile`, `.sql`, `.sh`, `.yml`/`.toml` (including `#` comment lines), and source code while honoring root and nested monorepo `.gitignore` files.

| Rule | Severity | Behavior |
| :--- | :--- | :--- |
| `LG008` | Critical | Flags `sb_secret_...` exposed in client-prefixed env vars (`NEXT_PUBLIC_`, `VITE_`, `PUBLIC_`, `REACT_APP_`), source code, SQL migrations, or tracked `.env` files. |
| `LG009` | Critical | Decodes base64url JWT payloads and flags legacy `role="service_role"` tokens. |
| `LG010` | Critical | Flags Stripe `sk_live_...`, `rk_live_...`, and webhook signing secrets (`whsec_...`, Stripe / Polar / Standard Webhooks) in client code, client-prefixed env vars, or tracked `.env` files. |
| `LG011` | Critical | Flags Polar `polar_oat_...` and `polar_whs_...` in client code, client-prefixed env vars, or tracked `.env` files. |
| `LG012` | Info | Explicitly verifies and whitelists public-by-design keys (`sb_publishable_...`, `pk_live_...`, `pk_test_...`, and decoded `role="anon"` JWTs) with zero warnings. |
| `LG018` | Critical / High | Flags exposed `postgresql://` URIs with passwords, Supabase PATs (`sbp_`), Shopify (`shpat_`/`shpss_`), AI/email/cloud keys (`sk-proj-`, `sk-svcacct-`, `sk-ant-`, `re_`, `ghp_`, `AKIA`), PEM private keys, and dangerous client-prefixed secret env vars (`NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY`). |

### 3. Pro Verification Suites (Local-Only Execution + Free 1-Table Preview)

- **Live Two-Tenant Cross-User PostgREST RLS Proof (`launchguard rls-proof`)**: Defaults to safe read-only probes (Tenant A baseline read, anonymous read, Tenant B cross-tenant `GET`) using either local test JWTs or automatic GoTrue sign-in (`--email-a`/`--password-a` & `--email-b`/`--password-b`) with automatic `.env.local`/`.env` URL and anon-key discovery. Run `--preview` for free to probe 1 table read-only before upgrading. Pass `--probe-writes` explicitly (Pro) on local or staging databases with disposable test rows to opt into destructive cross-tenant `POST`/`PATCH`/`DELETE` probes.
- **Runnable Multi-Tenant pgTAP Test Generator (`launchguard pgtap`)**: Generates `supabase/tests/rls_isolation.test.sql` wrapped in `BEGIN; ... SELECT * FROM finish(); ROLLBACK;` testing `relrowsecurity`, `anon` denial, Tenant B `SELECT` isolation, `UPDATE ... RETURNING` / `DELETE ... RETURNING` zero-row assertions (avoiding pgTAP's silent 0-row false-pass trap), and `INSERT` impersonation `42501` checks. Run `--preview` for free to preview 1 table.
- **Signed Billing Webhook Stress Harness (`launchguard webhook-test`)**: Enforces strict loopback targeting (`127.0.0.1`, `::1`, `localhost` only), pins connections directly to the validated loopback IP while preserving the original `Host` header, and rejects all HTTP `3xx` redirects and false-pass `404`/`405` routes. Signs live deliveries for **Stripe** (`Stripe-Signature`), **Polar** (Standard Webhooks `webhook-id`/`webhook-timestamp`/`webhook-signature`, supporting both post-2026-09-08 base64 `whsec_` via `--polar-signing standard` and pre-2026-09-08 raw UTF-8 `whsec_`/`polar_whs_` via `--polar-signing legacy-utf8`), and **Shopify** (`X-Shopify-Hmac-Sha256`). Pass `--strict-idempotency` to require explicit deduplication confirmation on duplicate replay.
- **Production-Safe 1-Click Remediation SQL Generator (`launchguard fix-sql`)**: Writes an idempotent timestamped `supabase/migrations/<timestamp>_launchguard_rls_fixes.sql` migration wrapped in `BEGIN; ... COMMIT;`. Inspects column data types (`::text` cast for Clerk/Auth0 string `user_id`), detects `id REFERENCES auth.users(id)` (`public.profiles`), never emits `auth.uid() = org_id/tenant_id` lockouts, never adds `FOR ALL` over tables that already define read-only policies, preserves `LG003` predicates while switching `user_metadata` to `app_metadata`, rewrites `LG017` initPlan policies, and inspects `LG004` function bodies before choosing `search_path = ''` vs `public, pg_temp`. Run `--preview` for free to inspect the first finding's fix.
- **Swiss-Style Launch-Readiness Reports (`launchguard report`)**: Exports self-contained printable CSP-hardened HTML, Markdown, JSON, and SARIF reports with a SHA-256 payload digest, optional `--client-name` and `--auditor` branding, and combined runtime receipts via `--rls-proof <json>` and `--webhook <json>`.

## CLI Quick Start

Run directly with `npx @havelen/launchguard <command>`, or install globally via `npm install -g @havelen/launchguard` to invoke `launchguard <command>`.

```bash
# Scan a workspace (Free Core, all 21 rules)
npx @havelen/launchguard scan .

# Fail CI when critical or high issues exist, or output SARIF 2.1.0 for GitHub Code Scanning
npx @havelen/launchguard scan . --fail-on high
npx @havelen/launchguard scan . --format sarif > launchguard.sarif

# Adopt incrementally in existing repositories with baselines, rules explain, and CI scaffolding
npx @havelen/launchguard scan . --write-baseline .launchguard-baseline.json
npx @havelen/launchguard scan . --baseline .launchguard-baseline.json --fail-on high
npx @havelen/launchguard explain LG019
npx @havelen/launchguard init

# Free 1-table / 1-finding previews before upgrading
npx @havelen/launchguard fix-sql . --preview
npx @havelen/launchguard pgtap . --preview
npx @havelen/launchguard rls-proof --preview \
  --email-a alice@local.test --password-a testpass \
  --email-b bob@local.test --password-b testpass \
  --tables invoices

# Run the self-contained offline preflight demonstration
npx @havelen/launchguard demo

# Activate a Polar.sh Pro license key
npx @havelen/launchguard license activate --key YOUR-POLAR-KEY

# Generate production-safe remediation SQL migration & multi-tenant pgTAP tests (Solo/Agency Pro)
npx @havelen/launchguard fix-sql .
npx @havelen/launchguard pgtap .

# Run live two-tenant PostgREST RLS proof (Solo/Agency Pro, read-only by default; auto-reads .env)
npx @havelen/launchguard rls-proof \
  --email-a alice@local.test --password-a testpass \
  --email-b bob@local.test --password-b testpass \
  --tables projects,invoices \
  --json > rls-proof.json

# Opt in to destructive cross-tenant INSERT/PATCH/DELETE probes (local/staging disposable data ONLY)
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

# Export branded printable HTML, Markdown, JSON, and SARIF launch report (Agency Pro)
npx @havelen/launchguard report . \
  --client-name "Acme Corp" \
  --auditor "Havelen Security Team" \
  --out-dir ./launchguard-report \
  --rls-proof ./rls-proof.json \
  --webhook ./webhook-stripe.json
```

## Scope & Honest Boundaries

LaunchGuard executes local static analysis, two-tenant PostgREST probes, pgTAP SQL generation, and loopback webhook stress checks. Its reports and SHA-256 digests summarize the checks you ran locally. They are not a SOC 2 certification, penetration test, or legal compliance attestation. Review generated SQL migrations in staging before applying them to production databases.

## License Architecture (Ed25519 Signed Leases via Havelen License Broker)

LaunchGuard activates and validates licenses through the Havelen License Broker (`https://license.havelen.cv`, Polar.sh organization ID `83bb33cd-cff4-4d04-9231-51bad889322c`), which issues Ed25519-signed JWS leases (`kid`: `hvl-ed25519-2026-1`) bound to a local SHA-256 machine hash. No source code, SQL migrations, test JWTs, or webhook secrets leave your machine. Both the CLI and VS Code / Open VSX extension share `~/.launchguard/license.json` by default (override path with `LAUNCHGUARD_LICENSE_FILE`, `--license-file`, or `launchguard.licenseFile`).

Cached leases are cryptographically verified offline on every load (checking Ed25519 signature, product, machine hash, expiry, future `iat`, monotonic clock rollback, and pinned built-in Polar benefit IDs) and re-validated after the 7-day offline grace window or on demand via `npx @havelen/launchguard license validate`. Unsigned, tampered, expired, wrong-machine, or foreign-product records fail closed immediately.

### Pinned Benefit Allow-List

1. **Solo Pro (`$29`)**: built-in Polar benefit ID `47fc09bb-b2da-4087-aa22-486defdbf92a`.
2. **Agency Pro (`$59`)**: built-in Polar benefit ID `f5628fac-deb3-4b19-98cb-6d118079b673`.
3. Production override flags and environment variables for broker URL, org ID, and benefit IDs are disabled.

### Refunds

Full 14-day refund policy: email admin@havelen.cv with your Polar.sh order reference.

## Support & Contact

- Brand: **Havelen** (`Software that holds.`)
- Product Page: https://havelen.cv/launchguard/
- Website: https://havelen.cv/
- Support: admin@havelen.cv
