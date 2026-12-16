# LaunchGuard

Pre-launch security checks for Supabase Row Level Security migrations, client key hygiene, and billing webhooks. Built by **Havelen** (*Software that holds.*).

LaunchGuard runs locally as a zero-dependency VS Code / Open VSX extension (`havelen.launchguard` for VS Code, Cursor, Windsurf, Antigravity, VSCodium) and a shared CLI (`npx @havelen/launchguard` or `npm install -g @havelen/launchguard`). Your test JWTs, database rows, and webhook signing secrets stay on your machine.

## What LaunchGuard Checks

### 1. Chronological Supabase / PostgreSQL RLS Rules (`LG001` to `LG007`)

- `LG001` (Critical): `public` table created without a matching `ALTER TABLE ... ENABLE ROW LEVEL SECURITY`.
- `LG002` (Critical): Write policy (`INSERT`, `UPDATE`, `DELETE`, or `ALL`) using `USING (true)` or `WITH CHECK (true)` without restricting `TO service_role`.
- `LG003` (High): RLS policy trusting user-editable `user_metadata` or `raw_user_meta_data` where server-controlled `app_metadata` belongs.
- `LG004` (High): `SECURITY DEFINER` function missing explicit `SET search_path = ''` or `SET search_path = public, pg_temp`.
- `LG005` (Medium): `MATERIALIZED VIEW` in `public` without `REVOKE SELECT ... FROM anon, authenticated`.
- `LG006` (Medium): Table with RLS enabled and zero active `CREATE POLICY` statements.
- `LG007` (Medium): Missing explicit 2026 Supabase `GRANT` statements (`42501 permission denied for table`), missing custom schema `GRANT USAGE`, or deprecated legacy `service_role` SQL key references.

### 2. Zero-False-Alarm Secret & Key Hygiene (`LG008` to `LG012`)

- `LG008` (Critical): Flags `sb_secret_...` exposed in client-prefixed env vars, source code, or tracked `.env` files.
- `LG009` (Critical): Decodes base64url JWT payloads and flags legacy `role="service_role"` tokens.
- `LG010` (Critical): Flags Stripe `sk_live_...`, `rk_live_...`, and webhook signing secrets (`whsec_...`) in client code or tracked `.env` files.
- `LG011` (Critical): Flags Polar `polar_oat_...` and `polar_whs_...` in client code or tracked `.env` files.
- `LG012` (Info): Explicitly whitelists public-by-design keys (`sb_publishable_...`, `pk_live_...`, `pk_test_...`, and `role="anon"` JWTs) with zero false warnings.

### 3. Pro Verification Suites (Local-Only Execution)

- **Live Two-Tenant PostgREST RLS Proof (`launchguard rls-proof`)**: Safe read-only probes by default (Tenant A baseline read, anonymous read, Tenant B cross-tenant `GET`), emitting per-table pass/fail/inconclusive receipts and a SHA-256 digest. Opt-in `--probe-writes` tests destructive `PATCH` / `DELETE` against disposable local or staging data.
- **Signed Billing Webhook Stress Harness (`launchguard webhook-test`)**: Strict loopback-only (`127.0.0.1`, `::1`, `localhost`), zero HTTP 3xx redirects. Supports Stripe, Polar (both post-2026-09-08 base64 `whsec_` and legacy UTF-8 `whsec_` / `polar_whs_`), and Shopify HMAC verification.
- **1-Click Remediation SQL Generator (`launchguard fix-sql`)**: Writes a transactional `BEGIN; ... COMMIT;` Supabase migration file.
- **Printable Launch-Readiness Reports (`launchguard report`)**: Exports HTML, Markdown, and JSON reports with SHA-256 payload digests.

## Tiers & Licensing

- **Free Core (`$0`):** Static SQL rules `LG001` to `LG007`, secret hygiene `LG008` to `LG012`, editor diagnostics, and CLI `scan` / `demo`.
- **Solo Perpetual Pro (`$29` one-time):** Adds Live Two-Tenant RLS Proof Runner, Local Webhook Stress Harness, and 1-Click Remediation SQL Generator.
- **Agency Pro (`$59` one-time):** Adds unlimited client workspaces and printable HTML/Markdown/JSON Launch-Readiness Reports.

Full documentation and technical guides: https://havelen.pages.dev/

## Issues, Security & Support

- Bug reports and feature requests: open an issue in this repository.
- Security disclosures: see [SECURITY.md](./SECURITY.md) or email havelenhq@gmail.com.
- Licensing and general support: havelenhq@gmail.com
