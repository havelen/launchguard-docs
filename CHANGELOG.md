# Changelog

All notable changes to LaunchGuard are documented in this file.

## [1.2.0] - 2026-12-26

### Added
- Ed25519-signed license lease verification via Havelen License Broker (`https://license.havelen.cv`, key ID `hvl-ed25519-2026-1`) with machine-bound SHA-256 fingerprint checks, monotonic high-water clock rollback protection, and opt-in Agency Pro `--attest` report attestation embedding signed `attestId`, `verifyUrl`, and signature snippet (aggregate summary counters only, zero SQL or secrets uploaded).
- Free Core in-editor conversion previews: clicking `Generate Remediation SQL (Pro)` or `Generate pgTAP Tests (Pro)` without a license opens an untitled SQL document showing a real 1-finding SQL fix or 1-table pgTAP test preview plus a non-blocking upgrade toast and Readiness Dashboard banner.
- CLI environment variable support (`LAUNCHGUARD_WEBHOOK_SECRET`, `LAUNCHGUARD_TENANT_A_JWT`, `LAUNCHGUARD_TENANT_B_JWT`, `LAUNCHGUARD_LICENSE_KEY`), `--key-stdin`, dash-prefixed secret value parsing, and `--fixture <json>` custom webhook payload override.
- Schema-complete Polar `order.paid`, `order.created`, and `subscription.active` webhook payloads matching `@polar-sh/sdk/webhooks`, plus `DO $$ BEGIN ... END $$;` DDL block parsing, `BEFORE UPDATE` immutability trigger detection, and `NOT NULL` / `DEFAULT` / `GENERATED ALWAYS` column metadata for runnable pgTAP seeds.

### Security
- Removed all production license override backdoors (`--api-url`, `--org-id`, `--solo-benefit-id`, `--agency-benefit-id`, `LAUNCHGUARD_POLAR_*`, `LAUNCHGUARD_SOLO_BENEFIT_ID`, `LAUNCHGUARD_AGENCY_BENEFIT_ID`, and VS Code settings overrides). Unsigned, tampered, expired, wrong-machine, or future-dated `license.json` files fail closed immediately.
- Added `previewOnly: true` watermarking on `rls-proof --preview` results and rejected preview-only receipts inside `validateRlsProofInput()`, plus cryptographic `receiptSha256` verification inside both `validateRlsProofInput()` and `validateWebhookStressInput()`.
- Hardened `rls-runner` SSRF defenses: rejects `?query`/`#hash`, enforces strict PostgreSQL identifier regex (blocking `.`/`..`/whitespace/control chars), blocks `[::]`, `[64:ff9b::/96]`, and IPv4-compatible IPv6, fails closed on unexpected DNS lookup errors, pins validated IPs via custom `http(s).request` transport (preventing DNS rebinding), strips inline `#` comments in `.env` discovery, deprioritizes owner/FK/privileged columns in PATCH probes, and handles `profiles.id` ownership.
- Enforced symlink and workspace boundary checks on all file writes (`remediation.ts`, `pgtap.ts`, `reporter.ts`, `config.ts`) and 5 MB caps on baseline and JSON receipt reads.
- Tightened `LG015` (`storage.objects` requires both `bucket_id` and owner/identity check on writes and sensitive-bucket reads; runs `LG003`/`LG017`/`LG019`/`LG021` on managed policies), `LG002`/`LG016` (`EXISTS (SELECT 1)`, `1 IN (1, 2)`, normalized self-comparisons, expanded sensitive table list), `LG019` (`auth.role() <> 'anon'`, `auth.jwt() ->> 'role'`, `current_user IN (...)`), `LG020` (rejects trivial `WITH CHECK (col IS NOT NULL)`), `LG013` (`'t'|'yes'|'y'`), `LG014`/`LG005` (`REVOKE ... FROM PUBLIC, anon, authenticated`), `LG007` snippet redaction, `LG009` (`supabase_admin` JWT), monorepo `.gitignore` root walk, linear-time `GRANT`/`REVOKE`/`.from()` parsing, and tightened secret redaction.

### Changed
- Fixed `Info` severity filter button and count display in both the HTML report and VS Code Readiness Dashboard, plus literal `<redacted>` rendering inside Markdown backtick code spans.
- Wired VS Code extension UX parity: `discoverLocalSupabaseEnv()`, `launchguard.config.json` honoring, email/password QuickPick in `runRlsProof`, client/auditor InputBoxes in `exportReport`, replace-by-provider webhook results map, explicit `localResourceRoots: []` on WebviewPanel, lexer-aware `findStatementEndLine()`, `.json` inline suppression guard, `raw_app_meta_data` replacement, and quote-aware `LG017` QuickFix.
- Updated `fix-sql` and `pgtap` CLI commands to honor `--baseline` and config `publicReadTables`, treated unsigned Shopify `X-Shopify-Triggered-At` as advisory, distinguished HTTP `503` retries from `500` crashes in out-of-order webhook checks, and moved brand URLs and contact to `https://havelen.cv/launchguard/` and `admin@havelen.cv`.

## [1.1.0] - 2026-12-21

### Added
- Three high-signal 2026 semantic rules that free Supabase Security Advisor does not catch (`LG019` through `LG021`): auth-only cross-tenant RLS policies (`auth.uid() IS NOT NULL` / `auth.role() = 'authenticated'`), `UPDATE` column mass-assignment over privileged columns (`role`, `is_admin`, `plan`, `credits`, `stripe_customer_id`), OR-merged permissive policy shadowing, and frontend `.from('table')` to SQL RLS correlation.
- Runnable multi-tenant pgTAP RLS isolation test generator (`launchguard pgtap` CLI command and `LaunchGuard: Generate Multi-Tenant pgTAP Tests (Pro)` editor command) asserting `relrowsecurity`, `anon` denial, Tenant B `SELECT` isolation, `UPDATE`/`DELETE RETURNING` zero-row checks, and `INSERT` impersonation `42501` blocking.
- Zero-friction `rls-proof` auto-auth via `--email-a`/`--password-a` and `--email-b`/`--password-b`, automatic `.env.local`/`.env` Supabase URL and anon-key discovery, and free 1-table/1-finding `--preview` mode for `rls-proof`, `pgtap`, and `fix-sql`.
- Agency Pro sign-off branding flags (`--client-name`, `--auditor`) in HTML/Markdown/JSON reports and `--strict-idempotency` in `webhook-test`.

### Changed
- Made `fix-sql` production-safe: preserves existing read-only policies when fixing `LG001` (no `FOR ALL` privilege escalation), prevents `auth.uid() = org_id/tenant_id` multi-tenant lockouts, casts `(select auth.uid())::text` for string `user_id` columns, detects `id REFERENCES auth.users(id)` (`public.profiles`), preserves `LG003` predicates while switching `user_metadata` to `app_metadata`, rewrites `LG017` policies via `ALTER POLICY`, emits idempotent `DROP POLICY IF EXISTS` on `_scoped`/`_app_meta` names capped to 63 bytes, and selects `search_path = public, pg_temp` when `LG004` function bodies contain unqualified references.
- Calibrated false positives: fixed Resend `re_` identifier false alarms, demoted default `public` schema `LG007` notices to `info` (zero readiness penalty on clean Supabase apps while keeping custom schemas and revoked tables `medium`), skipped `*.down.sql`/`rollback.sql`/`supabase/seed.sql`, detected non-Supabase Prisma/Drizzle server-ORM repos, fixed `(SELECT (auth.jwt() ->> ...))` `LG017`, `WITH (security_invoker)` `LG013`, multi-row `storage.buckets` `LG015`, multi-table `DROP TABLE`/`REVOKE`/`GRANT`, and nested monorepo `.gitignore` rules.
- Fixed Windows VS Code / Cursor / Windsurf / Antigravity extension drive-letter case mismatch in Hover cards and inline Quick Fixes, plus multi-line `LG003`/`LG017` Quick Fixes and `launchguard.config.json` `failOn` / `redactWorkspacePath` honoring in CLI.

### Security
- Hardened SQL lexer and parser: closed identifier-embedded `$tag$` EOF swallow, `ALTER TABLE` string-literal RLS spoofing and multi-action handling, `ALTER VIEW`/`MATERIALIZED VIEW SET SCHEMA`, `CREATE RECURSIVE VIEW`, `CREATE PROCEDURE`, single-quoted function body spoofing, quoted `"auth"."users"`, `GRANT ALL TABLES IN SCHEMA auth`, `USING`-embedded `'WITH CHECK'` literal bypasses, expanded tautologies (`AND`, `0 < 1`, `1 <> 2`, `true::boolean`), `UPDATE storage.buckets`, `$` policy names, and quoted identifiers containing spaces.
- Closed Stored HTML/XSS injection in `launchguard-report.html` by escaping all fields, adding strict CSP with per-report nonce, validating `--rls-proof` and `--webhook` JSON inputs at runtime, and escaping Markdown links/HTML in `launchguard-report.md`.
- Closed permanent zero-network license cache bypass when `key` is omitted from `license.json`, eliminated ReDoS in `globToRegExp` (linear/DP matcher) and `pgUrlRegex`, expanded `rls-runner` SSRF/HTTPS protection (`[::ffff:100.100.100.200]`, `fe80::/10`, DNS resolution check, HTTPS required for remote hosts), and blocked HTTP `404`/`405` false passes in `webhook-harness`.
- Expanded secret scanning to `.sql`, `.sh`, `Dockerfile`, `.dev.vars`, `.npmrc`, and `#` comments in `.yml`/`.toml`, and fixed `.launchguardignore` `!` negation inside ignored directories.

## [1.0.0] - 2026-12-20

### Added
- Six new 2026 Supabase Security Advisor and credential rules (`LG013` through `LG018`): `security_definer_view`, `auth_users_exposed`, `storage.objects` & `realtime.messages` policy and sensitive public bucket checks, sensitive-table open `SELECT USING (true)` detection, `auth_rls_initplan` per-row evaluation warnings, and extended credential hygiene (`postgresql://`, `sbp_`, `shpat_`, `shpss_`, `sk-proj-`, `sk-ant-`, `re_`, `ghp_`, `AKIA`, PEM private keys, and client-prefixed secret env vars).
- Configuration, suppression, and adoption engine: `launchguard.config.json`, `.launchguardignore`, inline `-- launchguard-ignore` / `// launchguard-ignore` directives, and `--baseline` / `--write-baseline` fingerprint diffing for brownfield repositories.
- Native SARIF 2.1.0 output (`--format sarif`), `launchguard explain <RULE_ID>`, `launchguard init` (scaffolds config, ignore file, and GitHub Actions SARIF workflow), `--version`, and `--redact-paths`.
- Interactive VS Code / Open VSX Launch Readiness Webview Dashboard (`launchguard.openDashboard`), free inline `WorkspaceEdit` Quick Fixes (`LG001`, `LG003`, `LG013`, `LG017`, inline suppression), and rich `HoverProvider` rule cards.
- Two-tenant `POST` INSERT impersonation probe (`tenant_b_cross_insert`) and custom schema `Accept-Profile` / `Content-Profile` headers in `rls-proof`, plus a 6th unsigned-request webhook stress scenario (`missing_signature_rejection`).

### Security
- Eliminated O(N^2) line-offset scan DoS on large SQL dumps via O(log L) binary search, added 5 MB SQL / 2,000-file / symlink-boundary caps, and closed `ALTER POLICY`, `ALTER TABLE SET SCHEMA`, `AS RESTRICTIVE`, `USING (... to ...)` role-parsing, and tautology (`OR true`, `NOT false`, `1 < 2`) bypasses.
- Hardened `.gitignore` negation handling (`!.env.production`), commented `.env` secret scanning, SQL remediation comment-injection sanitization, `ALTER FUNCTION` `OUT` parameter stripping, canonical IPv6 loopback validation, response byte caps, cloud metadata host blocking, atomic symlink-safe `license.json` storage, and non-loopback HTTPS enforcement.

## [0.1.1] - 2026-12-20

### Changed
- Added direct Solo Pro ($29) and Agency Pro ($59) Polar.sh checkout links and clickable upgrade prompts to unlicensed CLI commands and VS Code / Open VSX Pro/Agency command dialogs.
- Reorganized README with a top-of-page Free vs Solo Pro vs Agency Pro comparison table, live `npx @havelen/launchguard demo` receipt output, and updated `homepage` to `https://havelen.pages.dev/launchguard`.

## [0.1.0] - 2026-12-16

### Added
- Chronological multi-migration PostgreSQL/Supabase RLS static analyzer implementing rules `LG001` through `LG007`, including 2026 Supabase `public` schema grant checks.
- Client bundle and `.env` secret hygiene scanner implementing rules `LG008` through `LG012`, with real base64url JWT role decoding (`service_role` flagged, `anon` whitelisted) and public key whitelisting (`sb_publishable_`, `pk_live_`, `pk_test_`).
- Deterministic 1-click SQL remediation migration generator for `LG001` through `LG007`.
- Live Two-Tenant Cross-User PostgREST RLS Proof Runner with local-only test JWTs and SHA-256 HTTP receipts.
- Local loopback-only (`127.0.0.1` / `localhost` / `::1`) signed webhook stress and idempotency harness supporting Stripe, Polar (Standard Webhooks dual-secret verification for post-2026-09-08 base64 `whsec_` and pre-2026-09-08 legacy raw UTF-8 `whsec_`/`polar_whs_`), and Shopify.
- Zero-backend Polar.sh public-client license activation, validation, and deactivation (`83bb33cd-cff4-4d04-9231-51bad889322c`) pinned to `Polar-Version: 2026-10` with a strict fail-closed LaunchGuard benefit ID allow-list (Solo `47fc09bb-b2da-4087-aa22-486defdbf92a`, Agency `f5628fac-deb3-4b19-98cb-6d118079b673`).
- Self-contained Swiss Warm Parchment (`#F5F4ED`, `#111315`, `#D97706`) HTML, Markdown, and JSON Launch-Readiness Reports.
- VS Code Marketplace and Open VSX extension (`havelen.launchguard` with `DiagnosticCollection`, `TreeDataProvider`, `CodeActionProvider`, `StatusBarItem`, commands) plus scoped `@havelen/launchguard` CLI (`npx @havelen/launchguard <command>` for `scan`, `fix-sql`, `rls-proof`, `webhook-test`, `report`, `license`, `demo`) and zero-dependency npm staging script (`scripts/stage-npm-pkg.mjs`).
