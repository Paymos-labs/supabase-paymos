# Changelog

All notable changes to `@paymos/supabase` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.0.4] - 2027-01-01

- fix(plugins): enable npm OIDC trusted publishing across 28 npm packages [release:patch]
- ci(plugins): add npm OIDC publish workflows for 28 live npm packages

## [1.0.3] - 2026-12-30

- fix(plugins,sdks): harden webhook env parity, retry storms, SSRF, redirects & release scripts (Waves 3-10)

## [1.0.2] - 2026-12-28

- fix(plugins): make CI and tests version-agnostic across 6 Tier-2 mirrors

## [1.0.1] - 2026-12-28

- fix(plugins): document cross-environment isolation releases for 9 newly onboarded mirrors

### Security
- Enforce fail-closed environment (`live` vs `sandbox`) isolation and strict boolean `is_test` checks in webhook handling and Edge Function templates, defaulting safely to `live` when `expectedEnvironment` is not explicitly configured.

## [1.0.0] - 2026-12-09

### Added

- Zero-dependency Web Standards runtime (`crypto.subtle`, `fetch`, `Request`, `Response`, `Headers`, `TextEncoder`/`TextDecoder`) compatible with Supabase Edge Functions (Deno) and Node.js 20/22.
- `PaymosEdgeClient` for Paymos Merchant API v1 (`https://api.paymos.io`) with canonical HMAC-SHA256 signing (`Authorization: HMAC-SHA256 <api_key_id>:<base64_signature>` + `X-Request-Timestamp`), RFC 3986 query canonicalization, `redirect: "manual"` anti-redirect enforcement, idempotent-only retries, and Payment (`pk_*`) vs Payout (`rk_*`) key scope isolation.
- `createPaymosCheckoutHandler` with mandatory fail-closed `authorizeRequest`, optional strict origin CORS allowlist (no wildcard `*`), 1 MiB bounded raw body reads, input validation, and RFC 9457 `application/problem+json` error responses.
- `createPaymosWebhookHandler` with bounded 1 MiB raw-byte verification, dual-`v1` constant-time HMAC-SHA256 rotation support, uniform byte-identical `401 invalid_signature` anti-oracle responses, strict UTF-8/JSON/envelope validation (`400 invalid_payload`), and idempotent Postgres sync hooks.
- `SupabasePaymosStore` adapter for atomic `paymos_webhook_events` deduplication by `event_id` and monotonic `paymos_invoices` status syncing with out-of-order terminal status protection and `invoice.paid_late` support.
- RLS-hardened Postgres migration (`supabase/migrations/20261209000000_paymos_tables.sql`) with `service_role`-only write policies and terminal-status immutability trigger, plus ready-to-deploy `paymos-checkout` and `paymos-webhook` Edge Function entrypoints.
