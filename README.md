# @paymos/supabase

Official **Supabase Edge Functions + Postgres** integration for [Paymos](https://paymos.io/docs/overview) — a **custodial** crypto payment processor for **4 stablecoins** (`USDT`, `USDC`, `USD1`, `DAI`) and **1 gold-backed asset** (`XAUT`) across **13 mainnet deposit networks** and **11 withdrawal networks**.

Built exclusively on Web Standards (`crypto.subtle`, `fetch`, `Request`, `Response`, `Headers`, `TextEncoder`/`TextDecoder`) with **zero runtime dependencies**, so it runs identically in **Supabase Edge Functions (Deno)** and **Node.js 20/22**.

## Why Paymos + Supabase

- **Custodial settlement in accepted assets**: Accept **USDT, USDC, USD1, DAI** (4 stablecoins) and **XAUT** (gold-backed asset) with unified per-asset merchant balances and no forced conversion.
- **Transparent fees**: Standard **1.0%** incoming processing fee (`0.3%` available on request) and **no Paymos withdrawal commission** (`0%` Paymos withdrawal markup, with subsidised network fees across all 11 payout routes).
- **Zero-dependency Web Crypto signing**: Canonical Merchant API v1 HMAC-SHA256 signing (`Authorization: HMAC-SHA256 <api_key_id>:<base64_signature>` + `X-Request-Timestamp`) against `https://api.paymos.io` (same host for Sandbox and Production).
- **Hardened Edge Function handlers**: Strict **RFC 9457 `ProblemDetails`** (`application/problem+json; charset=utf-8`) on every error response, zero exception-message leakage, and byte-identical `401 invalid_signature` anti-oracle protection on public webhook endpoints.
- **RLS-protected Postgres schema**: Ready-to-apply SQL migration with Row Level Security enabled, `service_role`-only write policies, primary-key webhook deduplication (`paymos_webhook_events`), and database + application guards preventing out-of-order overwrites of terminal invoice statuses (`paymos_invoices`).

## Supported Assets & Mainnet Networks

| Category | Assets |
| --- | --- |
| **Stablecoins (4)** | `USDT`, `USDC`, `USD1`, `DAI` |
| **Gold-backed asset (1)** | `XAUT` |

| Capability | Count | Canonical Wire Codes (with common aliases) |
| --- | --- | --- |
| **Deposits (Invoices & Payment Channels)** | **13 networks** | `TRC20` (Tron), `ERC20` (Ethereum), `BEP20` (BSC), `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `AVAX` (Avalanche), `SOL` (Solana), `TON`, `NEAR`, `SUI`, `PLASMA` |
| **Withdrawals (Payouts)** | **11 networks** | `TRC20`, `ERC20`, `BEP20`, `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `AVAX`, `SOL`, `TON`, `PLASMA` (**`NEAR` and `SUI` are deposit-only**) |

## Architecture

```text
Supabase Client (authenticated user)
        │  supabase.functions.invoke("paymos-checkout", ...)
        ▼
Edge Function: paymos-checkout
  ├─ Verifies Supabase user JWT (fail-closed 401 unauthorized)
  ├─ Calls PaymosEdgeClient.createInvoice() -> https://api.paymos.io/v1/invoices
  └─ Upserts initial row into public.paymos_invoices (service_role)

Paymos Webhook Delivery (signed with X-Webhook-Signature)
        │  POST /functions/v1/paymos-webhook
        ▼
Edge Function: paymos-webhook (--no-verify-jwt)
  ├─ Verifies dual-v1 HMAC-SHA256 over exact raw bytes (byte-identical 401 on any failure)
  ├─ Atomically deduplicates event_id in public.paymos_webhook_events (service_role)
  └─ Monotonically updates public.paymos_invoices (rejects terminal regressions)
```

## Quickstart

### 1. Install the package

```bash
npm install @paymos/supabase
```

In Supabase Edge Functions (Deno), import directly via npm specifier:

```ts
import {
  PaymosEdgeClient,
  SupabasePaymosStore,
  createPaymosCheckoutHandler,
  createPaymosWebhookHandler,
} from "npm:@paymos/supabase@1.0.0";
```

### 2. Apply the Postgres migration

Copy `node_modules/@paymos/supabase/supabase/migrations/20261209000000_paymos_tables.sql` into your project's `supabase/migrations/` directory and apply it:

```bash
supabase db push
```

The migration creates:

- `public.paymos_invoices` — synced invoices with environment-scoped partial unique index `(project_id, is_test, external_order_id) WHERE project_id <> ''`, a `CHECK` constraint enforcing `is_final = true` on terminal statuses, and a `SET search_path = ''` `BEFORE UPDATE` trigger (`paymos_invoices_guard_terminal_status`) that blocks out-of-order overwrites or core field mutations once an invoice reaches a terminal status (`paid`, `paid_over`, `underpaid`, `expired`, `cancelled`).
- `public.paymos_webhook_events` — idempotency and audit table keyed by `event_id` (`processed_at` is stamped only after invoice sync and handlers succeed).
- **Row Level Security**: `ENABLE ROW LEVEL SECURITY` and `FORCE ROW LEVEL SECURITY` on both tables with all privileges revoked from `PUBLIC`, `anon`, and `authenticated`, and explicit `service_role`-only access policies so client applications can never forge payment rows.

### 3. Configure Supabase Edge Function secrets

Paymos separates API keys by scope and environment (using the single base URL `https://api.paymos.io` for both Sandbox and Production):

- **Payment keys** (`pk_test_*` / `pk_live_*`) + secret (`sk_*`): invoices, refunds, and payment channels.
- **Payout keys** (`rk_test_*` / `rk_live_*`) + secret (`sk_*`): balances and withdrawals.
- **Webhook signing secret** (`whsec_*`): `X-Webhook-Signature` HMAC-SHA256 verification.

```bash
supabase secrets set \
  PAYMOS_API_KEY="pk_test_..." \
  PAYMOS_API_SECRET="sk_..." \
  PAYMOS_PROJECT_ID="prj_..." \
  PAYMOS_WEBHOOK_SECRET="whsec_..." \
  PAYMOS_ALLOWED_ORIGINS="https://app.example.com"
```

### 4. Deploy the Edge Functions

Copy the ready-to-deploy templates from `node_modules/@paymos/supabase/supabase/functions/` into your project's `supabase/functions/` directory and deploy:

```bash
# Checkout requires a valid Supabase user session
supabase functions deploy paymos-checkout

# Webhooks are authenticated by Paymos X-Webhook-Signature HMAC-SHA256 (not a Supabase user JWT)
supabase functions deploy paymos-webhook --no-verify-jwt
```

Register `https://<project-ref>.supabase.co/functions/v1/paymos-webhook` in your Paymos Dashboard webhook settings.

## Usage

### Creating a checkout invoice from your Supabase app

Invoke the deployed `paymos-checkout` function with `@supabase/supabase-js` so the signed-in user's session is verified server-side:

```ts
const { data, error } = await supabase.functions.invoke("paymos-checkout", {
  body: {
    amount: "49.00",
    currency: "USD",
    external_order_id: "order-2026-0042",
    products: [
      {
        title: "Pro Plan",
        quantity: 1,
        unit_amount: "49.00",
      },
    ],
  },
});
```

### Using `PaymosEdgeClient` directly (Payments & Payouts)

```ts
import { PaymosEdgeClient } from "@paymos/supabase";

const paymos = new PaymosEdgeClient({
  apiKey: process.env.PAYMOS_API_KEY,           // pk_live_* or pk_test_*
  apiSecret: process.env.PAYMOS_API_SECRET,     // sk_*
  payoutApiKey: process.env.PAYMOS_PAYOUT_API_KEY,       // rk_live_* or rk_test_*
  payoutApiSecret: process.env.PAYMOS_PAYOUT_API_SECRET, // sk_*
});

// Payment API (uses pk_* key)
const invoice = await paymos.createInvoice({
  project_id: "prj_1",
  amount: "50.00",
  currency: "USDT",
  network: "TRC20",
  external_order_id: "order-1001",
});

const channels = await paymos.listPaymentChannels({ project_id: "prj_1", limit: 25 });

const refund = await paymos.createRefund({
  invoice_id: invoice.invoice_id,
  mode: "full",
  external_order_id: "refund-1001",
});

// Payout API (uses rk_* key; NEAR and SUI are deposit-only)
const balances = await paymos.getBalances();
const withdrawal = await paymos.createWithdrawal({
  destination_address: "T...",
  network: "TRC20",
  currency: "USDT",
  amount: "25.00",
  external_order_id: "payout-1001",
});
```

### Customizing `createPaymosWebhookHandler`

```ts
import { createClient } from "@supabase/supabase-js";
import { SupabasePaymosStore, createPaymosWebhookHandler } from "@paymos/supabase";

const supabaseAdmin = createClient(
  process.env.SUPABASE_URL!,
  process.env.SUPABASE_SERVICE_ROLE_KEY!,
);

const store = new SupabasePaymosStore(supabaseAdmin);

export const handlePaymosWebhook = createPaymosWebhookHandler({
  webhookSecret: () => process.env.PAYMOS_WEBHOOK_SECRET,
  store,
  onEvent: async (event) => {
    if (event.event_type === "invoice.paid" || event.event_type === "invoice.paid_over") {
      // Fulfill order exactly once (duplicates are skipped automatically via paymos_webhook_events)
    }
  },
});
```

## RFC 9457 `ProblemDetails` Error Contract

Every HTTP error response returned by `createPaymosCheckoutHandler` and `createPaymosWebhookHandler` complies with RFC 9457 and includes:

- `Content-Type: application/problem+json; charset=utf-8`
- `X-Content-Type-Options: nosniff`
- `Cache-Control: no-store`
- Exact JSON body `{ type, title, status, detail, code }` with static safe messages and zero internal exception leakage:

```json
{
  "type": "https://paymos.io/docs/errors/codes#invalid_signature",
  "title": "Unauthorized",
  "status": 401,
  "detail": "Invalid Paymos webhook signature.",
  "code": "invalid_signature"
}
```

On public webhook endpoints, missing/empty secrets, invalid tolerance settings, missing or malformed `X-Webhook-Signature` headers, expired timestamps, and HMAC mismatches all return the **byte-identical `401 invalid_signature`** response above while logging redacted diagnostics server-side only.

| HTTP Status | `code` | Endpoint(s) |
| --- | --- | --- |
| `400` | `invalid_payload`, `invalid_request`, `invalid_amount`, `invalid_currency`, `invalid_network`, `invalid_external_order_id` | Checkout / Webhook |
| `401` | `unauthorized` (Checkout), `invalid_signature` (Webhook) | Checkout / Webhook |
| `403` | `origin_not_allowed` | Checkout (when `allowedOrigins` is configured) |
| `405` | `method_not_allowed` | Checkout / Webhook |
| `409` | `conflict` | Checkout |
| `413` | `payload_too_large` | Checkout / Webhook (1 MiB bounded read) |
| `415` | `unsupported_media_type` | Checkout |
| `429` | `rate_limited` | Checkout |
| `500` | `internal_error` (Checkout), `webhook_processing_failed` (Webhook) | Checkout / Webhook |
| `502` | `upstream_error` | Checkout |
| `503` | `service_unavailable` | Checkout (missing or invalid server configuration) |

## Documentation & Resources

- [Paymos API Overview](https://paymos.io/docs/overview)
- [Paymos Server SDKs & Signing Specification](https://paymos.io/docs/server-sdks)
- [Paymos Webhooks Guide](https://paymos.io/docs/webhooks)
- [Paymos Error Codes Reference](https://paymos.io/docs/errors/codes)
- [Source Repository](https://github.com/Paymos-labs/supabase-paymos)

## License

MIT — Copyright (c) 2026 Paymos Labs (`support@paymos.io`).
