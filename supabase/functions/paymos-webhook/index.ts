// Ready-to-deploy Supabase Edge Function for verifying and syncing Paymos webhooks.
// Deploy with `--no-verify-jwt` because Paymos signs deliveries with `X-Webhook-Signature`:
//   `supabase functions deploy paymos-webhook --no-verify-jwt`
// Required secrets (`supabase secrets set`):
//   PAYMOS_WEBHOOK_SECRET (whsec_*)
//   PAYMOS_ENVIRONMENT ("live" | "sandbox", defaults fail-closed to "live")
//   PAYMOS_PROJECT_ID (prj_*, recommended to bind deliveries to a single project)
//   PAYMOS_API_KEY (optional pk_live_* / pk_test_* fallback for environment derivation)
//   SUPABASE_URL / SUPABASE_SERVICE_ROLE_KEY (injected automatically by Supabase Edge runtime)

import { createClient } from "npm:@supabase/supabase-js@2";
import {
  PaymosConfigurationError,
  SupabasePaymosStore,
  createPaymosWebhookHandler,
  type PaymosEnvironment,
} from "npm:@paymos/supabase@1.0.3";

const supabaseUrl = (Deno.env.get("SUPABASE_URL") ?? "").trim();
const serviceRoleKey = (Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") ?? "").trim();

const rawEnvironment = (Deno.env.get("PAYMOS_ENVIRONMENT") ?? "").trim().toLowerCase();
const configuredApiKey = (Deno.env.get("PAYMOS_API_KEY") ?? "").trim();
if (rawEnvironment !== "" && rawEnvironment !== "sandbox" && rawEnvironment !== "live") {
  throw new PaymosConfigurationError(
    'PAYMOS_ENVIRONMENT must be either "live" or "sandbox" when set.',
  );
}
const expectedEnvironment: PaymosEnvironment =
  rawEnvironment === "sandbox" || rawEnvironment === "live"
    ? rawEnvironment
    : configuredApiKey.startsWith("pk_test_") || configuredApiKey.startsWith("rk_test_")
      ? "sandbox"
      : "live";
const configuredProjectId = (Deno.env.get("PAYMOS_PROJECT_ID") ?? "").trim() || undefined;

const supabaseAdmin =
  supabaseUrl !== "" && serviceRoleKey !== ""
    ? createClient(supabaseUrl, serviceRoleKey, {
        auth: { autoRefreshToken: false, persistSession: false },
      })
    : null;

const store = supabaseAdmin
  ? new SupabasePaymosStore(supabaseAdmin, { expectedEnvironment })
  : undefined;

const handler = createPaymosWebhookHandler({
  webhookSecret: () => Deno.env.get("PAYMOS_WEBHOOK_SECRET"),
  expectedEnvironment,
  apiKey: configuredApiKey || undefined,
  projectId: configuredProjectId,
  store,
  // Never fail open returning 200 when DB env vars are missing: unauthenticated requests
  // still receive uniform 401 invalid_signature, while verified deliveries fail closed with
  // 500 webhook_processing_failed so Paymos retries until DB credentials are configured.
  persistEvent: store
    ? undefined
    : async () => {
        throw new Error("Supabase database credentials are not configured.");
      },
  onEvent: async (event) => {
    switch (event.event_type) {
      case "invoice.paid":
      case "invoice.paid_over":
        // Order fulfillment hook: invoice row is already claimed and synced in `paymos_invoices`.
        break;
      case "invoice.paid_late":
        // Late payment arrived on a previously expired or underpaid invoice; handle manual fulfillment/refund.
        break;
      case "invoice.expired":
      case "invoice.cancelled":
        // Release reserved inventory if applicable.
        break;
      case "withdrawal.completed":
      case "withdrawal.failed":
        // Reconcile payout ledger state.
        break;
      case "payment_channel.deposit.confirmed":
        // Credit customer deposit only on `confirmed` (`is_final: true`), never on `confirming`.
        break;
      default:
        break;
    }
  },
});

Deno.serve(handler);
