// Ready-to-deploy Supabase Edge Function for creating Paymos checkout invoices.
// Deploy with: `supabase functions deploy paymos-checkout`
// Required secrets (`supabase secrets set`):
//   PAYMOS_API_KEY      (pk_test_* or pk_live_*)
//   PAYMOS_API_SECRET   (sk_*)
//   PAYMOS_PROJECT_ID   (prj_*)
// Optional secret:
//   PAYMOS_ALLOWED_ORIGINS (comma-separated exact origins, e.g. "https://app.example.com")

import { createClient } from "npm:@supabase/supabase-js@2";
import {
  PaymosEdgeClient,
  SupabasePaymosStore,
  createPaymosCheckoutHandler,
  createProblemResponse,
  redactSecrets,
  type PaymosEdgeHandler,
  type PaymosEnvironment,
} from "npm:@paymos/supabase@1.0.3";

let cachedHandler: PaymosEdgeHandler | null = null;

function getCheckoutHandler(): PaymosEdgeHandler {
  if (cachedHandler !== null) {
    return cachedHandler;
  }

  const supabaseUrl = (Deno.env.get("SUPABASE_URL") ?? "").trim();
  const serviceRoleKey = (Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") ?? "").trim();
  const paymosApiKey = (Deno.env.get("PAYMOS_API_KEY") ?? "").trim();
  const paymosApiSecret = (Deno.env.get("PAYMOS_API_SECRET") ?? "").trim();
  const paymosProjectId = (Deno.env.get("PAYMOS_PROJECT_ID") ?? "").trim();
  const allowedOriginsEnv = Deno.env.get("PAYMOS_ALLOWED_ORIGINS") ?? "";

  if (
    supabaseUrl === "" ||
    serviceRoleKey === "" ||
    paymosApiKey === "" ||
    paymosApiSecret === "" ||
    paymosProjectId === ""
  ) {
    throw new Error("Missing required Paymos or Supabase checkout environment variables.");
  }

  const allowedOrigins = allowedOriginsEnv
    .split(",")
    .map((origin) => origin.trim())
    .filter((origin) => origin.length > 0);

  const supabaseAdmin = createClient(supabaseUrl, serviceRoleKey, {
    auth: { autoRefreshToken: false, persistSession: false },
  });

  const paymosClient = new PaymosEdgeClient({
    apiKey: paymosApiKey,
    apiSecret: paymosApiSecret,
  });

  const expectedEnvironment: PaymosEnvironment =
    paymosApiKey.startsWith("pk_test_") || paymosApiKey.startsWith("rk_test_")
      ? "sandbox"
      : "live";

  const store = new SupabasePaymosStore(supabaseAdmin, { expectedEnvironment });

  cachedHandler = createPaymosCheckoutHandler({
    client: paymosClient,
    defaultProjectId: paymosProjectId,
    ...(allowedOrigins.length > 0 ? { allowedOrigins } : {}),
    store,
    authorizeRequest: async (request) => {
      const authHeader = request.headers.get("authorization");
      const schemePrefix = "bearer ";
      if (!authHeader || !authHeader.toLowerCase().startsWith(schemePrefix)) {
        return { authorized: false };
      }
      const accessToken = authHeader.slice(schemePrefix.length).trim();
      if (accessToken === "") {
        return { authorized: false };
      }
      const { data, error: authError } = await supabaseAdmin.auth.getUser(accessToken);
      if (authError || !data.user) {
        return { authorized: false };
      }
      return {
        authorized: true,
        clientId: data.user.id,
      };
    },
  });

  return cachedHandler;
}

Deno.serve(async (request: Request) => {
  try {
    const handler = getCheckoutHandler();
    return await handler(request);
  } catch (cause) {
    const reason = redactSecrets(cause instanceof Error ? cause.message : String(cause));
    console.error("[@paymos/supabase] Checkout function unavailable due to configuration error.", {
      reason,
    });
    return createProblemResponse(
      503,
      "service_unavailable",
      "Paymos checkout service is temporarily unavailable.",
    );
  }
});
