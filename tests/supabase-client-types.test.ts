import { createClient, type SupabaseClient } from "@supabase/supabase-js";
import { describe, expect, it } from "vitest";
import { SupabasePaymosStore, type SupabaseClientLike } from "../src/index.js";

interface TestDatabase {
  public: {
    Tables: {
      paymos_invoices: {
        Row: {
          invoice_id: string;
          project_id: string;
          external_order_id: string;
          client_id: string | null;
          status: string;
          is_final: boolean;
          is_test: boolean;
          amount: string;
          currency: string;
          network: string | null;
          payment_url: string | null;
          payment_currency: string | null;
          payment_network: string | null;
          payment_address: string | null;
          payment_expected: string | null;
          payment_paid: string | null;
          payment_fee: string | null;
          payment_net: string | null;
          created_at_unix: number | null;
          updated_at_unix: number | null;
          expires_at_unix: number | null;
          completed_at_unix: number | null;
          paid_late_at_unix: number | null;
          last_event_id: string | null;
          last_event_type: string | null;
          last_event_occurred_at: number | null;
          raw_payload: Record<string, unknown>;
          created_at: string;
          updated_at: string;
        };
        Insert: {
          invoice_id: string;
          project_id: string;
          external_order_id: string;
          status: string;
          amount: string;
          currency: string;
          is_final?: boolean;
          is_test?: boolean;
          client_id?: string | null;
          network?: string | null;
          payment_url?: string | null;
          payment_currency?: string | null;
          payment_network?: string | null;
          payment_address?: string | null;
          payment_expected?: string | null;
          payment_paid?: string | null;
          payment_fee?: string | null;
          payment_net?: string | null;
          created_at_unix?: number | null;
          updated_at_unix?: number | null;
          expires_at_unix?: number | null;
          completed_at_unix?: number | null;
          paid_late_at_unix?: number | null;
          last_event_id?: string | null;
          last_event_type?: string | null;
          last_event_occurred_at?: number | null;
          raw_payload?: Record<string, unknown>;
          created_at?: string;
          updated_at?: string;
        };
        Update: Partial<TestDatabase["public"]["Tables"]["paymos_invoices"]["Insert"]>;
        Relationships: [];
      };
      paymos_webhook_events: {
        Row: {
          event_id: string;
          event_type: string;
          version: number;
          occurred_at: number;
          invoice_id: string | null;
          withdrawal_id: string | null;
          payment_channel_deposit_id: string | null;
          is_test: boolean;
          payload: Record<string, unknown>;
          received_at: string;
          processed_at: string | null;
        };
        Insert: {
          event_id: string;
          event_type: string;
          version: number;
          occurred_at: number;
          payload: Record<string, unknown>;
          invoice_id?: string | null;
          withdrawal_id?: string | null;
          payment_channel_deposit_id?: string | null;
          is_test?: boolean;
          received_at?: string;
          processed_at?: string | null;
        };
        Update: Partial<TestDatabase["public"]["Tables"]["paymos_webhook_events"]["Insert"]>;
        Relationships: [];
      };
    };
    Views: Record<string, never>;
    Functions: Record<string, never>;
    Enums: Record<string, never>;
    CompositeTypes: Record<string, never>;
  };
}

class NoopWebSocket {}

const TEST_CLIENT_OPTIONS = {
  auth: { autoRefreshToken: false, persistSession: false },
  realtime: { transport: NoopWebSocket as unknown as typeof WebSocket },
};

describe("@supabase/supabase-js@2 structural assignability", () => {
  it("accepts real untyped SupabaseClient and schema-typed SupabaseClient<Database> without casts", () => {
    const untypedClient: SupabaseClient = createClient(
      "https://example.supabase.co",
      "test-service-role-key",
      TEST_CLIENT_OPTIONS,
    );

    const typedClient: SupabaseClient<TestDatabase> = createClient<TestDatabase>(
      "https://example.supabase.co",
      "test-service-role-key",
      TEST_CLIENT_OPTIONS,
    );

    // Compile-time structural assignability checks verified by `tsc --noEmit`
    const _untypedCheck: SupabaseClientLike = untypedClient;
    const _typedCheck: SupabaseClientLike = typedClient;

    const storeFromUntyped = new SupabasePaymosStore(_untypedCheck);
    const storeFromTyped = new SupabasePaymosStore(_typedCheck);

    expect(storeFromUntyped.invoicesTable).toBe("paymos_invoices");
    expect(storeFromTyped.webhookEventsTable).toBe("paymos_webhook_events");
  });

  it("executes real @supabase/supabase-js@2 PostgREST queries for claim, invoice sync, markProcessed, and releaseClaim", async () => {
    const requests: Array<{ method: string; url: string; prefer: string | null }> = [];
    const customFetch = async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      const method = (init?.method ?? "GET").toUpperCase();
      const headers = new Headers(init?.headers);
      requests.push({ method, url, prefer: headers.get("prefer") });

      if (url.includes("/paymos_webhook_events") && method === "POST") {
        return new Response(JSON.stringify([{ event_id: "evt_real_1" }]), {
          status: 201,
          headers: { "content-type": "application/json" },
        });
      }
      if (url.includes("/paymos_invoices") && method === "GET") {
        return new Response("null", {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      return new Response(null, { status: 204 });
    };

    const realClient = createClient<TestDatabase>(
      "https://example.supabase.co",
      "test-service-role-key",
      {
        ...TEST_CLIENT_OPTIONS,
        global: { fetch: customFetch },
      },
    );

    const store = new SupabasePaymosStore(realClient);
    const claim = await store.recordWebhookEvent({
      event_id: "evt_real_1",
      event_type: "invoice.paid",
      version: 1,
      occurred_at: 1700000000,
      data: { invoice_id: "inv_real_1", status: "paid", is_final: true, is_test: false },
    });
    expect(claim).toEqual({
      inserted: true,
      duplicate: false,
      eventId: "evt_real_1",
      receivedAt: expect.any(String),
    });
    expect(Number.isFinite(Date.parse(claim.receivedAt!))).toBe(true);

    await store.syncInvoiceFromWebhook({
      event_id: "evt_real_1",
      event_type: "invoice.paid",
      version: 1,
      occurred_at: 1700000000,
      data: { invoice_id: "inv_real_1", project_id: "prj_1", status: "paid", is_final: true, is_test: false },
    });
    await store.markWebhookEventProcessed("evt_real_1");
    await store.releaseWebhookEventClaim("evt_real_1");
    await store.releaseWebhookEventClaim("evt_real_1", claim.receivedAt);

    expect(requests.map((r) => `${r.method} ${new URL(r.url).pathname}${new URL(r.url).search}`)).toEqual([
      "POST /rest/v1/paymos_webhook_events?on_conflict=event_id&select=event_id",
      "GET /rest/v1/paymos_invoices?select=invoice_id%2Cstatus%2Cis_final%2Cis_test%2Clast_event_occurred_at%2Cpaid_late_at_unix%2Cproject_id%2Cexternal_order_id%2Camount%2Ccurrency&invoice_id=eq.inv_real_1",
      "POST /rest/v1/paymos_invoices?on_conflict=invoice_id",
      "PATCH /rest/v1/paymos_webhook_events?event_id=eq.evt_real_1",
      "DELETE /rest/v1/paymos_webhook_events?event_id=eq.evt_real_1&processed_at=is.null",
      `DELETE /rest/v1/paymos_webhook_events?event_id=eq.evt_real_1&received_at=eq.${encodeURIComponent(claim.receivedAt!)}&processed_at=is.null`,
    ]);
    expect(requests[0]?.prefer).toContain("ignore-duplicates");
  });
});
