import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it, vi } from "vitest";
import {
  PAYMOS_WEBHOOK_SIGNATURE_HEADER,
  PaymosEnvironmentMismatchError,
  SupabasePaymosStore,
  createPaymosWebhookHandler,
  signWebhook,
  type PaymosWebhookEvent,
  type SupabaseClientLike,
  type SupabaseErrorLike,
  type SupabaseQueryResult,
  type SupabaseUpsertOptionsLike,
} from "../src/index.js";

class InMemorySupabaseClient implements SupabaseClientLike {
  readonly tables = new Map<string, Map<string, Record<string, unknown>>>();
  failNextDelete = false;
  failNextInvoiceUpsertError: SupabaseErrorLike | null = null;

  constructor() {
    this.tables.set("paymos_webhook_events", new Map());
    this.tables.set("paymos_invoices", new Map());
  }

  #getTable(name: string): Map<string, Record<string, unknown>> {
    let table = this.tables.get(name);
    if (!table) {
      table = new Map();
      this.tables.set(name, table);
    }
    return table;
  }

  from(tableName: string) {
    const table = this.#getTable(tableName);

    return {
      select: () => ({
        filter: (column: string, _operator: string, value: unknown) => ({
          maybeSingle: (): PromiseLike<SupabaseQueryResult<unknown>> => {
            const matched = [...table.values()].find((r) => r[column] === value);
            return Promise.resolve({ data: matched ? { ...matched } : null, error: null });
          },
        }),
      }),
      upsert: (
        values: Record<string, unknown> | readonly Record<string, unknown>[],
        options?: SupabaseUpsertOptionsLike,
      ) => {
        const execute = (): SupabaseQueryResult<unknown> => {
          if (tableName === "paymos_invoices" && this.failNextInvoiceUpsertError) {
            const err = this.failNextInvoiceUpsertError;
            this.failNextInvoiceUpsertError = null;
            return { data: null, error: err };
          }
          const conflictKey = options?.onConflict ?? "id";
          const rows = Array.isArray(values) ? values : [values];
          const written: Record<string, unknown>[] = [];
          for (const row of rows) {
            const pk = String(row[conflictKey]);
            if (table.has(pk)) {
              if (options?.ignoreDuplicates) {
                continue;
              }
              const merged = { ...table.get(pk), ...row };
              table.set(pk, merged);
              written.push({ ...merged });
            } else {
              const copy = { ...row };
              table.set(pk, copy);
              written.push({ ...copy });
            }
          }
          return { data: written, error: null };
        };

        let executedResult: SupabaseQueryResult<unknown> | null = null;
        const runOnce = () => {
          if (executedResult === null) {
            executedResult = execute();
          }
          return executedResult;
        };

        return {
          select: () => Promise.resolve(runOnce()),
          then: <TResult1 = SupabaseQueryResult<unknown>, TResult2 = never>(
            onfulfilled?:
              | ((value: SupabaseQueryResult<unknown>) => TResult1 | PromiseLike<TResult1>)
              | null,
            onrejected?: ((reason: unknown) => TResult2 | PromiseLike<TResult2>) | null,
          ) => Promise.resolve(runOnce()).then(onfulfilled, onrejected),
        };
      },
      update: (values: Record<string, unknown>) => ({
        filter: (
          column: string,
          _operator: string,
          value: unknown,
        ): PromiseLike<SupabaseQueryResult<unknown>> => {
          const updated: Record<string, unknown>[] = [];
          for (const [pk, row] of table.entries()) {
            if (row[column] === value) {
              const next = { ...row, ...values };
              table.set(pk, next);
              updated.push({ ...next });
            }
          }
          return Promise.resolve({ data: updated, error: null });
        },
      }),
      delete: () => ({
        filter: (eqCol: string, _operator: string, eqVal: unknown) => ({
          is: (isCol: string, isVal: boolean | null): PromiseLike<SupabaseQueryResult<unknown>> => {
            if (this.failNextDelete) {
              this.failNextDelete = false;
              return Promise.resolve({
                data: null,
                error: { code: "08006", message: "transient connection failure" },
              });
            }
            for (const [pk, row] of [...table.entries()]) {
              const colVal = row[isCol] === undefined ? null : row[isCol];
              if (row[eqCol] === eqVal && colVal === isVal) {
                table.delete(pk);
              }
            }
            return Promise.resolve({ data: null, error: null });
          },
        }),
      }),
    };
  }
}

describe("SupabasePaymosStore — idempotency, retry recovery, & terminal protection", () => {
  it("deduplicates processed webhook events and blocks out-of-order terminal invoice overwrites", async () => {
    const supabase = new InMemorySupabaseClient();
    const store = new SupabasePaymosStore(supabase);

    await store.recordInvoice({
      invoice_id: "inv_sync_1",
      project_id: "prj_1",
      status: "awaiting_client",
      is_final: false,
      is_test: true,
      payment_url: "https://pay.paymos.io/i/inv_sync_1",
      order: { external_id: "ord_sync_1", amount: "40.00", currency: "USD" },
      created_at: 1700000000,
      updated_at: 1700000000,
    });

    const confirmingEvent: PaymosWebhookEvent = {
      event_id: "evt_confirming",
      event_type: "invoice.confirming",
      version: 1,
      occurred_at: 1700000010,
      data: { invoice_id: "inv_sync_1", status: "confirming", is_final: false, is_test: true },
    };
    const r1 = await store.syncWebhookEvent(confirmingEvent);
    expect(r1.duplicate).toBe(false);
    expect(r1.invoiceSync?.applied).toBe(true);
    expect(r1.invoiceSync?.status).toBe("confirming");

    // Duplicate delivery of same processed event_id is ignored atomically
    const r1Dup = await store.syncWebhookEvent(confirmingEvent);
    expect(r1Dup.duplicate).toBe(true);
    expect(r1Dup.invoiceSync).toBeNull();

    // Older non-terminal event arriving late is skipped (stale_event)
    const staleAwaiting: PaymosWebhookEvent = {
      event_id: "evt_stale_awaiting",
      event_type: "invoice.awaiting_payment",
      version: 1,
      occurred_at: 1700000005,
      data: { invoice_id: "inv_sync_1", status: "awaiting_payment", is_final: false, is_test: true },
    };
    const rStale = await store.syncWebhookEvent(staleAwaiting);
    expect(rStale.duplicate).toBe(false);
    expect(rStale.invoiceSync).toMatchObject({
      applied: false,
      status: "confirming",
      reason: "stale_event",
    });

    // Terminal transition to paid
    const paidEvent: PaymosWebhookEvent = {
      event_id: "evt_paid",
      event_type: "invoice.paid",
      version: 1,
      occurred_at: 1700000020,
      data: { invoice_id: "inv_sync_1", status: "paid", is_final: true, is_test: true },
    };
    const rPaid = await store.syncWebhookEvent(paidEvent);
    expect(rPaid.invoiceSync).toMatchObject({ applied: true, status: "paid" });

    // Out-of-order terminal overwrites MUST be rejected
    for (const regression of [
      { event_id: "evt_reg_confirming", event_type: "invoice.confirming", status: "confirming", is_final: false },
      { event_id: "evt_reg_expired", event_type: "invoice.expired", status: "expired", is_final: true },
      { event_id: "evt_reg_cancelled", event_type: "invoice.cancelled", status: "cancelled", is_final: true },
    ]) {
      const regRes = await store.syncWebhookEvent({
        event_id: regression.event_id,
        event_type: regression.event_type,
        version: 1,
        occurred_at: 1700000030,
        data: {
          invoice_id: "inv_sync_1",
          status: regression.status,
          is_final: regression.is_final,
          is_test: true,
        },
      });
      expect(regRes.invoiceSync).toMatchObject({
        applied: false,
        status: "paid",
        reason: "terminal_status_immutable",
      });
    }

    expect(supabase.tables.get("paymos_invoices")?.get("inv_sync_1")?.status).toBe("paid");
  });

  it("handles concurrent Postgres trigger check_violation (23514) as terminal_status_immutable instead of 500", async () => {
    const supabase = new InMemorySupabaseClient();
    const store = new SupabasePaymosStore(supabase);

    await store.recordInvoice({
      invoice_id: "inv_race_1",
      project_id: "prj_1",
      status: "confirming",
      is_final: false,
      is_test: false,
      payment_url: "https://pay.paymos.io/i/inv_race_1",
      order: { external_id: "ord_race_1", amount: "100.00", currency: "USDT" },
      created_at: 1700000000,
      updated_at: 1700000000,
    });

    // Simulate concurrent worker updating row to paid right before our upsert triggers Postgres 23514
    supabase.failNextInvoiceUpsertError = {
      code: "23514",
      message: "Cannot overwrite terminal Paymos invoice status (paid) on invoice inv_race_1",
    };

    const res = await store.upsertInvoice({
      invoice_id: "inv_race_1",
      status: "expired",
      is_final: true,
      is_test: false,
    });
    expect(res).toMatchObject({
      applied: false,
      invoiceId: "inv_race_1",
      reason: "terminal_status_immutable",
    });
  });

  it("records note-only invoice.paid_late on terminal expired invoices keeping status and is_final = true", async () => {
    const supabase = new InMemorySupabaseClient();
    const store = new SupabasePaymosStore(supabase);

    await store.syncWebhookEvent({
      event_id: "evt_exp_1",
      event_type: "invoice.expired",
      version: 1,
      occurred_at: 1700000100,
      data: { invoice_id: "inv_late_1", project_id: "prj_1", status: "expired", is_final: true, is_test: false },
    });

    const lateRes = await store.syncWebhookEvent({
      event_id: "evt_late_1",
      event_type: "invoice.paid_late",
      version: 1,
      occurred_at: 1700000500,
      data: {
        invoice_id: "inv_late_1",
        status: "expired",
        is_final: true,
        is_test: false,
        paid_late_at: 1700000500,
      },
    });

    expect(lateRes.invoiceSync).toEqual({
      applied: true,
      invoiceId: "inv_late_1",
      status: "expired",
      previousStatus: "expired",
      reason: "paid_late_recorded",
    });

    const stored = supabase.tables.get("paymos_invoices")?.get("inv_late_1");
    expect(stored?.status).toBe("expired");
    expect(stored?.is_final).toBe(true);
    expect(stored?.last_event_type).toBe("invoice.paid_late");
    expect(stored?.paid_late_at_unix).toBe(1700000500);
  });

  it("recovers cleanly when onEvent or DB fails on attempt 1, fulfills on retry (attempt 2), and skips true duplicate (attempt 3)", async () => {
    const supabase = new InMemorySupabaseClient();
    const store = new SupabasePaymosStore(supabase);
    let attempts = 0;
    const onEvent = vi.fn(async () => {
      attempts += 1;
      if (attempts === 1) {
        throw new Error("TRANSIENT_FULFILLMENT_OUTAGE_CANARY");
      }
    });

    const handler = createPaymosWebhookHandler({
      webhookSecret: "whsec_retry_secret",
      nowSeconds: 1700000000,
      store,
      onEvent,
      logger: {},
    });

    const body = JSON.stringify({
      event_id: "evt_retry_1",
      event_type: "invoice.paid",
      version: 1,
      occurred_at: 1700000000,
      data: {
        invoice_id: "inv_retry_1",
        project_id: "prj_1",
        status: "paid",
        is_final: true,
        is_test: false,
        order: { external_id: "ord_retry_1", amount: "20.00", currency: "USDT" },
      },
    });
    const signed = await signWebhook({
      secret: "whsec_retry_secret",
      timestamp: 1700000000,
      rawBody: body,
    });
    const makeReq = () =>
      new Request("https://example.supabase.co/functions/v1/paymos-webhook", {
        method: "POST",
        headers: { [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: signed.header },
        body,
      });

    // Attempt 1: onEvent throws -> 500 webhook_processing_failed and uncommitted claim is released
    const res1 = await handler(makeReq());
    expect(res1.status).toBe(500);
    expect((await res1.json()).code).toBe("webhook_processing_failed");
    expect(onEvent).toHaveBeenCalledTimes(1);
    expect(supabase.tables.get("paymos_webhook_events")?.has("evt_retry_1")).toBe(false);

    // Attempt 2: Paymos retries with same event_id -> fulfills, stamps processed_at, returns 200
    const res2 = await handler(makeReq());
    expect(res2.status).toBe(200);
    expect(await res2.json()).toEqual({ received: true });
    expect(onEvent).toHaveBeenCalledTimes(2);
    expect(supabase.tables.get("paymos_invoices")?.get("inv_retry_1")?.status).toBe("paid");
    expect(supabase.tables.get("paymos_webhook_events")?.get("evt_retry_1")?.processed_at).toBeTruthy();

    // Attempt 3: true duplicate after processed_at is set -> skips onEvent, returns 200
    const res3 = await handler(makeReq());
    expect(res3.status).toBe(200);
    expect(await res3.json()).toEqual({ received: true });
    expect(onEvent).toHaveBeenCalledTimes(2);
  });

  it("still retries safely even when releaseWebhookEventClaim failed after a crash (processed_at remains NULL)", async () => {
    const supabase = new InMemorySupabaseClient();
    const store = new SupabasePaymosStore(supabase);
    let calls = 0;
    const onEvent = vi.fn(async () => {
      calls += 1;
      if (calls === 1) {
        supabase.failNextDelete = true;
        throw new Error("CRASH_WHILE_DB_UNREACHABLE");
      }
    });

    const handler = createPaymosWebhookHandler({
      webhookSecret: "whsec_crash_secret",
      nowSeconds: 1700000000,
      store,
      onEvent,
      logger: {},
    });

    const body = JSON.stringify({
      event_id: "evt_uncommitted_1",
      event_type: "invoice.paid",
      version: 1,
      occurred_at: 1700000000,
      data: {
        invoice_id: "inv_uncommitted_1",
        project_id: "prj_1",
        status: "paid",
        is_final: true,
        is_test: false,
      },
    });
    const signed = await signWebhook({
      secret: "whsec_crash_secret",
      timestamp: 1700000000,
      rawBody: body,
    });
    const makeReq = () =>
      new Request("https://example.supabase.co/functions/v1/paymos-webhook", {
        method: "POST",
        headers: { [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: signed.header },
        body,
      });

    // Attempt 1 crashes AND delete claim fails -> row remains with processed_at = null
    const res1 = await handler(makeReq());
    expect(res1.status).toBe(500);
    expect(supabase.tables.get("paymos_webhook_events")?.get("evt_uncommitted_1")?.processed_at).toBeNull();

    // Attempt 2 sees processed_at === null -> retries fulfillment and marks processed_at
    const res2 = await handler(makeReq());
    expect(res2.status).toBe(200);
    expect(onEvent).toHaveBeenCalledTimes(2);
    expect(supabase.tables.get("paymos_webhook_events")?.get("evt_uncommitted_1")?.processed_at).toBeTruthy();

    // Attempt 3 sees processed_at !== null -> skipped as duplicate
    const res3 = await handler(makeReq());
    expect(res3.status).toBe(200);
    expect(onEvent).toHaveBeenCalledTimes(2);
  });

  it("verifies hardened SQL migration (FORCE RLS, partial env-scoped unique index, search_path, immutable terminal trigger) and Edge Function templates", () => {
    const testsDir = dirname(fileURLToPath(import.meta.url));
    const root = resolve(testsDir, "..");
    const sql = readFileSync(
      resolve(root, "supabase", "migrations", "20261209000000_paymos_tables.sql"),
      "utf8",
    );

    expect(sql).toContain("CREATE TABLE IF NOT EXISTS public.paymos_invoices");
    expect(sql).toContain("CREATE TABLE IF NOT EXISTS public.paymos_webhook_events");
    expect(sql).toContain("CONSTRAINT paymos_invoices_terminal_is_final_check CHECK");
    expect(sql).toContain(
      "CREATE UNIQUE INDEX IF NOT EXISTS paymos_invoices_project_env_external_order_uidx",
    );
    expect(sql).toContain("ON public.paymos_invoices (project_id, is_test, external_order_id)");
    expect(sql).toContain("WHERE project_id <> ''");
    expect(sql).not.toContain("UNIQUE (project_id, external_order_id)");
    expect(sql).toContain("SET search_path = ''");
    expect(sql).toContain("pg_catalog.now()");
    expect(sql).toContain("OLD.status IN ('paid', 'paid_over', 'cancelled')");
    expect(sql).toContain("ELSIF OLD.status IN ('expired', 'underpaid')");
    expect(sql).toContain("ALTER TABLE public.paymos_invoices ENABLE ROW LEVEL SECURITY;");
    expect(sql).toContain("ALTER TABLE public.paymos_invoices FORCE ROW LEVEL SECURITY;");
    expect(sql).toContain("ALTER TABLE public.paymos_webhook_events ENABLE ROW LEVEL SECURITY;");
    expect(sql).toContain("ALTER TABLE public.paymos_webhook_events FORCE ROW LEVEL SECURITY;");
    expect(sql).toContain(
      "REVOKE ALL ON TABLE public.paymos_invoices FROM PUBLIC, anon, authenticated;",
    );
    expect(sql).toContain(
      "REVOKE ALL ON TABLE public.paymos_webhook_events FROM PUBLIC, anon, authenticated;",
    );
    expect(sql).toContain(
      "GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.paymos_invoices TO service_role;",
    );
    expect(sql).toContain(
      "GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.paymos_webhook_events TO service_role;",
    );

    const activeLines = sql
      .split(/\r?\n/)
      .filter((line) => !line.trim().startsWith("--"))
      .join("\n");
    expect(activeLines).not.toMatch(
      /GRANT\s+(?:ALL|INSERT|UPDATE|DELETE)[^;]*TO\s+(?:anon|authenticated)/i,
    );
    expect(activeLines).not.toMatch(/CREATE\s+POLICY[^;]*TO\s+(?:anon|authenticated)/i);

    // Verify Edge Function entrypoints fail closed without module-boot crashes
    const checkoutFn = readFileSync(
      resolve(root, "supabase", "functions", "paymos-checkout", "index.ts"),
      "utf8",
    );
    expect(checkoutFn).toContain("getCheckoutHandler()");
    expect(checkoutFn).toContain("503");
    expect(checkoutFn).toContain('"service_unavailable"');

    const webhookFn = readFileSync(
      resolve(root, "supabase", "functions", "paymos-webhook", "index.ts"),
      "utf8",
    );
    expect(webhookFn).toContain("persistEvent:");
    expect(webhookFn).toContain("Supabase database credentials are not configured.");
    expect(webhookFn).toContain("expectedEnvironment");
    expect(webhookFn).toContain("projectId:");
  });

  it("blocks is_test mutation on existing rows, missing/non-bool is_test, and sandbox writes into a live store", async () => {
    const supabase = new InMemorySupabaseClient();
    const store = new SupabasePaymosStore(supabase, { expectedEnvironment: "live" });

    // 1. Live store rejects sandbox invoice.paid via syncWebhookEvent, syncInvoiceFromWebhook, and upsertInvoice
    const sandboxPaidEvent: PaymosWebhookEvent = {
      event_id: "evt_sbx_live_store",
      event_type: "invoice.paid",
      version: 1,
      occurred_at: 1700000100,
      data: {
        invoice_id: "inv_sbx_blocked",
        project_id: "prj_1",
        status: "paid",
        is_final: true,
        is_test: true,
      },
    };
    await expect(store.syncWebhookEvent(sandboxPaidEvent)).rejects.toThrow(
      PaymosEnvironmentMismatchError,
    );
    await expect(store.syncInvoiceFromWebhook(sandboxPaidEvent)).rejects.toThrow(
      PaymosEnvironmentMismatchError,
    );
    await expect(
      store.upsertInvoice({
        invoice_id: "inv_sbx_blocked",
        status: "paid",
        is_final: true,
        is_test: true,
      }),
    ).rejects.toThrow(PaymosEnvironmentMismatchError);
    expect(supabase.tables.get("paymos_invoices")?.has("inv_sbx_blocked")).toBe(false);
    expect(supabase.tables.get("paymos_webhook_events")?.has("evt_sbx_live_store")).toBe(false);

    // 2. Missing or non-boolean is_test fails closed with TypeError
    for (const badIsTest of [undefined, null, "false", 0, 1]) {
      await expect(
        store.upsertInvoice({
          invoice_id: "inv_missing_flag",
          status: "paid",
          is_final: true,
          is_test: badIsTest as unknown as boolean,
        }),
      ).rejects.toThrow(TypeError);
    }
    expect(supabase.tables.get("paymos_invoices")?.has("inv_missing_flag")).toBe(false);

    // 3. Attempting to flip is_test on an existing invoice row throws PaymosEnvironmentMismatchError
    const envAgnosticStore = new SupabasePaymosStore(supabase);
    await envAgnosticStore.upsertInvoice({
      invoice_id: "inv_immutable_env",
      project_id: "prj_1",
      external_order_id: "ord_immutable_env",
      status: "awaiting_payment",
      is_final: false,
      is_test: false,
      amount: "50.00",
      currency: "USD",
    });

    await expect(
      envAgnosticStore.upsertInvoice({
        invoice_id: "inv_immutable_env",
        status: "paid",
        is_final: true,
        is_test: true,
      }),
    ).rejects.toThrow(PaymosEnvironmentMismatchError);
    expect(supabase.tables.get("paymos_invoices")?.get("inv_immutable_env")?.status).toBe(
      "awaiting_payment",
    );
    expect(supabase.tables.get("paymos_invoices")?.get("inv_immutable_env")?.is_test).toBe(false);

    // 4. End-to-end handler + live store returns 403 environment_mismatch on signed sandbox invoice.paid
    const onEvent = vi.fn();
    const handler = createPaymosWebhookHandler({
      webhookSecret: "whsec_live_sync_secret",
      nowSeconds: 1700000100,
      store,
      onEvent,
      logger: {},
    });
    const rawBody = JSON.stringify(sandboxPaidEvent);
    const signed = await signWebhook({
      secret: "whsec_live_sync_secret",
      timestamp: 1700000100,
      rawBody,
    });
    const res = await handler(
      new Request("https://example.supabase.co/functions/v1/paymos-webhook", {
        method: "POST",
        headers: { [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: signed.header },
        body: rawBody,
      }),
    );
    expect(res.status).toBe(403);
    expect((await res.json()).code).toBe("environment_mismatch");
    expect(onEvent).not.toHaveBeenCalled();
    expect(supabase.tables.get("paymos_invoices")?.has("inv_sbx_blocked")).toBe(false);
  });
});
