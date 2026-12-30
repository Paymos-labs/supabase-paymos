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
  onBeforeDelete:
    | ((filters: ReadonlyArray<{ column: string; operator: string; value: unknown }>) => Promise<void> | void)
    | null = null;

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
      delete: () => {
        const filters: Array<{ column: string; operator: string; value: unknown }> = [];
        const executeDelete = async (
          isCol: string,
          isVal: boolean | null,
        ): Promise<SupabaseQueryResult<unknown>> => {
          if (this.onBeforeDelete) {
            await this.onBeforeDelete(filters);
          }
          if (this.failNextDelete) {
            this.failNextDelete = false;
            return {
              data: null,
              error: { code: "08006", message: "transient connection failure" },
            };
          }
          for (const [pk, row] of [...table.entries()]) {
            const colVal = row[isCol] === undefined ? null : row[isCol];
            const matchesFilters = filters.every((f) => {
              if (f.operator === "eq") return row[f.column] === f.value;
              return false;
            });
            if (matchesFilters && colVal === isVal) {
              table.delete(pk);
            }
          }
          return { data: null, error: null };
        };

        const builder = {
          filter: (column: string, operator: string, value: unknown) => {
            filters.push({ column, operator, value });
            return builder;
          },
          is: (isCol: string, isVal: boolean | null) => executeDelete(isCol, isVal),
        };
        return builder;
      },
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

  it("returns 409 webhook_in_progress during an active lease and recovers cleanly after lease expiry (B9-06)", async () => {
    const supabase = new InMemorySupabaseClient();
    let nowMs = 1700000000 * 1000;
    const store = new SupabasePaymosStore(supabase, {
      claimLeaseSeconds: 60,
      clock: () => nowMs,
    });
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

    // Attempt 1 crashes AND delete claim fails -> row remains with processed_at = null & live received_at
    const res1 = await handler(makeReq());
    expect(res1.status).toBe(500);
    expect(supabase.tables.get("paymos_webhook_events")?.get("evt_uncommitted_1")?.processed_at).toBeNull();

    // Concurrent/immediate retry BEFORE lease expires -> 409 webhook_in_progress, does NOT re-run onEvent or delete claim
    nowMs += 10_000;
    const resInFlight = await handler(makeReq());
    expect(resInFlight.status).toBe(409);
    expect((await resInFlight.json()).code).toBe("webhook_in_progress");
    expect(onEvent).toHaveBeenCalledTimes(1);
    expect(supabase.tables.get("paymos_webhook_events")?.has("evt_uncommitted_1")).toBe(true);

    // After lease expires (>= 60s), retry reclaims stale uncommitted row, fulfills, and marks processed_at
    nowMs += 55_000;
    const res2 = await handler(makeReq());
    expect(res2.status).toBe(200);
    expect(onEvent).toHaveBeenCalledTimes(2);
    expect(supabase.tables.get("paymos_webhook_events")?.get("evt_uncommitted_1")?.processed_at).toBeTruthy();

    // Attempt 3 sees processed_at !== null -> skipped as duplicate
    const res3 = await handler(makeReq());
    expect(res3.status).toBe(200);
    expect(onEvent).toHaveBeenCalledTimes(2);
  });

  it("prevents concurrent double-execution and foreign claim deletion when two deliveries race (B9-06)", async () => {
    const supabase = new InMemorySupabaseClient();
    const nowMs = 1700000000 * 1000;
    const store = new SupabasePaymosStore(supabase, {
      claimLeaseSeconds: 120,
      clock: () => nowMs,
    });

    let releaseWorkerA!: () => void;
    const workerAEntered = new Promise<void>((resolve) => {
      releaseWorkerA = resolve;
    });
    let resumeWorkerA!: () => void;
    const workerAGate = new Promise<void>((resolve) => {
      resumeWorkerA = resolve;
    });

    const onEvent = vi.fn(async () => {
      releaseWorkerA();
      await workerAGate;
    });

    const handler = createPaymosWebhookHandler({
      webhookSecret: "whsec_race_secret",
      nowSeconds: 1700000000,
      store,
      onEvent,
      logger: {},
    });

    const evtPayload: PaymosWebhookEvent = {
      event_id: "evt_concurrent_1",
      event_type: "invoice.paid",
      version: 1,
      occurred_at: 1700000000,
      data: {
        invoice_id: "inv_concurrent_1",
        project_id: "prj_1",
        status: "paid",
        is_final: true,
        is_test: false,
      },
    };
    const body = JSON.stringify(evtPayload);
    const signed = await signWebhook({
      secret: "whsec_race_secret",
      timestamp: 1700000000,
      rawBody: body,
    });
    const makeReq = () =>
      new Request("https://example.supabase.co/functions/v1/paymos-webhook", {
        method: "POST",
        headers: { [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: signed.header },
        body,
      });

    // Worker A acquires claim and pauses inside onEvent
    const workerAPromise = handler(makeReq());
    await workerAEntered;

    // Direct store API sees inProgress=true and does not overwrite/delete the active claim
    const directClaim = await store.recordWebhookEvent(evtPayload);
    expect(directClaim).toEqual({
      inserted: false,
      duplicate: false,
      inProgress: true,
      eventId: "evt_concurrent_1",
    });
    const directSync = await store.syncWebhookEvent(evtPayload);
    expect(directSync).toEqual({
      duplicate: false,
      inProgress: true,
      eventId: "evt_concurrent_1",
      invoiceSync: null,
    });

    // Worker B arrives concurrently -> gets 409 webhook_in_progress, does NOT call onEvent or release Worker A's claim
    const resB = await handler(makeReq());
    expect(resB.status).toBe(409);
    expect((await resB.json()).code).toBe("webhook_in_progress");
    expect(onEvent).toHaveBeenCalledTimes(1);
    expect(supabase.tables.get("paymos_webhook_events")?.has("evt_concurrent_1")).toBe(true);

    // Worker A finishes cleanly and commits processed_at
    resumeWorkerA();
    const resA = await workerAPromise;
    expect(resA.status).toBe(200);
    expect(onEvent).toHaveBeenCalledTimes(1);
    expect(supabase.tables.get("paymos_webhook_events")?.get("evt_concurrent_1")?.processed_at).toBeTruthy();

    // Subsequent delivery sees committed duplicate -> 200 without re-running onEvent
    const resC = await handler(makeReq());
    expect(resC.status).toBe(200);
    expect(onEvent).toHaveBeenCalledTimes(1);
  });

  it("uses received_at CAS during concurrent expired-lease reclaim so a racing worker never deletes a live winner's claim (R5-A8-03)", async () => {
    const supabase = new InMemorySupabaseClient();
    let nowMs = 1700000000 * 1000;
    const store = new SupabasePaymosStore(supabase, {
      claimLeaseSeconds: 60,
      clock: () => nowMs,
    });

    const evtPayload: PaymosWebhookEvent = {
      event_id: "evt_cas_reclaim_1",
      event_type: "invoice.paid",
      version: 1,
      occurred_at: 1700000000,
      data: {
        invoice_id: "inv_cas_reclaim_1",
        project_id: "prj_1",
        status: "paid",
        is_final: true,
        is_test: false,
      },
    };

    // Worker A inserts a claim at T0 and stalls past the 60s lease
    const claimA = await store.recordWebhookEvent(evtPayload);
    expect(claimA).toEqual({
      inserted: true,
      duplicate: false,
      eventId: "evt_cas_reclaim_1",
      receivedAt: new Date(1700000000 * 1000).toISOString(),
    });

    // Advance past lease expiry so BOTH Worker B and Worker C observe the expired T0 claim
    nowMs = 1700000100 * 1000;

    let workerCDeleteEntered!: () => void;
    const workerCAtDelete = new Promise<void>((resolve) => {
      workerCDeleteEntered = resolve;
    });
    let resumeWorkerCDelete!: () => void;
    const workerCDeleteGate = new Promise<void>((resolve) => {
      resumeWorkerCDelete = resolve;
    });

    let deleteCount = 0;
    supabase.onBeforeDelete = async () => {
      deleteCount += 1;
      if (deleteCount === 1) {
        // Pause the first worker to enter delete (Worker C) right before its CAS delete runs
        // so Worker B runs its reclaim + insert completely first.
        workerCDeleteEntered();
        await workerCDeleteGate;
      }
    };

    const workerCPromise = store.recordWebhookEvent(evtPayload);
    await workerCAtDelete;

    // Worker B arrives 1 second later, deletes T0 via CAS, and inserts fresh claim at T1
    nowMs = 1700000101 * 1000;
    const expectedT1 = new Date(nowMs).toISOString();
    const claimB = await store.recordWebhookEvent(evtPayload);
    expect(claimB).toEqual({
      inserted: true,
      duplicate: false,
      eventId: "evt_cas_reclaim_1",
      receivedAt: expectedT1,
    });

    // Now resume Worker C: its CAS delete carries stale T0, so it MUST NOT delete Worker B's T1 claim
    resumeWorkerCDelete();
    const claimC = await workerCPromise;
    expect(claimC).toEqual({
      inserted: false,
      duplicate: false,
      inProgress: true,
      eventId: "evt_cas_reclaim_1",
    });

    // Worker B's fresh T1 claim is intact and untouched
    const activeRow = supabase.tables.get("paymos_webhook_events")?.get("evt_cas_reclaim_1");
    expect(activeRow?.received_at).toBe(expectedT1);
    expect(activeRow?.processed_at).toBeNull();

    // Even if stalled Worker A later calls releaseWebhookEventClaim with its stale T0 token,
    // Worker B's active T1 claim MUST remain intact.
    supabase.onBeforeDelete = null;
    await store.releaseWebhookEventClaim("evt_cas_reclaim_1", claimA.receivedAt);
    expect(supabase.tables.get("paymos_webhook_events")?.get("evt_cas_reclaim_1")?.received_at).toBe(
      expectedT1,
    );

    // Worker B releasing with its own T1 token succeeds cleanly.
    await store.releaseWebhookEventClaim("evt_cas_reclaim_1", claimB.receivedAt);
    expect(supabase.tables.get("paymos_webhook_events")?.has("evt_cas_reclaim_1")).toBe(false);
  });

  it("syncWebhookEvent passes its own receivedAt to releaseWebhookEventClaim on error so it never evicts a reclaimed claim (R5-A8-03)", async () => {
    const supabase = new InMemorySupabaseClient();
    let nowMs = 1700000000 * 1000;
    const store = new SupabasePaymosStore(supabase, {
      claimLeaseSeconds: 60,
      clock: () => nowMs,
    });

    const evtPayload: PaymosWebhookEvent = {
      event_id: "evt_sync_cas_1",
      event_type: "invoice.paid",
      version: 1,
      occurred_at: 1700000000,
      data: {
        invoice_id: "inv_sync_cas_1",
        project_id: "prj_1",
        status: "paid",
        is_final: true,
        is_test: false,
      },
    };

    // Simulate Worker A claiming at T0, pausing during syncInvoiceFromWebhook while Worker B reclaims at T1,
    // then Worker A failing and entering catch -> releaseWebhookEventClaim(id, T0).
    const origSyncInvoice = store.syncInvoiceFromWebhook.bind(store);
    let firstCall = true;
    let claimBReceivedAt: string | undefined;
    vi.spyOn(store, "syncInvoiceFromWebhook").mockImplementation(async (evt) => {
      if (firstCall) {
        firstCall = false;
        nowMs = 1700000120 * 1000;
        const reclaimed = await store.recordWebhookEvent(evt);
        expect(reclaimed.inserted).toBe(true);
        claimBReceivedAt = reclaimed.receivedAt;
        throw new Error("SLOW_WORKER_A_TIMEOUT");
      }
      return origSyncInvoice(evt);
    });

    await expect(store.syncWebhookEvent(evtPayload)).rejects.toThrow("SLOW_WORKER_A_TIMEOUT");

    // Worker B's reclaimed claim MUST still exist with T1!
    const stored = supabase.tables.get("paymos_webhook_events")?.get("evt_sync_cas_1");
    expect(stored?.received_at).toBe(claimBReceivedAt);
    expect(stored?.processed_at).toBeNull();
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
