import type { Invoice, PaymosWebhookEvent } from "./client.js";
import { isTerminalInvoiceStatus, type PaymosInvoiceStatus } from "./constants.js";
import {
  PaymosConfigurationError,
  PaymosEnvironmentMismatchError,
  PaymosError,
  type PaymosEnvironment,
} from "./errors.js";

export interface SupabaseErrorLike {
  code?: string;
  message?: string;
  details?: string | null;
  hint?: string | null;
}

export interface SupabaseQueryResult<T = unknown> {
  data: T | null;
  error: SupabaseErrorLike | null;
}

export interface SupabaseUpsertOptionsLike {
  onConflict?: string;
  ignoreDuplicates?: boolean;
}

export interface SupabaseSelectFilterLike {
  filter(
    column: string,
    operator: string,
    value: unknown,
  ): {
    maybeSingle(): PromiseLike<SupabaseQueryResult<unknown>>;
  };
}

export interface SupabaseUpsertResultLike extends PromiseLike<SupabaseQueryResult<unknown>> {
  select(columns?: string): PromiseLike<SupabaseQueryResult<unknown>>;
}

export interface SupabaseUpdateFilterLike {
  filter(column: string, operator: string, value: unknown): PromiseLike<SupabaseQueryResult<unknown>>;
}

export interface SupabaseDeleteFilterLike {
  filter(column: string, operator: string, value: unknown): SupabaseDeleteFilterLike;
  is(column: string, value: null): PromiseLike<SupabaseQueryResult<unknown>>;
}

export interface SupabaseTableClientLike {
  select(columns?: string): SupabaseSelectFilterLike;
  upsert(values: any, options?: SupabaseUpsertOptionsLike): SupabaseUpsertResultLike;
  update(values: any): SupabaseUpdateFilterLike;
  delete(): SupabaseDeleteFilterLike;
}

/**
 * Minimal structural interface satisfied by `@supabase/supabase-js` v2 `SupabaseClient`
 * (both untyped `SupabaseClient` and schema-typed `SupabaseClient<Database>`).
 */
export interface SupabaseClientLike {
  from(table: any): SupabaseTableClientLike;
}

export interface SupabasePaymosStoreOptions {
  /** Postgres table name for deduplicated webhook events. Defaults to `"paymos_webhook_events"`. */
  webhookEventsTable?: string;
  /** Postgres table name for synced Paymos invoices. Defaults to `"paymos_invoices"`. */
  invoicesTable?: string;
  /** Optional expected Paymos environment (`"live"` or `"sandbox"`). Rejects mismatched `is_test` fail-closed. */
  expectedEnvironment?: PaymosEnvironment;
  /**
   * Lease duration in seconds for an uncommitted (`processed_at IS NULL`) webhook claim before
   * another worker may reclaim it after a crash. Defaults to `120` seconds.
   */
  claimLeaseSeconds?: number;
  /** Optional clock returning current Unix time in milliseconds (primarily for deterministic tests). */
  clock?: () => number;
}

export interface RecordWebhookEventResult {
  readonly inserted: boolean;
  readonly duplicate: boolean;
  readonly inProgress?: boolean;
  readonly eventId: string;
  readonly receivedAt?: string;
}

export interface UpsertPaymosInvoiceInput {
  invoice_id: string;
  project_id?: string | null;
  external_order_id?: string | null;
  client_id?: string | null;
  status: PaymosInvoiceStatus;
  is_final?: boolean;
  is_test?: boolean;
  amount?: string | null;
  currency?: string | null;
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
  is_late_payment_event?: boolean;
  raw_payload?: Record<string, unknown>;
}

export type UpsertInvoiceSkipReason = "terminal_status_immutable" | "stale_event";

export interface UpsertInvoiceResult {
  readonly applied: boolean;
  readonly invoiceId: string;
  readonly status: string;
  readonly previousStatus: string | null;
  readonly reason?: UpsertInvoiceSkipReason | "paid_late_recorded";
}

export interface SyncWebhookEventResult {
  readonly duplicate: boolean;
  readonly inProgress?: boolean;
  readonly eventId: string;
  readonly invoiceSync: UpsertInvoiceResult | null;
}

interface ExistingInvoiceRow {
  invoice_id: string;
  status: string;
  is_final: boolean;
  is_test: boolean | null;
  last_event_occurred_at: number | null;
  paid_late_at_unix: number | null;
  project_id: string | null;
  external_order_id: string | null;
  amount: string | null;
  currency: string | null;
}

interface ExistingWebhookEventRow {
  event_id: string;
  processed_at: string | null;
  received_at?: string | null;
}

const SAFE_SQL_IDENT_RE = /^[a-zA-Z_][a-zA-Z0-9_]{0,62}$/;
const DEFAULT_WEBHOOK_EVENTS_TABLE = "paymos_webhook_events";
const DEFAULT_INVOICES_TABLE = "paymos_invoices";
const DEFAULT_CLAIM_LEASE_SECONDS = 120;
const PG_UNIQUE_VIOLATION = "23505";
const PG_CHECK_VIOLATION = "23514";

function validateTableName(name: string, label: string): string {
  if (typeof name !== "string" || !SAFE_SQL_IDENT_RE.test(name)) {
    throw new PaymosConfigurationError(
      `${label} must be a valid unquoted SQL identifier (letters, digits, underscores).`,
    );
  }
  return name;
}

function asNonEmptyString(value: unknown): string | null {
  return typeof value === "string" && value.trim() !== "" ? value.trim() : null;
}

function asSafeInt(value: unknown): number | null {
  return typeof value === "number" && Number.isSafeInteger(value) ? value : null;
}

function asRecord(value: unknown): Record<string, unknown> | null {
  return value !== null && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null;
}

function deriveInvoiceStatusFromEvent(
  eventType: string,
  data: Record<string, unknown>,
): string | null {
  const explicit = asNonEmptyString(data.status);
  if (explicit) {
    return explicit;
  }
  switch (eventType) {
    case "invoice.awaiting_payment":
      return "awaiting_payment";
    case "invoice.confirming":
      return "confirming";
    case "invoice.underpaid_waiting":
      return "underpaid_waiting";
    case "invoice.paid":
      return "paid";
    case "invoice.paid_over":
      return "paid_over";
    case "invoice.underpaid":
      return "underpaid";
    case "invoice.expired":
      return "expired";
    case "invoice.cancelled":
      return "cancelled";
    default:
      return null;
  }
}

/**
 * Typed Postgres persistence adapter for Paymos webhooks and invoices using any
 * `@supabase/supabase-js` service-role client.
 *
 * Guarantees:
 * - Atomic webhook event claim & deduplication by primary key `event_id` (`paymos_webhook_events`),
 *   treating ONLY rows with `processed_at IS NOT NULL` as completed duplicates and allowing failed
 *   uncommitted claims to be released or safely retried.
 * - Monotonic invoice status sync (`paymos_invoices`) rejecting out-of-order terminal overwrites
 *   (including concurrent Postgres trigger `23514` check violations) while preserving note-only
 *   `invoice.paid_late` updates on terminal `expired`/`underpaid` rows.
 */
export class SupabasePaymosStore {
  readonly #client: SupabaseClientLike;
  readonly #webhookEventsTable: string;
  readonly #invoicesTable: string;
  readonly #expectedEnvironment: PaymosEnvironment | undefined;
  readonly #claimLeaseMs: number;
  readonly #clock: () => number;

  constructor(client: SupabaseClientLike, options?: SupabasePaymosStoreOptions) {
    if (!client || typeof client.from !== "function") {
      throw new PaymosConfigurationError(
        "SupabasePaymosStore requires a Supabase client with a from(table) method.",
      );
    }
    if (
      options?.expectedEnvironment !== undefined &&
      options.expectedEnvironment !== "live" &&
      options.expectedEnvironment !== "sandbox"
    ) {
      throw new PaymosConfigurationError(
        'expectedEnvironment must be either "live" or "sandbox".',
      );
    }
    const claimLeaseSeconds = options?.claimLeaseSeconds ?? DEFAULT_CLAIM_LEASE_SECONDS;
    if (
      typeof claimLeaseSeconds !== "number" ||
      !Number.isFinite(claimLeaseSeconds) ||
      claimLeaseSeconds <= 0
    ) {
      throw new PaymosConfigurationError("claimLeaseSeconds must be a positive finite number.");
    }
    this.#client = client;
    this.#webhookEventsTable = validateTableName(
      options?.webhookEventsTable ?? DEFAULT_WEBHOOK_EVENTS_TABLE,
      "webhookEventsTable",
    );
    this.#invoicesTable = validateTableName(
      options?.invoicesTable ?? DEFAULT_INVOICES_TABLE,
      "invoicesTable",
    );
    this.#expectedEnvironment = options?.expectedEnvironment;
    this.#claimLeaseMs = Math.max(1, Math.floor(claimLeaseSeconds * 1000));
    this.#clock = options?.clock ?? Date.now;
  }

  get webhookEventsTable(): string {
    return this.#webhookEventsTable;
  }

  get invoicesTable(): string {
    return this.#invoicesTable;
  }

  get expectedEnvironment(): PaymosEnvironment | undefined {
    return this.#expectedEnvironment;
  }

  #assertStrictIsTest(isTest: unknown, context: string): boolean {
    if (typeof isTest !== "boolean") {
      throw new TypeError(`${context} requires a strict boolean is_test value.`);
    }
    if (this.#expectedEnvironment !== undefined) {
      const expectedIsTest = this.#expectedEnvironment === "sandbox";
      if (isTest !== expectedIsTest) {
        throw new PaymosEnvironmentMismatchError(
          `${context} rejected due to environment mismatch: expected ${this.#expectedEnvironment} (is_test=${String(expectedIsTest)}), received is_test=${String(isTest)}.`,
        );
      }
    }
    return isTest;
  }

  /**
   * Atomically claims a verified Paymos webhook event by `event_id` with `processed_at = null`.
   *
   * If `event_id` already exists:
   * - Returns `{ inserted: false, duplicate: true, inProgress: false }` when `processed_at IS NOT NULL`.
   * - Returns `{ inserted: false, duplicate: false, inProgress: true }` when an uncommitted row
   *   (`processed_at IS NULL`) still holds a live `received_at` lease so concurrent deliveries
   *   never double-execute `onEvent` or release another worker's active claim.
   * - Reclaims an expired uncommitted row (`now - received_at >= claimLeaseMs`) atomically by
   *   deleting the stale uncommitted row (`processed_at IS NULL`) and re-inserting with a fresh lease.
   */
  async recordWebhookEvent(event: PaymosWebhookEvent<unknown>): Promise<RecordWebhookEventResult> {
    const data = asRecord(event.data);
    const isTest = this.#assertStrictIsTest(data?.is_test, "recordWebhookEvent");
    const invoiceId = asNonEmptyString(data?.invoice_id);
    const withdrawalId = asNonEmptyString(data?.withdrawal_id);
    const depositId = event.event_type.startsWith("payment_channel.deposit.")
      ? asNonEmptyString(data?.id)
      : null;

    const nowMs = this.#clock();
    const claimReceivedAt = new Date(nowMs).toISOString();
    const row: Record<string, unknown> = {
      event_id: event.event_id,
      event_type: event.event_type,
      version: event.version,
      occurred_at: event.occurred_at,
      invoice_id: invoiceId,
      withdrawal_id: withdrawalId,
      payment_channel_deposit_id: depositId,
      is_test: isTest,
      payload: event,
      received_at: claimReceivedAt,
      processed_at: null,
    };

    const tryInsert = async (): Promise<boolean> => {
      const result = await this.#client
        .from(this.#webhookEventsTable)
        .upsert(row, { onConflict: "event_id", ignoreDuplicates: true })
        .select("event_id");

      if (result.error) {
        if (result.error.code === PG_UNIQUE_VIOLATION) {
          return false;
        }
        throw new PaymosError("Failed to persist Paymos webhook event in Supabase.");
      }

      const rows = Array.isArray(result.data) ? result.data : [];
      return rows.length > 0;
    };

    const fetchExisting = async (): Promise<ExistingWebhookEventRow | null> => {
      const existingRes = await this.#client
        .from(this.#webhookEventsTable)
        .select("event_id,processed_at,received_at")
        .filter("event_id", "eq", event.event_id)
        .maybeSingle();

      if (existingRes.error) {
        throw new PaymosError("Failed to inspect existing Paymos webhook event in Supabase.");
      }
      return (existingRes.data as ExistingWebhookEventRow | null) ?? null;
    };

    const isProcessed = (existing: ExistingWebhookEventRow | null): boolean =>
      existing !== null &&
      existing.processed_at !== null &&
      existing.processed_at !== undefined &&
      String(existing.processed_at).trim() !== "";

    if (await tryInsert()) {
      return {
        inserted: true,
        duplicate: false,
        eventId: event.event_id,
        receivedAt: claimReceivedAt,
      };
    }

    const existing = await fetchExisting();
    if (isProcessed(existing)) {
      return {
        inserted: false,
        duplicate: true,
        eventId: event.event_id,
      };
    }

    if (existing !== null) {
      const rawReceived = existing.received_at;
      const receivedAtMs = typeof rawReceived === "string" ? Date.parse(rawReceived) : Number.NaN;
      // Fail closed as in-progress whenever the uncommitted claim has a live lease
      // (or lacks a parseable timestamp so we cannot prove the lease expired).
      const leaseExpired =
        typeof rawReceived === "string" &&
        rawReceived.trim() !== "" &&
        Number.isFinite(receivedAtMs) &&
        nowMs - receivedAtMs >= this.#claimLeaseMs;
      if (!leaseExpired) {
        return {
          inserted: false,
          duplicate: false,
          inProgress: true,
          eventId: event.event_id,
        };
      }

      // Expired lease from a crashed worker: CAS-remove only if still uncommitted with the exact
      // observed received_at so concurrent reclaims never delete another live worker's fresh claim.
      await this.releaseWebhookEventClaim(event.event_id, rawReceived);
    }

    if (await tryInsert()) {
      return {
        inserted: true,
        duplicate: false,
        eventId: event.event_id,
        receivedAt: claimReceivedAt,
      };
    }

    const afterRetry = await fetchExisting();
    if (isProcessed(afterRetry)) {
      return {
        inserted: false,
        duplicate: true,
        eventId: event.event_id,
      };
    }
    return {
      inserted: false,
      duplicate: false,
      inProgress: true,
      eventId: event.event_id,
    };
  }

  /**
   * Releases an uncommitted webhook claim (`processed_at IS NULL`) when downstream
   * processing fails so a subsequent Paymos retry can cleanly re-claim and fulfill.
   * When `expectedReceivedAt` is provided, conditionally matches `received_at` (CAS)
   * so a slow or racing worker can never delete another live worker's active claim.
   */
  async releaseWebhookEventClaim(eventId: string, expectedReceivedAt?: string): Promise<void> {
    const id = asNonEmptyString(eventId);
    if (!id) {
      throw new TypeError("eventId must be a non-empty string.");
    }
    let query = this.#client
      .from(this.#webhookEventsTable)
      .delete()
      .filter("event_id", "eq", id);

    if (expectedReceivedAt !== undefined) {
      const receivedAt = asNonEmptyString(expectedReceivedAt);
      if (!receivedAt) {
        throw new TypeError("expectedReceivedAt must be a non-empty string when provided.");
      }
      query = query.filter("received_at", "eq", receivedAt);
    }

    const result = await query.is("processed_at", null);

    if (result.error) {
      throw new PaymosError("Failed to release uncommitted Paymos webhook event claim.");
    }
  }

  /**
   * Marks a claimed webhook event as processed after all downstream sync and handlers succeed.
   */
  async markWebhookEventProcessed(eventId: string, processedAtIso?: string): Promise<void> {
    const id = asNonEmptyString(eventId);
    if (!id) {
      throw new TypeError("eventId must be a non-empty string.");
    }
    const result = await this.#client
      .from(this.#webhookEventsTable)
      .update({ processed_at: processedAtIso ?? new Date().toISOString() })
      .filter("event_id", "eq", id);

    if (result.error) {
      throw new PaymosError("Failed to update Paymos webhook event processed timestamp.");
    }
  }

  async #fetchExistingInvoice(invoiceId: string): Promise<ExistingInvoiceRow | null> {
    const existingRes = await this.#client
      .from(this.#invoicesTable)
      .select(
        "invoice_id,status,is_final,is_test,last_event_occurred_at,paid_late_at_unix,project_id,external_order_id,amount,currency",
      )
      .filter("invoice_id", "eq", invoiceId)
      .maybeSingle();

    if (existingRes.error) {
      throw new PaymosError("Failed to query existing Paymos invoice in Supabase.");
    }
    return (existingRes.data as ExistingInvoiceRow | null) ?? null;
  }

  /**
   * Upserts a Paymos invoice row while rejecting out-of-order overwrites of terminal statuses
   * (`paid`, `paid_over`, `underpaid`, `expired`, `cancelled`), stale non-terminal regressions,
   * missing/non-boolean `is_test`, environment mismatches, and `is_test` mutation on existing rows.
   */
  async upsertInvoice(input: UpsertPaymosInvoiceInput): Promise<UpsertInvoiceResult> {
    const invoiceId = asNonEmptyString(input.invoice_id);
    if (!invoiceId) {
      throw new TypeError("invoice_id must be a non-empty string.");
    }
    const nextStatus = asNonEmptyString(input.status);
    if (!nextStatus) {
      throw new TypeError("status must be a non-empty string.");
    }
    const incomingIsTest = this.#assertStrictIsTest(input.is_test, "upsertInvoice");

    const existing = await this.#fetchExistingInvoice(invoiceId);
    const incomingTerminal = input.is_final === true || isTerminalInvoiceStatus(nextStatus);
    const nowIso = new Date().toISOString();

    if (existing !== null) {
      if (typeof existing.is_test !== "boolean") {
        throw new PaymosEnvironmentMismatchError(
          `Existing Paymos invoice ${invoiceId} is missing a boolean is_test flag.`,
        );
      }
      if (existing.is_test !== incomingIsTest) {
        throw new PaymosEnvironmentMismatchError(
          `Cannot mutate is_test on Paymos invoice ${invoiceId} from ${String(existing.is_test)} to ${String(incomingIsTest)}.`,
        );
      }

      const existingTerminal =
        existing.is_final === true || isTerminalInvoiceStatus(existing.status);

      if (existingTerminal) {
        const isPaidLateAnnotation =
          (input.is_late_payment_event === true ||
            (input.paid_late_at_unix !== undefined &&
              input.paid_late_at_unix !== null &&
              nextStatus === existing.status)) &&
          (existing.status === "expired" || existing.status === "underpaid");

        if (isPaidLateAnnotation) {
          const lateTimestamp =
            input.paid_late_at_unix ??
            input.last_event_occurred_at ??
            existing.paid_late_at_unix ??
            Math.floor(Date.now() / 1000);

          const updatePayload: Record<string, unknown> = {
            status: existing.status,
            is_final: true,
            paid_late_at_unix: lateTimestamp,
            updated_at: nowIso,
          };
          if (input.last_event_id !== undefined) {
            updatePayload.last_event_id = input.last_event_id;
          }
          if (input.last_event_type !== undefined) {
            updatePayload.last_event_type = input.last_event_type;
          }
          if (input.last_event_occurred_at !== undefined) {
            updatePayload.last_event_occurred_at = input.last_event_occurred_at;
          }
          if (input.raw_payload !== undefined) {
            updatePayload.raw_payload = input.raw_payload;
          }

          const updateRes = await this.#client
            .from(this.#invoicesTable)
            .update(updatePayload)
            .filter("invoice_id", "eq", invoiceId);

          if (updateRes.error) {
            if (updateRes.error.code === PG_CHECK_VIOLATION) {
              const latest = await this.#fetchExistingInvoice(invoiceId).catch(() => existing);
              const currentStatus = latest?.status ?? existing.status;
              return {
                applied: false,
                invoiceId,
                status: currentStatus,
                previousStatus: currentStatus,
                reason: "terminal_status_immutable",
              };
            }
            throw new PaymosError("Failed to record late payment timestamp on Paymos invoice.");
          }

          return {
            applied: true,
            invoiceId,
            status: existing.status,
            previousStatus: existing.status,
            reason: "paid_late_recorded",
          };
        }

        return {
          applied: false,
          invoiceId,
          status: existing.status,
          previousStatus: existing.status,
          reason: "terminal_status_immutable",
        };
      }

      if (
        !incomingTerminal &&
        typeof existing.last_event_occurred_at === "number" &&
        typeof input.last_event_occurred_at === "number" &&
        input.last_event_occurred_at < existing.last_event_occurred_at
      ) {
        return {
          applied: false,
          invoiceId,
          status: existing.status,
          previousStatus: existing.status,
          reason: "stale_event",
        };
      }
    }

    const row: Record<string, unknown> = {
      invoice_id: invoiceId,
      project_id: input.project_id ?? existing?.project_id ?? "",
      external_order_id: input.external_order_id ?? existing?.external_order_id ?? invoiceId,
      status: nextStatus,
      is_final: incomingTerminal,
      is_test: incomingIsTest,
      amount: input.amount ?? existing?.amount ?? "0",
      currency: input.currency ?? existing?.currency ?? "",
      updated_at: nowIso,
    };

    if (input.client_id !== undefined) row.client_id = input.client_id;
    if (input.network !== undefined) row.network = input.network;
    if (input.payment_url !== undefined) row.payment_url = input.payment_url;
    if (input.payment_currency !== undefined) row.payment_currency = input.payment_currency;
    if (input.payment_network !== undefined) row.payment_network = input.payment_network;
    if (input.payment_address !== undefined) row.payment_address = input.payment_address;
    if (input.payment_expected !== undefined) row.payment_expected = input.payment_expected;
    if (input.payment_paid !== undefined) row.payment_paid = input.payment_paid;
    if (input.payment_fee !== undefined) row.payment_fee = input.payment_fee;
    if (input.payment_net !== undefined) row.payment_net = input.payment_net;
    if (input.created_at_unix !== undefined) row.created_at_unix = input.created_at_unix;
    if (input.updated_at_unix !== undefined) row.updated_at_unix = input.updated_at_unix;
    if (input.expires_at_unix !== undefined) row.expires_at_unix = input.expires_at_unix;
    if (input.completed_at_unix !== undefined) row.completed_at_unix = input.completed_at_unix;
    if (input.paid_late_at_unix !== undefined) row.paid_late_at_unix = input.paid_late_at_unix;
    if (input.last_event_id !== undefined) row.last_event_id = input.last_event_id;
    if (input.last_event_type !== undefined) row.last_event_type = input.last_event_type;
    if (input.last_event_occurred_at !== undefined) {
      row.last_event_occurred_at = input.last_event_occurred_at;
    }
    if (input.raw_payload !== undefined) row.raw_payload = input.raw_payload;

    const upsertRes = await this.#client
      .from(this.#invoicesTable)
      .upsert(row, { onConflict: "invoice_id" });

    if (upsertRes.error) {
      if (upsertRes.error.code === PG_CHECK_VIOLATION) {
        const latest = await this.#fetchExistingInvoice(invoiceId).catch(() => existing);
        const currentStatus = latest?.status ?? existing?.status ?? nextStatus;
        return {
          applied: false,
          invoiceId,
          status: currentStatus,
          previousStatus: currentStatus,
          reason: "terminal_status_immutable",
        };
      }
      throw new PaymosError("Failed to upsert Paymos invoice in Supabase.");
    }

    return {
      applied: true,
      invoiceId,
      status: nextStatus,
      previousStatus: existing?.status ?? null,
    };
  }

  /**
   * Persists an Invoice returned by `PaymosEdgeClient.createInvoice` or `getInvoice`.
   */
  recordInvoice(invoice: Invoice): Promise<UpsertInvoiceResult> {
    return this.upsertInvoice({
      invoice_id: invoice.invoice_id,
      project_id: invoice.project_id,
      external_order_id: invoice.order.external_id,
      client_id: invoice.order.client_id ?? null,
      status: invoice.status,
      is_final: invoice.is_final,
      is_test: invoice.is_test,
      amount: invoice.order.amount,
      currency: invoice.order.currency,
      network: invoice.order.network ?? null,
      payment_url: invoice.payment_url,
      payment_currency: invoice.payment?.currency ?? null,
      payment_network: invoice.payment?.network ?? null,
      payment_address: invoice.payment?.address ?? null,
      payment_expected: invoice.payment?.expected ?? null,
      payment_paid: invoice.payment?.paid ?? null,
      payment_fee: invoice.payment?.fee ?? null,
      payment_net: invoice.payment?.net ?? null,
      created_at_unix: invoice.created_at,
      updated_at_unix: invoice.updated_at,
      expires_at_unix: invoice.expires_at ?? null,
      completed_at_unix: invoice.completed_at ?? null,
      paid_late_at_unix: invoice.paid_late_at ?? null,
      raw_payload: invoice as unknown as Record<string, unknown>,
    });
  }

  /**
   * Projects an `invoice.*` Paymos webhook event onto `paymos_invoices`.
   * Returns `null` for non-invoice webhook events.
   */
  async syncInvoiceFromWebhook(
    event: PaymosWebhookEvent<unknown>,
  ): Promise<UpsertInvoiceResult | null> {
    if (!event.event_type.startsWith("invoice.")) {
      return null;
    }
    const data = asRecord(event.data);
    if (!data) {
      return null;
    }
    const invoiceId = asNonEmptyString(data.invoice_id);
    if (!invoiceId) {
      return null;
    }

    const isLateEvent = event.event_type === "invoice.paid_late";
    const status = deriveInvoiceStatusFromEvent(event.event_type, data);
    const resolvedStatus = status ?? (isLateEvent ? "expired" : null);
    if (!resolvedStatus) {
      return null;
    }

    const isTest = this.#assertStrictIsTest(data.is_test, "syncInvoiceFromWebhook");

    const order = asRecord(data.order);
    const payment = asRecord(data.payment);

    return this.upsertInvoice({
      invoice_id: invoiceId,
      project_id: asNonEmptyString(data.project_id) ?? undefined,
      external_order_id:
        asNonEmptyString(order?.external_id) ??
        asNonEmptyString(data.external_order_id) ??
        undefined,
      client_id:
        asNonEmptyString(order?.client_id) ?? asNonEmptyString(data.client_id) ?? undefined,
      status: resolvedStatus,
      is_final:
        typeof data.is_final === "boolean"
          ? data.is_final
          : isTerminalInvoiceStatus(resolvedStatus),
      is_test: isTest,
      amount: asNonEmptyString(order?.amount) ?? asNonEmptyString(data.amount) ?? undefined,
      currency:
        asNonEmptyString(order?.currency) ??
        asNonEmptyString(data.currency) ??
        asNonEmptyString(payment?.currency) ??
        undefined,
      network:
        asNonEmptyString(order?.network) ??
        asNonEmptyString(data.network) ??
        asNonEmptyString(payment?.network) ??
        undefined,
      payment_url: asNonEmptyString(data.payment_url) ?? undefined,
      payment_currency: asNonEmptyString(payment?.currency) ?? undefined,
      payment_network: asNonEmptyString(payment?.network) ?? undefined,
      payment_address: asNonEmptyString(payment?.address) ?? undefined,
      payment_expected: asNonEmptyString(payment?.expected) ?? undefined,
      payment_paid: asNonEmptyString(payment?.paid) ?? undefined,
      payment_fee: asNonEmptyString(payment?.fee) ?? undefined,
      payment_net: asNonEmptyString(payment?.net) ?? undefined,
      created_at_unix: asSafeInt(data.created_at) ?? undefined,
      updated_at_unix: asSafeInt(data.updated_at) ?? undefined,
      expires_at_unix: asSafeInt(data.expires_at) ?? undefined,
      completed_at_unix: asSafeInt(data.completed_at) ?? undefined,
      paid_late_at_unix:
        asSafeInt(data.paid_late_at) ?? (isLateEvent ? event.occurred_at : undefined),
      last_event_id: event.event_id,
      last_event_type: event.event_type,
      last_event_occurred_at: event.occurred_at,
      is_late_payment_event: isLateEvent,
      raw_payload: data,
    });
  }

  /**
   * Atomically claims a verified webhook event, syncs `paymos_invoices` for `invoice.*` events,
   * and marks `processed_at` on success; releases the uncommitted claim only when this call owns it.
   */
  async syncWebhookEvent(event: PaymosWebhookEvent<unknown>): Promise<SyncWebhookEventResult> {
    const recorded = await this.recordWebhookEvent(event);
    if (recorded.duplicate) {
      return {
        duplicate: true,
        eventId: event.event_id,
        invoiceSync: null,
      };
    }
    if (recorded.inProgress || !recorded.inserted) {
      return {
        duplicate: false,
        inProgress: true,
        eventId: event.event_id,
        invoiceSync: null,
      };
    }

    try {
      const invoiceSync = await this.syncInvoiceFromWebhook(event);
      await this.markWebhookEventProcessed(event.event_id);
      return {
        duplicate: false,
        eventId: event.event_id,
        invoiceSync,
      };
    } catch (cause) {
      await this.releaseWebhookEventClaim(event.event_id, recorded.receivedAt).catch(() => undefined);
      throw cause;
    }
  }
}
