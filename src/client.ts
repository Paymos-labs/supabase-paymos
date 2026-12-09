import {
  DEFAULT_MAX_RESPONSE_BYTES,
  DEFAULT_TIMEOUT_MS,
  PAYMOS_API_BASE_URL,
  PAYMOS_TIMESTAMP_HEADER,
  PAYMOS_USER_AGENT,
  isPaymosAcceptedAsset,
  isPaymosDepositOnlyNetwork,
  normalizePaymosNetwork,
  type PaymosDepositNetwork,
  type PaymosDepositStatus,
  type PaymosInvoiceStatus,
  type PaymosNetworkInput,
  type PaymosPaymentChannelStatus,
  type PaymosRefundMode,
  type PaymosWebhookEventType,
  type PaymosWithdrawalNetwork,
  type PaymosWithdrawalStatus,
} from "./constants.js";
import {
  buildCanonicalQuery,
  encodePathSegment,
  normalizeBaseUrl,
  normalizeRawQueryString,
  signRequest,
} from "./crypto.js";
import {
  DEFAULT_MAX_RETRY_DELAY_MS,
  MAX_TIMER_DELAY_MS,
  PaymosConfigurationError,
  PaymosError,
  buildApiError,
  parseRetryAfterMs,
  redactSecrets,
} from "./errors.js";

export interface PaymosWebhookEvent<TData = Record<string, unknown>> {
  event_id: string;
  event_type: PaymosWebhookEventType;
  version: number;
  occurred_at: number;
  data: TData;
  [key: string]: unknown;
}

export interface InvoiceProduct {
  title: string;
  description?: string | null;
  quantity: number;
  unit_amount: string;
}

export interface InvoiceOrder {
  external_id: string;
  client_id?: string;
  amount: string;
  currency: string;
  network?: PaymosDepositNetwork | (string & {});
  products?: InvoiceProduct[];
}

export interface InvoiceTransfer {
  tx_hash: string;
  amount: string;
  status: "confirming" | "confirmed" | (string & {});
  created_at: number;
  confirmed_at?: number;
  required_confirmations?: number;
  estimated_confirmation_at?: number;
  explorer_url?: string;
}

export interface InvoicePayment {
  currency: string;
  network: PaymosDepositNetwork | (string & {});
  chain_id?: number;
  contract_address?: string;
  expected: string;
  address?: string;
  exchange_rate?: string;
  paid?: string;
  remaining?: string;
  fee?: string;
  net?: string;
  transfers?: InvoiceTransfer[];
}

export interface Invoice {
  invoice_id: string;
  project_id: string;
  status: PaymosInvoiceStatus;
  is_final: boolean;
  is_test: boolean;
  payment_url: string;
  order: InvoiceOrder;
  payment?: InvoicePayment;
  created_at: number;
  updated_at: number;
  expires_at?: number;
  completed_at?: number;
  paid_late_at?: number | null;
}

export interface InvoiceListItem {
  invoice_id: string;
  project_id: string;
  external_order_id: string;
  client_id?: string;
  status: PaymosInvoiceStatus;
  is_final: boolean;
  is_test: boolean;
  amount: string;
  currency: string;
  network?: PaymosDepositNetwork | (string & {});
  created_at: number;
  expires_at?: number;
  completed_at?: number;
  paid_late_at?: number | null;
}

export interface InvoiceListPage {
  items: InvoiceListItem[];
  next_cursor: string | null;
}

export interface CreateInvoiceInput {
  project_id: string;
  amount: string;
  currency: string;
  external_order_id: string;
  /**
   * Optional deposit network for crypto-priced invoices (`USDT`, `USDC`, `USD1`, `DAI`, `XAUT`).
   * Automatically omitted on the wire for fiat-priced invoices (e.g. `USD`, `EUR`).
   */
  network?: PaymosNetworkInput | null;
  customer_fee_percent?: number | null;
  client_id?: string | null;
  products?: readonly InvoiceProduct[] | null;
}

export interface ConfirmInvoicePaymentInput {
  currency: string;
  network: PaymosNetworkInput;
}

export interface ListInvoicesParams {
  project_id?: string;
  limit?: number;
  cursor?: string;
  status?: readonly PaymosInvoiceStatus[];
  external_order_id?: string;
  created_from?: number;
  created_to?: number;
}

export interface PaymentChannelToken {
  symbol: string;
  minimum_deposit?: string | null;
}

export interface PaymentChannelNetwork {
  network: PaymosDepositNetwork | (string & {});
  status: "provisioning" | "active" | (string & {});
  address?: string;
  tokens: PaymentChannelToken[];
}

export interface PaymentChannel {
  id: string;
  project_id: string;
  external_id: string;
  status: PaymosPaymentChannelStatus;
  is_accepting_payments: boolean;
  is_fully_provisioned: boolean;
  is_test: boolean;
  applied_fee_percent: number;
  customer_fee_percent: number;
  networks: PaymentChannelNetwork[];
  created_at: number;
  updated_at: number;
}

export interface PaymentChannelListPage {
  items: PaymentChannel[];
  next_cursor: string | null;
}

export interface CreatePaymentChannelInput {
  project_id: string;
  external_id: string;
}

export interface ListPaymentChannelsParams {
  project_id?: string;
  external_id?: string;
  status?: readonly PaymosPaymentChannelStatus[];
  limit?: number;
  cursor?: string;
}

export interface PaymentChannelDeposit {
  id: string;
  payment_channel_id: string;
  project_id: string;
  payment_channel_external_id: string;
  status: PaymosDepositStatus;
  is_final: boolean;
  is_test: boolean;
  currency: string;
  network: PaymosDepositNetwork | (string & {});
  chain_id?: number;
  contract_address?: string;
  gross: string;
  fee: string;
  net: string;
  applied_fee_percent?: number;
  customer_fee_percent?: number;
  tx_hash: string;
  transfer_id?: string;
  source_address?: string;
  destination_address: string;
  block_height?: number;
  first_included_block_timestamp?: number;
  explorer_url?: string;
  created_at: number;
  updated_at: number;
  confirmed_at?: number;
}

export interface PaymentChannelDepositFeedPage {
  items: PaymentChannelDeposit[];
  next_cursor: string;
  blocked?: { deposit_id: string; reason: string };
}

export interface ListPaymentChannelDepositsParams {
  project_id?: string;
  payment_channel_id?: string;
  confirmed_from?: number;
  limit?: number;
  cursor?: string;
}

export interface CreateRefundInput {
  invoice_id: string;
  mode: PaymosRefundMode;
  external_order_id: string;
}

export interface Refund {
  withdrawal_id: string;
  invoice_id: string;
  project_id: string;
  type: "refund";
  mode: PaymosRefundMode;
  external_order_id: string;
  status: PaymosWithdrawalStatus;
  is_final: boolean;
  is_test: boolean;
  amount: string;
  fee?: string;
  currency: string;
  network: PaymosDepositNetwork | (string & {});
  destination_address: string;
  first_sender: string;
  tx_hash?: string;
  explorer_url?: string;
  created_at: number;
  completed_at?: number;
  failed_at?: number;
  cancelled_at?: number;
}

export interface RefundListPage {
  items: Refund[];
  next_cursor: string | null;
}

export interface ListRefundsParams {
  invoice_id?: string;
  status?: readonly PaymosWithdrawalStatus[];
  created_from?: string;
  created_to?: string;
  cursor?: string;
  limit?: number;
}

export interface Balance {
  currency: string;
  available: string;
}

export interface CreateWithdrawalInput {
  destination_address: string;
  network: PaymosWithdrawalNetwork | "TRON" | "ETH" | "BSC" | "AVALANCHE" | "SOLANA" | (string & {});
  currency: string;
  amount: string;
  external_order_id: string;
}

export interface Withdrawal {
  withdrawal_id: string;
  external_order_id: string;
  status: PaymosWithdrawalStatus;
  is_final: boolean;
  is_test: boolean;
  amount: string;
  fee?: string;
  currency: string;
  network: PaymosWithdrawalNetwork | (string & {});
  destination_address: string;
  tx_hash?: string;
  explorer_url?: string;
  created_at: number;
  completed_at?: number;
  failed_at?: number;
  cancelled_at?: number;
}

export type WithdrawalListItem = Omit<Withdrawal, "tx_hash" | "explorer_url">;

export interface WithdrawalListPage {
  items: WithdrawalListItem[];
  next_cursor: string | null;
}

export interface ListWithdrawalsParams {
  status?: readonly PaymosWithdrawalStatus[];
  external_order_id?: string;
  created_from?: number;
  created_to?: number;
  cursor?: string;
  limit?: number;
}

export interface ServerTimeResponse {
  server_time: number;
}

export interface RetryOptions {
  maxRetries?: number;
  baseDelayMs?: number;
  maxRetryDelayMs?: number;
}

export interface PaymosEdgeClientOptions {
  /** Paymos Payment API key (`pk_test_*` / `pk_live_*`), or a Payout key (`rk_*`) for payout-only clients. */
  apiKey?: string;
  /** Paymos API secret (`sk_*`) matching `apiKey`. */
  apiSecret?: string;
  /** Optional dedicated Paymos Payout API key (`rk_test_*` / `rk_live_*`) for balances and withdrawals. */
  payoutApiKey?: string;
  /** Optional dedicated Paymos Payout API secret (`sk_*`) matching `payoutApiKey`. */
  payoutApiSecret?: string;
  /** Paymos Merchant API v1 base URL. Defaults to `"https://api.paymos.io"`. */
  baseUrl?: string;
  /** Allow loopback `http://` base URLs (`localhost`, `127.0.0.1`, `[::1]`) for local tests only. */
  allowInsecureHttp?: boolean;
  /** Per-attempt HTTP timeout in milliseconds. Defaults to `20000`. */
  timeoutMs?: number;
  /** Maximum response body size in bytes before aborting. Defaults to `2097152` (2 MiB). */
  maxResponseBytes?: number;
  /** Retry configuration, or `false` to disable retries. */
  retry?: RetryOptions | false;
  /** Custom Fetch implementation (defaults to `globalThis.fetch`). */
  fetch?: typeof globalThis.fetch;
  /** Custom clock returning Unix milliseconds (defaults to `Date.now`). */
  clock?: () => number;
  /** Custom sleep implementation for retry backoff. */
  sleep?: (ms: number, signal?: AbortSignal) => Promise<void>;
}

export interface RequestCallOptions {
  signal?: AbortSignal;
}

export interface RawRequestOptions {
  body?: unknown;
  query?: string;
  signal?: AbortSignal;
  credentialKind?: "payment" | "payout";
  authenticated?: boolean;
}

const INVALID_API_KEY_RE = /[\u0000-\u001f\u007f\s:]/;
const CONTROL_CHARS_RE = /[\u0000-\u001f\u007f]/;
const ENCODED_TRAVERSAL_RE = /%(?:2e|2f|5c|00|0a|0d|3f|23)/i;
const NON_NEGATIVE_DECIMAL_RE = /^(?:0|[1-9]\d{0,19})(?:\.\d{1,18})?$/;
const PAYMENT_KEY_PREFIX_RE = /^pk_/i;
const PAYOUT_KEY_PREFIX_RE = /^rk_/i;
const TEST_ENV_KEY_RE = /^(?:pk|rk)_test_/i;
const LIVE_ENV_KEY_RE = /^(?:pk|rk)_live_/i;
const FORBIDDEN_REFUND_FIELDS = [
  "amount",
  "currency",
  "network",
  "destination_address",
  "address",
  "parts",
] as const;
const CUSTOM_INSPECT_SYMBOL = Symbol.for("nodejs.util.inspect.custom");
const responseTextDecoder = new TextDecoder("utf-8");

export function isValidNonNegativeDecimalAmount(value: string): boolean {
  if (typeof value !== "string") return false;
  const trimmed = value.trim();
  if (!NON_NEGATIVE_DECIMAL_RE.test(trimmed)) {
    return false;
  }
  return Number.isFinite(Number(trimmed));
}

export function isValidDecimalAmount(value: string): boolean {
  if (!isValidNonNegativeDecimalAmount(value)) {
    return false;
  }
  return /[1-9]/.test(value.trim());
}

function validateApiKey(value: unknown, fieldName: string): string {
  if (typeof value !== "string" || value.length === 0 || INVALID_API_KEY_RE.test(value)) {
    throw new PaymosConfigurationError(
      `${fieldName} must be a non-empty string without whitespace, control characters, or ':'.`,
    );
  }
  return value;
}

function validateApiSecret(value: unknown, fieldName: string): string {
  if (typeof value !== "string" || value.trim() === "" || CONTROL_CHARS_RE.test(value)) {
    throw new PaymosConfigurationError(
      `${fieldName} must be a non-empty string without control characters.`,
    );
  }
  return value;
}

function detectKeyEnvironment(apiKey: string): "test" | "live" | null {
  if (TEST_ENV_KEY_RE.test(apiKey)) return "test";
  if (LIVE_ENV_KEY_RE.test(apiKey)) return "live";
  return null;
}

function isIdempotentMethod(method: string): boolean {
  return method === "GET" || method === "HEAD" || method === "OPTIONS";
}

function shouldRetryStatus(method: string, status: number): boolean {
  if (!isIdempotentMethod(method)) {
    return false;
  }
  return status === 429 || (status >= 500 && status <= 599);
}

function backoffMs(baseDelayMs: number, attempt: number, maxRetryDelayMs: number): number {
  const computed = baseDelayMs * 2 ** Math.max(0, attempt - 1);
  if (!Number.isFinite(computed) || computed > maxRetryDelayMs) {
    return maxRetryDelayMs;
  }
  return Math.max(0, computed);
}

function createAbortError(signal?: AbortSignal): Error {
  const reason = signal?.reason;
  if (reason instanceof Error && reason.name === "AbortError") {
    return reason;
  }
  const error = new Error("The operation was aborted.");
  error.name = "AbortError";
  return error;
}

function createTimeoutError(timeoutMs: number): Error {
  const error = new Error(`Request timed out after ${timeoutMs}ms.`);
  error.name = "TimeoutError";
  return error;
}

function defaultSleep(ms: number, signal?: AbortSignal): Promise<void> {
  if (ms <= 0) return Promise.resolve();
  if (signal?.aborted) {
    return Promise.reject(createAbortError(signal));
  }
  const boundedMs = Math.min(Math.floor(ms), MAX_TIMER_DELAY_MS);
  return new Promise((resolve, reject) => {
    const onAbort = () => {
      clearTimeout(timer);
      reject(createAbortError(signal));
    };
    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", onAbort);
      resolve();
    }, boundedMs);
    signal?.addEventListener("abort", onAbort, { once: true });
  });
}

function createAttemptSignal(
  timeoutMs: number,
  externalSignal?: AbortSignal,
): { signal: AbortSignal; cleanup: () => void } {
  const controller = new AbortController();
  const timer = setTimeout(() => {
    controller.abort(createTimeoutError(timeoutMs));
  }, timeoutMs);

  const onExternalAbort = () => {
    clearTimeout(timer);
    controller.abort(externalSignal?.reason ?? createAbortError(externalSignal));
  };

  if (externalSignal) {
    if (externalSignal.aborted) {
      onExternalAbort();
    } else {
      externalSignal.addEventListener("abort", onExternalAbort, { once: true });
    }
  }

  return {
    signal: controller.signal,
    cleanup: () => {
      clearTimeout(timer);
      externalSignal?.removeEventListener("abort", onExternalAbort);
    },
  };
}

async function readBoundedResponseText(
  response: Response,
  maxResponseBytes: number,
): Promise<string> {
  const contentLengthHeader = response.headers.get("content-length");
  if (contentLengthHeader !== null && /^\d+$/.test(contentLengthHeader.trim())) {
    const declaredLength = Number(contentLengthHeader.trim());
    if (declaredLength > maxResponseBytes) {
      await response.body?.cancel().catch(() => undefined);
      throw new PaymosError(
        `Paymos API response exceeded maxResponseBytes limit (${maxResponseBytes} bytes).`,
      );
    }
  }

  if (response.body && typeof response.body.getReader === "function") {
    const reader = response.body.getReader();
    const chunks: Uint8Array[] = [];
    let totalBytes = 0;

    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (!value || value.byteLength === 0) continue;
        totalBytes += value.byteLength;
        if (totalBytes > maxResponseBytes) {
          await reader.cancel().catch(() => undefined);
          throw new PaymosError(
            `Paymos API response exceeded maxResponseBytes limit (${maxResponseBytes} bytes).`,
          );
        }
        chunks.push(value);
      }
    } finally {
      reader.releaseLock();
    }

    if (totalBytes === 0) return "";
    const combined = new Uint8Array(totalBytes);
    let offset = 0;
    for (const chunk of chunks) {
      combined.set(chunk, offset);
      offset += chunk.byteLength;
    }
    return responseTextDecoder.decode(combined);
  }

  const buffer = new Uint8Array(await response.arrayBuffer());
  if (buffer.byteLength > maxResponseBytes) {
    throw new PaymosError(
      `Paymos API response exceeded maxResponseBytes limit (${maxResponseBytes} bytes).`,
    );
  }
  return buffer.byteLength === 0 ? "" : responseTextDecoder.decode(buffer);
}

function formatError(error: unknown, secrets: readonly string[]): string {
  const raw = error instanceof Error ? error.message : String(error);
  return redactSecrets(raw, secrets);
}

function requireNonEmptyField(value: unknown, fieldName: string): string {
  if (typeof value !== "string" || value.trim() === "") {
    throw new TypeError(`${fieldName} must be a non-empty string.`);
  }
  return value.trim();
}

function validateReason(reason: unknown): string {
  if (typeof reason !== "string" || reason.trim().length === 0 || reason.length > 500) {
    throw new TypeError(
      "Cancellation reason must be a non-empty string of 1 to 500 UTF-16 code units.",
    );
  }
  return reason.trim();
}

export function normalizeInvoiceProduct(product: InvoiceProduct): InvoiceProduct {
  if (product === null || typeof product !== "object" || Array.isArray(product)) {
    throw new TypeError("Each invoice product item must be an object.");
  }
  if (typeof product.title !== "string" || product.title.trim() === "") {
    throw new TypeError("Invoice product title must be a non-empty string.");
  }
  if (!Number.isSafeInteger(product.quantity) || product.quantity < 1) {
    throw new TypeError("Invoice product quantity must be a positive integer.");
  }
  if (
    typeof product.unit_amount !== "string" ||
    !isValidNonNegativeDecimalAmount(product.unit_amount)
  ) {
    throw new TypeError("Invoice product unit_amount must be a non-negative decimal string.");
  }
  const normalized: InvoiceProduct = {
    title: product.title.trim(),
    quantity: product.quantity,
    unit_amount: product.unit_amount.trim(),
  };
  if (product.description !== undefined && product.description !== null) {
    if (typeof product.description !== "string") {
      throw new TypeError("Invoice product description must be a string or null.");
    }
    normalized.description = product.description;
  }
  return normalized;
}

interface CredentialPair {
  readonly apiKey: string;
  readonly apiSecret: string;
}

/**
 * Runtime-portable Paymos Merchant API v1 client built exclusively on Web Standards
 * (`crypto.subtle`, `fetch`, `Headers`, `AbortController`, `TextEncoder`/`TextDecoder`)
 * for Supabase Edge Functions (Deno) and Node.js 20+.
 */
export class PaymosEdgeClient {
  readonly #paymentCreds: CredentialPair | null;
  readonly #payoutCreds: CredentialPair | null;
  readonly baseUrl: string;
  readonly #timeoutMs: number;
  readonly #maxResponseBytes: number;
  readonly #maxRetries: number;
  readonly #baseDelayMs: number;
  readonly #maxRetryDelayMs: number;
  readonly #fetchImpl: typeof globalThis.fetch;
  readonly #clock: () => number;
  readonly #sleep: (ms: number, signal?: AbortSignal) => Promise<void>;

  constructor(options: PaymosEdgeClientOptions) {
    if (!options || typeof options !== "object") {
      throw new PaymosConfigurationError("PaymosEdgeClient options are required.");
    }

    const hasPrimaryKey = options.apiKey !== undefined;
    const hasPrimarySecret = options.apiSecret !== undefined;
    if (hasPrimaryKey !== hasPrimarySecret) {
      throw new PaymosConfigurationError("apiKey and apiSecret must be provided together.");
    }

    const hasPayoutKey = options.payoutApiKey !== undefined;
    const hasPayoutSecret = options.payoutApiSecret !== undefined;
    if (hasPayoutKey !== hasPayoutSecret) {
      throw new PaymosConfigurationError(
        "payoutApiKey and payoutApiSecret must be provided together.",
      );
    }

    if (!hasPrimaryKey && !hasPayoutKey) {
      throw new PaymosConfigurationError(
        "Provide apiKey/apiSecret (Payment pk_*) and/or payoutApiKey/payoutApiSecret (Payout rk_*).",
      );
    }

    let paymentCreds: CredentialPair | null = null;
    let payoutCreds: CredentialPair | null = null;

    if (hasPrimaryKey) {
      const apiKey = validateApiKey(options.apiKey, "apiKey");
      const apiSecret = validateApiSecret(options.apiSecret, "apiSecret");
      if (PAYOUT_KEY_PREFIX_RE.test(apiKey)) {
        if (hasPayoutKey) {
          throw new PaymosConfigurationError(
            "apiKey must be a Payment key (pk_*) when payoutApiKey is also configured.",
          );
        }
        payoutCreds = { apiKey, apiSecret };
      } else {
        paymentCreds = { apiKey, apiSecret };
      }
    }

    if (hasPayoutKey) {
      const payoutApiKey = validateApiKey(options.payoutApiKey, "payoutApiKey");
      const payoutApiSecret = validateApiSecret(options.payoutApiSecret, "payoutApiSecret");
      if (PAYMENT_KEY_PREFIX_RE.test(payoutApiKey)) {
        throw new PaymosConfigurationError(
          "payoutApiKey must be a Payout key (rk_test_* or rk_live_*), not a Payment key (pk_*).",
        );
      }
      payoutCreds = { apiKey: payoutApiKey, apiSecret: payoutApiSecret };
    }

    if (paymentCreds && payoutCreds) {
      const paymentEnv = detectKeyEnvironment(paymentCreds.apiKey);
      const payoutEnv = detectKeyEnvironment(payoutCreds.apiKey);
      if (paymentEnv !== null && payoutEnv !== null && paymentEnv !== payoutEnv) {
        throw new PaymosConfigurationError(
          "Payment and Payout API keys must belong to the same environment (both test or both live).",
        );
      }
    }

    this.#paymentCreds = paymentCreds;
    this.#payoutCreds = payoutCreds;

    this.baseUrl = normalizeBaseUrl(options.baseUrl ?? PAYMOS_API_BASE_URL, {
      allowInsecureHttp: options.allowInsecureHttp,
    });

    this.#timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    if (
      !Number.isSafeInteger(this.#timeoutMs) ||
      this.#timeoutMs <= 0 ||
      this.#timeoutMs > MAX_TIMER_DELAY_MS
    ) {
      throw new PaymosConfigurationError(
        `timeoutMs must be a positive integer up to ${MAX_TIMER_DELAY_MS}.`,
      );
    }

    this.#maxResponseBytes = options.maxResponseBytes ?? DEFAULT_MAX_RESPONSE_BYTES;
    if (!Number.isSafeInteger(this.#maxResponseBytes) || this.#maxResponseBytes <= 0) {
      throw new PaymosConfigurationError("maxResponseBytes must be a positive integer.");
    }

    this.#maxRetries = options.retry === false ? 0 : (options.retry?.maxRetries ?? 2);
    this.#baseDelayMs = options.retry === false ? 0 : (options.retry?.baseDelayMs ?? 150);
    this.#maxRetryDelayMs =
      options.retry === false
        ? 0
        : (options.retry?.maxRetryDelayMs ?? DEFAULT_MAX_RETRY_DELAY_MS);
    if (!Number.isSafeInteger(this.#maxRetries) || this.#maxRetries < 0) {
      throw new PaymosConfigurationError("retry.maxRetries must be a non-negative integer.");
    }
    if (
      !Number.isSafeInteger(this.#baseDelayMs) ||
      this.#baseDelayMs < 0 ||
      this.#baseDelayMs > MAX_TIMER_DELAY_MS
    ) {
      throw new PaymosConfigurationError(
        `retry.baseDelayMs must be a non-negative integer up to ${MAX_TIMER_DELAY_MS}.`,
      );
    }
    if (
      !Number.isSafeInteger(this.#maxRetryDelayMs) ||
      this.#maxRetryDelayMs < 0 ||
      this.#maxRetryDelayMs > MAX_TIMER_DELAY_MS
    ) {
      throw new PaymosConfigurationError(
        `retry.maxRetryDelayMs must be a non-negative integer up to ${MAX_TIMER_DELAY_MS}.`,
      );
    }

    const fetchImpl =
      options.fetch ??
      (typeof globalThis.fetch === "function" ? globalThis.fetch.bind(globalThis) : undefined);
    if (typeof fetchImpl !== "function") {
      throw new PaymosConfigurationError("A Web Fetch implementation is required.");
    }
    this.#fetchImpl = fetchImpl;
    this.#clock = options.clock ?? Date.now;
    this.#sleep = options.sleep ?? defaultSleep;
  }

  get hasPaymentCredentials(): boolean {
    return this.#paymentCreds !== null;
  }

  get hasPayoutCredentials(): boolean {
    return this.#payoutCreds !== null;
  }

  #allSecrets(): string[] {
    const secrets: string[] = [];
    if (this.#paymentCreds) {
      secrets.push(this.#paymentCreds.apiSecret, this.#paymentCreds.apiKey);
    }
    if (this.#payoutCreds) {
      secrets.push(this.#payoutCreds.apiSecret, this.#payoutCreds.apiKey);
    }
    return secrets;
  }

  #resolveCredentials(kind: "payment" | "payout" | "any"): CredentialPair {
    if (kind === "payment") {
      if (this.#paymentCreds) return this.#paymentCreds;
      throw new PaymosConfigurationError(
        "Payment endpoints require a Paymos Payment API key (pk_test_* or pk_live_*).",
      );
    }
    if (kind === "payout") {
      if (this.#payoutCreds) return this.#payoutCreds;
      throw new PaymosConfigurationError(
        "Payout endpoints require a Paymos Payout API key (rk_test_* or rk_live_*). Configure payoutApiKey and payoutApiSecret.",
      );
    }
    const creds = this.#paymentCreds ?? this.#payoutCreds;
    if (!creds) {
      throw new PaymosConfigurationError("No Paymos API credentials configured.");
    }
    return creds;
  }

  toJSON(): Record<string, unknown> {
    return {
      baseUrl: this.baseUrl,
      hasPaymentCredentials: this.hasPaymentCredentials,
      hasPayoutCredentials: this.hasPayoutCredentials,
      timeoutMs: this.#timeoutMs,
      maxResponseBytes: this.#maxResponseBytes,
    };
  }

  [CUSTOM_INSPECT_SYMBOL](): Record<string, unknown> {
    return this.toJSON();
  }

  /**
   * Executes a signed HTTP request against Paymos Merchant API v1 (`/v1/*`).
   * Uses `redirect: "manual"` and rejects all redirects fail-closed.
   * Retries ONLY idempotent methods (`GET`, `HEAD`, `OPTIONS`) on 5xx, 429, and transport errors.
   */
  async request<T>(method: string, path: string, options?: RawRequestOptions): Promise<T> {
    if (
      typeof method !== "string" ||
      method.length === 0 ||
      /[\u0000-\u001f\u007f\s]/.test(method) ||
      !/^[A-Za-z]+$/.test(method)
    ) {
      throw new TypeError(
        "HTTP method must be a non-empty ASCII token without whitespace or control characters.",
      );
    }
    if (
      typeof path !== "string" ||
      !path.startsWith("/") ||
      /[?#\\\s\u0000-\u001f\u007f]/.test(path) ||
      /(?:^|\/)\.\.?(?:\/|$)/.test(path) ||
      ENCODED_TRAVERSAL_RE.test(path)
    ) {
      throw new TypeError(
        "Request path must start with '/' and must not contain traversal segments, backslashes, '?', '#', whitespace, or control characters.",
      );
    }

    const authenticated = options?.authenticated !== false;
    const creds = authenticated ? this.#resolveCredentials(options?.credentialKind ?? "any") : null;
    const secrets = this.#allSecrets();
    const upperMethod = method.toUpperCase();
    const query = normalizeRawQueryString(options?.query);

    const bodyText = options?.body === undefined ? "" : JSON.stringify(options.body);
    const externalSignal = options?.signal;
    const url = `${this.baseUrl}${path}${query}`;
    let attempt = 0;

    while (true) {
      if (externalSignal?.aborted) {
        throw createAbortError(externalSignal);
      }

      const headers = new Headers({
        Accept: "application/json",
        "User-Agent": PAYMOS_USER_AGENT,
      });

      if (creds) {
        const timestamp = Math.floor(this.#clock() / 1000).toString();
        const signed = await signRequest({
          apiKey: creds.apiKey,
          apiSecret: creds.apiSecret,
          timestamp,
          method: upperMethod,
          path,
          query,
          body: bodyText,
        });
        headers.set("Authorization", signed.authorization);
        headers.set(PAYMOS_TIMESTAMP_HEADER, signed.timestamp);
      }

      if (bodyText !== "") {
        headers.set("Content-Type", "application/json");
      }

      const { signal, cleanup } = createAttemptSignal(this.#timeoutMs, externalSignal);
      let retryDelayMs: number | undefined;

      try {
        const init: RequestInit = {
          method: upperMethod,
          headers,
          signal,
          redirect: "manual",
        };
        if (bodyText !== "") {
          init.body = bodyText;
        }

        const fetchFn = this.#fetchImpl;
        const response = await fetchFn(url, init);
        if (externalSignal?.aborted) {
          await response.body?.cancel().catch(() => undefined);
          throw createAbortError(externalSignal);
        }

        if (response.type === "opaqueredirect" || (response.status >= 300 && response.status < 400)) {
          await response.body?.cancel().catch(() => undefined);
          throw new PaymosError(
            `Paymos API returned an unexpected redirect (HTTP ${response.status}); redirects are disabled.`,
          );
        }

        if (shouldRetryStatus(upperMethod, response.status) && attempt < this.#maxRetries) {
          const retryAfter = parseRetryAfterMs(
            response.headers.get("retry-after"),
            this.#clock(),
            this.#maxRetryDelayMs,
          );
          await response.body?.cancel().catch(() => undefined);
          attempt += 1;
          retryDelayMs = Math.min(
            Math.max(backoffMs(this.#baseDelayMs, attempt, this.#maxRetryDelayMs), retryAfter ?? 0),
            this.#maxRetryDelayMs,
          );
        } else {
          let responseText: string;
          try {
            responseText = await readBoundedResponseText(response, this.#maxResponseBytes);
          } catch (error) {
            if (externalSignal?.aborted) {
              throw createAbortError(externalSignal);
            }
            if (error instanceof PaymosError) throw error;
            throw new PaymosError(
              `Paymos request failed while reading response: ${formatError(error, secrets)}`,
              { cause: error, secrets },
            );
          }

          if (!response.ok) {
            throw buildApiError(response.status, responseText, response.headers, secrets);
          }

          if (responseText === "") {
            return {} as T;
          }

          try {
            return JSON.parse(responseText) as T;
          } catch (error) {
            throw new PaymosError("Paymos API returned invalid JSON.", {
              cause: error,
              secrets,
            });
          }
        }
      } catch (error) {
        if (externalSignal?.aborted) {
          throw createAbortError(externalSignal);
        }
        if (error instanceof PaymosError) throw error;
        if (attempt >= this.#maxRetries || !isIdempotentMethod(upperMethod)) {
          throw new PaymosError(`Paymos request failed: ${formatError(error, secrets)}`, {
            cause: error,
            secrets,
          });
        }
        attempt += 1;
        retryDelayMs = backoffMs(this.#baseDelayMs, attempt, this.#maxRetryDelayMs);
      } finally {
        cleanup();
      }

      if (retryDelayMs !== undefined && retryDelayMs > 0) {
        await this.#sleep(retryDelayMs, externalSignal);
      }
    }
  }

  // ---------------------------------------------------------------------------
  // Payment API (pk_*) — Invoices
  // ---------------------------------------------------------------------------

  createInvoice(input: CreateInvoiceInput, options?: RequestCallOptions): Promise<Invoice> {
    if (!input || typeof input !== "object") {
      throw new TypeError("Invoice input is required.");
    }
    const projectId = requireNonEmptyField(input.project_id, "project_id");
    const amount = requireNonEmptyField(input.amount, "amount");
    if (!isValidDecimalAmount(amount)) {
      throw new TypeError("Invoice amount must be a positive decimal string (e.g. '47.00').");
    }
    const currency = requireNonEmptyField(input.currency, "currency").toUpperCase();
    if (
      typeof input.external_order_id !== "string" ||
      input.external_order_id.trim().length === 0 ||
      input.external_order_id.length > 128
    ) {
      throw new TypeError(
        "external_order_id must be a non-empty string of 1 to 128 UTF-16 code units.",
      );
    }
    const externalOrderId = input.external_order_id.trim();

    const payload: Record<string, unknown> = {
      project_id: projectId,
      amount,
      currency,
      external_order_id: externalOrderId,
    };

    if (input.network !== undefined && input.network !== null) {
      if (typeof input.network !== "string") {
        throw new TypeError("network must be a string or null.");
      }
      if (isPaymosAcceptedAsset(currency) && input.network.trim() !== "") {
        const normalizedNetwork = normalizePaymosNetwork(input.network);
        if (!normalizedNetwork) {
          throw new TypeError(`Unsupported Paymos deposit network: '${input.network.trim()}'.`);
        }
        payload.network = normalizedNetwork;
      }
    }

    if (input.customer_fee_percent !== undefined && input.customer_fee_percent !== null) {
      if (
        !Number.isInteger(input.customer_fee_percent) ||
        input.customer_fee_percent < 0 ||
        input.customer_fee_percent > 100
      ) {
        throw new TypeError("customer_fee_percent must be an integer between 0 and 100.");
      }
      payload.customer_fee_percent = input.customer_fee_percent;
    }

    if (input.client_id !== undefined && input.client_id !== null) {
      if (typeof input.client_id !== "string") {
        throw new TypeError("client_id must be a string or null.");
      }
      if (input.client_id.trim() !== "") {
        payload.client_id = input.client_id.trim();
      }
    }

    if (input.products !== undefined) {
      if (input.products === null) {
        payload.products = null;
      } else if (Array.isArray(input.products)) {
        if (input.products.length < 1 || input.products.length > 50) {
          throw new TypeError("products must contain between 1 and 50 items when provided.");
        }
        payload.products = input.products.map(normalizeInvoiceProduct);
      } else {
        throw new TypeError("products must be an array or null.");
      }
    }

    return this.request<Invoice>("POST", "/v1/invoices", {
      body: payload,
      signal: options?.signal,
      credentialKind: "payment",
    });
  }

  getInvoice(invoiceId: string, options?: RequestCallOptions): Promise<Invoice> {
    const segment = encodePathSegment(invoiceId, "invoice_id");
    return this.request<Invoice>("GET", `/v1/invoices/${segment}`, {
      signal: options?.signal,
      credentialKind: "payment",
    });
  }

  listInvoices(
    params: ListInvoicesParams = {},
    options?: RequestCallOptions,
  ): Promise<InvoiceListPage> {
    const query = buildCanonicalQuery({
      project_id: params.project_id?.trim() || undefined,
      limit: params.limit,
      cursor: params.cursor,
      status: params.status && params.status.length > 0 ? params.status : undefined,
      external_order_id: params.external_order_id?.trim() || undefined,
      created_from: params.created_from,
      created_to: params.created_to,
    });
    return this.request<InvoiceListPage>("GET", "/v1/invoices", {
      query,
      signal: options?.signal,
      credentialKind: "payment",
    });
  }

  cancelInvoice(invoiceId: string, reason: string, options?: RequestCallOptions): Promise<Invoice> {
    const segment = encodePathSegment(invoiceId, "invoice_id");
    const validReason = validateReason(reason);
    return this.request<Invoice>("POST", `/v1/invoices/${segment}/cancel`, {
      body: { reason: validReason },
      signal: options?.signal,
      credentialKind: "payment",
    });
  }

  confirmInvoicePayment(
    invoiceId: string,
    input: ConfirmInvoicePaymentInput,
    options?: RequestCallOptions,
  ): Promise<Invoice> {
    const segment = encodePathSegment(invoiceId, "invoice_id");
    if (!input || typeof input !== "object") {
      throw new TypeError("Confirm invoice payment input is required.");
    }
    const currency = requireNonEmptyField(input.currency, "currency").toUpperCase();
    const rawNetwork = requireNonEmptyField(input.network, "network");
    const network = normalizePaymosNetwork(rawNetwork);
    if (!network) {
      throw new TypeError(`Unsupported Paymos deposit network: '${rawNetwork}'.`);
    }
    return this.request<Invoice>("POST", `/v1/invoices/${segment}/confirm-payment`, {
      body: { currency, network },
      signal: options?.signal,
      credentialKind: "payment",
    });
  }

  // ---------------------------------------------------------------------------
  // Payment API (pk_*) — Refunds
  // ---------------------------------------------------------------------------

  createRefund(input: CreateRefundInput, options?: RequestCallOptions): Promise<Refund> {
    if (!input || typeof input !== "object") {
      throw new TypeError("Refund input is required.");
    }
    const rawRecord = input as unknown as Record<string, unknown>;
    for (const forbidden of FORBIDDEN_REFUND_FIELDS) {
      if (rawRecord[forbidden] !== undefined) {
        throw new TypeError(
          `Refund field '${forbidden}' is rejected by the Paymos API; refund amounts and destinations are server-calculated.`,
        );
      }
    }
    const invoiceId = requireNonEmptyField(input.invoice_id, "invoice_id");
    if (input.mode !== "full" && input.mode !== "overpayment") {
      throw new TypeError("Refund mode must be 'full' or 'overpayment'.");
    }
    if (
      typeof input.external_order_id !== "string" ||
      input.external_order_id.trim().length === 0 ||
      input.external_order_id.length > 200
    ) {
      throw new TypeError(
        "Refund external_order_id must be a non-empty string of 1 to 200 UTF-16 code units.",
      );
    }

    return this.request<Refund>("POST", "/v1/refunds", {
      body: {
        invoice_id: invoiceId,
        mode: input.mode,
        external_order_id: input.external_order_id.trim(),
      },
      signal: options?.signal,
      credentialKind: "payment",
    });
  }

  getRefund(refundId: string, options?: RequestCallOptions): Promise<Refund> {
    const segment = encodePathSegment(refundId, "refund_id");
    return this.request<Refund>("GET", `/v1/refunds/${segment}`, {
      signal: options?.signal,
      credentialKind: "payment",
    });
  }

  listRefunds(
    params: ListRefundsParams = {},
    options?: RequestCallOptions,
  ): Promise<RefundListPage> {
    const query = buildCanonicalQuery({
      invoice_id: params.invoice_id?.trim() || undefined,
      status: params.status && params.status.length > 0 ? params.status : undefined,
      created_from: params.created_from,
      created_to: params.created_to,
      cursor: params.cursor,
      limit: params.limit,
    });
    return this.request<RefundListPage>("GET", "/v1/refunds", {
      query,
      signal: options?.signal,
      credentialKind: "payment",
    });
  }

  // ---------------------------------------------------------------------------
  // Payment API (pk_*) — Payment Channels & Deposits
  // ---------------------------------------------------------------------------

  createPaymentChannel(
    input: CreatePaymentChannelInput,
    options?: RequestCallOptions,
  ): Promise<PaymentChannel> {
    if (!input || typeof input !== "object") {
      throw new TypeError("Payment channel input is required.");
    }
    const projectId = requireNonEmptyField(input.project_id, "project_id");
    const externalId = requireNonEmptyField(input.external_id, "external_id");

    return this.request<PaymentChannel>("POST", "/v1/payment-channels", {
      body: { project_id: projectId, external_id: externalId },
      signal: options?.signal,
      credentialKind: "payment",
    });
  }

  getPaymentChannel(
    paymentChannelId: string,
    options?: RequestCallOptions,
  ): Promise<PaymentChannel> {
    const segment = encodePathSegment(paymentChannelId, "payment_channel_id");
    return this.request<PaymentChannel>("GET", `/v1/payment-channels/${segment}`, {
      signal: options?.signal,
      credentialKind: "payment",
    });
  }

  listPaymentChannels(
    params: ListPaymentChannelsParams = {},
    options?: RequestCallOptions,
  ): Promise<PaymentChannelListPage> {
    const query = buildCanonicalQuery({
      project_id: params.project_id?.trim() || undefined,
      external_id: params.external_id?.trim() || undefined,
      status: params.status && params.status.length > 0 ? params.status : undefined,
      limit: params.limit,
      cursor: params.cursor,
    });
    return this.request<PaymentChannelListPage>("GET", "/v1/payment-channels", {
      query,
      signal: options?.signal,
      credentialKind: "payment",
    });
  }

  listPaymentChannelDeposits(
    params: ListPaymentChannelDepositsParams = {},
    options?: RequestCallOptions,
  ): Promise<PaymentChannelDepositFeedPage> {
    const query = buildCanonicalQuery({
      project_id: params.project_id?.trim() || undefined,
      payment_channel_id: params.payment_channel_id?.trim() || undefined,
      confirmed_from: params.confirmed_from,
      limit: params.limit,
      cursor: params.cursor,
    });
    return this.request<PaymentChannelDepositFeedPage>("GET", "/v1/payment-channel-deposits", {
      query,
      signal: options?.signal,
      credentialKind: "payment",
    });
  }

  getPaymentChannelDeposit(
    depositId: string,
    options?: RequestCallOptions,
  ): Promise<PaymentChannelDeposit> {
    const segment = encodePathSegment(depositId, "deposit_id");
    return this.request<PaymentChannelDeposit>("GET", `/v1/payment-channel-deposits/${segment}`, {
      signal: options?.signal,
      credentialKind: "payment",
    });
  }

  // ---------------------------------------------------------------------------
  // Payout API (rk_*) — Balances & Withdrawals
  // ---------------------------------------------------------------------------

  getBalances(options?: RequestCallOptions): Promise<Balance[]> {
    return this.request<Balance[]>("GET", "/v1/balances", {
      signal: options?.signal,
      credentialKind: "payout",
    });
  }

  createWithdrawal(
    input: CreateWithdrawalInput,
    options?: RequestCallOptions,
  ): Promise<Withdrawal> {
    if (!input || typeof input !== "object") {
      throw new TypeError("Withdrawal input is required.");
    }
    const destinationAddress = requireNonEmptyField(
      input.destination_address,
      "destination_address",
    );
    const rawNetwork = requireNonEmptyField(input.network, "network");
    const network = normalizePaymosNetwork(rawNetwork);
    if (!network) {
      throw new TypeError(`Unsupported Paymos withdrawal network: '${rawNetwork}'.`);
    }
    if (isPaymosDepositOnlyNetwork(network)) {
      throw new TypeError(
        `Network '${network}' is deposit-only in Paymos and cannot be used for withdrawals.`,
      );
    }
    const currency = requireNonEmptyField(input.currency, "currency").toUpperCase();
    const amount = requireNonEmptyField(input.amount, "amount");
    if (!isValidDecimalAmount(amount)) {
      throw new TypeError("Withdrawal amount must be a positive decimal string (e.g. '25.00').");
    }
    if (
      typeof input.external_order_id !== "string" ||
      input.external_order_id.trim().length === 0 ||
      input.external_order_id.length > 200
    ) {
      throw new TypeError(
        "Withdrawal external_order_id must be a non-empty string of 1 to 200 UTF-16 code units.",
      );
    }
    const externalOrderId = input.external_order_id.trim();

    return this.request<Withdrawal>("POST", "/v1/withdrawals", {
      body: {
        destination_address: destinationAddress,
        network,
        currency,
        amount,
        external_order_id: externalOrderId,
      },
      signal: options?.signal,
      credentialKind: "payout",
    });
  }

  getWithdrawal(withdrawalId: string, options?: RequestCallOptions): Promise<Withdrawal> {
    const segment = encodePathSegment(withdrawalId, "withdrawal_id");
    return this.request<Withdrawal>("GET", `/v1/withdrawals/${segment}`, {
      signal: options?.signal,
      credentialKind: "payout",
    });
  }

  listWithdrawals(
    params: ListWithdrawalsParams = {},
    options?: RequestCallOptions,
  ): Promise<WithdrawalListPage> {
    const query = buildCanonicalQuery({
      status: params.status && params.status.length > 0 ? params.status : undefined,
      external_order_id: params.external_order_id?.trim() || undefined,
      created_from: params.created_from,
      created_to: params.created_to,
      cursor: params.cursor,
      limit: params.limit,
    });
    return this.request<WithdrawalListPage>("GET", "/v1/withdrawals", {
      query,
      signal: options?.signal,
      credentialKind: "payout",
    });
  }

  cancelWithdrawal(
    withdrawalId: string,
    reason: string,
    options?: RequestCallOptions,
  ): Promise<Withdrawal> {
    const segment = encodePathSegment(withdrawalId, "withdrawal_id");
    const validReason = validateReason(reason);
    return this.request<Withdrawal>("POST", `/v1/withdrawals/${segment}/cancel`, {
      body: { reason: validReason },
      signal: options?.signal,
      credentialKind: "payout",
    });
  }

  // ---------------------------------------------------------------------------
  // System API (unauthenticated)
  // ---------------------------------------------------------------------------

  getTime(options?: RequestCallOptions): Promise<ServerTimeResponse> {
    return this.request<ServerTimeResponse>("GET", "/v1/time", {
      signal: options?.signal,
      authenticated: false,
    });
  }
}
