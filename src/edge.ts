import {
  PaymosEdgeClient,
  isValidDecimalAmount,
  normalizeInvoiceProduct,
  type CreateInvoiceInput,
  type Invoice,
  type InvoiceProduct,
  type PaymosWebhookEvent,
} from "./client.js";
import {
  DEFAULT_MAX_BODY_BYTES,
  DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
  MAX_WEBHOOK_TOLERANCE_SECONDS,
  MIN_WEBHOOK_TOLERANCE_SECONDS,
  PAYMOS_WEBHOOK_SIGNATURE_HEADER,
  normalizePaymosNetwork,
} from "./constants.js";
import { parseWebhookSignatureHeader, verifyWebhookSignature } from "./crypto.js";
import {
  PaymosApiError,
  PaymosConfigurationError,
  PaymosEnvironmentMismatchError,
  createProblemResponse,
  redactSecrets,
  type PaymosEnvironment,
  type PaymosLogger,
} from "./errors.js";
import type { SupabasePaymosStore } from "./supabaseSync.js";

const strictUtf8Decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
const RFC7230_TOKEN_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
const CURRENCY_CODE_RE = /^[A-Z0-9]{2,10}$/;
const CONTROL_CHARS_RE = /[\u0000-\u001f\u007f]/;

export type PaymosEdgeHandler = (request: Request) => Promise<Response>;

export type CheckoutAuthResult =
  | boolean
  | {
      readonly authorized: boolean;
      readonly clientId?: string | null;
    };

export interface PaymosCheckoutHandlerOptions {
  /** Configured `PaymosEdgeClient` or async per-request factory. */
  client: PaymosEdgeClient | (() => PaymosEdgeClient | Promise<PaymosEdgeClient>);
  /**
   * Mandatory fail-closed caller authentication callback (e.g. verifying a Supabase Auth session
   * via `supabase.auth.getUser(token)`). Returning falsy or throwing yields HTTP `401 unauthorized`.
   */
  authorizeRequest: (request: Request) => CheckoutAuthResult | Promise<CheckoutAuthResult>;
  /**
   * Optional server-pinned Paymos project identifier (`prj_*`). When set, callers cannot override
   * `project_id` unless `allowProjectIdOverride` is explicitly `true`.
   */
  defaultProjectId?: string;
  /** Permits request body `project_id` to override `defaultProjectId`. Defaults to `false`. */
  allowProjectIdOverride?: boolean;
  /**
   * Optional strict CORS allowlist of exact origins (e.g. `["https://app.example.com"]`).
   * Wildcard `"*"` is rejected at configuration time. When omitted, no CORS headers are emitted.
   */
  allowedOrigins?: readonly string[];
  /** Maximum request body size in bytes before returning HTTP `413`. Defaults to 1 MiB (`1048576`). */
  maxBodyBytes?: number;
  /** Optional `SupabasePaymosStore` used to persist newly created invoices into `paymos_invoices`. */
  store?: SupabasePaymosStore;
  /** Optional hook invoked after invoice creation (and store persistence, if configured). */
  onInvoiceCreated?: (
    invoice: Invoice,
    context: {
      readonly request: Request;
      readonly clientId?: string;
    },
  ) => void | Promise<void>;
  /** Optional server-side diagnostic logger (all secret values are redacted prior to logging). */
  logger?: PaymosLogger;
}

export interface PaymosWebhookVerificationMetadata {
  readonly timestamp: number;
  readonly matchedSignature: string;
  readonly matchedIndex: number;
  readonly signatureCount: number;
  readonly skewSeconds: number;
}

export interface PaymosWebhookContext {
  readonly request: Request;
  readonly rawBody: string;
  readonly rawBytes: Uint8Array;
  readonly verification: PaymosWebhookVerificationMetadata;
  readonly duplicate: boolean;
}

export type PaymosWebhookSecretResolver =
  | string
  | null
  | undefined
  | ((request: Request) => string | null | undefined | Promise<string | null | undefined>);

export type PersistWebhookEventResult =
  | boolean
  | { readonly duplicate?: boolean }
  | void;

export interface PaymosWebhookHandlerOptions<TData = Record<string, unknown>> {
  /**
   * Paymos webhook signing secret (`whsec_*`) or async resolver.
   * Empty, missing, or throwing secrets fail closed with uniform `401 invalid_signature`.
   */
  webhookSecret?: PaymosWebhookSecretResolver;
  /**
   * Expected Paymos environment (`"live"` or `"sandbox"`) or async resolver.
   * When omitted and `apiKey` is provided, derived from the API key prefix (`pk_live_*`/`rk_live_*`
   * -> `"live"`, `pk_test_*`/`rk_test_*` -> `"sandbox"`). Mismatches fail closed with `403 environment_mismatch`.
   */
  expectedEnvironment?:
    | PaymosEnvironment
    | null
    | undefined
    | ((
        request: Request,
      ) => PaymosEnvironment | string | null | undefined | Promise<PaymosEnvironment | string | null | undefined>);
  /**
   * Optional Paymos API key (`pk_live_*`, `pk_test_*`, `rk_live_*`, `rk_test_*`) or async resolver
   * used to derive `expectedEnvironment` when `expectedEnvironment` is not set explicitly.
   */
  apiKey?:
    | string
    | null
    | undefined
    | ((request: Request) => string | null | undefined | Promise<string | null | undefined>);
  /**
   * Optional Paymos project identifier (`prj_*`) or async resolver. When configured, events
   * carrying a missing or mismatched `data.project_id` fail closed with `403 project_mismatch`.
   */
  projectId?:
    | string
    | null
    | undefined
    | ((request: Request) => string | null | undefined | Promise<string | null | undefined>);
  /** Replay window tolerance in seconds (`0..86400`, defaults to `300`). Invalid values fail closed with `401 invalid_signature`. */
  toleranceSeconds?: number;
  /** Header carrying the Paymos signature. Defaults to `"X-Webhook-Signature"`. */
  signatureHeader?: string;
  /** Maximum raw request body size in bytes before returning HTTP `413`. Defaults to 1 MiB (`1048576`). */
  maxBodyBytes?: number;
  /** Optional deterministic reference Unix timestamp (seconds) or clock function. */
  nowSeconds?: number | (() => number);
  /** Optional `SupabasePaymosStore` for automatic `paymos_webhook_events` deduplication and `paymos_invoices` sync. */
  store?: SupabasePaymosStore;
  /**
   * Optional custom idempotent persistence hook. Return `{ duplicate: true }` or `false` to mark
   * a delivery as already processed and skip `onEvent`.
   */
  persistEvent?: (
    event: PaymosWebhookEvent<TData>,
    context: Omit<PaymosWebhookContext, "duplicate">,
  ) => PersistWebhookEventResult | Promise<PersistWebhookEventResult>;
  /**
   * Invoked after signature verification, payload validation, and idempotent persistence succeed.
   * Skipped on duplicate deliveries unless `invokeOnEventForDuplicates` is `true`.
   */
  onEvent?: (
    event: PaymosWebhookEvent<TData>,
    context: PaymosWebhookContext,
  ) => void | Promise<void>;
  /** Whether to invoke `onEvent` on duplicate `event_id` deliveries. Defaults to `false`. */
  invokeOnEventForDuplicates?: boolean;
  /** Optional server-side diagnostic logger (all secret values are redacted prior to logging). */
  logger?: PaymosLogger;
}

class PayloadTooLargeError extends Error {
  constructor() {
    super("Request payload exceeds maximum allowed size.");
    this.name = "PayloadTooLargeError";
  }
}

function logServerDiagnostic(
  logger: PaymosLogger | undefined,
  level: "warn" | "error",
  message: string,
  meta: Record<string, unknown>,
  secrets: readonly string[] = [],
): void {
  const safeMessage = redactSecrets(message, secrets);
  const safeMeta: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(meta)) {
    safeMeta[key] = typeof value === "string" ? redactSecrets(value, secrets) : value;
  }

  if (logger !== undefined) {
    const fn = logger[level];
    if (typeof fn === "function") {
      try {
        fn(safeMessage, safeMeta);
      } catch {
        // Never allow logger failures to alter HTTP responses.
      }
    }
    return;
  }

  if (typeof console !== "undefined" && typeof console[level] === "function") {
    console[level](`[@paymos/supabase] ${safeMessage}`, safeMeta);
  }
}

function diagnosticReason(cause: unknown, secrets: readonly string[] = []): string {
  const raw = cause instanceof Error ? cause.message : String(cause);
  return redactSecrets(raw, secrets);
}

async function cancelBodySafely(request: Request): Promise<void> {
  if (request.body && !request.bodyUsed) {
    await request.body.cancel().catch(() => undefined);
  }
}

async function readBoundedRawBytes(request: Request, maxBodyBytes: number): Promise<Uint8Array> {
  const contentLengthHeader = request.headers.get("content-length");
  if (contentLengthHeader !== null && /^\d+$/.test(contentLengthHeader.trim())) {
    if (Number(contentLengthHeader.trim()) > maxBodyBytes) {
      await cancelBodySafely(request);
      throw new PayloadTooLargeError();
    }
  }

  if (request.body && typeof request.body.getReader === "function") {
    const reader = request.body.getReader();
    const chunks: Uint8Array[] = [];
    let totalBytes = 0;

    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (!value || value.byteLength === 0) continue;
        totalBytes += value.byteLength;
        if (totalBytes > maxBodyBytes) {
          await reader.cancel().catch(() => undefined);
          throw new PayloadTooLargeError();
        }
        chunks.push(value);
      }
    } finally {
      reader.releaseLock();
    }

    const combined = new Uint8Array(totalBytes);
    let offset = 0;
    for (const chunk of chunks) {
      combined.set(chunk, offset);
      offset += chunk.byteLength;
    }
    return combined;
  }

  const buffer = new Uint8Array(await request.arrayBuffer());
  if (buffer.byteLength > maxBodyBytes) {
    throw new PayloadTooLargeError();
  }
  return buffer;
}

function createJsonResponse(
  status: number,
  body: Record<string, unknown>,
  extraHeaders?: HeadersInit,
): Response {
  const headers = new Headers(extraHeaders);
  headers.set("content-type", "application/json; charset=utf-8");
  headers.set("x-content-type-options", "nosniff");
  headers.set("cache-control", "no-store");
  return new Response(JSON.stringify(body), { status, headers });
}

function normalizeAllowedOrigins(origins?: readonly string[]): ReadonlySet<string> | null {
  if (origins === undefined) return null;
  if (!Array.isArray(origins)) {
    throw new PaymosConfigurationError("allowedOrigins must be an array of exact origin URLs.");
  }
  const normalized = new Set<string>();
  for (const raw of origins) {
    if (typeof raw !== "string" || raw.trim() === "" || raw.trim() === "*") {
      throw new PaymosConfigurationError(
        'allowedOrigins must contain exact origin URLs; wildcard "*" is forbidden.',
      );
    }
    let parsed: URL;
    try {
      parsed = new URL(raw.trim());
    } catch {
      throw new PaymosConfigurationError(`Invalid origin in allowedOrigins: '${raw}'.`);
    }
    if (
      (parsed.protocol !== "https:" && parsed.protocol !== "http:") ||
      parsed.username !== "" ||
      parsed.password !== "" ||
      parsed.pathname !== "/" ||
      parsed.search !== "" ||
      parsed.hash !== "" ||
      parsed.origin === "null"
    ) {
      throw new PaymosConfigurationError(
        `Origin in allowedOrigins must be a bare scheme+host(+port) origin: '${raw}'.`,
      );
    }
    normalized.add(parsed.origin);
  }
  return normalized;
}

function isValidWebhookEnvelope(value: unknown): value is PaymosWebhookEvent {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    return false;
  }
  const obj = value as Record<string, unknown>;
  if (typeof obj.event_id !== "string" || obj.event_id.trim() === "") {
    return false;
  }
  if (typeof obj.event_type !== "string" || obj.event_type.trim() === "") {
    return false;
  }
  if (
    typeof obj.version !== "number" ||
    !Number.isSafeInteger(obj.version) ||
    obj.version < 1
  ) {
    return false;
  }
  if (
    typeof obj.occurred_at !== "number" ||
    !Number.isSafeInteger(obj.occurred_at) ||
    obj.occurred_at < 0
  ) {
    return false;
  }
  if (obj.data === null || typeof obj.data !== "object" || Array.isArray(obj.data)) {
    return false;
  }
  return true;
}

/**
 * Uniform byte-identical 401 ProblemDetails response returned across ALL webhook
 * configuration, header, timestamp, and HMAC verification failures to prevent
 * unauthenticated secret-presence, tolerance, or timestamp oracles.
 */
function invalidWebhookSignatureResponse(): Response {
  return createProblemResponse(401, "invalid_signature", "Invalid Paymos webhook signature.");
}

function mapUpstreamCheckoutError(apiError: PaymosApiError, corsHeaders?: HeadersInit): Response {
  if (apiError.status === 400 || apiError.status === 422) {
    return createProblemResponse(
      400,
      "invalid_request",
      "The Paymos payment request was rejected due to invalid parameters.",
      corsHeaders,
    );
  }
  if (apiError.status === 409) {
    return createProblemResponse(
      409,
      "conflict",
      "An invoice with this external order identifier conflicts with an existing order.",
      corsHeaders,
    );
  }
  if (apiError.status === 429) {
    return createProblemResponse(
      429,
      "rate_limited",
      "Too many requests. Please try again later.",
      corsHeaders,
    );
  }
  return createProblemResponse(
    502,
    "upstream_error",
    "Unable to complete request with Paymos API.",
    corsHeaders,
  );
}

/**
 * Creates a fail-closed Supabase Edge Function handler for creating Paymos checkout invoices.
 *
 * Security invariants:
 * - Requires an explicit `authorizeRequest` callback (fails closed with `401 unauthorized`).
 * - Enforces `POST`, optional strict `allowedOrigins` CORS allowlist (no wildcard `*`),
 *   bounded 1 MiB raw body reading (`413 payload_too_large`), strict UTF-8 & input validation.
 * - Returns RFC 9457 `application/problem+json` on every error with zero exception-message leakage.
 */
export function createPaymosCheckoutHandler(
  options: PaymosCheckoutHandlerOptions,
): PaymosEdgeHandler {
  if (!options || typeof options !== "object") {
    throw new PaymosConfigurationError("createPaymosCheckoutHandler() options are required.");
  }
  if (typeof options.authorizeRequest !== "function") {
    throw new PaymosConfigurationError(
      "createPaymosCheckoutHandler() requires an explicit authorizeRequest(request) callback.",
    );
  }
  if (typeof options.client !== "function" && !(options.client instanceof PaymosEdgeClient)) {
    throw new PaymosConfigurationError(
      "createPaymosCheckoutHandler() requires a PaymosEdgeClient instance or factory function.",
    );
  }

  const maxBodyBytes = options.maxBodyBytes ?? DEFAULT_MAX_BODY_BYTES;
  if (!Number.isSafeInteger(maxBodyBytes) || maxBodyBytes < 1) {
    throw new PaymosConfigurationError(
      "createPaymosCheckoutHandler() maxBodyBytes must be a positive integer.",
    );
  }

  const allowedOrigins = normalizeAllowedOrigins(options.allowedOrigins);
  const pinnedProjectId =
    typeof options.defaultProjectId === "string" && options.defaultProjectId.trim() !== ""
      ? options.defaultProjectId.trim()
      : undefined;
  const allowProjectIdOverride = options.allowProjectIdOverride === true;

  return async (request: Request): Promise<Response> => {
    const corsHeaders = new Headers();
    const requestOrigin = request.headers.get("origin");

    if (allowedOrigins !== null) {
      corsHeaders.set("vary", "Origin");
      if (requestOrigin !== null && requestOrigin.trim() !== "") {
        if (!allowedOrigins.has(requestOrigin)) {
          await cancelBodySafely(request);
          return createProblemResponse(
            403,
            "origin_not_allowed",
            "Request origin is not allowed.",
            corsHeaders,
          );
        }
        corsHeaders.set("access-control-allow-origin", requestOrigin);
      }

      if (request.method === "OPTIONS") {
        if (!requestOrigin || !allowedOrigins.has(requestOrigin)) {
          return createProblemResponse(
            403,
            "origin_not_allowed",
            "Request origin is not allowed.",
            corsHeaders,
          );
        }
        corsHeaders.set("access-control-allow-methods", "POST, OPTIONS");
        corsHeaders.set(
          "access-control-allow-headers",
          "authorization, content-type, x-client-info, apikey",
        );
        corsHeaders.set("access-control-max-age", "600");
        return new Response(null, { status: 204, headers: corsHeaders });
      }
    }

    if (request.method !== "POST") {
      await cancelBodySafely(request);
      const headers = new Headers(corsHeaders);
      headers.set("allow", allowedOrigins !== null ? "POST, OPTIONS" : "POST");
      return createProblemResponse(
        405,
        "method_not_allowed",
        "Only POST requests are accepted on this endpoint.",
        headers,
      );
    }

    let authClientId: string | undefined;
    try {
      const authResult = await options.authorizeRequest(request);
      const isAuthorized =
        authResult === true ||
        (typeof authResult === "object" && authResult !== null && authResult.authorized === true);
      if (!isAuthorized) {
        await cancelBodySafely(request);
        return createProblemResponse(
          401,
          "unauthorized",
          "Authentication is required.",
          corsHeaders,
        );
      }
      if (
        typeof authResult === "object" &&
        authResult !== null &&
        typeof authResult.clientId === "string" &&
        authResult.clientId.trim() !== ""
      ) {
        authClientId = authResult.clientId.trim();
      }
    } catch (cause) {
      await cancelBodySafely(request);
      logServerDiagnostic(options.logger, "warn", "Checkout authorization callback failed.", {
        reason: diagnosticReason(cause),
      });
      return createProblemResponse(
        401,
        "unauthorized",
        "Authentication is required.",
        corsHeaders,
      );
    }

    const contentType = request.headers.get("content-type");
    const mediaType =
      contentType !== null ? (contentType.split(";")[0]?.trim().toLowerCase() ?? "") : "";
    if (mediaType !== "application/json") {
      await cancelBodySafely(request);
      return createProblemResponse(
        415,
        "unsupported_media_type",
        "Content-Type must be application/json.",
        corsHeaders,
      );
    }

    let rawBytes: Uint8Array;
    try {
      rawBytes = await readBoundedRawBytes(request, maxBodyBytes);
    } catch (cause) {
      if (cause instanceof PayloadTooLargeError) {
        return createProblemResponse(
          413,
          "payload_too_large",
          "Request payload exceeds the maximum allowed size.",
          corsHeaders,
        );
      }
      logServerDiagnostic(options.logger, "warn", "Failed to read checkout request body.", {
        reason: diagnosticReason(cause),
      });
      return createProblemResponse(
        400,
        "invalid_payload",
        "Invalid JSON request payload.",
        corsHeaders,
      );
    }

    let rawBody: string;
    try {
      rawBody = strictUtf8Decoder.decode(rawBytes);
    } catch {
      return createProblemResponse(
        400,
        "invalid_payload",
        "Invalid JSON request payload.",
        corsHeaders,
      );
    }

    let parsed: unknown;
    try {
      const jsonText = rawBody.startsWith("\uFEFF") ? rawBody.slice(1) : rawBody;
      parsed = JSON.parse(jsonText);
    } catch {
      return createProblemResponse(
        400,
        "invalid_payload",
        "Invalid JSON request payload.",
        corsHeaders,
      );
    }

    if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
      return createProblemResponse(
        400,
        "invalid_payload",
        "Request payload must be a JSON object.",
        corsHeaders,
      );
    }

    const body = parsed as Record<string, unknown>;

    // Validate project_id
    const requestedProjectId =
      typeof body.project_id === "string"
        ? body.project_id.trim()
        : typeof body.projectId === "string"
          ? body.projectId.trim()
          : "";
    const effectiveProjectId =
      pinnedProjectId !== undefined
        ? allowProjectIdOverride && requestedProjectId !== ""
          ? requestedProjectId
          : pinnedProjectId
        : requestedProjectId;

    if (
      effectiveProjectId === "" ||
      effectiveProjectId.length > 128 ||
      CONTROL_CHARS_RE.test(effectiveProjectId)
    ) {
      return createProblemResponse(
        400,
        "invalid_request",
        "A valid project_id is required.",
        corsHeaders,
      );
    }

    // Validate amount (strictly positive decimal string)
    if (typeof body.amount !== "string" || !isValidDecimalAmount(body.amount)) {
      return createProblemResponse(
        400,
        "invalid_amount",
        "Invoice amount must be a positive decimal string.",
        corsHeaders,
      );
    }
    const amount = body.amount.trim();

    // Validate currency
    if (
      typeof body.currency !== "string" ||
      !CURRENCY_CODE_RE.test(body.currency.trim().toUpperCase())
    ) {
      return createProblemResponse(
        400,
        "invalid_currency",
        "Invoice currency must be a valid currency or asset code.",
        corsHeaders,
      );
    }
    const currency = body.currency.trim().toUpperCase();

    // Validate optional network
    let normalizedNetwork: string | null | undefined;
    if (body.network !== undefined && body.network !== null) {
      if (typeof body.network !== "string") {
        return createProblemResponse(
          400,
          "invalid_network",
          "Deposit network must be a supported Paymos network code.",
          corsHeaders,
        );
      }
      const trimmedNetwork = body.network.trim();
      if (trimmedNetwork !== "") {
        const resolved = normalizePaymosNetwork(trimmedNetwork);
        if (!resolved) {
          return createProblemResponse(
            400,
            "invalid_network",
            "Deposit network must be a supported Paymos network code.",
            corsHeaders,
          );
        }
        normalizedNetwork = resolved;
      }
    }

    // Validate external_order_id (also accepting externalOrderId if non-conflicting)
    const snakeOrderId = body.external_order_id;
    const camelOrderId = body.externalOrderId;
    if (
      snakeOrderId !== undefined &&
      camelOrderId !== undefined &&
      snakeOrderId !== camelOrderId
    ) {
      return createProblemResponse(
        400,
        "invalid_external_order_id",
        "A valid external_order_id (1 to 128 characters) is required.",
        corsHeaders,
      );
    }
    const rawExternalOrderId = snakeOrderId !== undefined ? snakeOrderId : camelOrderId;
    if (
      typeof rawExternalOrderId !== "string" ||
      rawExternalOrderId.trim().length === 0 ||
      rawExternalOrderId.length > 128 ||
      CONTROL_CHARS_RE.test(rawExternalOrderId)
    ) {
      return createProblemResponse(
        400,
        "invalid_external_order_id",
        "A valid external_order_id (1 to 128 characters) is required.",
        corsHeaders,
      );
    }
    const externalOrderId = rawExternalOrderId.trim();

    // Validate optional customer_fee_percent
    let customerFeePercent: number | undefined;
    const rawFeePercent =
      body.customer_fee_percent !== undefined ? body.customer_fee_percent : body.customerFeePercent;
    if (rawFeePercent !== undefined && rawFeePercent !== null) {
      if (
        typeof rawFeePercent !== "number" ||
        !Number.isInteger(rawFeePercent) ||
        rawFeePercent < 0 ||
        rawFeePercent > 100
      ) {
        return createProblemResponse(
          400,
          "invalid_request",
          "customer_fee_percent must be an integer between 0 and 100.",
          corsHeaders,
        );
      }
      customerFeePercent = rawFeePercent;
    }

    // Validate optional products
    let validatedProducts: InvoiceProduct[] | null | undefined;
    if (body.products !== undefined) {
      if (body.products === null) {
        validatedProducts = null;
      } else if (Array.isArray(body.products)) {
        if (body.products.length < 1 || body.products.length > 50) {
          return createProblemResponse(
            400,
            "invalid_request",
            "products must contain between 1 and 50 valid items.",
            corsHeaders,
          );
        }
        try {
          validatedProducts = body.products.map((item) =>
            normalizeInvoiceProduct(item as InvoiceProduct),
          );
        } catch {
          return createProblemResponse(
            400,
            "invalid_request",
            "products must contain between 1 and 50 valid items.",
            corsHeaders,
          );
        }
      } else {
        return createProblemResponse(
          400,
          "invalid_request",
          "products must contain between 1 and 50 valid items.",
          corsHeaders,
        );
      }
    }

    // Prefer authenticated clientId from authorizeRequest over caller-supplied client_id
    const bodyClientId =
      typeof body.client_id === "string"
        ? body.client_id.trim()
        : typeof body.clientId === "string"
          ? body.clientId.trim()
          : undefined;
    if (
      bodyClientId !== undefined &&
      (bodyClientId.length > 200 || CONTROL_CHARS_RE.test(bodyClientId))
    ) {
      return createProblemResponse(
        400,
        "invalid_request",
        "client_id must be a valid string of up to 200 characters.",
        corsHeaders,
      );
    }
    const effectiveClientId = authClientId ?? (bodyClientId || undefined);

    const invoiceInput: CreateInvoiceInput = {
      project_id: effectiveProjectId,
      amount,
      currency,
      external_order_id: externalOrderId,
      ...(normalizedNetwork !== undefined ? { network: normalizedNetwork } : {}),
      ...(customerFeePercent !== undefined ? { customer_fee_percent: customerFeePercent } : {}),
      ...(effectiveClientId !== undefined ? { client_id: effectiveClientId } : {}),
      ...(validatedProducts !== undefined ? { products: validatedProducts } : {}),
    };

    let invoice: Invoice;
    try {
      const client =
        typeof options.client === "function" ? await options.client() : options.client;
      if (!(client instanceof PaymosEdgeClient)) {
        throw new PaymosConfigurationError("Checkout handler client factory did not return a PaymosEdgeClient.");
      }
      invoice = await client.createInvoice(invoiceInput);
    } catch (cause) {
      if (cause instanceof PaymosApiError) {
        logServerDiagnostic(options.logger, "warn", "Paymos API rejected checkout invoice creation.", {
          upstreamStatus: cause.status,
          upstreamCode: cause.code ?? "unknown",
        });
        return mapUpstreamCheckoutError(cause, corsHeaders);
      }
      logServerDiagnostic(options.logger, "error", "Unexpected error creating Paymos invoice.", {
        reason: diagnosticReason(cause),
      });
      return createProblemResponse(
        500,
        "internal_error",
        "An unexpected error occurred while creating the invoice.",
        corsHeaders,
      );
    }

    try {
      if (options.store) {
        await options.store.recordInvoice(invoice);
      }
      if (options.onInvoiceCreated) {
        await options.onInvoiceCreated(invoice, {
          request,
          ...(effectiveClientId !== undefined ? { clientId: effectiveClientId } : {}),
        });
      }
    } catch (cause) {
      logServerDiagnostic(options.logger, "error", "Failed to persist created Paymos invoice.", {
        invoiceId: invoice.invoice_id,
        reason: diagnosticReason(cause),
      });
      return createProblemResponse(
        500,
        "internal_error",
        "An unexpected error occurred while creating the invoice.",
        corsHeaders,
      );
    }

    return createJsonResponse(201, invoice as unknown as Record<string, unknown>, corsHeaders);
  };
}

function parseExpectedEnvironment(raw: unknown): PaymosEnvironment | null {
  if (raw === undefined || raw === null) {
    return null;
  }
  if (typeof raw !== "string") {
    throw new PaymosConfigurationError('expectedEnvironment must be either "live" or "sandbox".');
  }
  const trimmed = raw.trim();
  if (trimmed === "") {
    return null;
  }
  if (trimmed === "live" || trimmed === "sandbox") {
    return trimmed;
  }
  throw new PaymosConfigurationError('expectedEnvironment must be either "live" or "sandbox".');
}

function deriveEnvironmentFromApiKey(rawKey: unknown): PaymosEnvironment | null {
  if (rawKey === undefined || rawKey === null) {
    return null;
  }
  if (typeof rawKey !== "string") {
    throw new PaymosConfigurationError("apiKey must be a string.");
  }
  const trimmed = rawKey.trim();
  if (trimmed === "") {
    return null;
  }
  if (
    (trimmed.startsWith("pk_live_") && trimmed.length > "pk_live_".length) ||
    (trimmed.startsWith("rk_live_") && trimmed.length > "rk_live_".length)
  ) {
    return "live";
  }
  if (
    (trimmed.startsWith("pk_test_") && trimmed.length > "pk_test_".length) ||
    (trimmed.startsWith("rk_test_") && trimmed.length > "rk_test_".length)
  ) {
    return "sandbox";
  }
  throw new PaymosConfigurationError(
    'apiKey must start with "pk_live_", "pk_test_", "rk_live_", or "rk_test_".',
    { secrets: [trimmed] },
  );
}

/**
 * Creates a fail-closed Supabase Edge Function handler for Paymos webhook deliveries.
 *
 * Security invariants:
 * - Enforces `POST` (`405 method_not_allowed`) and bounded 1 MiB raw body reading (`413 payload_too_large`).
 * - Returns byte-identical `401 invalid_signature` RFC 9457 `ProblemDetails` across missing/empty
 *   secret, bad tolerance, invalid clock, missing/malformed header, stale timestamp, and HMAC
 *   mismatch (logging redacted diagnostics server-side ONLY).
 * - Validates strict UTF-8, JSON object shape, Paymos envelope, and strict boolean `data.is_test`
 *   (`400 invalid_payload`).
 * - Enforces active environment (`expectedEnvironment` / `apiKey` / `store.expectedEnvironment`)
 *   with `403 environment_mismatch` and optional `projectId` binding with `403 project_mismatch`.
 * - Supports idempotent Postgres deduplication (`store` / `persistEvent`) and returns `200 {"received":true}`.
 */
export function createPaymosWebhookHandler<TData = Record<string, unknown>>(
  options: PaymosWebhookHandlerOptions<TData>,
): PaymosEdgeHandler {
  if (!options || typeof options !== "object") {
    throw new PaymosConfigurationError("createPaymosWebhookHandler() options are required.");
  }

  const maxBodyBytes = options.maxBodyBytes ?? DEFAULT_MAX_BODY_BYTES;
  if (!Number.isSafeInteger(maxBodyBytes) || maxBodyBytes < 1) {
    throw new PaymosConfigurationError(
      "createPaymosWebhookHandler() maxBodyBytes must be a positive integer.",
    );
  }

  const staticEnvCandidates = new Set<PaymosEnvironment>();
  if (
    options.expectedEnvironment !== undefined &&
    options.expectedEnvironment !== null &&
    typeof options.expectedEnvironment !== "function"
  ) {
    if (options.expectedEnvironment !== "live" && options.expectedEnvironment !== "sandbox") {
      throw new PaymosConfigurationError(
        'createPaymosWebhookHandler() expectedEnvironment must be either "live" or "sandbox".',
      );
    }
    staticEnvCandidates.add(options.expectedEnvironment);
  }
  if (
    options.apiKey !== undefined &&
    options.apiKey !== null &&
    typeof options.apiKey !== "function"
  ) {
    const derived = deriveEnvironmentFromApiKey(options.apiKey);
    if (derived !== null) {
      staticEnvCandidates.add(derived);
    }
  }
  if (options.store?.expectedEnvironment !== undefined) {
    staticEnvCandidates.add(options.store.expectedEnvironment);
  }
  if (staticEnvCandidates.size > 1) {
    throw new PaymosConfigurationError(
      "createPaymosWebhookHandler() expectedEnvironment, apiKey, and store.expectedEnvironment must agree.",
    );
  }
  if (
    options.projectId !== undefined &&
    options.projectId !== null &&
    typeof options.projectId !== "function"
  ) {
    if (typeof options.projectId !== "string" || options.projectId.trim() === "") {
      throw new PaymosConfigurationError(
        "createPaymosWebhookHandler() projectId must be a non-empty string.",
      );
    }
  }

  return async (request: Request): Promise<Response> => {
    // 1. Enforce POST method first.
    if (request.method !== "POST") {
      await cancelBodySafely(request);
      return createProblemResponse(
        405,
        "method_not_allowed",
        "Only POST requests are accepted on this endpoint.",
        { allow: "POST" },
      );
    }

    // 2. Enforce strict bounded raw body reading (both Content-Length and chunked streams)
    // BEFORE reading secret, tolerance, clock, or signature headers so unauthenticated callers
    // cannot use 413 vs 401 behavior as a secret-presence, tolerance, or clock oracle.
    let rawBytes: Uint8Array;
    try {
      rawBytes = await readBoundedRawBytes(request, maxBodyBytes);
    } catch (cause) {
      if (cause instanceof PayloadTooLargeError) {
        return createProblemResponse(
          413,
          "payload_too_large",
          "Webhook payload exceeds the maximum allowed size.",
        );
      }
      logServerDiagnostic(options.logger, "warn", "Unable to read webhook request body stream.", {
        reason: diagnosticReason(cause),
      });
      return createProblemResponse(400, "invalid_payload", "Invalid Paymos webhook payload.");
    }

    // 3. Resolve/validate secret, tolerance, header name, reference clock, header syntax,
    // timestamp skew, and HMAC-SHA256 over exact raw bytes. Every failure returns the
    // byte-identical 401 invalid_signature response.
    let resolvedSecret: string | null | undefined;
    try {
      resolvedSecret =
        typeof options.webhookSecret === "function"
          ? await options.webhookSecret(request)
          : options.webhookSecret;
    } catch (cause) {
      logServerDiagnostic(options.logger, "error", "Webhook secret resolver threw an error.", {
        reason: diagnosticReason(cause),
      });
      return invalidWebhookSignatureResponse();
    }

    const secretRedactionList =
      typeof resolvedSecret === "string" && resolvedSecret.length > 0 ? [resolvedSecret] : [];

    if (typeof resolvedSecret !== "string" || resolvedSecret.trim() === "") {
      logServerDiagnostic(options.logger, "error", "Webhook signing secret is not configured.", {
        code: "empty_secret",
      });
      return invalidWebhookSignatureResponse();
    }

    const toleranceSeconds = options.toleranceSeconds ?? DEFAULT_WEBHOOK_TOLERANCE_SECONDS;
    if (
      typeof toleranceSeconds !== "number" ||
      !Number.isSafeInteger(toleranceSeconds) ||
      toleranceSeconds < MIN_WEBHOOK_TOLERANCE_SECONDS ||
      toleranceSeconds > MAX_WEBHOOK_TOLERANCE_SECONDS
    ) {
      logServerDiagnostic(
        options.logger,
        "error",
        "Webhook replay tolerance configuration is invalid.",
        { code: "invalid_tolerance" },
      );
      return invalidWebhookSignatureResponse();
    }

    const headerName = options.signatureHeader ?? PAYMOS_WEBHOOK_SIGNATURE_HEADER;
    if (typeof headerName !== "string" || !RFC7230_TOKEN_RE.test(headerName)) {
      logServerDiagnostic(
        options.logger,
        "error",
        "Webhook signatureHeader configuration is invalid.",
        { code: "invalid_header_config" },
      );
      return invalidWebhookSignatureResponse();
    }

    let nowSeconds: number;
    if (typeof options.nowSeconds === "function") {
      try {
        nowSeconds = options.nowSeconds();
      } catch (cause) {
        logServerDiagnostic(
          options.logger,
          "error",
          "Webhook reference clock threw an error.",
          { code: "invalid_timestamp", reason: diagnosticReason(cause, secretRedactionList) },
          secretRedactionList,
        );
        return invalidWebhookSignatureResponse();
      }
    } else {
      nowSeconds = options.nowSeconds ?? Math.floor(Date.now() / 1000);
    }

    if (typeof nowSeconds !== "number" || !Number.isSafeInteger(nowSeconds) || nowSeconds < 0) {
      logServerDiagnostic(
        options.logger,
        "error",
        "Webhook reference clock returned invalid timestamp.",
        { code: "invalid_timestamp" },
      );
      return invalidWebhookSignatureResponse();
    }

    const signatureHeader = request.headers.get(headerName);
    if (!signatureHeader || signatureHeader.trim() === "") {
      logServerDiagnostic(options.logger, "warn", "Webhook delivery missing signature header.", {
        code: "missing_signature",
      });
      return invalidWebhookSignatureResponse();
    }

    const parsedHeader = parseWebhookSignatureHeader(signatureHeader);
    if (!parsedHeader) {
      logServerDiagnostic(
        options.logger,
        "warn",
        "Webhook delivery has malformed signature header.",
        { code: "malformed_header" },
      );
      return invalidWebhookSignatureResponse();
    }

    const preCheckSkew = Math.abs(nowSeconds - parsedHeader.timestamp);
    if (preCheckSkew > toleranceSeconds) {
      logServerDiagnostic(
        options.logger,
        "warn",
        "Webhook timestamp outside replay tolerance window.",
        {
          code: "timestamp_skew",
          skewSeconds: preCheckSkew,
          toleranceSeconds,
        },
      );
      return invalidWebhookSignatureResponse();
    }

    // Verify HMAC-SHA256 over exact raw bytes (constant-time dual-v1 rotation support).
    let verification: Awaited<ReturnType<typeof verifyWebhookSignature>>;
    try {
      verification = await verifyWebhookSignature({
        secret: resolvedSecret,
        signatureHeader,
        rawBody: rawBytes,
        nowSeconds,
        toleranceSeconds,
      });
    } catch (cause) {
      logServerDiagnostic(
        options.logger,
        "error",
        "Unexpected error during webhook signature verification.",
        { reason: diagnosticReason(cause, secretRedactionList) },
        secretRedactionList,
      );
      return invalidWebhookSignatureResponse();
    }

    if (!verification.valid) {
      logServerDiagnostic(
        options.logger,
        "warn",
        "Webhook signature verification failed.",
        {
          code: verification.reason,
          skewSeconds: verification.skewSeconds,
        },
        secretRedactionList,
      );
      return invalidWebhookSignatureResponse();
    }

    // Strict UTF-8 decoding, JSON object parsing, and Paymos webhook envelope validation.
    let rawBody: string;
    try {
      rawBody = strictUtf8Decoder.decode(rawBytes);
    } catch {
      logServerDiagnostic(options.logger, "warn", "Verified webhook body is not valid UTF-8.", {
        code: "invalid_utf8",
      });
      return createProblemResponse(400, "invalid_payload", "Invalid Paymos webhook payload.");
    }

    let parsed: unknown;
    try {
      const jsonText = rawBody.startsWith("\uFEFF") ? rawBody.slice(1) : rawBody;
      parsed = JSON.parse(jsonText);
    } catch {
      logServerDiagnostic(options.logger, "warn", "Verified webhook body is not valid JSON.", {
        code: "invalid_json",
      });
      return createProblemResponse(400, "invalid_payload", "Invalid Paymos webhook payload.");
    }

    if (!isValidWebhookEnvelope(parsed)) {
      logServerDiagnostic(
        options.logger,
        "warn",
        "Verified webhook payload failed Paymos envelope validation.",
        { code: "invalid_envelope" },
      );
      return createProblemResponse(400, "invalid_payload", "Invalid Paymos webhook payload.");
    }

    const event = parsed as PaymosWebhookEvent<TData>;
    const eventData = event.data as Record<string, unknown>;
    if (typeof eventData.is_test !== "boolean") {
      logServerDiagnostic(
        options.logger,
        "warn",
        "Verified Paymos webhook payload is missing a strict boolean data.is_test field.",
        { code: "invalid_is_test", eventId: event.event_id, eventType: event.event_type },
        secretRedactionList,
      );
      return createProblemResponse(400, "invalid_payload", "Invalid Paymos webhook payload.");
    }
    const webhookIsTest: boolean = eventData.is_test;

    let effectiveEnv: PaymosEnvironment = "live";
    let resolvedProjectId: string | null = null;
    try {
      const rawExpectedEnv =
        typeof options.expectedEnvironment === "function"
          ? await options.expectedEnvironment(request)
          : options.expectedEnvironment;
      const rawApiKey =
        typeof options.apiKey === "function"
          ? await options.apiKey(request)
          : options.apiKey;
      if (typeof rawApiKey === "string" && rawApiKey.trim() !== "") {
        secretRedactionList.push(rawApiKey.trim());
      }
      const rawProjectId =
        typeof options.projectId === "function"
          ? await options.projectId(request)
          : options.projectId;

      const envCandidates = new Set<PaymosEnvironment>();
      const parsedExplicitEnv = parseExpectedEnvironment(rawExpectedEnv);
      if (parsedExplicitEnv !== null) {
        envCandidates.add(parsedExplicitEnv);
      }
      const parsedKeyEnv = deriveEnvironmentFromApiKey(rawApiKey);
      if (parsedKeyEnv !== null) {
        envCandidates.add(parsedKeyEnv);
      }
      if (options.store?.expectedEnvironment !== undefined) {
        envCandidates.add(options.store.expectedEnvironment);
      }
      if (envCandidates.size > 1) {
        throw new PaymosConfigurationError(
          "Conflicting Paymos expectedEnvironment, apiKey, and store.expectedEnvironment settings.",
        );
      }
      // Fail closed to "live" when no environment source is explicitly supplied so a
      // default handler can never accept sandbox/testnet deliveries into production.
      effectiveEnv = envCandidates.size === 1 ? ([...envCandidates][0] as PaymosEnvironment) : "live";

      if (rawProjectId !== undefined && rawProjectId !== null) {
        if (typeof rawProjectId !== "string") {
          throw new PaymosConfigurationError("projectId must be a string.");
        }
        const trimmedProjectId = rawProjectId.trim();
        if (trimmedProjectId !== "") {
          resolvedProjectId = trimmedProjectId;
        }
      }
    } catch (cause) {
      logServerDiagnostic(
        options.logger,
        "error",
        "Invalid Paymos webhook environment or project configuration.",
        {
          eventId: event.event_id,
          reason: diagnosticReason(cause, secretRedactionList),
        },
        secretRedactionList,
      );
      return createProblemResponse(
        500,
        "webhook_processing_failed",
        "Failed to process Paymos webhook event.",
      );
    }

    if (effectiveEnv !== null) {
      const expectedIsTest = effectiveEnv === "sandbox";
      if (webhookIsTest !== expectedIsTest) {
        logServerDiagnostic(
          options.logger,
          "warn",
          "Verified Paymos webhook rejected due to environment mismatch.",
          {
            code: "environment_mismatch",
            eventId: event.event_id,
            eventType: event.event_type,
            expectedEnvironment: effectiveEnv,
            webhookIsTest,
          },
          secretRedactionList,
        );
        return createProblemResponse(
          403,
          "environment_mismatch",
          "Webhook event environment does not match the configured Paymos environment.",
        );
      }
    }

    if (resolvedProjectId !== null) {
      const requiresProjectBinding =
        event.event_type.startsWith("invoice.") ||
        event.event_type.startsWith("payment_channel.") ||
        Object.prototype.hasOwnProperty.call(eventData, "project_id");
      if (requiresProjectBinding) {
        const incomingProjectId =
          typeof eventData.project_id === "string" ? eventData.project_id.trim() : "";
        if (incomingProjectId !== resolvedProjectId) {
          logServerDiagnostic(
            options.logger,
            "warn",
            "Verified Paymos webhook rejected due to project_id mismatch.",
            {
              code: "project_mismatch",
              eventId: event.event_id,
              eventType: event.event_type,
            },
            secretRedactionList,
          );
          return createProblemResponse(
            403,
            "project_mismatch",
            "Webhook event project_id does not match the configured Paymos project.",
          );
        }
      }
    }

    const baseContext: Omit<PaymosWebhookContext, "duplicate"> = {
      request,
      rawBody,
      rawBytes,
      verification: {
        timestamp: verification.timestamp,
        matchedSignature: verification.matchedSignature,
        matchedIndex: verification.matchedIndex,
        signatureCount: verification.signatureCount,
        skewSeconds: verification.skewSeconds,
      },
    };

    let hasUncommittedStoreClaim = false;
    let uncommittedClaimReceivedAt: string | undefined;
    try {
      let duplicate = false;

      if (options.store) {
        const claim = await options.store.recordWebhookEvent(event);
        if (claim.duplicate) {
          duplicate = true;
        } else if (claim.inProgress || !claim.inserted) {
          logServerDiagnostic(
            options.logger,
            "warn",
            "Paymos webhook event is already in progress in another worker.",
            {
              code: "webhook_in_progress",
              eventId: event.event_id,
              eventType: event.event_type,
            },
            secretRedactionList,
          );
          return createProblemResponse(
            409,
            "webhook_in_progress",
            "Paymos webhook event is already being processed; retry shortly.",
          );
        } else {
          hasUncommittedStoreClaim = true;
          uncommittedClaimReceivedAt = claim.receivedAt;
          await options.store.syncInvoiceFromWebhook(event);
        }
      }

      if (options.persistEvent) {
        const persistResult = await options.persistEvent(event, baseContext);
        if (
          persistResult === false ||
          (typeof persistResult === "object" &&
            persistResult !== null &&
            persistResult.duplicate === true)
        ) {
          duplicate = true;
        }
      }

      const fullContext: PaymosWebhookContext = {
        ...baseContext,
        duplicate,
      };

      if (!duplicate || options.invokeOnEventForDuplicates === true) {
        if (options.onEvent) {
          await options.onEvent(event, fullContext);
        }
      }

      // Mark `processed_at` ONLY AFTER syncInvoiceFromWebhook, persistEvent, and onEvent all succeed.
      if (options.store && hasUncommittedStoreClaim) {
        await options.store.markWebhookEventProcessed(event.event_id);
        hasUncommittedStoreClaim = false;
        uncommittedClaimReceivedAt = undefined;
      }
    } catch (cause) {
      if (options.store && hasUncommittedStoreClaim) {
        try {
          await options.store.releaseWebhookEventClaim(
            event.event_id,
            uncommittedClaimReceivedAt,
          );
        } catch (releaseCause) {
          logServerDiagnostic(
            options.logger,
            "error",
            "Failed to release uncommitted Paymos webhook claim after handler error.",
            {
              eventId: event.event_id,
              reason: diagnosticReason(releaseCause, secretRedactionList),
            },
            secretRedactionList,
          );
        }
      }
      if (cause instanceof PaymosEnvironmentMismatchError) {
        logServerDiagnostic(
          options.logger,
          "warn",
          "Paymos webhook rejected due to environment mismatch during persistence.",
          {
            code: "environment_mismatch",
            eventId: event.event_id,
            eventType: event.event_type,
            reason: diagnosticReason(cause, secretRedactionList),
          },
          secretRedactionList,
        );
        return createProblemResponse(
          403,
          "environment_mismatch",
          "Webhook event environment does not match the configured Paymos environment.",
        );
      }
      logServerDiagnostic(
        options.logger,
        "error",
        "Failed to process verified Paymos webhook event.",
        {
          eventId: event.event_id,
          eventType: event.event_type,
          reason: diagnosticReason(cause, secretRedactionList),
        },
        secretRedactionList,
      );
      return createProblemResponse(
        500,
        "webhook_processing_failed",
        "Failed to process Paymos webhook event.",
      );
    }

    return createJsonResponse(200, { received: true });
  };
}
