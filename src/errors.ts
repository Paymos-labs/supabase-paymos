import { PROBLEM_CONTENT_TYPE, PROBLEM_TYPE_BASE } from "./constants.js";

export const DEFAULT_MAX_RETRY_DELAY_MS = 30_000;
export const MAX_TIMER_DELAY_MS = 2_147_483_647;

export interface PaymosProblemErrorItem {
  code: string;
  field?: string | null;
  message: string;
}

/** Canonical RFC 9457 Problem Details envelope emitted by Paymos Edge handlers. */
export interface PaymosProblemDetails {
  type: string;
  title: string;
  status: number;
  detail: string;
  code: string;
}

/** Parsed RFC 9457 Problem Details returned by upstream Paymos API responses. */
export interface PaymosUpstreamProblemDetails {
  type?: string;
  title?: string;
  status?: number;
  detail?: string;
  code?: string;
  field?: string | null;
  errors?: PaymosProblemErrorItem[];
  trace_id?: string;
}

export interface PaymosLogger {
  info?(message: string, meta?: Record<string, unknown>): void;
  warn?(message: string, meta?: Record<string, unknown>): void;
  error?(message: string, meta?: Record<string, unknown>): void;
}

const REDACTED = "[REDACTED]";
const SECRET_PATTERN =
  /(?:(?<![A-Za-z0-9])(?:(?:pk|rk|sk)_(?:live|test)_[A-Za-z0-9_+/=-]{3,}|whsec_[A-Za-z0-9_+/=-]{3,}|sbp_[A-Za-z0-9_+/=-]{6,}|sb_secret_[A-Za-z0-9_+/=-]{6,}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})|(?<![A-Za-z0-9_])sk_[A-Za-z0-9_+/=-]{6,})(?![A-Za-z0-9_+/=-])/gi;
const AUTH_HEADER_PATTERN = /(HMAC-SHA256\s+)[^\s,"'}]+/gi;
const SENSITIVE_HEADER_RE =
  /^(?:authorization|proxy-authorization|cookie|set-cookie|apikey|x-webhook-signature|x-.*(?:secret|token|key))$/i;
const CUSTOM_INSPECT_SYMBOL = Symbol.for("nodejs.util.inspect.custom");

const HTTP_STATUS_TITLES: Readonly<Record<number, string>> = {
  400: "Bad Request",
  401: "Unauthorized",
  403: "Forbidden",
  404: "Not Found",
  405: "Method Not Allowed",
  409: "Conflict",
  410: "Gone",
  413: "Payload Too Large",
  415: "Unsupported Media Type",
  422: "Unprocessable Content",
  429: "Too Many Requests",
  500: "Internal Server Error",
  502: "Bad Gateway",
  503: "Service Unavailable",
  504: "Gateway Timeout",
};

/**
 * Redacts explicit secret values (JSON-escaped first, then verbatim) and recognizable
 * Paymos / Supabase credential patterns before logging or exposing error diagnostics.
 */
export function redactSecrets(input: string, secrets: readonly string[] = []): string {
  if (typeof input !== "string" || input.length === 0) {
    return input;
  }

  let output = input;
  for (const secret of secrets) {
    if (typeof secret === "string" && secret.length > 0) {
      const jsonEscaped = JSON.stringify(secret).slice(1, -1);
      if (jsonEscaped !== secret && jsonEscaped.length > 0) {
        output = output.split(jsonEscaped).join(REDACTED);
      }
      output = output.split(secret).join(REDACTED);
    }
  }

  output = output.replace(AUTH_HEADER_PATTERN, `$1${REDACTED}`);
  output = output.replace(SECRET_PATTERN, REDACTED);
  return output;
}

/**
 * Builds a strict RFC 9457 `application/problem+json` HTTP Response with mandatory
 * security headers (`Content-Type`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`).
 */
export function createProblemResponse(
  status: number,
  code: string,
  detail: string,
  extraHeaders?: HeadersInit,
): Response {
  const safeStatus = Number.isInteger(status) && status >= 400 && status <= 599 ? status : 500;
  const title =
    HTTP_STATUS_TITLES[safeStatus] ??
    (safeStatus >= 500 ? "Internal Server Error" : "Bad Request");
  const safeCode = /^[a-z0-9_-]+$/i.test(code) ? code : "internal_error";

  const problem: PaymosProblemDetails = {
    type: `${PROBLEM_TYPE_BASE}#${safeCode}`,
    title,
    status: safeStatus,
    detail,
    code: safeCode,
  };

  const headers = new Headers(extraHeaders);
  headers.set("content-type", PROBLEM_CONTENT_TYPE);
  headers.set("x-content-type-options", "nosniff");
  headers.set("cache-control", "no-store");

  return new Response(JSON.stringify(problem), {
    status: safeStatus,
    headers,
  });
}

/**
 * Produces a sanitized copy of HTTP headers with credential headers redacted.
 */
export function sanitizeHeaders(headers: Headers, secrets: readonly string[] = []): Headers {
  const safe = new Headers();
  headers.forEach((value, key) => {
    if (SENSITIVE_HEADER_RE.test(key)) {
      safe.set(key, REDACTED);
    } else {
      safe.set(key, redactSecrets(value, secrets));
    }
  });
  return safe;
}

/**
 * Wraps an arbitrary error cause in a sanitized Error so raw third-party errors
 * carrying credentials or socket internals are never retained.
 */
export function sanitizeErrorCause(
  cause: unknown,
  secrets: readonly string[] = [],
): Error | undefined {
  if (cause === undefined || cause === null) {
    return undefined;
  }
  if (cause instanceof Error) {
    const safeCause = new Error(redactSecrets(cause.message, secrets));
    safeCause.name = redactSecrets(cause.name || "Error", secrets);
    return safeCause;
  }
  return new Error(redactSecrets(String(cause), secrets));
}

export function normalizeProblemErrors(
  rawErrors: unknown,
  secrets: readonly string[] = [],
): PaymosProblemErrorItem[] {
  if (!Array.isArray(rawErrors)) return [];
  const valid: PaymosProblemErrorItem[] = [];
  for (const item of rawErrors) {
    if (item === null || typeof item !== "object" || Array.isArray(item)) continue;
    const record = item as Record<string, unknown>;
    const code = typeof record.code === "string" ? redactSecrets(record.code, secrets) : "";
    const message =
      typeof record.message === "string" ? redactSecrets(record.message, secrets) : "";
    const field =
      typeof record.field === "string"
        ? redactSecrets(record.field, secrets)
        : record.field === null
          ? null
          : undefined;
    if (code !== "" || message !== "") {
      valid.push(field === undefined ? { code, message } : { code, field, message });
    }
  }
  return valid;
}

export function redactProblemDetails(
  problem: PaymosUpstreamProblemDetails | null,
  secrets: readonly string[] = [],
): PaymosUpstreamProblemDetails | null {
  if (problem === null || typeof problem !== "object" || Array.isArray(problem)) {
    return null;
  }
  const cloned: PaymosUpstreamProblemDetails = {};
  if (typeof problem.type === "string") cloned.type = redactSecrets(problem.type, secrets);
  if (typeof problem.title === "string") cloned.title = redactSecrets(problem.title, secrets);
  if (typeof problem.status === "number" && Number.isInteger(problem.status)) {
    cloned.status = problem.status;
  }
  if (typeof problem.detail === "string") cloned.detail = redactSecrets(problem.detail, secrets);
  if (typeof problem.code === "string") cloned.code = redactSecrets(problem.code, secrets);
  if (typeof problem.field === "string") {
    cloned.field = redactSecrets(problem.field, secrets);
  } else if (problem.field === null) {
    cloned.field = null;
  }
  if (typeof problem.trace_id === "string") {
    cloned.trace_id = redactSecrets(problem.trace_id, secrets);
  }
  if (Array.isArray(problem.errors)) {
    cloned.errors = normalizeProblemErrors(problem.errors, secrets);
  }
  return cloned;
}

export function parseProblemDetails(
  rawBody: string,
  secrets: readonly string[] = [],
): PaymosUpstreamProblemDetails | null {
  if (rawBody.trim() === "") return null;
  try {
    const parsed: unknown = JSON.parse(rawBody);
    if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
      return null;
    }
    return redactProblemDetails(parsed as PaymosUpstreamProblemDetails, secrets);
  } catch {
    return null;
  }
}

/**
 * Parses an HTTP `Retry-After` header (delta-seconds or HTTP-date) into bounded milliseconds.
 */
export function parseRetryAfterMs(
  headerValue: string | null,
  nowMs = Date.now(),
  maxDelayMs = DEFAULT_MAX_RETRY_DELAY_MS,
): number | null {
  if (!headerValue) return null;
  const effectiveCap =
    Number.isFinite(maxDelayMs) && maxDelayMs >= 0
      ? Math.min(Math.floor(maxDelayMs), MAX_TIMER_DELAY_MS)
      : DEFAULT_MAX_RETRY_DELAY_MS;
  const trimmed = headerValue.trim();
  if (/^\d+$/.test(trimmed)) {
    const seconds = Number(trimmed);
    if (!Number.isFinite(seconds) || seconds < 0) {
      return effectiveCap;
    }
    const delayMs = seconds * 1000;
    if (!Number.isFinite(delayMs) || delayMs > effectiveCap) {
      return effectiveCap;
    }
    return delayMs;
  }
  if (/^[+-]?\d/.test(trimmed) || !/[A-Za-z]{3}/.test(trimmed)) {
    return null;
  }
  const dateMs = Date.parse(trimmed);
  if (!Number.isFinite(dateMs) || !Number.isFinite(nowMs)) {
    return null;
  }
  return Math.min(Math.max(0, dateMs - nowMs), effectiveCap);
}

export interface PaymosErrorOptions {
  cause?: unknown;
  secrets?: readonly string[];
}

export class PaymosError extends Error {
  constructor(message: string, options?: PaymosErrorOptions) {
    const secrets = options?.secrets ?? [];
    const safeMessage = redactSecrets(message, secrets);
    const safeCause = sanitizeErrorCause(options?.cause, secrets);
    super(safeMessage, safeCause ? { cause: safeCause } : undefined);
    this.name = new.target.name;
  }

  toJSON(): Record<string, unknown> {
    const base: Record<string, unknown> = {
      name: this.name,
      message: this.message,
    };
    if (this.cause instanceof Error) {
      base.cause = {
        name: this.cause.name,
        message: this.cause.message,
      };
    }
    return base;
  }

  [CUSTOM_INSPECT_SYMBOL](): Record<string, unknown> {
    return this.toJSON();
  }
}

export type PaymosEnvironment = "live" | "sandbox";

export class PaymosConfigurationError extends PaymosError {}

export class PaymosEnvironmentMismatchError extends PaymosError {}

export class PaymosApiError extends PaymosError {
  readonly status: number;
  readonly code: string | undefined;
  readonly title: string | undefined;
  readonly detail: string | undefined;
  readonly field: string | null | undefined;
  readonly errors: readonly PaymosProblemErrorItem[];
  readonly traceId: string | undefined;
  readonly problem: PaymosUpstreamProblemDetails | null;
  readonly headers: Headers;
  readonly rawBody: string;

  constructor(
    status: number,
    message: string,
    problem: PaymosUpstreamProblemDetails | null,
    headers: Headers,
    rawBody: string,
    secrets: readonly string[] = [],
  ) {
    super(message, { secrets });
    const safeProblem = redactProblemDetails(problem, secrets);
    this.status = status;
    this.problem = safeProblem;
    this.code = safeProblem?.code;
    this.title = safeProblem?.title;
    this.detail = safeProblem?.detail;
    this.field = safeProblem?.field;
    this.errors = safeProblem?.errors ?? [];
    this.traceId = safeProblem?.trace_id;
    this.headers = sanitizeHeaders(headers, secrets);
    this.rawBody = redactSecrets(rawBody, secrets);
  }

  get retryAfterSeconds(): number | null {
    const ms = parseRetryAfterMs(this.headers.get("retry-after"));
    return ms === null ? null : Math.ceil(ms / 1000);
  }

  override toJSON(): Record<string, unknown> {
    return {
      name: this.name,
      status: this.status,
      code: this.code,
      title: this.title,
      detail: this.detail,
      field: this.field,
      errors: this.errors,
      traceId: this.traceId,
      message: this.message,
    };
  }
}

export function buildApiError(
  status: number,
  rawBody: string,
  headers: Headers,
  secrets: readonly string[] = [],
): PaymosApiError {
  const safeBody = redactSecrets(rawBody, secrets);
  const problem = parseProblemDetails(safeBody, secrets);
  if (problem) {
    const normalizedErrors = problem.errors ?? [];
    const validationSummary =
      normalizedErrors.length > 0
        ? normalizedErrors
            .map((item) => (item.field ? `${item.field}: ${item.message}` : item.message))
            .join("; ")
        : "";
    const baseMessage = problem.detail || problem.title || `Paymos API error (HTTP ${status})`;
    const fullMessage = validationSummary ? `${baseMessage} (${validationSummary})` : baseMessage;
    return new PaymosApiError(status, fullMessage, problem, headers, safeBody, secrets);
  }
  return new PaymosApiError(
    status,
    `Paymos API returned HTTP ${status}.`,
    null,
    headers,
    safeBody,
    secrets,
  );
}
