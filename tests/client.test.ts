import { describe, expect, it, vi } from "vitest";
import {
  PAYMOS_TIMESTAMP_HEADER,
  PAYMOS_USER_AGENT,
  PaymosApiError,
  PaymosConfigurationError,
  PaymosEdgeClient,
  PaymosError,
  redactSecrets,
} from "../src/index.js";

function jsonResponse(body: unknown, status = 200, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json", ...headers },
  });
}

describe("PaymosEdgeClient", () => {
  it("sends canonical HMAC-SHA256 headers, User-Agent, and redirect: manual", async () => {
    const captured: Array<{ url: string; init: RequestInit }> = [];
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      captured.push({ url: String(input), init: init ?? {} });
      return jsonResponse({
        invoice_id: "inv_1",
        project_id: "prj_1",
        status: "awaiting_client",
        is_final: false,
        is_test: true,
        payment_url: "https://pay.paymos.io/i/inv_1",
        order: { external_id: "ord_1", amount: "47.00", currency: "USD" },
        created_at: 1700000000,
        updated_at: 1700000000,
      });
    });

    const client = new PaymosEdgeClient({
      apiKey: "pk_test_key",
      apiSecret: "sk_test_secret",
      fetch: fetchMock as unknown as typeof globalThis.fetch,
      clock: () => 1700000000 * 1000,
    });

    const invoice = await client.createInvoice({
      project_id: "prj_1",
      amount: "47.00",
      currency: "USD",
      network: "TRC20", // automatically omitted for fiat-priced invoices
      external_order_id: "ord_1",
    });

    expect(invoice.invoice_id).toBe("inv_1");
    expect(captured).toHaveLength(1);
    const call = captured[0]!;
    expect(call.url).toBe("https://api.paymos.io/v1/invoices");
    expect(call.init.method).toBe("POST");
    expect(call.init.redirect).toBe("manual");
    expect(JSON.parse(String(call.init.body))).toEqual({
      project_id: "prj_1",
      amount: "47.00",
      currency: "USD",
      external_order_id: "ord_1",
    });

    const headers = new Headers(call.init.headers);
    expect(headers.get("user-agent")).toBe(PAYMOS_USER_AGENT);
    expect(headers.get(PAYMOS_TIMESTAMP_HEADER)).toBe("1700000000");
    expect(headers.get("authorization")).toMatch(/^HMAC-SHA256 pk_test_key:[A-Za-z0-9+/]+=*$/);
  });

  it("normalizes crypto invoice networks and supports full payment and payout resource surface", async () => {
    const calls: Array<{ method: string; url: string; auth: string | null; body?: string }> = [];
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const headers = new Headers(init?.headers);
      calls.push({
        method: init?.method ?? "GET",
        url: String(input),
        auth: headers.get("authorization"),
        body: init?.body ? String(init.body) : undefined,
      });
      return jsonResponse({ ok: true });
    });

    const client = new PaymosEdgeClient({
      apiKey: "pk_test_pay",
      apiSecret: "sk_test_pay_secret",
      payoutApiKey: "rk_test_payout",
      payoutApiSecret: "sk_test_payout_secret",
      fetch: fetchMock as unknown as typeof globalThis.fetch,
      clock: () => 1700000000 * 1000,
    });

    await client.createInvoice({
      project_id: "prj_1",
      amount: "10.00",
      currency: "USDT",
      network: "TRON",
      external_order_id: "ord_tron",
    });
    await client.getInvoice("inv_1");
    await client.listInvoices({ project_id: "prj/1", status: ["paid_over", "paid"], limit: 25 });
    await client.cancelInvoice("inv_1", "Customer cancelled");
    await client.createRefund({
      invoice_id: "inv_1",
      mode: "full",
      external_order_id: "ref_1",
    });
    await client.listPaymentChannels({ project_id: "prj_1", limit: 10 });
    await client.getBalances();
    await client.createWithdrawal({
      destination_address: "T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb",
      network: "TRON",
      currency: "USDT",
      amount: "15.00",
      external_order_id: "wdr_ord_1",
    });
    await client.getWithdrawal("wdr_1");
    await client.cancelWithdrawal("wdr_1", "Manual hold");
    await client.getTime();

    expect(calls.map((c) => `${c.method} ${c.url}`)).toEqual([
      "POST https://api.paymos.io/v1/invoices",
      "GET https://api.paymos.io/v1/invoices/inv_1",
      "GET https://api.paymos.io/v1/invoices?limit=25&project_id=prj%2F1&status=paid&status=paid_over",
      "POST https://api.paymos.io/v1/invoices/inv_1/cancel",
      "POST https://api.paymos.io/v1/refunds",
      "GET https://api.paymos.io/v1/payment-channels?limit=10&project_id=prj_1",
      "GET https://api.paymos.io/v1/balances",
      "POST https://api.paymos.io/v1/withdrawals",
      "GET https://api.paymos.io/v1/withdrawals/wdr_1",
      "POST https://api.paymos.io/v1/withdrawals/wdr_1/cancel",
      "GET https://api.paymos.io/v1/time",
    ]);

    expect(JSON.parse(calls[0]!.body!)).toMatchObject({ network: "TRC20" });
    expect(JSON.parse(calls[7]!.body!)).toMatchObject({ network: "TRC20" });
    expect(calls[0]!.auth).toContain("HMAC-SHA256 pk_test_pay:");
    expect(calls[6]!.auth).toContain("HMAC-SHA256 rk_test_payout:");
    expect(calls[7]!.auth).toContain("HMAC-SHA256 rk_test_payout:");
    expect(calls[10]!.auth).toBeNull();
  });

  it("enforces Payment (pk_*) vs Payout (rk_*) scopes, environment parity, and deposit-only withdrawal blocks", async () => {
    const fetchMock = vi.fn(async () => jsonResponse({}));

    const paymentOnly = new PaymosEdgeClient({
      apiKey: "pk_live_abc",
      apiSecret: "sk_live_secret",
      fetch: fetchMock as unknown as typeof globalThis.fetch,
    });
    await expect(paymentOnly.getBalances()).rejects.toThrow(PaymosConfigurationError);

    const payoutOnly = new PaymosEdgeClient({
      apiKey: "rk_live_abc",
      apiSecret: "sk_live_secret",
      fetch: fetchMock as unknown as typeof globalThis.fetch,
    });
    await expect(payoutOnly.getInvoice("inv_1")).rejects.toThrow(PaymosConfigurationError);

    expect(
      () =>
        new PaymosEdgeClient({
          apiKey: "pk_test_abc",
          apiSecret: "sk_test_1",
          payoutApiKey: "rk_live_abc",
          payoutApiSecret: "sk_live_1",
          fetch: fetchMock as unknown as typeof globalThis.fetch,
        }),
    ).toThrow(PaymosConfigurationError);

    expect(() =>
      payoutOnly.createWithdrawal({
        destination_address: "alice.near",
        network: "NEAR",
        currency: "USDT",
        amount: "10.00",
        external_order_id: "wdr_near",
      }),
    ).toThrow(/deposit-only/i);

    expect(() =>
      payoutOnly.createWithdrawal({
        destination_address: "0x" + "a".repeat(64),
        network: "SUI",
        currency: "USDC",
        amount: "10.00",
        external_order_id: "wdr_sui",
      }),
    ).toThrow(/deposit-only/i);

    expect(() =>
      paymentOnly.createRefund({
        invoice_id: "inv_1",
        mode: "full",
        external_order_id: "ref_bad",
        amount: "5.00",
      } as unknown as Parameters<PaymosEdgeClient["createRefund"]>[0]),
    ).toThrow(/rejected by the Paymos API/i);

    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("rejects 3xx redirects fail-closed and retries ONLY idempotent GET requests on 5xx/429", async () => {
    const redirectFetch = vi.fn(async () => new Response(null, { status: 302, headers: { location: "https://evil.example" } }));
    const redirectClient = new PaymosEdgeClient({
      apiKey: "pk_test_key",
      apiSecret: "sk_test_secret",
      fetch: redirectFetch as unknown as typeof globalThis.fetch,
      retry: false,
    });
    await expect(redirectClient.getInvoice("inv_1")).rejects.toThrow(/redirect/i);

    let getAttempts = 0;
    const sleepCalls: number[] = [];
    const retryFetch = vi.fn(async (_input: RequestInfo | URL, init?: RequestInit) => {
      if (init?.method === "GET") {
        getAttempts += 1;
        if (getAttempts === 1) return jsonResponse({ detail: "rate limited" }, 429, { "retry-after": "1" });
        if (getAttempts === 2) return jsonResponse({ detail: "temp error" }, 503);
        return jsonResponse({ invoice_id: "inv_ok" }, 200);
      }
      return jsonResponse({ detail: "server error" }, 503);
    });

    const retryClient = new PaymosEdgeClient({
      apiKey: "pk_test_key",
      apiSecret: "sk_test_secret",
      fetch: retryFetch as unknown as typeof globalThis.fetch,
      sleep: async (ms) => {
        sleepCalls.push(ms);
      },
      retry: { maxRetries: 2, baseDelayMs: 50 },
    });

    const res = await retryClient.getInvoice("inv_ok");
    expect(res).toEqual({ invoice_id: "inv_ok" });
    expect(getAttempts).toBe(3);
    expect(sleepCalls).toEqual([1000, 100]);

    // Non-idempotent POST MUST NOT retry on 5xx
    let postAttempts = 0;
    const postFetch = vi.fn(async () => {
      postAttempts += 1;
      return jsonResponse({ detail: "upstream down" }, 503);
    });
    const postClient = new PaymosEdgeClient({
      apiKey: "pk_test_key",
      apiSecret: "sk_test_secret",
      fetch: postFetch as unknown as typeof globalThis.fetch,
      sleep: async () => undefined,
      retry: { maxRetries: 2, baseDelayMs: 10 },
    });
    await expect(
      postClient.createInvoice({
        project_id: "prj_1",
        amount: "10.00",
        currency: "USD",
        external_order_id: "ord_no_retry",
      }),
    ).rejects.toThrow(PaymosApiError);
    expect(postAttempts).toBe(1);
  });

  it("redacts secrets across PaymosApiError, PaymosError, and client serialization", async () => {
    const secret = "sk_live_CANARY_SECRET_VALUE_999";
    const key = "pk_live_CANARY_KEY_999";

    const fetchMock = vi.fn(async () =>
      new Response(
        JSON.stringify({
          type: "about:blank",
          title: "Bad Request",
          status: 400,
          detail: `Rejected request for ${key} with ${secret}`,
          code: "validation_failed",
        }),
        {
          status: 400,
          headers: {
            "content-type": "application/problem+json",
            authorization: `HMAC-SHA256 ${key}:sig`,
          },
        },
      ),
    );

    const client = new PaymosEdgeClient({
      apiKey: key,
      apiSecret: secret,
      fetch: fetchMock as unknown as typeof globalThis.fetch,
    });

    expect(JSON.stringify(client)).not.toContain(secret);
    expect(JSON.stringify(client)).not.toContain(key);

    let caught: unknown;
    try {
      await client.getInvoice("inv_1");
    } catch (e) {
      caught = e;
    }
    expect(caught).toBeInstanceOf(PaymosApiError);
    const apiErr = caught as PaymosApiError;
    expect(apiErr.message).not.toContain(secret);
    expect(apiErr.message).not.toContain(key);
    expect(apiErr.rawBody).not.toContain(secret);
    expect(apiErr.headers.get("authorization")).toBe("[REDACTED]");
    expect(redactSecrets(`leak whsec_abc123456 and ${secret}`, [secret])).toBe(
      "leak [REDACTED] and [REDACTED]",
    );

    const wrapped = new PaymosError(`oops ${secret}`, { secrets: [secret] });
    expect(wrapped.message).toBe("oops [REDACTED]");
  });
});
