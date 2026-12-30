import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it, vi } from "vitest";
import {
  PROBLEM_CONTENT_TYPE,
  PaymosConfigurationError,
  PaymosEdgeClient,
  SupabasePaymosStore,
  createPaymosCheckoutHandler,
  type SupabaseClientLike,
} from "../src/index.js";

function makeClient(fetchImpl: typeof globalThis.fetch): PaymosEdgeClient {
  return new PaymosEdgeClient({
    apiKey: "pk_test_checkout",
    apiSecret: "sk_test_checkout_secret",
    fetch: fetchImpl,
    clock: () => 1700000000 * 1000,
    retry: false,
  });
}

function makeCheckoutRequest(
  body: unknown,
  headers: Record<string, string> = {},
  method = "POST",
): Request {
  return new Request("https://example.supabase.co/functions/v1/paymos-checkout", {
    method,
    headers: {
      "content-type": "application/json",
      ...headers,
    },
    body: method === "GET" || method === "OPTIONS" ? undefined : typeof body === "string" ? body : JSON.stringify(body),
  });
}

describe("createPaymosCheckoutHandler — fail-closed auth, CORS, validation, and RFC 9457 ProblemDetails", () => {
  it("requires explicit authorizeRequest and forbids wildcard CORS at config time", () => {
    const client = makeClient(vi.fn() as unknown as typeof globalThis.fetch);

    expect(() =>
      createPaymosCheckoutHandler({
        client,
        authorizeRequest: undefined as unknown as () => boolean,
      }),
    ).toThrow(PaymosConfigurationError);

    expect(() =>
      createPaymosCheckoutHandler({
        client,
        authorizeRequest: () => true,
        allowedOrigins: ["*"],
      }),
    ).toThrow(PaymosConfigurationError);
  });

  it("fails closed with 401 unauthorized when authorizeRequest rejects or throws a canary error", async () => {
    const canary = "AUTH_CANARY_SECRET_JWT_EXPIRED_INTERNAL";
    const client = makeClient(vi.fn() as unknown as typeof globalThis.fetch);

    for (const authorizeRequest of [
      () => false,
      async () => ({ authorized: false }),
      async () => {
        throw new Error(canary);
      },
    ]) {
      const handler = createPaymosCheckoutHandler({
        client,
        authorizeRequest,
        defaultProjectId: "prj_1",
        logger: {},
      });
      const res = await handler(
        makeCheckoutRequest({
          amount: "25.00",
          currency: "USD",
          external_order_id: "ord_1",
        }),
      );
      expect(res.status).toBe(401);
      expect(res.headers.get("content-type")).toBe(PROBLEM_CONTENT_TYPE);
      expect(res.headers.get("x-content-type-options")).toBe("nosniff");
      expect(res.headers.get("cache-control")).toBe("no-store");
      const text = await res.text();
      expect(text).not.toContain(canary);
      expect(JSON.parse(text)).toEqual({
        type: "https://paymos.io/docs/errors/codes#unauthorized",
        title: "Unauthorized",
        status: 401,
        detail: "Authentication is required.",
        code: "unauthorized",
      });
    }
  });

  it("enforces strict CORS allowlist, POST method, Content-Type, 1 MiB body cap, and input validation", async () => {
    const client = makeClient(vi.fn() as unknown as typeof globalThis.fetch);
    const handler = createPaymosCheckoutHandler({
      client,
      authorizeRequest: () => true,
      defaultProjectId: "prj_pinned",
      allowedOrigins: ["https://app.example.com"],
      maxBodyBytes: 256,
      logger: {},
    });

    // Allowed OPTIONS preflight
    const preflightOk = await handler(
      new Request("https://example.supabase.co/functions/v1/paymos-checkout", {
        method: "OPTIONS",
        headers: { origin: "https://app.example.com" },
      }),
    );
    expect(preflightOk.status).toBe(204);
    expect(preflightOk.headers.get("access-control-allow-origin")).toBe("https://app.example.com");
    expect(preflightOk.headers.get("vary")).toBe("Origin");

    // Disallowed Origin -> 403 origin_not_allowed
    const badOrigin = await handler(
      makeCheckoutRequest(
        { amount: "10.00", currency: "USD", external_order_id: "ord_1" },
        { origin: "https://evil.example" },
      ),
    );
    expect(badOrigin.status).toBe(403);
    expect(badOrigin.headers.get("content-type")).toBe(PROBLEM_CONTENT_TYPE);
    expect(badOrigin.headers.get("access-control-allow-origin")).toBeNull();
    expect((await badOrigin.json()).code).toBe("origin_not_allowed");

    // Method not allowed -> 405
    const badMethod = await handler(makeCheckoutRequest(null, {}, "GET"));
    expect(badMethod.status).toBe(405);
    expect(badMethod.headers.get("content-type")).toBe(PROBLEM_CONTENT_TYPE);
    expect((await badMethod.json()).code).toBe("method_not_allowed");

    // Wrong, missing, or empty Content-Type -> 415 unsupported_media_type (fail closed)
    const badMedia = await handler(
      makeCheckoutRequest("amount=10", { "content-type": "text/plain" }),
    );
    expect(badMedia.status).toBe(415);
    expect(badMedia.headers.get("content-type")).toBe(PROBLEM_CONTENT_TYPE);
    expect((await badMedia.json()).code).toBe("unsupported_media_type");

    const missingMedia = await handler(
      new Request("https://example.supabase.co/functions/v1/paymos-checkout", {
        method: "POST",
        body: JSON.stringify({ amount: "10.00", currency: "USD", external_order_id: "ord_1" }),
      }),
    );
    expect(missingMedia.status).toBe(415);
    expect(missingMedia.headers.get("content-type")).toBe(PROBLEM_CONTENT_TYPE);
    expect((await missingMedia.json()).code).toBe("unsupported_media_type");

    const emptyMedia = await handler(
      new Request("https://example.supabase.co/functions/v1/paymos-checkout", {
        method: "POST",
        headers: { "content-type": "   " },
        body: JSON.stringify({ amount: "10.00", currency: "USD", external_order_id: "ord_1" }),
      }),
    );
    expect(emptyMedia.status).toBe(415);
    expect(emptyMedia.headers.get("content-type")).toBe(PROBLEM_CONTENT_TYPE);
    expect((await emptyMedia.json()).code).toBe("unsupported_media_type");

    // Body > maxBodyBytes -> 413
    const tooLarge = await handler(
      makeCheckoutRequest({
        amount: "10.00",
        currency: "USD",
        external_order_id: "a".repeat(300),
      }),
    );
    expect(tooLarge.status).toBe(413);
    expect(tooLarge.headers.get("content-type")).toBe(PROBLEM_CONTENT_TYPE);
    expect((await tooLarge.json()).code).toBe("payload_too_large");

    // Invalid inputs -> RFC 9457 400 codes
    const invalidInputs: Array<{ body: unknown; expectedCode: string }> = [
      { body: "{bad-json", expectedCode: "invalid_payload" },
      { body: "[]", expectedCode: "invalid_payload" },
      { body: { amount: "-5.00", currency: "USD", external_order_id: "ord_1" }, expectedCode: "invalid_amount" },
      { body: { amount: 10, currency: "USD", external_order_id: "ord_1" }, expectedCode: "invalid_amount" },
      { body: { amount: "10.00", currency: "bad currency!", external_order_id: "ord_1" }, expectedCode: "invalid_currency" },
      { body: { amount: "10.00", currency: "USDT", network: "NOTACHAIN", external_order_id: "ord_1" }, expectedCode: "invalid_network" },
      { body: { amount: "10.00", currency: "USD", external_order_id: "" }, expectedCode: "invalid_external_order_id" },
      { body: { amount: "10.00", currency: "USD", external_order_id: "ord_1", customer_fee_percent: 150 }, expectedCode: "invalid_request" },
    ];

    for (const tc of invalidInputs) {
      const res = await handler(makeCheckoutRequest(tc.body));
      expect(res.status).toBe(400);
      expect(res.headers.get("content-type")).toBe(PROBLEM_CONTENT_TYPE);
      expect(res.headers.get("x-content-type-options")).toBe("nosniff");
      expect(res.headers.get("cache-control")).toBe("no-store");
      const json = (await res.json()) as Record<string, unknown>;
      expect("error" in json).toBe(false);
      expect(json.code).toBe(tc.expectedCode);
      expect(json.type).toBe(`https://paymos.io/docs/errors/codes#${tc.expectedCode}`);
    }
  });

  it("maps upstream PaymosApiError and internal crashes to RFC 9457 ProblemDetails with zero canary leaks", async () => {
    const upstreamCanary = "UPSTREAM_INTERNAL_CANARY_DETAIL_DO_NOT_REFLECT";
    const statusMap: Array<{ upstream: number; expectedStatus: number; expectedCode: string }> = [
      { upstream: 400, expectedStatus: 400, expectedCode: "invalid_request" },
      { upstream: 409, expectedStatus: 409, expectedCode: "conflict" },
      { upstream: 429, expectedStatus: 429, expectedCode: "rate_limited" },
      { upstream: 401, expectedStatus: 502, expectedCode: "upstream_error" },
      { upstream: 500, expectedStatus: 502, expectedCode: "upstream_error" },
    ];

    for (const tc of statusMap) {
      const client = makeClient(
        vi.fn(async () =>
          new Response(
            JSON.stringify({
              type: "about:blank",
              title: "Upstream Error",
              status: tc.upstream,
              detail: upstreamCanary,
              code: "upstream_internal",
            }),
            { status: tc.upstream, headers: { "content-type": "application/problem+json" } },
          ),
        ) as unknown as typeof globalThis.fetch,
      );

      const handler = createPaymosCheckoutHandler({
        client,
        authorizeRequest: () => true,
        defaultProjectId: "prj_1",
        logger: {},
      });

      const res = await handler(
        makeCheckoutRequest({ amount: "10.00", currency: "USD", external_order_id: "ord_1" }),
      );
      expect(res.status).toBe(tc.expectedStatus);
      expect(res.headers.get("content-type")).toBe(PROBLEM_CONTENT_TYPE);
      const raw = await res.text();
      expect(raw).not.toContain(upstreamCanary);
      expect(JSON.parse(raw).code).toBe(tc.expectedCode);
    }

    // Internal crash in onInvoiceCreated
    const okClient = makeClient(
      vi.fn(async () =>
        new Response(
          JSON.stringify({
            invoice_id: "inv_crash",
            project_id: "prj_1",
            status: "awaiting_client",
            is_final: false,
            is_test: true,
            payment_url: "https://pay.paymos.io/i/inv_crash",
            order: { external_id: "ord_crash", amount: "10.00", currency: "USD" },
            created_at: 1700000000,
            updated_at: 1700000000,
          }),
          { status: 201, headers: { "content-type": "application/json" } },
        ),
      ) as unknown as typeof globalThis.fetch,
    );
    const handlerCrash = createPaymosCheckoutHandler({
      client: okClient,
      authorizeRequest: () => true,
      defaultProjectId: "prj_1",
      onInvoiceCreated: async () => {
        throw new Error("POST_CREATE_DB_CANARY_LEAK");
      },
      logger: {},
    });
    const crashRes = await handlerCrash(
      makeCheckoutRequest({ amount: "10.00", currency: "USD", external_order_id: "ord_crash" }),
    );
    expect(crashRes.status).toBe(500);
    expect(crashRes.headers.get("content-type")).toBe(PROBLEM_CONTENT_TYPE);
    const crashText = await crashRes.text();
    expect(crashText).not.toContain("POST_CREATE_DB_CANARY_LEAK");
    expect(JSON.parse(crashText).code).toBe("internal_error");
  });

  it("creates invoice, pins defaultProjectId, binds authenticated clientId, and returns 201", async () => {
    let forwardedBody: Record<string, unknown> | undefined;
    const fetchMock = vi.fn(async (_url: RequestInfo | URL, init?: RequestInit) => {
      forwardedBody = JSON.parse(String(init?.body)) as Record<string, unknown>;
      return new Response(
        JSON.stringify({
          invoice_id: "inv_created_1",
          project_id: "prj_pinned",
          status: "awaiting_client",
          is_final: false,
          is_test: true,
          payment_url: "https://pay.paymos.io/i/inv_created_1",
          order: {
            external_id: "ord_77",
            client_id: "user_uuid_1",
            amount: "99.50",
            currency: "USDT",
            network: "TRC20",
          },
          created_at: 1700000000,
          updated_at: 1700000000,
        }),
        { status: 201, headers: { "content-type": "application/json" } },
      );
    });

    const onInvoiceCreated = vi.fn();
    const handler = createPaymosCheckoutHandler({
      client: makeClient(fetchMock as unknown as typeof globalThis.fetch),
      defaultProjectId: "prj_pinned",
      allowedOrigins: ["https://app.example.com"],
      authorizeRequest: async () => ({ authorized: true, clientId: "user_uuid_1" }),
      onInvoiceCreated,
      logger: {},
    });

    const res = await handler(
      makeCheckoutRequest(
        {
          project_id: "prj_attacker_override_attempt",
          client_id: "spoofed_user",
          amount: "99.50",
          currency: "USDT",
          network: "TRON",
          externalOrderId: "ord_77",
        },
        { origin: "https://app.example.com" },
      ),
    );

    expect(res.status).toBe(201);
    expect(res.headers.get("access-control-allow-origin")).toBe("https://app.example.com");
    expect(res.headers.get("x-content-type-options")).toBe("nosniff");
    expect(res.headers.get("cache-control")).toBe("no-store");
    expect(forwardedBody).toEqual({
      project_id: "prj_pinned",
      amount: "99.50",
      currency: "USDT",
      network: "TRC20",
      external_order_id: "ord_77",
      client_id: "user_uuid_1",
    });
    expect(onInvoiceCreated).toHaveBeenCalledTimes(1);
    const body = (await res.json()) as { invoice_id: string };
    expect(body.invoice_id).toBe("inv_created_1");
  });

  it("binds paymos-checkout SupabasePaymosStore with expectedEnvironment (A10-07)", () => {
    const testsDir = dirname(fileURLToPath(import.meta.url));
    const checkoutFn = readFileSync(
      resolve(testsDir, "..", "supabase", "functions", "paymos-checkout", "index.ts"),
      "utf8",
    );
    expect(checkoutFn).toContain("new SupabasePaymosStore(supabaseAdmin, { expectedEnvironment })");

    const dummyClient = { from: () => ({}) } as unknown as SupabaseClientLike;
    const liveStore = new SupabasePaymosStore(dummyClient, { expectedEnvironment: "live" });
    const sandboxStore = new SupabasePaymosStore(dummyClient, { expectedEnvironment: "sandbox" });
    expect(liveStore.expectedEnvironment).toBe("live");
    expect(sandboxStore.expectedEnvironment).toBe("sandbox");
  });
});
