import { describe, expect, it, vi } from "vitest";
import {
  PAYMOS_WEBHOOK_SIGNATURE_HEADER,
  PROBLEM_CONTENT_TYPE,
  createPaymosWebhookHandler,
  signWebhook,
  type PaymosLogger,
} from "../src/index.js";

const SECRET = "whsec_test_secret";
const NOW = 1700000000;
const VALID_BODY =
  '{"event_id":"evt_123","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_123","status":"paid","is_final":true}}';

const EXPECTED_401_OBJECT = {
  type: "https://paymos.io/docs/errors/codes#invalid_signature",
  title: "Unauthorized",
  status: 401,
  detail: "Invalid Paymos webhook signature.",
  code: "invalid_signature",
};
const EXPECTED_401_RAW = JSON.stringify(EXPECTED_401_OBJECT);

function makeWebhookRequest(
  body: BodyInit | null,
  headers: Record<string, string> = {},
  method = "POST",
): Request {
  return new Request("https://example.supabase.co/functions/v1/paymos-webhook", {
    method,
    headers,
    body: method === "GET" ? undefined : body,
  });
}

function createChunkedStream(chunks: Uint8Array[]): ReadableStream<Uint8Array> {
  return new ReadableStream({
    start(controller) {
      for (const chunk of chunks) {
        controller.enqueue(chunk);
      }
      controller.close();
    },
  });
}

describe("createPaymosWebhookHandler — anti-oracle & RFC 9457 ProblemDetails", () => {
  it("returns byte-identical 401 invalid_signature across every config, header, timestamp, and HMAC failure", async () => {
    const validSigned = await signWebhook({
      secret: SECRET,
      timestamp: NOW,
      rawBody: VALID_BODY,
    });
    const staleSigned = await signWebhook({
      secret: SECRET,
      timestamp: NOW - 301,
      rawBody: VALID_BODY,
    });
    const futureSigned = await signWebhook({
      secret: SECRET,
      timestamp: NOW + 301,
      rawBody: VALID_BODY,
    });
    const wrongSecretSigned = await signWebhook({
      secret: "whsec_wrong_secret",
      timestamp: NOW,
      rawBody: VALID_BODY,
    });

    const canary = "CANARY_SECRET_INTERNAL_DO_NOT_LEAK_whsec_live_999";
    const loggedEvents: Array<{ level: string; message: string; meta?: Record<string, unknown> }> = [];
    const logger: PaymosLogger = {
      warn: (message, meta) => loggedEvents.push({ level: "warn", message, meta }),
      error: (message, meta) => loggedEvents.push({ level: "error", message, meta }),
    };
    const onEvent = vi.fn();

    const cases: Array<{ name: string; run: () => Promise<Response> }> = [
      {
        name: "empty secret string",
        run: () =>
          createPaymosWebhookHandler({ webhookSecret: "", nowSeconds: NOW, onEvent, logger })(
            makeWebhookRequest(VALID_BODY, { [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: validSigned.header }),
          ),
      },
      {
        name: "undefined secret",
        run: () =>
          createPaymosWebhookHandler({ webhookSecret: undefined, nowSeconds: NOW, onEvent, logger })(
            makeWebhookRequest(VALID_BODY, { [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: validSigned.header }),
          ),
      },
      {
        name: "whitespace secret",
        run: () =>
          createPaymosWebhookHandler({ webhookSecret: "   ", nowSeconds: NOW, onEvent, logger })(
            makeWebhookRequest(VALID_BODY, { [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: validSigned.header }),
          ),
      },
      {
        name: "throwing secret resolver with canary",
        run: () =>
          createPaymosWebhookHandler({
            webhookSecret: async () => {
              throw new Error(canary);
            },
            nowSeconds: NOW,
            onEvent,
            logger,
          })(makeWebhookRequest(VALID_BODY, { [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: validSigned.header })),
      },
      {
        name: "negative toleranceSeconds",
        run: () =>
          createPaymosWebhookHandler({
            webhookSecret: SECRET,
            toleranceSeconds: -1,
            nowSeconds: NOW,
            onEvent,
            logger,
          })(makeWebhookRequest(VALID_BODY, { [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: validSigned.header })),
      },
      {
        name: "NaN toleranceSeconds",
        run: () =>
          createPaymosWebhookHandler({
            webhookSecret: SECRET,
            toleranceSeconds: Number.NaN,
            nowSeconds: NOW,
            onEvent,
            logger,
          })(makeWebhookRequest(VALID_BODY, { [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: validSigned.header })),
      },
      {
        name: "excessive toleranceSeconds (> 86400)",
        run: () =>
          createPaymosWebhookHandler({
            webhookSecret: SECRET,
            toleranceSeconds: 100_000,
            nowSeconds: NOW,
            onEvent,
            logger,
          })(makeWebhookRequest(VALID_BODY, { [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: validSigned.header })),
      },
      {
        name: "throwing nowSeconds clock with canary",
        run: () =>
          createPaymosWebhookHandler({
            webhookSecret: SECRET,
            nowSeconds: () => {
              throw new Error(canary);
            },
            onEvent,
            logger,
          })(makeWebhookRequest(VALID_BODY, { [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: validSigned.header })),
      },
      {
        name: "missing signature header",
        run: () =>
          createPaymosWebhookHandler({ webhookSecret: SECRET, nowSeconds: NOW, onEvent, logger })(
            makeWebhookRequest(VALID_BODY, {}),
          ),
      },
      {
        name: "malformed signature header",
        run: () =>
          createPaymosWebhookHandler({ webhookSecret: SECRET, nowSeconds: NOW, onEvent, logger })(
            makeWebhookRequest(VALID_BODY, { [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: "not-a-valid-header" }),
          ),
      },
      {
        name: "stale timestamp outside replay window",
        run: () =>
          createPaymosWebhookHandler({ webhookSecret: SECRET, nowSeconds: NOW, onEvent, logger })(
            makeWebhookRequest(VALID_BODY, { [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: staleSigned.header }),
          ),
      },
      {
        name: "future timestamp outside replay window",
        run: () =>
          createPaymosWebhookHandler({ webhookSecret: SECRET, nowSeconds: NOW, onEvent, logger })(
            makeWebhookRequest(VALID_BODY, { [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: futureSigned.header }),
          ),
      },
      {
        name: "wrong HMAC signature",
        run: () =>
          createPaymosWebhookHandler({ webhookSecret: SECRET, nowSeconds: NOW, onEvent, logger })(
            makeWebhookRequest(VALID_BODY, {
              [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: wrongSecretSigned.header,
            }),
          ),
      },
      {
        name: "tampered payload byte",
        run: () =>
          createPaymosWebhookHandler({ webhookSecret: SECRET, nowSeconds: NOW, onEvent, logger })(
            makeWebhookRequest(VALID_BODY + " ", {
              [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: validSigned.header,
            }),
          ),
      },
    ];

    const rawBodies: string[] = [];
    for (const tc of cases) {
      const res = await tc.run();
      expect(res.status, tc.name).toBe(401);
      expect(res.headers.get("content-type"), tc.name).toBe(PROBLEM_CONTENT_TYPE);
      expect(res.headers.get("x-content-type-options"), tc.name).toBe("nosniff");
      expect(res.headers.get("cache-control"), tc.name).toBe("no-store");

      const text = await res.text();
      expect(text, tc.name).toBe(EXPECTED_401_RAW);
      expect(text, tc.name).not.toContain(canary);
      expect(text, tc.name).not.toContain(SECRET);
      rawBodies.push(text);
    }

    // Every single response body is byte-identical.
    expect(new Set(rawBodies).size).toBe(1);
    expect(onEvent).not.toHaveBeenCalled();

    // Server-side diagnostics were logged with secrets redacted.
    expect(loggedEvents.length).toBeGreaterThanOrEqual(cases.length);
    const serializedLogs = JSON.stringify(loggedEvents);
    expect(serializedLogs).not.toContain("whsec_live_999");
    expect(serializedLogs).not.toContain(SECRET);
  });

  it("enforces POST method (405) and 1 MiB bounded raw body reads (413)", async () => {
    const handler = createPaymosWebhookHandler({
      webhookSecret: SECRET,
      maxBodyBytes: 64,
      nowSeconds: NOW,
      logger: {},
    });

    const getRes = await handler(makeWebhookRequest(null, {}, "GET"));
    expect(getRes.status).toBe(405);
    expect(getRes.headers.get("allow")).toBe("POST");
    expect(getRes.headers.get("content-type")).toBe(PROBLEM_CONTENT_TYPE);
    expect(getRes.headers.get("x-content-type-options")).toBe("nosniff");
    expect(getRes.headers.get("cache-control")).toBe("no-store");
    expect(await getRes.json()).toEqual({
      type: "https://paymos.io/docs/errors/codes#method_not_allowed",
      title: "Method Not Allowed",
      status: 405,
      detail: "Only POST requests are accepted on this endpoint.",
      code: "method_not_allowed",
    });

    // Declared Content-Length > maxBodyBytes
    const declaredBig = await handler(
      makeWebhookRequest("x", { "content-length": "9999999" }),
    );
    expect(declaredBig.status).toBe(413);
    expect(declaredBig.headers.get("content-type")).toBe(PROBLEM_CONTENT_TYPE);
    expect(await declaredBig.json()).toEqual({
      type: "https://paymos.io/docs/errors/codes#payload_too_large",
      title: "Payload Too Large",
      status: 413,
      detail: "Webhook payload exceeds the maximum allowed size.",
      code: "payload_too_large",
    });

    // Streaming body exceeding maxBodyBytes without Content-Length header
    const bigBytes = new Uint8Array(80).fill(0x61);
    const signedBig = await signWebhook({ secret: SECRET, timestamp: NOW, rawBody: bigBytes });
    const streamReq = new Request("https://example.supabase.co/functions/v1/paymos-webhook", {
      method: "POST",
      headers: { [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: signedBig.header },
      body: createChunkedStream([bigBytes.slice(0, 40), bigBytes.slice(40)]),
      duplex: "half",
    } as RequestInit);
    const streamRes = await handler(streamReq);
    expect(streamRes.status).toBe(413);
    expect(streamRes.headers.get("content-type")).toBe(PROBLEM_CONTENT_TYPE);
    expect((await streamRes.json()).code).toBe("payload_too_large");
  });

  it("returns byte-identical 413 for chunked oversized bodies regardless of secret, tolerance, or timestamp", async () => {
    const bigBytes = new Uint8Array(96).fill(0x78);
    const freshHeader = (await signWebhook({ secret: SECRET, timestamp: NOW, rawBody: bigBytes })).header;
    const staleHeader = (await signWebhook({ secret: SECRET, timestamp: NOW - 9999, rawBody: bigBytes })).header;

    const makeChunkedOversizeReq = (headers: Record<string, string>) =>
      new Request("https://example.supabase.co/functions/v1/paymos-webhook", {
        method: "POST",
        headers,
        body: createChunkedStream([bigBytes.slice(0, 48), bigBytes.slice(48)]),
        duplex: "half",
      } as RequestInit);

    const variants = [
      {
        label: "configured secret + in-window timestamp",
        handler: createPaymosWebhookHandler({ webhookSecret: SECRET, maxBodyBytes: 64, nowSeconds: NOW, logger: {} }),
        req: makeChunkedOversizeReq({ [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: freshHeader }),
      },
      {
        label: "empty secret + in-window timestamp",
        handler: createPaymosWebhookHandler({ webhookSecret: "", maxBodyBytes: 64, nowSeconds: NOW, logger: {} }),
        req: makeChunkedOversizeReq({ [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: freshHeader }),
      },
      {
        label: "configured secret + stale timestamp",
        handler: createPaymosWebhookHandler({ webhookSecret: SECRET, maxBodyBytes: 64, nowSeconds: NOW, logger: {} }),
        req: makeChunkedOversizeReq({ [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: staleHeader }),
      },
      {
        label: "bad tolerance + missing header",
        handler: createPaymosWebhookHandler({ webhookSecret: SECRET, toleranceSeconds: -1, maxBodyBytes: 64, nowSeconds: NOW, logger: {} }),
        req: makeChunkedOversizeReq({}),
      },
    ];

    const bodies: string[] = [];
    for (const v of variants) {
      const res = await v.handler(v.req);
      expect(res.status, v.label).toBe(413);
      expect(res.headers.get("content-type"), v.label).toBe(PROBLEM_CONTENT_TYPE);
      expect(res.headers.get("x-content-type-options"), v.label).toBe("nosniff");
      expect(res.headers.get("cache-control"), v.label).toBe("no-store");
      const raw = await res.text();
      expect(JSON.parse(raw), v.label).toEqual({
        type: "https://paymos.io/docs/errors/codes#payload_too_large",
        title: "Payload Too Large",
        status: 413,
        detail: "Webhook payload exceeds the maximum allowed size.",
        code: "payload_too_large",
      });
      bodies.push(raw);
    }
    expect(new Set(bodies).size).toBe(1);
  });

  it("rejects invalid UTF-8, invalid JSON, non-object JSON, and invalid envelopes with 400 invalid_payload", async () => {
    const handler = createPaymosWebhookHandler({
      webhookSecret: SECRET,
      nowSeconds: NOW,
      logger: {},
    });

    const badPayloads: Array<{ label: string; raw: Uint8Array | string }> = [
      { label: "invalid UTF-8 bytes", raw: new Uint8Array([0xff, 0xfe, 0xfd]) },
      { label: "malformed JSON", raw: "{not-json" },
      { label: "JSON array", raw: '["not-an-object"]' },
      { label: "missing event_id", raw: '{"event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{}}' },
      { label: "non-object data", raw: '{"event_id":"evt_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":[]}' },
    ];

    for (const tc of badPayloads) {
      const signed = await signWebhook({ secret: SECRET, timestamp: NOW, rawBody: tc.raw });
      const res = await handler(
        makeWebhookRequest(tc.raw as BodyInit, {
          [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: signed.header,
        }),
      );
      expect(res.status, tc.label).toBe(400);
      expect(res.headers.get("content-type"), tc.label).toBe(PROBLEM_CONTENT_TYPE);
      expect(res.headers.get("x-content-type-options"), tc.label).toBe("nosniff");
      expect(res.headers.get("cache-control"), tc.label).toBe("no-store");
      expect(await res.json(), tc.label).toEqual({
        type: "https://paymos.io/docs/errors/codes#invalid_payload",
        title: "Bad Request",
        status: 400,
        detail: "Invalid Paymos webhook payload.",
        code: "invalid_payload",
      });
    }
  });

  it("never leaks exception messages on persistEvent/onEvent failures and deduplicates valid deliveries", async () => {
    const canary = "DB_CRASH_CANARY_INTERNAL_PASSWORD_sk_live_secret123";
    const signed = await signWebhook({
      secret: "whsec_old_secret",
      secondarySecret: SECRET,
      timestamp: NOW,
      rawBody: VALID_BODY,
    });

    const failingHandler = createPaymosWebhookHandler({
      webhookSecret: SECRET,
      nowSeconds: NOW,
      logger: {},
      persistEvent: async () => {
        throw new Error(canary);
      },
    });

    const errRes = await failingHandler(
      makeWebhookRequest(VALID_BODY, { [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: signed.header }),
    );
    expect(errRes.status).toBe(500);
    expect(errRes.headers.get("content-type")).toBe(PROBLEM_CONTENT_TYPE);
    expect(errRes.headers.get("x-content-type-options")).toBe("nosniff");
    expect(errRes.headers.get("cache-control")).toBe("no-store");
    const errText = await errRes.text();
    expect(errText).not.toContain(canary);
    expect(JSON.parse(errText)).toEqual({
      type: "https://paymos.io/docs/errors/codes#webhook_processing_failed",
      title: "Internal Server Error",
      status: 500,
      detail: "Failed to process Paymos webhook event.",
      code: "webhook_processing_failed",
    });

    // Idempotent deduplication: second delivery returns 200 {"received":true} without re-running onEvent.
    const seen = new Set<string>();
    const onEvent = vi.fn();
    const okHandler = createPaymosWebhookHandler({
      webhookSecret: SECRET,
      nowSeconds: NOW,
      logger: {},
      persistEvent: async (evt) => {
        if (seen.has(evt.event_id)) {
          return { duplicate: true };
        }
        seen.add(evt.event_id);
        return { duplicate: false };
      },
      onEvent,
    });

    const first = await okHandler(
      makeWebhookRequest(VALID_BODY, { [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: signed.header }),
    );
    expect(first.status).toBe(200);
    expect(first.headers.get("x-content-type-options")).toBe("nosniff");
    expect(first.headers.get("cache-control")).toBe("no-store");
    expect(await first.json()).toEqual({ received: true });
    expect(onEvent).toHaveBeenCalledTimes(1);

    const second = await okHandler(
      makeWebhookRequest(VALID_BODY, { [PAYMOS_WEBHOOK_SIGNATURE_HEADER]: signed.header }),
    );
    expect(second.status).toBe(200);
    expect(await second.json()).toEqual({ received: true });
    expect(onEvent).toHaveBeenCalledTimes(1);
  });
});
