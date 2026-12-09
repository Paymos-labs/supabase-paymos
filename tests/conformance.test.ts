import { describe, expect, it } from "vitest";
import {
  PAYMOS_ACCEPTED_ASSETS,
  PAYMOS_DEPOSIT_NETWORKS,
  PAYMOS_DEPOSIT_ONLY_NETWORKS,
  PAYMOS_GOLD_BACKED_ASSETS,
  PAYMOS_STABLECOINS,
  PAYMOS_TIMESTAMP_HEADER,
  PAYMOS_WITHDRAWAL_NETWORKS,
  buildCanonicalQuery,
  computeBodyHash,
  encodePathSegment,
  isPaymosAcceptedAsset,
  isPaymosDepositOnlyNetwork,
  isPaymosWithdrawalNetwork,
  isValidBaseUrl,
  normalizeBaseUrl,
  normalizePaymosNetwork,
  parseWebhookSignatureHeader,
  rfc3986Encode,
  signRequest,
  signWebhook,
  validatePathSegment,
  verifyWebhookSignature,
} from "../src/index.js";

describe("Paymos SDK conformance vectors (plugins/sdk-conformance/contract.json)", () => {
  it("matches canonical post_signing vector verbatim", async () => {
    const signed = await signRequest({
      apiKey: "pk_test_key",
      apiSecret: "sk_test_secret",
      timestamp: "1700000000",
      method: "POST",
      path: "/v1/invoices",
      query: "",
      body: '{"amount":"10.00"}',
    });

    expect(signed.bodyHash).toBe(
      "e9eb495accbce2a0e95bbe079b9f9e42ccae20371c1516e3ed3036d2a787cf53",
    );
    expect(signed.signature).toBe("AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=");
    expect(signed.authorization).toBe(
      "HMAC-SHA256 pk_test_key:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=",
    );
    expect(signed.headers).toEqual({
      Authorization: "HMAC-SHA256 pk_test_key:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=",
      [PAYMOS_TIMESTAMP_HEADER]: "1700000000",
    });
  });

  it("matches canonical post_empty_body_signing vector verbatim (empty body hash is '')", async () => {
    expect(await computeBodyHash("")).toBe("");
    expect(await computeBodyHash(new Uint8Array(0))).toBe("");

    const signed = await signRequest({
      apiKey: "pk_test_key",
      apiSecret: "sk_test_secret",
      timestamp: "1700000000",
      method: "POST",
      path: "/v1/invoices/inv_74BPZFhr9qy9Uz2fbRkdJX/cancel",
      query: "",
      body: "",
    });

    expect(signed.bodyHash).toBe("");
    expect(signed.stringToSign.endsWith("\n")).toBe(true);
    expect(signed.signature).toBe("3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8=");
    expect(signed.authorization).toBe(
      "HMAC-SHA256 pk_test_key:3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8=",
    );
  });

  it("matches canonical get_query_signing vector verbatim with RFC 3986 sorting", async () => {
    const canonicalQuery = buildCanonicalQuery({
      status: ["paid_over", "paid"],
      project_id: "prj/a",
      limit: 50,
    });
    expect(canonicalQuery).toBe("?limit=50&project_id=prj%2Fa&status=paid&status=paid_over");

    const fromSearchParams = new URLSearchParams();
    fromSearchParams.append("status", "paid_over");
    fromSearchParams.append("project_id", "prj/a");
    fromSearchParams.append("limit", "50");
    fromSearchParams.append("status", "paid");
    expect(buildCanonicalQuery(fromSearchParams)).toBe(canonicalQuery);

    const signed = await signRequest({
      apiKey: "pk_test_key",
      apiSecret: "sk_test_secret",
      timestamp: "1700000000",
      method: "GET",
      path: "/v1/invoices",
      query: canonicalQuery,
      body: "",
    });

    expect(signed.signature).toBe("O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0=");
  });

  it("encodes (key, value) pairs with RFC 3986 BEFORE lexicographic sorting", () => {
    // '-' (0x2D) > '%' (0x25), so 'a%2F' must sort before 'a-'
    expect(buildCanonicalQuery({ k: ["a-", "a/"] })).toBe("?k=a%2F&k=a-");

    const sp = new URLSearchParams();
    sp.append("k", "a-");
    sp.append("k", "a/");
    expect(buildCanonicalQuery(sp)).toBe("?k=a%2F&k=a-");

    expect(buildCanonicalQuery({ "a-": "1", "a/": "2" })).toBe("?a%2F=2&a-=1");
  });

  it("matches canonical webhook vector verbatim with dual-v1 secret rotation", async () => {
    const rawBody =
      '{"event_id":"evt_123","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_123"}}';
    const expectedSig = "8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b";
    const header =
      "t=1700000000,v1=ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff,v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b";

    const verified = await verifyWebhookSignature({
      secret: "whsec_test_secret",
      signatureHeader: header,
      rawBody: new TextEncoder().encode(rawBody),
      nowSeconds: 1700000000,
      toleranceSeconds: 300,
    });

    expect(verified).toEqual({
      valid: true,
      timestamp: 1700000000,
      matchedSignature: expectedSig,
      matchedIndex: 1,
      signatureCount: 2,
      skewSeconds: 0,
    });

    const rebuilt = await signWebhook({
      secret: "whsec_test_secret",
      timestamp: 1700000000,
      rawBody,
    });
    expect(rebuilt.signature).toBe(expectedSig);
  });

  it("verifies TON raw and friendly webhook vectors from contract.json", async () => {
    const vectors = [
      {
        header:
          "t=1700000000,v1=a4fa25190387f446a419bb30ab7e77845a420ca711044b55c4e2cc9cb0face4c",
        rawBody:
          '{"event_id":"evt_invoice_raw","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","status":"paid","is_test":false,"payment":{"network":"TON","currency":"USDT","address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","contract_address":"0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe","expected":"10.50"}}}',
      },
      {
        header:
          "t=1700000000,v1=443f23a357da0190dbe80a62a3543cbe31d901d94a56fbb02164b9670755b4e3",
        rawBody:
          '{"event_id":"evt_invoice_friendly","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","status":"paid","is_test":false,"payment":{"network":"TON","currency":"USDT","address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","contract_address":"EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs","expected":"10.50"}}}',
      },
      {
        header:
          "t=1700000000,v1=12091805f2b1ef4272463081317ebe8397d0f435f7cc614b28f621dd76af3a1b",
        rawBody:
          '{"event_id":"evt_refund_friendly","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_2","invoice_id":"inv_1","mode":"overpayment","external_order_id":"refund-order-1","status":"completed","is_final":true,"is_test":false,"amount":"10.50","currency":"USDT","network":"TON","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","first_sender":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","created_at":1700000000,"completed_at":1700000000,"type":"refund","project_id":"prj_1"}}',
      },
      {
        header:
          "t=1700000000,v1=71d49447016c1f340b666a1b9098d8389347898e1bbf0eb43dda2b72ae0908c3",
        rawBody:
          '{"event_id":"evt_channel_deposit_friendly","event_type":"payment_channel.deposit.confirmed","version":1,"occurred_at":1700000000,"data":{"id":"pcd_1","status":"confirmed","is_test":false,"network":"TON","currency":"USDT","gross":"10.50","contract_address":"EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs","source_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"}}',
      },
    ];

    for (const vec of vectors) {
      const result = await verifyWebhookSignature({
        secret: "whsec_sdk_fixture",
        signatureHeader: vec.header,
        rawBody: vec.rawBody,
        nowSeconds: 1700000000,
      });
      expect(result.valid).toBe(true);
    }
  });
});

describe("Security primitives, URL validation, and Paymos product constants", () => {
  it("encodes RFC 3986 sub-delimiters and blocks path traversal", () => {
    expect(rfc3986Encode("a!b'c(d)e*f/g")).toBe("a%21b%27c%28d%29e%2Af%2Fg");
    expect(encodePathSegment("inv_74BPZFhr9qy9Uz2fbRkdJX")).toBe("inv_74BPZFhr9qy9Uz2fbRkdJX");

    for (const bad of ["", ".", "..", "a/b", "a\\b", "inv?x=1", "inv#h", "inv\r\n", "%2e%2e", "a%2fb"]) {
      expect(() => validatePathSegment(bad)).toThrow(TypeError);
    }
  });

  it("enforces strict HTTPS baseUrl without userinfo, CRLF, path, or private IPs", () => {
    expect(isValidBaseUrl("https://api.paymos.io")).toBe(true);
    expect(normalizeBaseUrl("https://api.paymos.io/")).toBe("https://api.paymos.io");

    for (const bad of [
      "http://api.paymos.io",
      "https://user:pass@api.paymos.io",
      "https://api.paymos.io/v1",
      "https://api.paymos.io?a=1",
      "https://api.paymos.io\r\nX-Injected: 1",
      "https://127.0.0.1",
      "https://169.254.169.254",
      "https://10.0.0.1",
      "https://localhost",
      "https://[::1]",
      "http://localhost:8787",
    ]) {
      expect(isValidBaseUrl(bad), bad).toBe(false);
    }

    expect(isValidBaseUrl("http://127.0.0.1:54321", { allowInsecureHttp: true })).toBe(true);
    expect(isValidBaseUrl("http://localhost:54321", { allowInsecureHttp: true })).toBe(true);
    expect(isValidBaseUrl("http://api.paymos.io", { allowInsecureHttp: true })).toBe(false);
  });

  it("rejects malformed webhook headers fail-closed", () => {
    for (const bad of [
      "",
      "   ",
      "t=1700000000",
      "v1=" + "a".repeat(64),
      "t=01700000000,v1=" + "a".repeat(64),
      "t=1700000000,t=1700000001,v1=" + "a".repeat(64),
      "t = 1700000000,v1=" + "a".repeat(64),
      "t=1700000000,v1=" + "z".repeat(64),
      "t=1700000000,v1=abcd",
      "t=1700000000\r\n,v1=" + "a".repeat(64),
    ]) {
      expect(parseWebhookSignatureHeader(bad), bad).toBeNull();
    }
  });

  it("pins exact Paymos assets (4 stablecoins + XAUT) and 13 deposit / 11 withdrawal networks", () => {
    expect(PAYMOS_STABLECOINS).toEqual(["USDT", "USDC", "USD1", "DAI"]);
    expect(PAYMOS_GOLD_BACKED_ASSETS).toEqual(["XAUT"]);
    expect(PAYMOS_ACCEPTED_ASSETS).toHaveLength(5);
    expect(isPaymosAcceptedAsset("XAUT")).toBe(true);
    expect(isPaymosAcceptedAsset("USD")).toBe(false);

    expect(PAYMOS_DEPOSIT_NETWORKS).toHaveLength(13);
    expect(PAYMOS_WITHDRAWAL_NETWORKS).toHaveLength(11);
    expect(PAYMOS_DEPOSIT_ONLY_NETWORKS).toEqual(["NEAR", "SUI"]);

    expect(normalizePaymosNetwork("TRON")).toBe("TRC20");
    expect(normalizePaymosNetwork("ETH")).toBe("ERC20");
    expect(normalizePaymosNetwork("BSC")).toBe("BEP20");
    expect(normalizePaymosNetwork("AVALANCHE")).toBe("AVAX");
    expect(normalizePaymosNetwork("SOLANA")).toBe("SOL");
    expect(normalizePaymosNetwork("PLASMA")).toBe("PLASMA");
    expect(normalizePaymosNetwork("UNKNOWN")).toBeNull();

    expect(isPaymosWithdrawalNetwork("TRC20")).toBe(true);
    expect(isPaymosWithdrawalNetwork("TRON")).toBe(true);
    expect(isPaymosWithdrawalNetwork("NEAR")).toBe(false);
    expect(isPaymosWithdrawalNetwork("SUI")).toBe(false);
    expect(isPaymosDepositOnlyNetwork("NEAR")).toBe(true);
    expect(isPaymosDepositOnlyNetwork("SUI")).toBe(true);
  });
});
