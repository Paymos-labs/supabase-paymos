export const PAYMOS_API_BASE_URL = "https://api.paymos.io" as const;
export const PAYMOS_USER_AGENT = "paymos-supabase/1.0.0" as const;
export const PAYMOS_TIMESTAMP_HEADER = "X-Request-Timestamp" as const;
export const PAYMOS_WEBHOOK_SIGNATURE_HEADER = "X-Webhook-Signature" as const;
export const PROBLEM_CONTENT_TYPE = "application/problem+json; charset=utf-8" as const;
export const PROBLEM_TYPE_BASE = "https://paymos.io/docs/errors/codes" as const;

export const DEFAULT_TIMEOUT_MS = 20_000;
export const DEFAULT_MAX_RESPONSE_BYTES = 2 * 1024 * 1024; // 2 MiB
export const DEFAULT_MAX_BODY_BYTES = 1024 * 1024; // 1 MiB
export const DEFAULT_WEBHOOK_TOLERANCE_SECONDS = 300;
export const MIN_WEBHOOK_TOLERANCE_SECONDS = 0;
export const MAX_WEBHOOK_TOLERANCE_SECONDS = 86_400;

/** Supported Paymos stablecoins (4). XAUT is a gold-backed asset tracked separately. */
export const PAYMOS_STABLECOINS = ["USDT", "USDC", "USD1", "DAI"] as const;

/** Supported Paymos gold-backed asset (1). */
export const PAYMOS_GOLD_BACKED_ASSETS = ["XAUT"] as const;

/** All 5 accepted Paymos crypto assets: 4 stablecoins plus 1 gold-backed asset (XAUT). */
export const PAYMOS_ACCEPTED_ASSETS = [
  ...PAYMOS_STABLECOINS,
  ...PAYMOS_GOLD_BACKED_ASSETS,
] as const;

/** All 13 mainnet networks supported for deposits (invoices and Payment Channels). */
export const PAYMOS_DEPOSIT_NETWORKS = [
  "TRC20",
  "ERC20",
  "BEP20",
  "POLYGON",
  "ARBITRUM",
  "OPTIMISM",
  "BASE",
  "AVAX",
  "SOL",
  "TON",
  "NEAR",
  "SUI",
  "PLASMA",
] as const;

/**
 * All 11 mainnet networks supported for withdrawals.
 * `NEAR` and `SUI` are deposit-only and cannot be used for withdrawals.
 */
export const PAYMOS_WITHDRAWAL_NETWORKS = [
  "TRC20",
  "ERC20",
  "BEP20",
  "POLYGON",
  "ARBITRUM",
  "OPTIMISM",
  "BASE",
  "AVAX",
  "SOL",
  "TON",
  "PLASMA",
] as const;

/** Deposit-only networks excluded from withdrawal routes. */
export const PAYMOS_DEPOSIT_ONLY_NETWORKS = ["NEAR", "SUI"] as const;

/** Common chain-name aliases accepted by Paymos and normalized to canonical wire codes. */
export const PAYMOS_NETWORK_ALIASES: Readonly<Record<string, PaymosDepositNetwork>> = {
  TRON: "TRC20",
  ETH: "ERC20",
  BSC: "BEP20",
  AVALANCHE: "AVAX",
  SOLANA: "SOL",
  MATIC: "POLYGON",
  ARB: "ARBITRUM",
  OP: "OPTIMISM",
};

/** Canonical Paymos invoice statuses (9). */
export const PAYMOS_INVOICE_STATUSES = [
  "awaiting_client",
  "awaiting_payment",
  "confirming",
  "underpaid_waiting",
  "paid",
  "paid_over",
  "underpaid",
  "expired",
  "cancelled",
] as const;

/** Terminal invoice statuses that must not be regressed by out-of-order events. */
export const PAYMOS_TERMINAL_INVOICE_STATUSES = [
  "paid",
  "paid_over",
  "underpaid",
  "expired",
  "cancelled",
] as const;

/** Canonical Paymos withdrawal statuses (7). */
export const PAYMOS_WITHDRAWAL_STATUSES = [
  "created",
  "pending_review",
  "signed",
  "cancelling",
  "completed",
  "failed",
  "cancelled",
] as const;

/** Canonical Payment Channel statuses. */
export const PAYMOS_PAYMENT_CHANNEL_STATUSES = ["active", "blocked", "provisioning"] as const;

/** Canonical Payment Channel deposit statuses. */
export const PAYMOS_DEPOSIT_STATUSES = ["confirming", "reorged", "confirmed"] as const;

/** Canonical server-calculated invoice refund modes. */
export const PAYMOS_REFUND_MODES = ["full", "overpayment"] as const;

/** Canonical Paymos webhook event types (18). */
export const PAYMOS_WEBHOOK_EVENT_TYPES = [
  "invoice.awaiting_payment",
  "invoice.confirming",
  "invoice.underpaid_waiting",
  "invoice.paid",
  "invoice.paid_over",
  "invoice.underpaid",
  "invoice.expired",
  "invoice.cancelled",
  "invoice.paid_late",
  "withdrawal.created",
  "withdrawal.processing",
  "withdrawal.completed",
  "withdrawal.failed",
  "withdrawal.cancelled",
  "withdrawal.completion_rewound",
  "payment_channel.deposit.confirming",
  "payment_channel.deposit.reorged",
  "payment_channel.deposit.confirmed",
] as const;

export type PaymosStablecoin = (typeof PAYMOS_STABLECOINS)[number];
export type PaymosGoldBackedAsset = (typeof PAYMOS_GOLD_BACKED_ASSETS)[number];
export type PaymosAcceptedAsset = (typeof PAYMOS_ACCEPTED_ASSETS)[number];
export type PaymosDepositNetwork = (typeof PAYMOS_DEPOSIT_NETWORKS)[number];
export type PaymosWithdrawalNetwork = (typeof PAYMOS_WITHDRAWAL_NETWORKS)[number];
export type PaymosDepositOnlyNetwork = (typeof PAYMOS_DEPOSIT_ONLY_NETWORKS)[number];
export type PaymosNetworkInput =
  | PaymosDepositNetwork
  | "TRON"
  | "ETH"
  | "BSC"
  | "AVALANCHE"
  | "SOLANA"
  | (string & {});
export type PaymosInvoiceStatus = (typeof PAYMOS_INVOICE_STATUSES)[number] | (string & {});
export type PaymosTerminalInvoiceStatus = (typeof PAYMOS_TERMINAL_INVOICE_STATUSES)[number];
export type PaymosWithdrawalStatus = (typeof PAYMOS_WITHDRAWAL_STATUSES)[number] | (string & {});
export type PaymosPaymentChannelStatus =
  | (typeof PAYMOS_PAYMENT_CHANNEL_STATUSES)[number]
  | (string & {});
export type PaymosDepositStatus = (typeof PAYMOS_DEPOSIT_STATUSES)[number] | (string & {});
export type PaymosRefundMode = (typeof PAYMOS_REFUND_MODES)[number];
export type PaymosWebhookEventType = (typeof PAYMOS_WEBHOOK_EVENT_TYPES)[number] | (string & {});

const ACCEPTED_ASSET_SET: ReadonlySet<string> = new Set(PAYMOS_ACCEPTED_ASSETS);
const DEPOSIT_NETWORK_SET: ReadonlySet<string> = new Set(PAYMOS_DEPOSIT_NETWORKS);
const WITHDRAWAL_NETWORK_SET: ReadonlySet<string> = new Set(PAYMOS_WITHDRAWAL_NETWORKS);
const DEPOSIT_ONLY_NETWORK_SET: ReadonlySet<string> = new Set(PAYMOS_DEPOSIT_ONLY_NETWORKS);
const TERMINAL_INVOICE_STATUS_SET: ReadonlySet<string> = new Set(PAYMOS_TERMINAL_INVOICE_STATUSES);

export function isPaymosAcceptedAsset(currency: string): currency is PaymosAcceptedAsset {
  return typeof currency === "string" && ACCEPTED_ASSET_SET.has(currency.trim().toUpperCase());
}

/**
 * Normalizes canonical wire codes (`TRC20`, `ERC20`, `BEP20`, `AVAX`, `SOL`, ...)
 * and common chain aliases (`TRON`, `ETH`, `BSC`, `AVALANCHE`, `SOLANA`, ...) to
 * their canonical Paymos deposit network code, or returns `null` if unknown.
 */
export function normalizePaymosNetwork(network: string): PaymosDepositNetwork | null {
  if (typeof network !== "string") return null;
  const upper = network.trim().toUpperCase();
  if (upper === "") return null;
  if (DEPOSIT_NETWORK_SET.has(upper)) {
    return upper as PaymosDepositNetwork;
  }
  const alias = PAYMOS_NETWORK_ALIASES[upper];
  return alias ?? null;
}

export function isPaymosDepositNetwork(network: string): boolean {
  return normalizePaymosNetwork(network) !== null;
}

export function isPaymosWithdrawalNetwork(network: string): boolean {
  const normalized = normalizePaymosNetwork(network);
  return normalized !== null && WITHDRAWAL_NETWORK_SET.has(normalized);
}

export function isPaymosDepositOnlyNetwork(network: string): boolean {
  const normalized = normalizePaymosNetwork(network);
  return normalized !== null && DEPOSIT_ONLY_NETWORK_SET.has(normalized);
}

export function isTerminalInvoiceStatus(status: string): status is PaymosTerminalInvoiceStatus {
  return typeof status === "string" && TERMINAL_INVOICE_STATUS_SET.has(status);
}
